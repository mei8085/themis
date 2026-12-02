# Secure Session 握手应答与业务明文共用返回通道：状态边界与防重放评估

**范围**：`src/themis/secure_session*.c`、`src/themis/secure_session_message.c`、`include/themis/secure_session.h`，以及 JNI / Rust / WASM / Obj-C 包装层对返回值的解释。

**方法**：先逐行阅读握手状态机与收包路径，再用 `ENGINE=openssl` 构建 `0.15.0` 版本，写最小 C 程序对每条结论做黑盒验证。凡标 **【实测】** 的结论均由实际运行确认；标 **【代码推断】** 的仅由阅读得出。验证程序见文末附录。

**一句话结论**：Secure Session 的返回通道把三种语义完全不同的事件混在同一个 `unwrap` 返回值里——*有握手输出待发送*、*会话刚刚建立*、*收到一条已认证的业务明文*。库只保证单帧的完整性、来源认证和跨会话隔离；**同会话内的重复投递不会被抑制，接收端序列号锚点还能被重放向后拖动**。要在网关里保留合法重试，必须在传输层自建"待发送帧缓存 + 消费去重 + 可靠完成 ACK"，不能把防重放承诺托付给库状态。

---

## 1. 返回通道上的三类事件

### 1.1 代码事实

`secure_session_unwrap`（`src/themis/secure_session_message.c:98`）只有两个分支：

- **未建立时**（`:122`）——把整帧交给 `state_handler`，若 handler 产生输出则返回 `THEMIS_SSESSION_SEND_OUTPUT_TO_PEER`（值为 `1`，`include/themis/themis_error.h:45`），否则返回 handler 的状态码（通常是 `THEMIS_SUCCESS` = `0`）。
- **已建立时**（`:139` 起）——解密+GCM 校验，成功时把明文长度写入 `*message_length` 并返回 `THEMIS_SUCCESS`（`0`）。**注意：`0` 在这两个分支里含义相反**——未建立分支表示"握手完成、无输出"，已建立分支只有解密成功后返回 `0`（且此时明文长度 >0，因为 `wrap` 拒绝空消息）。

`secure_session_receive`（`src/themis/secure_session.c:1069`）对上层做了二次包装：

```c
// secure_session.c:1123-1140
res = session_ctx->state_handler(session_ctx, stack_buf, bytes_received, ka_buf, &ka_buf_length);
if ((THEMIS_SUCCESS == res) && (ka_buf_length > 0)) { ... send_data(ka_buf) ... }
```

而 `secure_session_send`（`:1010`）返回的是**明文长度**（`:1066`），不是密文长度。

### 1.2 三个需要分开判定的时刻

| 事件 | 精确触发点 | 可观察信号 | 能否消费业务消息 |
|---|---|---|---|
| **有输出待发送** | `unwrap` 返回 `1` 且 `*output_length > 0` | `THEMIS_SSESSION_SEND_OUTPUT_TO_PEER` | 否（本地状态未建立） |
| **会话建立（本端）** | `secure_session_is_established()` 从 false 变 true | 只有 `state_handler == NULL` | 是本端可 `wrap`/`unwrap` |
| **业务消息认证成功** | `unwrap` 返回 `THEMIS_SUCCESS` 且 `*message_length > 0`（已建立分支） | 明文长度 | 是 |

**关键陷阱：服务端在一次 `unwrap` 中同时跨过"有输出待发送"和"会话建立"两个边界。**

`secure_session_finish_server`（`src/themis/secure_session.c:767`）的执行顺序是：

```c
res = secure_session_derive_message_keys(session_ctx);      // :918 派生消息密钥
session_ctx->state_handler = NULL;                          // :930 变成"已建立"
state_changed(STATE_ESTABLISHED)                            // :933 回调
return res;    // 此时 *output_length 仍是 ack 的长度，调用方看到的是 1
```

**【实测 Q1】** 在完成包（客户端第 3 步的 finish）喂给服务端、但服务端 `send_data` 失败时，`secure_session_receive` 返回 `TRANSPORT_ERROR(20)`，`state_handler` 被回滚到 `finish_server`，`is_established()==0`——**但 `STATE_ESTABLISHED` 已经在回滚前派发过了**（事件序列 `1 2`）。重试成功后事件变成 `1 2 2`，即 `STATE_ESTABLISHED` 被派发两次。

所以业务层若以 `state_changed(ESTABLISHED)` 作为"开始读写"的开关，会在传输失败重试时重复初始化。可靠的做法是**只信 `secure_session_is_established()` 的返回值，并且把重复的 `STATE_ESTABLISHED` 当作幂等事件**。

### 1.3 各步的实测时序

| 步骤 | 动作 | 返回 | 本端 `is_established` | 对端身份可读 | `STATE_ESTABLISHED` |
|---|---|---|---|---|---|
| S0 | client `generate_connect_request` | `SUCCESS(0)`，输出申请包 | 否 | 空 | 否 |
| S1 | server `unwrap(申请)` | `1`，输出应答包 | 否 | **是**（实测 len=6） | 否 |
| S2 | client `unwrap(应答)` | `1`，输出完成包 | 否 | **是**（实测 len=6） | 否 |
| S3 | server `unwrap(完成)` | `1`，输出 ACK | **是** | 是 | **是（回滚前派发）** |
| S4 | client `unwrap(ACK)` | `0` | **是** | 是 | 是 |

**【实测 W】**：客户端在第 S2 步 `unwrap` 返回后（尚未收到 ACK）就能读到对端 ID（len=6），但 `is_established()==0`。
**【实测 Y】**：服务端在第 S1 步 `unwrap` 返回后就能读到客户端 ID（len=6），但 `is_established()==0`。

### 1.4 上层何时真正"拿到对端身份"

身份由 `secure_session_peer_init` 填充，且**只在签名校验通过之后**：

- 服务端：`verify_signature`（`:399`）→ `secure_session_peer_init(&peer, ...)`（`:427`）
- 客户端：`verify_signature`（`:618`）→ `secure_session_peer_init(&peer, ...)`（`:623`）

因此"对端身份可用"的时刻是 **S1（服务端）/ S2（客户端）**，早于"会话建立"，但**不早于签名验证**。

`secure_session_get_remote_id`（`:1162`）在 `peer.id_length == 0` 时返回 `THEMIS_SUCCESS` 且长度为 0（否则 `memcpy` 0 字节）。**【实测 F】** 未握手时 `status=0, len=0`。**业务层读到 `SUCCESS` 时必须检查 `len > 0`**，否则会把"还没有身份"误当成"身份是空"。

### 1.5 业务消息可消费的前提：ACK 不可丢

客户端只有在 **S4 消费 ACK 之后**才能解业务包。服务端在 S3 之后即可 `wrap` 业务包。二者不对称。

**【实测 R4】** 服务端在 S3 之后立刻 `wrap("biz")`，而客户端尚未消费 ACK，客户端 `unwrap` 该业务包返回 `INVALID_PARAMETER(12)`——因为 `unwrap` 走了未建立分支（`secure_session_message.c:122`），把业务密文交给了 `finish_client` 当成握手包校验，自然失败。

**更糟的是 ACK 丢失的后果**【实测 P3 / I / P4】：

- 服务端已建立（handler 为 NULL）后，再次收到客户端 finish 重放 → `unwrap` 返回 `12`，**不会重新生成 ACK**（已走已建立分支）。
- 客户端会永远停在 `finish_client`，永远不能消费业务消息。

**结论：ACK 是握手唯一的"完成确认"，一旦在传输层丢失，库内没有任何重发路径，只能重新握手。** 传输层必须把 ACK 当作可靠且保序的控制帧，或者设置握手超时后整会话重建。

---

## 2. 防重放承诺的实际边界

### 2.1 代码事实

`secure_session_unwrap` 在解密头部后执行两项检查（`src/themis/secure_session_message.c`）：

```c
#define SEQ_MAX_DIFF 8         // :30
#define TS_MAX_DIFF 86400      // :33，一天

if ((seq < (session_ctx->in_seq - SEQ_MAX_DIFF)) || (seq > (session_ctx->in_seq + SEQ_MAX_DIFF)))
    return THEMIS_INVALID_PARAMETER;          // :201
if ((ts < (uint64_t)(curr_time - TS_MAX_DIFF)) || (ts > (uint64_t)(curr_time + TS_MAX_DIFF)))
    return THEMIS_INVALID_PARAMETER;          // :206
...
session_ctx->in_seq = seq;                    // :240 无条件赋值
```

三个决定性事实：

1. **接受窗口是闭区间 `[in_seq-8, in_seq+8]`，共 17 个位置**，不是"只接受更大的序号"。
2. **`in_seq = seq` 无条件赋值**，收到一个更小的号会把锚点**向后移动**。
3. 没有"已消费序号集合"，同一帧重复投递只要还在窗口内就一律接受。

`session_id`（明文头 4 字节）的比对（`:149`）发生在解密之前，用于拒绝其他会话的帧——这是**唯一真正可靠的"跨会话"隔离**。

`out_seq` 在 `secure_session_wrap` 中**先自增再返回**（`:93`），且 `send` 失败不回滚。

### 2.2 实测结果

| 场景 | 操作 | 结果 | 编号 |
|---|---|---|---|
| 同帧重复投递 | 同一密文连续投递 3 次 | 3 次全部接受，返回明文长度 | **A1** |
| 乱序窗口 | 送出 pkt8，再投 pkt1（相差 7） | pkt1 接受 | **A2** |
| 窗口外 | 前进 >8 后投 pkt1 | 拒绝（`-12`） | **A3** |
| **锚点回拖** | 先连投 e0..e8，再倒序重放 e7..e1 | 每次重放都把锚点拉回，随后 e0 也被接受 | **E** |
| **整段 transcript 重放** | 40 帧正常投递后，每次回退 8 重投 | 逐步接受，最终 replay l0 成功 | **L** |
| 客户端状态回滚 | 用旧快照 `load` 客户端，重发已用过的 seq | 服务端接受（窗口内） | **B2** |
| 服务端快照回滚 | 用旧快照 `load` 服务端，重投已消费的 x1 | **接受** | **B3** |
| 跨会话 | 重新握手（新会话）后投旧会话密文 | 拒绝（`-12`，session_id 不匹配） | **C** |
| 跨重建 | 全新会话对端投旧包 | 拒绝 | **C** |
| 握手包误投 | 向已建立服务端投 connect request | 当作业务数据，`-12`，**不会重新协商** | **I / P4** |

**【实测 N】** 还有一处逻辑边界：`in_seq - SEQ_MAX_DIFF` 是无符号运算，当 `in_seq < 8` 时下溢到约 `2^32`，于是 `seq >= 4294967288` 也会被判为"窗口内"。实际利用还需有效 GCM tag（需要 `in_cipher_key`），因此**不构成实际攻击面，但说明窗口检查不是一个严格的安全边界**。

### 2.3 时间戳的作用有限

时间戳 `ts` 位于 GCM 加密区内（`wrap` 的 `encrypt_gcm` 起点是 `length` 字段，覆盖 `length/seq/ts/message`），所以**不可伪造**。但它只提供"±1 天"的粗过滤：

- 同一密文重放时 `ts` 不变，在一天内重放完全通过（**【实测 A1】同一帧 3 次均接受**）。
- **【代码推断，未实测】** 检查比较的是本机 `time(NULL)`（`secure_session_message.c:144`）。**若两端时钟差超过 86400 秒，合法帧也会被拒**——这是可用性前提而非防重放收益。时钟不在运行时可控，故未做注入验证；结论来自 `:206` 的代码路径。

### 2.4 会话重建的两种含义

| 重建方式 | 机制 | 对防重放的影响 |
|---|---|---|
| **同会话续传** `secure_session_save/load` | 只序列化 `session_id / is_client / master_key / out_seq / in_seq`（`secure_session_serialize.c:55`），`peer` **不保存** | 状态回滚 = 重放窗口回滚。**【实测 B3】旧快照会接受已消费帧**；**【实测 F】`load` 后 `get_remote_id` 返回 `len=0`**，身份丢失 |
| **重新握手** | 新 ECDH、新 `session_id`、新密钥 | 旧会话密文被 `session_id` 比对拒绝（**【实测 C】**）。这是唯一可靠的"丢弃旧重放"手段 |

`secure_session_load` 后 `state_handler` 为 NULL（`memset` 的结果），**【实测 loadest】** 即使快照只是全零密钥、没有真实握手的容器，`load` 也返回 `0` 且 `is_established()==1`——**加载的会话看起来可用，但实际上没有对端身份，也没有经过任何签名校验**。

### 2.5 文档声称 vs 实测

Obj-C 头文件（`src/wrappers/themis/Obj-C/objcthemis/ssession.h:41`）把 **replay protection** 列为特性。按上面的实测，这个承诺只在以下前提下成立：

1. **同一会话内且不重建、不回滚快照**；
2. 重放帧的序号的**离当前锚点超过 8**，或属于**另一个 `session_id`**；
3. 攻击者不能构造有效 GCM tag（即不持有 `in_cipher_key`）；
4. 两端时钟差小于 1 天。

**不成立的部分**：同一会话内、窗口内（±8）的重复投递一律被接受；锚点可被重放向后拖动至任意位置。因此"replay protection"应理解为"窗口外与跨会话的重放会被拒绝"，**不能理解为"重复投递会被抑制"**。

---

## 3. 库状态与传输层记录各自能支持的保证

| 保证 | 库（Secure Session） | 传输层必须补的能力 |
|---|---|---|
| 单帧完整性（防篡改） | 有：AES-GCM tag | — |
| 来源认证 | 有：ECDH + ECDSA，S1/S2 验证签名后才填 `peer` | 把认证身份绑定到连接 |
| 跨会话隔离 | 有：`session_id` 比对（`secure_session_message.c:149`） | — |
| 乱序容忍 | 有：±8 窗口 | 保序（更安全） |
| **重复抑制** | **无**（A1/E/L） | 必须自建 |
| **单调消费** | **无**（锚点可回拖） | 必须自建 |
| **快照回滚防护** | **无**（B3） | 持久化消费记录 |
| **重建后身份保留** | **无**（F） | 自行保存 peer ID |
| **待发送输出缓存** | **无**：`unwrap` 只把输出写进调用方缓冲区，库内不留副本 | 必须缓存 |
| **ACK 丢失恢复** | **无**（P3/P4） | 超时重建或可靠投递 |
| 完成事件幂等 | **无**（Q1 重复 `STATE_ESTABLISHED`） | 按 `is_established()` 去抖 |
| 发送失败可重试 | 部分：`wrap` 已消耗 `out_seq`（H）；`send` 返回值可歧义 | 缓存密文帧原样重发 |
| 派生消息密钥的前置条件 | 仅在 S3/S4 派生；`wrap` **不检查已建立**（Z） | 业务层自己 gate |

**上层拿不到 `seq`**：它被加密在 `length/seq/ts` 头部内。能读到的只有明文 `session_id`（密文帧第 0–3 字节）。所以传输层做去重只能靠：应用层消息 ID，或"明文 `session_id` + 应用层单调号"，**不能直接复用协议序号**。

---

## 4. 保留合法重试的接入策略

### 4.1 选用缓冲 API，不用回调 API

`secure_session_send/receive` 的返回值有**无法消除的歧义**：

- **`send` 返回明文长度，而 `TRANSPORT_ERROR == 20`**。**【实测 ambig】** 发送一条 20 字节消息、传输失败，`send` 返回 `20`，与成功完全无法区分。
- **`receive` 在已建立状态下失败时返回正错误码**。**【实测 P1】** 向已建立会话投 40 字节坏包，`receive` 返回 `12`，看起来像"收到 12 字节消息"。
- **Rust 包装层把 `<= 21` 的返回值一律当错误**（`src/wrappers/themis/rust/src/secure_session.rs:551,591`），于是**长度 ≤21 字节的业务消息既不能发也不能收**——这是包装层缺陷，接入时应直接使用 C 缓冲 API 规避。

因此网关应使用 `secure_session_wrap` / `secure_session_unwrap` / `secure_session_generate_connect_request`，**自己持有所有待发送字节**。

### 4.2 显式三分状态 + 待发送队列

```
每个连接维护：
  tls_state: NEGOTIATING | ESTABLISHED
  pending_out: [ 握手帧 | ACK ]      // 库不保存，必须自己保存
  seen: 应用层消息 ID 集合（受限于库不暴露 seq）
```

每次 `unwrap` 后按返回值分派：

| `unwrap` 返回 | 判据 | 动作 |
|---|---|---|
| `1` | `out_len > 0` | 入 `pending_out`，交给可靠发送；**不要**在此发送业务 |
| `0` 且未建立 | `out_len == 0` | 握手在本端完成（客户端 S4） |
| `0` 且已建立 | `out_len > 0` | 业务明文，进入去重检查 |
| `其他` | 错误码 | 按 4.4 分类；**握手阶段不可盲目重试** |

服务端在 S3 返回 `1` 时已经 `is_established()==1`，此时必须**先发 ACK、后发业务**（R4 证明顺序错误会丢包）。

### 4.3 重试规则：重发字节，不重新封装

- **业务帧**：`wrap` 一旦成功，`out_seq` 已自增（**H**）。传输失败时**重发已缓存的密文字节**，不要再次 `wrap`——否则每失败一次消耗一个序号，且对端看到两个不同帧。
- **握手帧**：同样缓存字节。S1/S2 的输出在重发同一请求时是确定的（签名与 ECDH 私钥未变），但**库不缓存**，接入层必须缓存。
- **ACK 帧**：见 4.5，必须可靠。

### 4.4 握手阶段的错误分类（避免破坏自愈能力）

**【实测 R1】** 服务端在 `accept` 状态收到一个坏包 → `12`，随后收到合法 finish 仍能正常完成（状态机未损坏）。
**【实测 P2】** `accept` 阶段 `send_data` 失败 → handler 回滚到 `accept`，用**同一请求重发**可以成功推进。
**【实测 Q1/Q2】** `finish_server` 阶段 `send_data` 失败 → handler 回滚到 `finish_server`，用**同一完成包重发**可以完成，但会重复派发 `ESTABLISHED`。

因此：

- 握手阶段的**暂态错误**（传输失败、缓冲不足）可以用同一帧重试。
- 握手阶段的**协议错误**（`INVALID_PARAMETER`、`INVALID_SIGNATURE`）**不要重试**；直接丢弃该帧并等待对端下一次合法帧，或超时重建。
- 不要用"重新生成 connect request"来重试握手——`generate_connect_request` 会重置 `is_client` 和 handler（`secure_session.c:253`），在 S2 之后调用会把客户端拉回 `proceed_client`，破坏已派生的 `session_id`/`master_key`。**【实测 R3】** 客户端重复调用第二步 `unwrap` 返回 `12` 且保持未建立。

**一个必须注意的重试边界**【实测 J / P2】：服务端 `accept` 成功一次后 handler 已推进到 `finish_server`，此时**再投同一 connect request 会走 finish_server 解析并返回 `INVALID_SIGNATURE(16)`**（该帧不是合法 finish）。所以：

- 传输失败而 handler **被回滚**（P2：`20` 后 handler 仍为 `accept`）时，同一请求重投可以成功。
- 传输成功而 handler **已推进**（J）时，同一请求重投会失败；应在该连接上等待新的 connect request 或重建。

判据是 `secure_session_is_established()` 与 handler 是否推进，而不是"我有没有收到过 1"。

### 4.5 ACK 的可靠投递与超时重建

因为 ACK 丢失不可恢复（P3/P4），策略二选一：

1. **传输层把 ACK 作为可靠控制帧**（TCP 内建重传，或应用层确认）；
2. **握手超时**：客户端 S2 发出后若在 `T` 秒内未消费 ACK，销毁会话并重新握手（新 `session_id` 顺带丢弃旧重放）。

不要在已建立的服务端上"重放 finish 以重发 ACK"——它会被当业务数据拒绝（`12`），不会重新触发 `finish_server`。

### 4.6 业务去重的落地位置

库不暴露 `seq`，因此：

- 由**业务协议携带消息 ID / 单调号**，接入层在 `seen` 集合中判重；
- 或者把"传输层已确认 + 应用已处理"作为去重依据，放弃帧级去重。

**不要**依赖 `in_seq` 窗口来去重：它只保证"远旧帧被扔"，不保证"近旧帧只处理一次"（E/L）。

### 4.7 会话重建的选择

| 需求 | 做法 | 代价 |
|---|---|---|
| 无状态网关重启后继续 | `save/load` | 接受 `in_seq` 回滚（B3）→ 必须配合外部持久化消费记录；`peer` 丢失（F）→ 自行保存身份 |
| 强防重放 | 重启即重新握手 | 一次 ECDH 往返；旧 `session_id` 自然隔离（C） |

若选择 `save/load`，应至少把 **最后已确认的应用层消息 ID** 与快照一起持久化，并在恢复时拒绝"快照之后、恢复之前"可能被重放的帧。

---

## 5. 未经证实或需附加前提的保证（如实标注）

| 声称/暗示 | 状态 | 成立前提 |
|---|---|---|
| "replay protection" | **部分成立** | 仅窗口外（\|Δseq\|>8）或跨 `session_id`；同会话窗口内重复一律接受（A1/E） |
| 接收端"只前进" | **不成立** | `in_seq = seq` 无条件（`:240`），锚点可回拖（E/L） |
| 时间戳提供防重放 | **弱成立（代码推断）** | 只过滤超过 1 天的旧帧；依赖两端时钟差 <86400s |
| `save/load` 能无损续传 | **不成立** | `peer` 不入序列化（F）；`in_seq` 随快照回滚（B3） |
| `state_changed(ESTABLISHED)` 只发一次 | **不成立** | 完成帧发送失败回滚后重试会重复派发（Q1） |
| `send` 返回值可判定成功 | **不成立** | 20 字节消息与 `TRANSPORT_ERROR` 同值（ambig） |
| `receive` 返回值可判定成功 | **不成立** | 错误码与短消息长度同值（P1） |
| `wrap` 只能在建立后调用 | **不成立** | `secure_session_wrap`（`src/themis/secure_session_message.c:35`）完全没有 `is_established` 门禁，**【实测 Z】握手前 `wrap` 返回 `SUCCESS`**，用未派生的全零密钥加密 |
| 跨会话重放被拒 | **成立** | 32 位 `session_id` 明文比对，由 ECDH 与双方 ID 经 KDF 派生，不经由对端可控写入；碰撞概率约 2^-32 |
| 握手包误投会重新协商 | **不成立** | 已建立会话把它当业务数据拒绝（I/P4） |

---

## 6. 附带发现（与接入策略相关，建议单独跟踪）

1. **`secure_session_wrap` 缺少建立状态检查**（`secure_session.c:1030` 起）。`send` 有检查（`:1025`），`wrap` 没有。实测 Z 返回 `SUCCESS` 并用全零密钥产生密文。接入层必须在 `wrap` 前自行判定。
2. **`secure_session_load` 对过短的 `TSSC` 容器越界读取**（`secure_session_serialize.c:137` 起）。`memset` 之后无条件读取 `session_id/is_client/master_key/seq`，却不校验 `soter_container_data_size(hdr) >= SESSION_CTX_SERIALIZED_SIZE(48)`。**【实测 oob】** 构造一个声明 `data_size=0`、CRC 合法、缓冲恰好落在保护页前的容器，`secure_session_load` 段错误。声明过大的 `size` 字段会先被 `:128` 的长度检查挡住（M 返回 `12`）。这影响"可信/不可信快照"的边界，若网关从外部存储读取快照，应只接受自己写出的、长度精确的快照。
3. **`finish_server` 的回滚不完整**（`secure_session.c:930` 与 `:1136`）：已派发 `ESTABLISHED`、已派生密钥，再回滚 handler。表现为重复事件与短暂的"已建立但将被回滚"状态。
4. **握手缓冲探测（`NULL` + `BUFFER_TOO_SMALL`）是安全的**：**【实测 X/Y】** 先传 `NULL` 拿到 `14`，再填缓冲成功，状态只在第二次推进。但 `proceed_client` 在探测分支会 `peer_cleanup`（`:760`），探测瞬间对端身份不可读——不要在多线程中把探测当作读身份的依据。

---

## 7. 建议的最小接入契约（可直接落地）

1. 只用 `generate_connect_request / unwrap / wrap` 三个缓冲 API；`send/receive` 与各包装层不用于网关核心路径。
2. 每连接维护 `pending_out` 队列；`unwrap` 返回 `1` 时只入队，不发送业务。
3. 传输重试用**同一字节**，永不重新 `wrap`。
4. `is_established()` 是唯一建立判据；`state_changed(ESTABLISHED)` 按幂等处理。
5. `get_remote_id` 返回 `SUCCESS` 后必须检查 `len > 0`；服务端在 S1 之后、客户端在 S2 之后才可信。
6. ACK 走可靠通道；无法保证时用握手超时重建。
7. 业务消息携带应用层 ID 并在 `seen` 集合去重；不要依赖协议序号。
8. 强防重放场景下，重启 = 重新握手；若用 `save/load`，把已确认应用层 ID 一并持久化，并只接受自己写出的精确长度快照。
9. 对端与本地时钟差必须 < 86400 秒（NTP）；这一条是代码推断，见 §2.3。

---

## 附录：验证方式

构建：`make ENGINE=openssl -j$(nproc)`（OpenSSL 3.0.13，Themis 0.15.0）。

验证程序位于 `.tmp-verify/`（临时目录，不属于库代码）：

| 程序 | 覆盖 |
|---|---|
| `verify.c` | A1–A3 重复/窗口、B/B3 快照回滚、C 跨会话、E/L 锚点回拖、F 身份可见性、G 握手中 save、H send 消耗 seq、I 握手包误投、J accept 重放、N 无符号回绕 |
| `timing.c` | X/Y 缓冲探测、Z 未建立 wrap、W 客户端身份时刻 |
| `retry.c` | R1–R4 握手错误恢复与 ACK 保序 |
| `probe3.c` | P1–P4 `receive` 语义、finish 重放 |
| `completion.c`、`rollback2.c` | Q1/Q2 完成帧发送失败的状态回滚与重复事件 |
| `verify.c`（C 段）、`rehandshake.c` | 重复握手与身份可见性 |
| `ambig.c` | `send` 返回值与 `TRANSPORT_ERROR` 同值 |
| `oob.c` | `secure_session_load` 越界读取（保护页验证），预期段错误 |
| `loadest.c` | `load` 后 `is_established()==1`（未经签名校验） |

复现示例：`gcc -Iinclude -Isrc .tmp-verify/verify.c -Lbuild -lthemis -lsoter -o .tmp-verify/verify && LD_LIBRARY_PATH=build .tmp-verify/verify`。

代理结论的证据编号（A1、B3、E、L、Q1、ambig 等）均对应上表程序的输出行。
