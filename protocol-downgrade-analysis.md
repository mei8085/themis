# Secure Session 版本协商与降级安全分析报告

- **分析对象**：Themis（C 核心 `libthemis`）的 Secure Session 子系统
- **代码快照**：`VERSION` = `0.15.0`；git HEAD = `dc37d03`（`update list of supported debian/ubuntu versions (#1059)`），分支 `task/756` 与 `fb2/snapshot/756` 指向同一提交，工作区干净
- **分析方式**：静态阅读 C 核心、Soter 密码层、公开头文件、C 测试与 Go/Rust/Java 绑定代码；所有结论均给出 `文件:行号` 依据
- **报告目标**：回答五个问题——**协商顺序、未知套件、降级触发条件、失败传播、安全取舍**——并严格区分「当前代码的实现事实」与「面向演进的建议方案」

> **阅读约定**
> - 标记 **【事实】** 的内容是本快照代码中可以直接核对的行为；
> - 标记 **【建议】** 的内容是本报告提出的设计方案，**当前代码中不存在**，不得当作既有实现引用；
> - 行号基于上述快照，后续版本可能漂移。

---

## 1. 执行结论（TL;DR）

1. **当前 Secure Session 没有协议版本号，也没有算法套件列表或套件协商报文。** 全仓库搜索 `protocol version / suite / negotiate / downgrade`，在 Secure Session 路径上只命中状态常量 `STATE_NEGOTIATING`（指密钥协商阶段，不是版本协商）。握手是一个**固定算法套件、固定线格式的四报文状态机**：ECDH P-256 + ECDSA-SHA256 身份签名 + HMAC-SHA256（握手 MAC / KDF）+ AES-256-GCM（数据通道）。依据见 `src/themis/secure_session.c:125`、`src/themis/secure_session_utils.c:154,224`、`src/soter/openssl/soter_sign_ecdsa.c:80`。

2. **因此「协商顺序」在现状中是握手状态机顺序，而非能力协商顺序。** 客户端首报 `M1` → 服务器 `accept` 产出 `M2` 并进入 `finish_server` → 客户端 `proceed_client` 验证 `M2`、派生密钥并产出 `M3` → 服务器 `finish_server` 验证 `M3`、派生消息密钥并产出 `M4` → 客户端 `finish_client` 验证 `M4` 后进入 `ESTABLISHED`。每个状态处理函数只在全部成功后才推进 `state_handler`（`secure_session.c:494,756,930,1000`）。

3. **「未知套件」在现状中没有对应概念，实际表现为未知标签 / 长度不符 / 校验和失败 / 密钥类型不符 / 密码学验证失败**，统一以粗粒度状态码（主要是 `THEMIS_INVALID_PARAMETER=12`、`THEMIS_INVALID_SIGNATURE=16`、`THEMIS_SSESSION_GET_PUB_FOR_ID_CALLBACK_ERROR=21`）返回。没有 `UNKNOWN_VERSION` / `NO_COMMON_SUITE` 之类可解释错误码，也没有任何线上错误告警帧。

4. **当前实现天然不存在「协商式主动降级」攻击面**：没有可被攻击者删减的版本/套件列表，算法在编译期与密钥容器标签中固定；握手签名把双方临时 ECDH 公钥与双方 ID 绑定进 transcript，密钥确认 MAC 又把 ECDH 派生主密钥与会话 ID 绑定。中间人替换任何密钥材料都会导致签名/MAC 验证失败。

5. **但「可解释的兼容边界」目前是隐式、全有或全无的**：新旧客户端能否互通，取决于 4 字节容器标签（`TSPM`/`TSID`）、嵌套布局、`UEC` 密钥前缀与固定算法是否完全一致；代码中没有版本/套件字段把边界显式化，也没有失败后回退到旧版本的逻辑。现实的兼容断点包括：RSA 身份密钥在 Secure Session 入口被硬性拒绝（`secure_session.c:105-111`，测试 `tests/themis/themis_secure_session.c:700-730`）、非 P-256 的 ECDH 曲线只能在 ECDH 派生阶段失败、未来带新标签/新字段的协议无法被旧解析器容错解析。

6. **失败传播在 C 层是「返回码 + 状态函数指针」模型，存在若干语义瑕疵**：`secure_session_send/receive` 模仿 socket 返回 `ssize_t`，但错误时返回的是**正的状态码**（11–21）而非 `-1`；`ESTABLISHED` 状态回调在服务器发出最终确认报文**之前**触发，若该发送失败会回滚 `state_handler` 却不回滚状态通知（`secure_session.c:930-935` 与 `:1124-1139`）；`secure_session_connect` 发送失败后把客户端会话重置为服务器 `accept` 模式（`:291-297`）；跨语言绑定普遍把具体错误折叠成通用 `ErrMessageData` / `SecureSessionException` / `IOException`。

7. **【建议】** 若要同时服务新旧客户端并满足「拒绝主动降级 + 可解释兼容边界」，应在**不改动 v1 线格式**的前提下引入并行的 v2 显式协商：首报文用新标签分派；v2 携带版本区间与套件列表，服务器按自身优先级选择双方共同支持的**最强**套件；把版本/套件协商字节**逐字节纳入现有签名 transcript**（或引入全握手 transcript 哈希），使任何篡改 offer/selection 的主动降级在密码学上必然失败；新增 22+ 的细分错误码与可选告警帧、`STATE_FAILED`、协商结果查询 API；v1 作为冻结基线通过显式策略（允许的旧对端 ID/版本策略）灰度共存，而不是让协议内静默回退。详见第 8 节。

---

## 2. 分析范围与代码地图

| 角色 | 文件 | 关键内容 |
|---|---|---|
| 公开 API / 状态常量 / 回调定义 | `include/themis/secure_session.h:60-143` | `STATE_IDLE/NEGOTIATING/ESTABLISHED`、`secure_session_create/connect/generate_connect_request/wrap/unwrap/send/receive/save/load` |
| 内部会话结构 / 协议标签 | `src/themis/secure_session_t.h:27-56` | `TSID`、`TSPM` 标签；`state_handler` 函数指针；ECDH 上下文；密钥/序号 |
| **握手状态机（核心）** | `src/themis/secure_session.c` | `generate_connect_request`（M1）、`accept`（处理 M1/产 M2）、`proceed_client`（处理 M2/产 M3）、`finish_server`（处理 M3/产 M4）、`finish_client`（处理 M4）、`connect/send/receive` 驱动 |
| 握手辅助 / 算法分派 / KDF 密钥派生 | `src/themis/secure_session_utils.c`、`secure_session_utils.h` | 签名/验签/MAC、`AES-256-GCM`、`secure_session_derive_message_keys`、密钥长度常量 |
| 数据通道帧 | `src/themis/secure_session_message.c` | `secure_session_wrap/unwrap`、序号窗口、时间戳窗口 |
| 对端身份材料 | `src/themis/secure_session_peer.c` | peer 的 id/ecdh_key/sign_key 合并存储与清零释放 |
| 会话序列化 | `src/themis/secure_session_serialize.c` | `TSSC` 上下文保存/加载（**同样无版本字段**） |
| 错误码 | `include/themis/themis_error.h:44-57`、`include/soter/soter_error.h:41-51` | 0 成功；1 内部控制信号；11–21 错误码 |
| 容器线格式 | `src/soter/soter_container.h:24-31`、`src/soter/soter_container.c:24-86` | 4 字节标签 + u32BE 总长（含 12 字节头）+ u32BE CRC32 |
| 密钥容器标签 | `src/soter/soter_ec_key.h:24-42`、`src/themis/secure_keygen.c:162-184` | `REC`/`UEC` + 曲线后缀 `2/3/5`（P-256/P-384/P-521）；RSA 前缀 |
| KDF | `src/soter/soter_kdf.c:24-130` | HMAC-SHA256 的类 RFC 6189 KDF（label + context，不追加输出长度） |
| 算法实例 | `src/soter/openssl/soter_sign_ecdsa.c:80`、`soter_verify_ecdsa.c:68`、`soter/openssl/soter_asym_ka.c:25-29` | ECDSA 固定 SHA-256；ECDH 固定 `NID_X9_62_prime256v1` |
| C 测试（行为事实） | `tests/themis/themis_secure_session.c` | 回调式/显式式两条驱动路径、RSA/空 ID/公钥入参拒绝用例；**无篡改/版本用例** |
| 绑定层失败传播 | `gothemis/session/session.go:210-253`、`src/wrappers/themis/rust/src/error.rs:60-79`、`src/wrappers/themis/java/com/cossacklabs/themis/SecureSession.java:67-78,224-243`、`SecureSocket.java:64-159` | 状态码到语言异常/错误类型的映射 |
| 历史兼容先例 | `CHANGELOG.md:662-677` | 0.13 关闭 Secure Cell 0.9.6 兼容默认值、`WITH_SCELL_COMPAT` 开关的迁移模式 |

---

## 3. 【事实】协商顺序：固定套件的四报文状态机

### 3.1 线格式原语

Secure Session 的握手与（早期）消息都复用 **Soter Container** 作为帧容器（`src/soter/soter_container.h:27-31`）：

```
+----------------+----------------+----------------+
| tag[4]         | size u32 BE    | crc u32 BE     |  12 字节头（#pragma pack(1)）
+----------------+----------------+----------------+
| data ...                                         |
+--------------------------------------------------+
```

- `size` 字段 = **头部 12 字节 + data 长度**（网络序）；`soter_container_data_size()` 返回 `size - 12`（`src/soter/soter_container.c:67-77`），`soter_container_set_data_size()` 写入 `data + 12`（`src/soter/soter_container.c:79-86`）。
- `crc` 是对「头（crc 字段置零）+ data」的**无密钥 CRC32**（`soter_container.c:24-46`）。它只用于发现截断/损坏/错帧，**不是密码学完整性保护**；握手的真正完整性由签名和 MAC 提供。
- 协议标签为 4 字节 ASCII：
  - `TSID`：承载对端 ID 的内层容器（`src/themis/secure_session_t.h:27`）；
  - `TSPM`：握手协议报文外层容器（`src/themis/secure_session_t.h:29`）；
  - `TSWM`：数据消息标签常量，**已定义但全代码无任何引用**（`src/themis/secure_session_message.c:27`）——实际数据帧不带容器头、不带该标签（见 3.4）；
  - `TSSC`：会话序列化上下文标签（`src/themis/secure_session_serialize.c:26`）。
- 密钥本身也是容器：EC 私钥前缀 `"REC"`、EC 公钥前缀 `"UEC"`，第 4 字节是曲线标记 `'2'/'3'/'5'`（P-256/P-384/P-521）（`src/soter/soter_ec_key.h:24-42`）；RSA 另有 `RSA_*_KEY_PREF` 前缀。

### 3.2 角色与状态机

公开状态只有三个（`include/themis/secure_session.h:60-64`）：

```c
#define STATE_IDLE 0
#define STATE_NEGOTIATING 1
#define STATE_ESTABLISHED 2
```

内部用函数指针 `secure_session_handler state_handler` 表示「下一步该由哪个握手状态处理函数吃报文」；**`state_handler == NULL` 即已建立**（`src/themis/secure_session.c:1157-1160`）。

- 无论客户端还是服务器，`secure_session_init()` 都把处理器初始化为 `secure_session_accept`，注释明确「Initially we are in the "server accept" mode」（`secure_session.c:137-138`）。
- 客户端调用 `secure_session_generate_connect_request()` 成功构造 M1 后，才把处理器切到 `secure_session_proceed_client` 并置 `is_client = true`，同时回调 `STATE_NEGOTIATING`（`secure_session.c:253-259`）。
- 服务器在 `accept()` 中成功处理 M1、构造 M2 后切到 `secure_session_finish_server` 并回调 `STATE_NEGOTIATING`（`secure_session.c:494-499`）。
- 客户端在 `proceed_client()` 成功构造 M3 后切到 `secure_session_finish_client`（`secure_session.c:756`）。
- 服务器在 `finish_server()` 中验证 M3、派生消息密钥、构造 M4 后把 `state_handler = NULL` 并回调 `STATE_ESTABLISHED`（`secure_session.c:918-935`）。
- 客户端在 `finish_client()` 中验证 M4、派生消息密钥后同样置空并回调 `STATE_ESTABLISHED`（`secure_session.c:992-1005`）。

### 3.3 握手时序（按代码还原）

```
客户端 (is_client=true)                          服务器 (初始 handler=accept)
=========================                        ==========================
create(): ecdh_ctx = ECDH P-256, 生成临时密钥对     create(): 同样生成自己的临时 ECDH 密钥对
sign_key = 本机 EC 身份私钥（create 时强制 EC）      sign_key = 本机 EC 身份私钥

generate_connect_request()
  构造 M1:
  TSPM {
    TSID { C_id }                         (L209-214)
    UEC2 { C_ecdh_pub 容器 }               (L219-226)
    sig_C( C_ecdh 容器全字节 )             (L227-243)
  }  + TSPM 头/CRC                         (L248-250)
  handler -> proceed_client; NEGOTIATING   (L253-259)
        │
        │  M1（经 send_data 回调或显式返回）
        ▼
                                            accept() (L307-508):
                                            校验 TSPM tag/长度/CRC (L341-352)
                                            校验 TSID tag/CRC     (L354-362)
                                            定位并检查 UEC 前缀    (L364-369)
                                            get_public_key_for_id(C_id)
                                              → 取 C 身份公钥      (L376-382)
                                            要求返回密钥为 UEC 前缀 (L384-388)
                                            verify sig_C over
                                              [C_ecdh 容器]       (L396-402)
                                            peer_init(C_id,C_ecdh,C_sign_pub)(L427)
                                            构造 M2:
                                            TSPM {
                                              TSID { S_id }       (L439-444)
                                              UEC2 { S_ecdh_pub } (L449-457)
                                              sig_S(
                                                S_ecdh ‖ C_ecdh ‖
                                                S_id   ‖ C_id )  (L459-484)
                                            }                      (L489-491)
                                            handler -> finish_server
                                            NEGOTIATING            (L494-499)
        │
        │  M2
        ▼
proceed_client() (L510-765):
  同样的 tag/长度/CRC 校验                (L543-567)
  按 M2 中 S_id 回调取 S 身份公钥        (L581-587)
  要求 UEC 前缀                          (L589-593)
  导出本机 C_ecdh                        (L601-604)
  verify sig_S over
    [S_ecdh ‖ C_ecdh ‖ S_id ‖ C_id]     (L606-621)
  peer_init(S_id, S_ecdh, S_sign_pub)    (L623-632)
  session_id = KDF(NULL, "Themis secure session unique identifier",
                   ctx=[C_ecdh,S_ecdh,C_id,S_id])   (L634-655)
  Z = ECDH(C_ecdh_priv, S_ecdh_pub)      (L659-666)
  Km = KDF(Z, "Themis secure session master key",
           ctx=[session_id], out=32B)     (L671-680)
  构造 M3:
  TSPM {
    sig_C2([C_ecdh,S_ecdh,C_id,S_id])    (L720-728)
    MAC_Km(S_ecdh ‖ session_id)         (L733-747)
  }                                      (L751-753)
  handler -> finish_client               (L756)
        │
        │  M3
        ▼
                                            finish_server() (L767-938):
                                            校验 TSPM tag/长度/CRC (L791-805)
                                            以 HMAC 长度探针切出
                                              mac_len=32, sig=前 n-32 (L808-815)
                                            导出本机 S_ecdh        (L817-820)
                                            verify sig_C2 over
                                              [C_ecdh,S_ecdh,C_id,S_id](L822-842)
                                            Z = ECDH(S_ecdh_priv,C_ecdh_pub)(L844-851)
                                            重算 session_id/Km      (L853-876)
                                            verify MAC_Km(
                                              S_ecdh(本机导出)‖sid,
                                              收到的 MAC)          (L878-892)
                                            derive_message_keys()  (L918)
                                            构造 M4:
                                            TSPM { MAC_Km(
                                              C_ecdh ‖ session_id) }(L894-927)
                                            handler=NULL
                                            ESTABLISHED 回调        (L930-935)
        │
        │  M4（由 receive 驱动自动发送，或 unwrap 返回
        │     SESSION_SEND_OUTPUT_TO_PEER 由应用发送）
        ▼
finish_client() (L940-1008):
  校验 TSPM tag/长度/CRC                 (L955-969)
  导出本机 C_ecdh                        (L971-974)
  verify MAC_Km(C_ecdh(本机导出)‖sid,
                TSPM data 即 M4 MAC)     (L976-990)
  derive_message_keys()                  (L992)
  output_length = 0                      (L997)
  handler=NULL; ESTABLISHED 回调         (L1000-1005)

此后：双向加密数据帧（见 3.5），`secure_session_is_established()` 为 true。
```

**报文计数**：线上共 4 条握手消息（M1–M4），3 次「请求—响应」交替；M3 同时携带客户端对完整 transcript 的第二次签名和第一个密钥确认 MAC，M4 仅携带服务器的密钥确认 MAC。

### 3.4 每个检查点的失败行为（事实）

所有握手状态函数遵循同一套「先结构校验、再回调取钥、再密码学验证、最后构造响应并推进状态」的顺序：

| # | 检查点 | 代码位置 | 失败返回 |
|---|---|---|---|
| 1 | 输入长度 ≥ 12（一个容器头） | `secure_session.c:337,543,791,955` | `THEMIS_INVALID_PARAMETER`(12) |
| 2 | 外层 tag == `TSPM`（4 字节 `memcmp`） | `secure_session.c:341,547,795,959` | 12 |
| 3 | 声明长度不超过实际输入 | `secure_session.c:345,551,799,963` | 12 |
| 4 | 外层 CRC32 校验 | `secure_session.c:349,555,803,967` | **统一映射为 12**（CRC 失败的 `SOTER_DATA_CORRUPT`(15) 被吞掉） |
| 5 | 内层 `TSID` tag 正确 | `secure_session.c:356,561` | 12 |
| 6 | TSID 容器 CRC | `secure_session.c:360,565` | 12 |
| 7 | 对端 ECDH 密钥容器 tag 以 `UEC` 开头（**只比 3 字节**） | `secure_session.c:367,572` | 12 |
| 8 | `get_public_key_for_id` 回调返回非 0 | `secure_session.c:376-382,581-587` | `THEMIS_SSESSION_GET_PUB_FOR_ID_CALLBACK_ERROR`(21) |
| 9 | 回调返回的身份公钥容器以 `UEC` 开头 | `secure_session.c:386-388,591-593` | 12（即 RSA 公钥在此被拒） |
| 10 | 密钥容器长度 sanity（`size >= 12`） | `secure_session.c:392-394,597-599` | 12 |
| 11 | 身份签名验证（M1/M2/M3） | `secure_session.c:399-402,618-621,834-842` | 验签失败通常为 `THEMIS_INVALID_SIGNATURE`(16)；签名上下文创建失败为 `SOTER_FAIL`(11)（`secure_session_utils.c:125-127`） |
| 12 | 输出缓冲不足（两阶段长度查询） | `secure_session.c:422-425,708-712,911-914` | `THEMIS_BUFFER_TOO_SMALL`(14)，并回填所需长度 |
| 13 | ECDH 派生 / KDF / 主密钥派生 | `secure_session.c:659-680,844-876` | Soter 状态码（11/12 等） |
| 14 | 握手 MAC 验证（M3/M4） | `secure_session.c:884-892,982-990` | MAC 不匹配 → 16（`secure_session_utils.c:199-201`）；MAC 长于计算值 → 12（`secure_session_utils.c:195-197`） |
| 15 | 消息密钥派生 | `secure_session.c:918,992` | KDF 状态码 |

注意几个**解析方式上的事实**（也是后续可解释性/健壮性建议的依据）：

- 签名长度靠「从签名起点到报文末尾的剩余字节」隐式推算：M1/M2 路径 `signature_length = 报文末尾 - signature`（`secure_session.c:373-375,578-580`）；M3 路径先用 `compute_mac(peer.ecdh_key, ..., NULL,0,NULL,&mac_length)` 做一次**仅为取得 HMAC 输出长度（32）的探针调用**，再用 `data_size - mac_length` 切出签名（`secure_session.c:808-815`）。这种写法把「算法固定为 HMAC-SHA256」硬编码进了报文切分。
- 会话层对 ECDH 密钥只校验 3 字节前缀 `UEC`，**不校验第 4 字节曲线标记**；P-384/P-521 密钥能过这道检查，直到 `soter_asym_ka_derive` 在固定 P-256 的 ECDH 上下文上失败（`src/soter/openssl/soter_asym_ka.c:25-29`）。
- 所有偏移解析都依赖外层长度检查兜底，没有独立的「带边界 reader」；新增字段会改变这些隐式切分。

### 3.5 密码学绑定矩阵（当前协议的实际认证结构）

| 密钥/值 | 来源 | 绑定的 transcript 内容 |
|---|---|---|
| 客户端身份签名 `sig_C`（M1） | C 的 EC 私钥，ECDSA-SHA256 | 仅 `C_ecdh` 容器全字节（`secure_session.c:227-240`） |
| 服务器身份签名 `sig_S`（M2） | S 的 EC 私钥 | `S_ecdh ‖ C_ecdh ‖ S_id ‖ C_id`（`secure_session.c:459-469`） |
| 客户端完成签名 `sig_C2`（M3） | C 的 EC 私钥 | `C_ecdh ‖ S_ecdh ‖ C_id ‖ S_id`（`secure_session.c:634-644,720-725`） |
| `session_id`（u32） | `soter_kdf(NULL,0,"Themis secure session unique identifier", ctx=[C_ecdh,S_ecdh,C_id,S_id], 4)`（`secure_session.c:646-655,853-859`；特殊空密钥 KDF 见 `soter_kdf.c:55-78`） | 双方 ECDH 公钥 + 双方 ID 的四元组；同时是数据帧头部字段和消息密钥 KDF 的 context（`secure_session_utils.c:329-330`） |
| `session_master_key` Km（32B） | `soter_kdf(Z, "Themis secure session master key", ctx=session_id)`（`secure_session.c:671-677,867-873`） | ECDH 共享秘密 + session_id |
| M3 MAC | HMAC-SHA256(Km, `S_ecdh ‖ session_id`)（`secure_session.c:733-747`） | 密钥确认 + 服务器 ECDH 公钥 |
| M4 MAC | HMAC-SHA256(Km, `C_ecdh ‖ session_id`)（`secure_session.c:894-906`） | 密钥确认 + 客户端 ECDH 公钥 |
| 双向消息密钥/初始序号 | 对 Km 用方向化 label（`"Themis secure session client/server key"`、`"... initial sequence number"`）+ context=session_id 派生（`secure_session_utils.c:319-391`） | 方向分离（C→S 用 `out_cipher_key`，S→C 用 `in_cipher_key`） |

数据通道帧（`secure_session_message.c:41-96`，无 `TSWM` 容器头）：

```
session_id(4, BE) | IV(16 随机) | AES-256-GCM 密文[ length(4) ‖ seq(4) ‖ timestamp(8) ‖ plaintext ] | GCM tag(16)
```

接收侧校验：`session_id` 必须等于本会话（`secure_session_message.c:149-151`）；GCM 解密；序号落在 `in_seq ± 8`（`SEQ_MAX_DIFF`，`secure_session_message.c:30,201-204`）；时间戳落在本机时间 ±86400 秒（`TS_MAX_DIFF`，`:33,206-209`）；通过后直接 `in_seq = seq`（`:240`），**没有重放缓存/滑动窗口去重**。

### 3.6 两种驱动方式（失败传播的两条物理路径）

1. **回调传输式**：应用提供 `send_data/receive_data/state_changed/get_public_key_for_id`（`secure_session.h:76-83`），用 `secure_session_connect()` + 循环 `secure_session_receive()`。`secure_session_receive()` 在未建立时直接调用 `state_handler`，若产出报文则**自动通过 `send_data` 回发**（`secure_session.c:1115-1140`）。C 测试的 `schedule()` 走此路径（`tests/themis/themis_secure_session.c:163-263,557-567`）。
2. **显式报文式**：应用自己调用 `secure_session_generate_connect_request()` 与 `secure_session_unwrap()`。未建立时 `secure_session_unwrap()` 委托状态机；状态机返回 `THEMIS_SUCCESS` 且产出长度 >0 时，`unwrap` 把它翻译成内部控制信号 **`THEMIS_SSESSION_SEND_OUTPUT_TO_PEER = 1`**（`include/themis/themis_error.h:45`；`secure_session_message.c:122-133`），应用据此把产出发给对端。测试的 `schedule_no_transport()` 与 Go/Rust 绑定走此路径（`tests/themis/themis_secure_session.c:387-416`；`gothemis/session/session.go:244-245`）。

---

## 4. 【事实】算法套件与「未知套件」的真实处理

### 4.1 现状的唯一套件（编译期固定）

| 维度 | 现状选择 | 代码依据 |
|---|---|---|
| 临时密钥交换 | ECDH，曲线 **P-256 / prime256v1**，每次 `create` 生成新密钥对（前向保密） | `secure_session.c:125-135`；`src/soter/openssl/soter_asym_ka.c:28-29` |
| 身份签名 | **ECDSA + SHA-256**，DER 编码；签名算法枚举 `SOTER_SIGN_ecdsa_none_pkcs8` | `secure_session_utils.c:38-40,60-61`；`soter_sign_ecdsa.c:80`；`soter_verify_ecdsa.c:68` |
| 握手/密钥确认 MAC | **HMAC-SHA256**（输出 32B） | `secure_session_utils.c:154`；`MAX_HMAC_SIZE 64` 仅为缓冲上限（`:27`） |
| KDF | HMAC-SHA256 的 label/context KDF；主密钥与消息密钥均 32B | `soter_kdf.c:86`；`secure_session_utils.h:30-32` |
| 数据加密 | **AES-256-GCM**，IV 16B，认证 tag 16B | `secure_session_utils.c:224`；`secure_session_message.c:153-159`；`secure_session_utils.h:27-28` |
| 身份密钥类型 | 仅允许 **EC 私钥**作为本机签名密钥；对端身份公钥容器必须是 `UEC` 前缀 | `secure_session.c:107-111,386-388,591-593` |
| 序号/时间窗 | 序号 ±8；时间 ±1 天 | `secure_session_message.c:30-33` |

结论：**代码中不存在「套件标识符」，也没有套件枚举/列表/选择逻辑**；所谓协商只发生在「密钥容器标签决定用哪套签名分派」这一隐式层面。

### 4.2 套件选择实际由什么决定

- 签名算法分派函数 `get_key_sign_type()` / `get_peer_key_sign_type()` 只看密钥容器的 4 字节标签前缀：`REC/UEC` → `SOTER_SIGN_ecdsa_none_pkcs8`；`RSA_*` 前缀 → `SOTER_SIGN_rsa_pss_pkcs8`；无法识别返回 `0xffffffff`，随后 `soter_sign_create` 失败、`compute_signature` 返回 `THEMIS_FAIL`（`secure_session_utils.c:29-69,82-89`）。
- 但 Secure Session 在上层把这条 RSA 分支**封死了**：
  - 本机密钥：`secure_session_init()` 用 `themis_get_asym_key_kind()` 判定，非 `THEMIS_KEY_EC_PRIVATE` 直接 `THEMIS_INVALID_PARAMETER`，注释写明「This change prevents from using RSA keys in Secure Session, as they are currently not supported」（`secure_session.c:105-111`；判定逻辑 `secure_keygen.c:162-184`）。
  - 对端密钥：`get_public_key_for_id` 回调返回的公钥必须带 `UEC` 前缀，否则 `INVALID_PARAMETER`（`secure_session.c:386-388,591-593`）。
  - 测试固化了该策略：EC 公钥当私钥、RSA 私钥、RSA 公钥三种 `create` 都必须返回 NULL（`tests/themis/themis_secure_session.c:684-730`）。
- RSA 仍是代码中的**历史残留**：`verify_signature` 保留 RSA-PSS 分派（`secure_session_utils.c:42-44,63-65`），握手栈缓冲 `uint8_t sign_key[1024] /* Should be enough for RSA 8192 which is 512 bytes */`（`secure_session.c:325,528`）。CHANGELOG 记载 0.14 周期曾「Hardened EC/RSA key generation and handling in Secure Message and Secure Session (#875/#876)」（`CHANGELOG.md:256`）。本快照 git 历史只有一个提交，无法在本地确认 RSA 从 Secure Session 移除的确切版本；但**当前快照的策略事实是 EC-only**。

### 4.3 「未知套件」输入的处理矩阵（对现状的精确映射）

| 攻击者/升级场景输入 | 代码实际路径 | 结果 | 是否「可解释」 |
|---|---|---|---|
| 首字节不是 `TSPM`（例如未来 v2 标签、非 Themis 流量、HTTP 探测） | 第 2 项 tag 检查 | 返回 12；Java `SecureSocket` 还会再比一次 TSPM 并抛 `IOException("wrong protocol data3")`（`SecureSocket.java:98-102,146-150`） | 否：只有通用 invalid parameter |
| `TSPM` 正确但长度/截断异常 | 第 3 项 | 12 | 否 |
| CRC 错误（损坏或篡改了未被签名覆盖的头? 实际关键字节都被签名覆盖） | 第 4 项 | 12（CRC 码 15 被改写） | 否 |
| 内层不是 `TSID` | 第 5 项 | 12 | 否 |
| ECDH 密钥标签不是 `UEC`（例如 RSA 密钥容器被放到 ECDH 位置） | 第 7 项 | 12 | 否 |
| ECDH 是 `UEC3/UEC5`（P-384/P-521） | 通过前缀检查 → ECDH 上下文曲线不匹配 | Soter/OpenSSL 派生错误（11 或 12） | 否：错误点远离协商语义 |
| 回调查不到 ID / 回调返回错误 | 第 8 项 | **21**（这是最有区分度的错误码） | 部分：应用可识别为密钥解析失败 |
| 回调返回 RSA 公钥或未知标签公钥 | 第 9 项 | 12 | 否 |
| 签名被篡改 / 密钥不匹配 | 第 11 项 | 16 `INVALID_SIGNATURE` | 部分：可归类为认证失败，但无法区分篡改与密钥错配 |
| MAC 不匹配 | 第 14 项 | 16 | 部分 |
| 数据帧 session_id 不符 | `secure_session_message.c:149-151` | 12 | 否 |
| 序号/时间戳越界、GCM 失败 | `secure_session_message.c:201-238` | 12 或 Soter 加密错误 | 否 |

**关键事实**：现状没有任何分支能表达「我认识这个协议，但你提议的套件我不支持」——所有不兼容都坍缩为结构/密码学错误，且握手失败时**不向对端发送任何原因报文**。

---

## 5. 【事实】降级触发条件与兼容边界

### 5.1 现状不存在「协商式降级」

「降级」在带协商的协议里通常指：客户端支持高版本/强套件与低版本/弱套件，攻击者通过篡改/删除协商字段，迫使双方回退到弱选项。本代码中：

- 没有版本字段、没有 offer 列表、没有 server-selected 字段，**没有任何可被篡改的协商参数**；
- 没有任何「验证失败后用更低版本/更弱套件重试」的代码路径（全仓搜索无 fallback/retry-version 逻辑；握手状态机一旦返回错误，驱动层只是把错误上交）；
- 算法选择不经过网络协商：ECDH 曲线在 `create` 时硬编码 P-256（`secure_session.c:125`），签名/MAC/加密算法在 `secure_session_utils.c` 中硬编码。

所以对「主动降级」的正确表述是：**当前协议以「单一固定强套件 + 无协商面」的方式消除了协商降级，而不是通过协商规则来拒绝降级。** 这是一种安全但僵化的取舍。

### 5.2 现有的抗篡改/抗降级密码学闭环（事实）

即便没有版本协商，现有握手对**协议内所有关键协商等价物**（临时公钥、身份 ID）做了认证绑定：

1. **双向身份认证与密钥交换绑定**：M1 的客户端签名认证 `C_ecdh`；M2 的服务器签名覆盖双方 ECDH 公钥与双方 ID；M3 的客户端签名再次覆盖同一四元组。中间人若替换任一临时 ECDH 公钥（经典 MitM/降级入口），被替换方的签名与对端用回调取得的身份公钥验签必然失败（检查点 11）。
2. **ID 进入签名 transcript**：`C_id/S_id` 被 M2/M3 签名覆盖，防止「用 A 的身份与 B 的会话参数拼接」之类的会话混淆；`get_public_key_for_id` 回调把 ID 映射到公钥，信任根在应用的密钥管理/带外分发中，协议本身不传递证书。
3. **ECDH + 分层 KDF + 方向分离**：每会话临时 ECDH 产生共享秘密，经带 label/context 的 KDF 得到 Km 与方向化消息密钥/初始序号；`session_id` 由 transcript 派生并进入数据帧与密钥派生，提供会话隔离。
4. **双向密钥确认 MAC**（M3/M4）证明双方都持有 Km 且 transcript 一致；MAC 失败即终止。
5. **数据通道 AEAD + 序号/时间窗**：AES-256-GCM 提供机密性与完整性，序号窗和时间戳窗提供粗粒度重放/过期防护。

这意味着：在「双方都讲当前 v1 线格式」的前提下，主动网络攻击者无法把会话降到更弱算法——因为根本不存在更弱选项，且替换参数会破坏签名。

### 5.3 真实的「兼容边界」矩阵（新旧客户端/不同套件）

| 对端组合 | 本快照代码的互通结果 | 边界依据 |
|---|---|---|
| 两个当前 0.15.0 客户端（EC P-256 身份密钥） | ✅ 互通（C 测试基本流覆盖回调式与显式式两条路径） | `tests/themis/themis_secure_session.c:581-667` |
| 当前版本 ↔ 历史 Themis（同 TSPM/TSID 布局、EC 密钥、同算法） | ✅ 大概率互通：Secure Session 线格式自早期即为此结构，CHANGELOG 中该子系统仅有序列化修复（#658）与密钥处理加固（#875/#876），未记录线格式版本化变更 | `CHANGELOG.md:662-670,256`；标签/布局代码即事实 |
| 当前版本 ↔ 使用 **RSA 身份密钥**的旧 Secure Session 部署 | ❌ 本机 `create` 即拒绝 RSA 私钥；若本机是 EC 而对端 ID 映射返回 RSA 公钥，握手在 UEC 前缀检查处失败 | `secure_session.c:105-111,386-388`；测试 `:700-730`；RSA 分派残留 `secure_session_utils.c:42-44,63-65` |
| 对端 ECDH 临时密钥为 P-384/P-521 | ❌ 会话层前缀检查放行，ECDH 派生因 P-256 上下文失败 | `secure_session.c:367` vs `soter_asym_ka.c:28-29` |
| 对端是**未来 v2 协议**（新标签或在 TSPM 内追加协商字段） | ❌ 无版本分派/未知字段跳过机制：新首标签在 tag 检查失败；同标签追加字段会改变「剩余字节即签名」的切分并导致验签失败；无回退逻辑 | 固定偏移解析 `secure_session.c:354-375`；`secure_session_message.c:122-133` |
| 对端不是 Themis（裸 TCP/TLS/HTTP 等） | ❌ 首报文 TSPM 比较失败 | `secure_session.c:341-343` |
| ID→公钥映射缺失/返回错误密钥 | ❌ 21 或 16 | `secure_session.c:376-382,399-402` |
| 会话状态序列化跨版本加载 | ⚠️ `TSSC` 布局无版本字段，直接按固定偏移解析并 `memset` 后填充（`secure_session_serialize.c:137-159`，源码中留有俄文疑问注释 `//Правильно ли`「这样对吗」）；主密钥/序号布局变化时无兼容判定 | `secure_session_serialize.c:55-56,110-164` |

**要点**：现状的兼容边界是「**同一套二进制线格式 + EC 身份密钥 + P-256 ECDH + 固定哈希/密码**」的隐式集合；边界之外一律硬失败，且失败原因对应用/运维不可解释。这正是需求中「要给出可解释的兼容边界」所针对的缺口。

### 5.4 数据通道层面的相邻边界（事实，非协商主题）

- `secure_session_wrap` 不写 `TSWM` 标签，握手帧与数据帧的 demux 完全依赖 `secure_session_is_established()` 状态：未建立时任何输入走握手解析（首检 TSPM）；已建立后收到 TSPM 帧会把前 4 字节 `TSPM` 当作 `session_id`，因不匹配而拒绝（`secure_session_message.c:149-151`）。阶段错配会安全失败，但没有显式域分离标签。
- 序号校验是 `[in_seq-8, in_seq+8]` 且接受后 `in_seq = seq`（`secure_session_message.c:201-240`），无重放缓存；窗口内重放完整旧帧在 GCM 下可解密通过（IV 随机且随帧携带，重放的是同一密文）。时间戳窗口 1 天。这属于数据面重放策略，与版本降级无关，但在评估「安全取舍」时应知晓。
- MAC 比较使用 `memcmp`（`secure_session_utils.c:199`），非常量时间比较；在库内本地调用、网络远端无法直接测量该比较时序的前提下风险有限，但值得在硬化清单中替换为常量时间比较。

---

## 6. 【事实】失败传播

### 6.1 错误码体系

| 值 | 宏 | 含义/来源 |
|---|---|---|
| 0 | `THEMIS_SUCCESS` / `SOTER_SUCCESS` | 成功 |
| 1 | `THEMIS_SSESSION_SEND_OUTPUT_TO_PEER` | **不是错误**：显式驱动模式下「状态机产出了待发送握手报文」的控制信号（`themis_error.h:45`） |
| 11 | `THEMIS_FAIL` / `SOTER_FAIL` | 通用失败（含签名上下文创建失败） |
| 12 | `THEMIS_INVALID_PARAMETER` / `SOTER_INVALID_PARAMETER` | 绝大多数格式/标签/长度/密钥类型错误 |
| 13 | `THEMIS_NO_MEMORY` | 分配失败 |
| 14 | `THEMIS_BUFFER_TOO_SMALL` | 缓冲不足，`*output_length` 回填所需长度（两阶段调用） |
| 15 | `THEMIS_DATA_CORRUPT` | CRC/数据损坏（容器加载路径原样返回；握手路径被改写成 12） |
| 16 | `THEMIS_INVALID_SIGNATURE` | 签名/MAC 验证失败 |
| 17 | `THEMIS_NOT_SUPPORTED` | 不支持 |
| 18 | `SOTER_ENGINE_FAIL` | 密码引擎错误 |
| 19 | `THEMIS_SSESSION_KA_NOT_FINISHED` | 未建立就 `send`（`secure_session.c:1025-1028`） |
| 20 | `THEMIS_SSESSION_TRANSPORT_ERROR` | 回调发送字节数不符（`secure_session.c:292,1134,1057`） |
| 21 | `THEMIS_SSESSION_GET_PUB_FOR_ID_CALLBACK_ERROR` | ID→公钥回调失败（`secure_session.c:381,586`） |

### 6.2 C 核心内的传播链

**显式 API（状态码语义清晰）**：

```
应用 → secure_session_unwrap/wrap/generate_connect_request
     → 校验 / state_handler(...)
     → themis_status_t 原路返回
```

- `secure_session_unwrap()` 在未建立时委托当前 `state_handler`，并做唯一一次码值翻译：`SUCCESS + 产出>0 → 1 (SEND_OUTPUT_TO_PEER)`（`secure_session_message.c:122-133`）。其余码（12/14/16/21…）原样返回。
- 两阶段缓冲约定：首次传小缓冲得到 14 与所需长度，再用足够缓冲重调；C 测试（`themis_secure_session.c:387-411`）与 Go 绑定（`session.go:217-239`）都依赖此约定。**注意**：尺寸探测调用可能已执行到密钥派生并写入 `session_ctx`（如 `proceed_client` 在长度检查前已完成 peer_init/ECDH/KDF，`secure_session.c:623-680,707-712`），失败走 `err` 清理 peer，但 `session_id/master_key` 保留；重试会整体重算，当前是幂等安全的，但副作用顺序脆弱。

**回调驱动 API（`send/receive` 的 socket 风格返回值存在语义陷阱）**：

- `secure_session_receive()` 返回 `ssize_t`，但内部 `res` 也是 `ssize_t` 承接 `themis_status_t`：握手状态机返回的**正错误码（11–21）会被当作 `ssize_t` 正值直接返回**（`secure_session.c:1123,1154`）；只有用户 `receive_data` 回调返回负值时走 `res < 0` 分支（`:1110-1112`）。C 测试因此用 `if (bytes_received)` 判错（`themis_secure_session.c:250-256`）。
- `secure_session_send()` 更明显：它复用形参 `size_t message_length` 作为返回载体，wrap 失败时 `message_length = (ssize_t)res`（错误码 12/16… 被转成无符号），传输短写时置为 20（`secure_session.c:1042-1058,1066`）；参数错误直接 `return THEMIS_INVALID_PARAMETER`（`:1022`），未建立返回 19（`:1027`）。也就是说 **`send/receive` 不会按 socket 惯例返回 `-1` 表示错误**，调用方若只写 `if (ret < 0)` 会漏掉所有握手/密码学错误。新绑定（Go/Rust/Java）主要绕过 `send/receive`，直接用 `wrap/unwrap` + 状态码，规避了这个问题。

**回调式自动应答的传播**：`secure_session_receive()` 在 KA 阶段调用状态机后，若成功且 `ka_buf_length > 0`，自动调用 `send_data`；发送字节数不等于产出长度时置 `THEMIS_SSESSION_TRANSPORT_ERROR`，并把 `state_handler` 回滚为调用前保存的 `state`（`secure_session.c:1121,1124-1139`）。

### 6.3 状态推进/回滚的不一致（具体缺陷事实）

1. **ESTABLISHED 通知早于最终报文发送，且失败回滚不发反向通知**：服务器 `finish_server()` 在构造完 M4、拷贝到输出缓冲后立即 `state_handler = NULL` 并触发 `state_changed(STATE_ESTABLISHED)`（`secure_session.c:927-935`）；控制权回到 `secure_session_receive()` 后才真正 `send_data(M4)`（`:1124-1131`）。若该发送短写，代码把 `state_handler` 恢复为 `finish_server`（`:1137`）并返回 20——但应用已经收到过 `ESTABLISHED` 回调，且没有任何「回到 NEGOTIATING/FAILED」的事件。此后 `secure_session_is_established()` 再次为 false，而消息密钥已派生。
2. **`secure_session_connect()` 发送 M1 失败后的角色回退语义可疑**：它把 `state_handler` 重置为 `secure_session_accept`、`is_client = false`（`secure_session.c:291-297`）。一个以客户端身份创建、刚生成过 M1 的会话对象，发送失败后被退回「服务器 accept」入口模式；没有状态回调，也没有清理已生成的 ECDH 临时密钥/状态。
3. **握手密码学失败后会话对象的可复用性未定义**：多数校验失败直接 `return res`（如 `finish_server` 中验签/MAC 失败，`secure_session.c:840-842,890-892`），处理器停留在当前态、已派生的 peer/密钥材料保留；`accept/proceed_client` 的部分失败走 `goto err` 清理 `peer`（`:501-505,758-762`）。没有统一的 `STATE_FAILED`，也没有「失败即销毁/禁止复用」的强制约定；实践中应用应销毁会话，但 API 没有强制。
4. **状态回调本身在测试里是空实现**（`tests/themis/themis_secure_session.c:150-155`），说明该可观测通道在核心测试中未被验证。

### 6.4 跨语言绑定的错误折叠

- **Go**：`Unwrap()` 对 C 状态码做 switch——21 → `ErrNoPublicKey`；1 且有产出 → `(out, true, nil)`（协议报文）；0 且有产出 → 明文；14 走两阶段；**其余一切**（12/16/15/11…）统一返回 `ErrMessageData`（`gothemis/session/session.go:241-252`）。`ConnectRequest` 失败折叠为 `ErrMessageSize/ErrMessageData`（`:157-176`）。
- **Rust**：`error.rs` 把数值码映射为 `ErrorKind::{InvalidParameter, BufferTooSmall, InvalidSignature, SessionKeyAgreementNotFinished, TransportError, ...}`（`src/wrappers/themis/rust/src/error.rs:60-79`），保真度高于 Go；`negotiate_reply` 显式处理 `SessionSendOutputToPeer`（`secure_session.rs:661-700`）。
- **Java/JNI**：JNI 以 `byte[][]` + 类型字节（0 NO_DATA / 1 PROTOCOL_DATA / 2 USER_DATA）回传（`SecureSession.java:67-78,224-243`）；`SecureSocket` 在 Java 层另加 4 字节长度帧（魔数 `0xffff0000 | len`、16 位长度、最小 12 字节，`SecureSocket.java:77,84-96`）并重复 TSPM 前缀检查，把所有 `SecureSessionException` 包成 `IOException`（`:113-115`）。注意这层 TCP 分帧是 `SecureSocket` 示例/辅助类的私有约定，不是 C 核心协议的一部分。
- 其他绑定（Python/Ruby/PHP/ObjC/Swift/Wasm 等）均通过各自 FFI 复用同一 C 返回码，最终异常粒度取决于各绑定的映射表。

### 6.5 对端视角：没有告警，只有沉默/断连

- 握手失败路径**不构造任何错误报文**：状态函数的 `output` 只在成功推进时填充响应（M2/M3/M4）；失败时 `output_length` 通常不被设置为告警内容。
- C 层的 `THEMIS_ERROR_OUT` 在非 `DEBUG` 构建中编译为空（`include/themis/themis_error.h:67-71`；`soter_error.h:60-66`），且 Secure Session 代码路径基本没有调用它。
- 因此一次失败的协商在对端看来通常是：发送了报文但收不到下一条（或收到连接关闭/传输错误），**无法区分「版本/套件不兼容」「签名被篡改」「对方密钥未登记」**。这是「可解释兼容边界」在运维层面的核心缺口。

---

## 7. 安全取舍评估

### 7.1 当前设计的安全收益（事实层面成立）

- **无协商参数 → 无协商降级面**：固定 P-256/ECDSA-SHA256/HMAC-SHA256/AES-256-GCM 均为当前可接受的强算法；ECDH 临时密钥每会话生成，提供前向保密。
- **认证加密的握手 transcript**：身份签名覆盖 ECDH 公钥与双方 ID，密钥确认 MAC 绑定派生密钥与 transcript；身份认证与密钥交换相互绑定，抗 MitM、抗会话混淆。
- **清晰的信任边界**：密钥解析通过应用回调完成，协议不内置 PKI，适合「应用自有身份目录」的部署；ID 是密码学绑定的一部分而非 merely 路由字段。
- **失败封闭**：任何校验失败都不会进入 `ESTABLISHED`，`wrap/send` 在未建立时返回 19；序列化只允许已建立会话（`secure_session_serialize.c:67-70`）。
- **密钥卫生**：peer 材料与会话结构在清理时 `soter_wipe`/`free`（`secure_session.c:55-69`；`secure_session_peer.c:23-32`）。

### 7.2 代价与缺口（按与本任务主题的相关度排序）

| 级别 | 问题 | 证据 | 影响 |
|---|---|---|---|
| 高（对需求而言） | 无版本/套件协商与显式兼容边界，新算法无法平滑引入，新旧客户端只能「全格式一致」或硬失败 | 第 3–5 节全部证据 | 演进僵化；运维无法解释失败原因 |
| 高 | 错误不可解释且无线上告警：未知版本/套件与篡改/密钥缺失共用 12/16 | `secure_session.c` 各检查点；`themis_error.h` | 故障定位困难；可能被误判为网络问题而触发不安全的人工回退（如关掉校验） |
| 中 | 状态通知与发送时序不一致、失败后状态回滚不完整 | `secure_session.c:930-935,1124-1139,291-297` | 应用可能在 M4 未送达时认为已建立；重试语义模糊 |
| 中 | `send/receive` 以正状态码作为 `ssize_t` 返回，违背 socket `-1` 约定 | `secure_session.c:1042-1066,1123-1154` | 直接使用 C socket 风格 API 的调用方容易漏判错误 |
| 中 | 曲线/套件边界隐式：ECDH 只查 `UEC` 三字节前缀；签名固定 SHA-256 但不约束密钥曲线 | `secure_session.c:367,572`；`soter_sign_ecdsa.c:80` | 非 P-256 密钥的行为依赖底层库，兼容边界未被代码显式执行 |
| 低-中 | MAC 比较非常量时间；数据面无重放缓存、序号窗 ±8 | `secure_session_utils.c:199`；`secure_session_message.c:201-240` | 时序/重放风险有限但值得硬化 |
| 低 | 握手接收使用固定 2048 栈缓冲，超大 ID/密钥在回调式 `receive` 路径受限 | `secure_session.c:1117-1118,1071-1073` | 长 ID 部署需用显式 `unwrap` API + 动态缓冲 |
| 低 | CRC32 被当作第一道检查且 CRC 失败在握手路径被改写为 INVALID_PARAMETER；`TSWM` 死标签；`sign_data[4]` 固定数组 | `soter_container.c`；`secure_session.c:349-352`；`secure_session_message.c:27`；`secure_session_t` 用法 | 主要是可维护性/演进障碍 |

### 7.3 总体判断

现状设计在「**单一版本、单一强套件、同构客户端**」的前提下是安全的：它用「不协商」换来了「不存在降级协商面」，并用签名 transcript + 密钥确认把核心安全属性做扎实了。但题目要求的「同时面对新旧客户端和不同算法套件」超出了现状的能力模型——**当前代码能拒绝主动降级（因为没有可降级的协商变量），却不能给出可解释的兼容边界（没有版本/套件词汇、没有细分错误、没有协商结果可见性）**。要满足完整需求，需要在保持 v1 互操作的同时补上显式协商层（第 8 节）。

---

## 8. 【建议方案】面向新旧客户端的版本/套件协商设计

> 本节全部为**设计建议**，不代表本快照已有实现。设计刻意复用现有 Soter 原语、容器与状态机扩展点，避免重写协议。

### 8.1 设计目标与原则

1. **v1 冻结为基线套件 `SS_V1`**：即现状 `ECDH-P256 + ECDSA-SHA256(身份) + HMAC-SHA256 + KDF-HMAC-SHA256 + AES-256-GCM`，线格式与第 3 节完全一致，保证与所有现存 Themis Secure Session 对端互通。
2. **v2 显式协商版本区间与套件列表**，但**协议内不做静默版本回退**：v2 客户端遇到只懂 v1 的对端时，是否回退 v1 由应用的兼容策略（显式允许的对端/ID/版本下限）决定，而不是由线上报文自动诱导。
3. **选择规则取「双方共同支持的最强套件」**：服务器按管理员配置的优先级从高到低，在「客户端 offer ∩ 服务器支持」中选第一个；禁止「取最低版本/最弱套件」作为默认。客户端独立校验服务器选择落在自己的 offer 与策略下限内。
4. **协商参数必须进入认证 transcript**：`version_offer`、`suite_list`、`selected_version/suite` 的原始字节作为签名/MAC 覆盖数据（追加到现有 `sign_data` 或引入全握手 transcript 哈希），使主动篡改/裁剪 offer 造成的降级在验签/验 MAC 时必然暴露。这是「拒绝主动降级」的密码学核心，对应 TLS 1.3 把协商参数纳入 transcript 认证的思路（RFC 8446）与 TLS 回退防护（RFC 7507 SCSV）的原则。
5. **可解释优先**：新增细分错误码、结构化日志/状态事件、协商结果查询 API；失败时可发送可选告警帧。
6. **状态机硬化与 API 兼容**：新增 `STATE_FAILED`、修正通知时序、统一失败语义；新功能以 `secure_session_create_ex` / 配置结构与新查询函数提供，旧 API 行为保持不变。

### 8.2 总体路线：并行标签分派，而非在 TSPM 内塞可选字段

现有解析器按固定偏移切分且把「剩余字节」当签名（`secure_session.c:373-375` 等），**在 TSPM 内追加可选协商块会让旧实现解析错位**，无法平滑兼容。因此建议：

- **v1 流量**：首报文仍是 `TSPM`（M1 原样），走现有 `secure_session_accept/proceed_client/...` 处理器，代码路径保留。
- **v2 流量**：首报文使用新外层标签（例如 `TSN2` = Themis Session Negotiation v2），在 `secure_session_receive/unwrap` 的最入口按首 4 字节标签分派到新的 `secure_session_v2_accept` 等处理器；`TSPM` 与 `TSN2` 互不误判。
- 一个会话对象在创建时配置 `protocol_policy`（允许的版本集合、套件优先级、是否允许 v1 遗留对端）；客户端 `connect` 时按策略选择首发标签（默认建议：策略允许 v2 则发 `TSN2`；配置为 `legacy_only` 则直接发 v1 M1）。
- **跨代共存靠部署策略与带外能力**：服务器同时监听/接收两种首标签，分别走 v1/v2 状态机；对 v1 对端，服务器可依据应用维护的「遗留对端 ID 列表」决定是否接受，并在指标中计数。这样「兼容边界」是一份可审计的策略表，而不是协议里一个可被攻击者操纵的回退开关。

### 8.3 v2 线格式草案（在现有容器体系内扩展）

复用 `soter_container_hdr_t`（tag/size/CRC）与密钥容器，新增协商块容器标签 `TSNG`（Negotiation）：

```
ClientHello v2 (C→S), 外层 tag = "TSN2"
  TSN2 {
    TSNG {
      u16 client_max_version = 2
      u16 client_min_version = 1          // 客户端可接受的最低协议代际
      u16 suite_count
      suite_id[suite_count]  (u16 BE)    // 按客户端偏好排序
      u8  flags (bit0 = allow_legacy_v1_fallback 策略提示，仅供策略/审计)
      u8  downgrade_marker[8] (可选 SCSV 式哨兵，见 8.10)
    }
    UECx { C_ecdh_pub }                   // 曲线应与首选套件匹配
    sig_C2( transcript_v2 摘要/缓冲 )     // 覆盖 TSNG 原始字节 + C_ecdh + C_id
    TSID { C_id }                         // 位置可按实现调整，但须纳入签名
  }

ServerHello v2 (S→C), 外层 tag = "TSN2"
  TSN2 {
    TSNG {
      u16 selected_version = 2
      u16 selected_suite
      // 可选：server 支持列表回显，便于客户端/审计核对
    }
    UECx { S_ecdh_pub }
    sig_S2( TSNG_offer ‖ TSNG_selection ‖ S_ecdh ‖ C_ecdh ‖ S_id ‖ C_id )
    TSID { S_id }
  }

ClientFinished v2 (C→S) / ServerFinished v2 (S→C):
  沿用 M3/M4 的「签名 + 方向/密钥确认 MAC」结构，
  但 KDF label/context 绑定 negotiated version+suite（或 transcript hash），
  并对完整 v2 transcript 做最终 MAC。
```

套件 ID 建议（先复用 Soter 已具备的原语，避免引入新密码依赖）：

| suite_id | 名称 | ECDH | 身份签名 | 握手/HMAC/KDF | 数据 AEAD |
|---|---|---|---|---|---|
| `0x0001` | `THEMIS_SS_V1_P256`（= 现状基线） | P-256 | ECDSA-SHA256 | HMAC-SHA256 | AES-256-GCM |
| `0x0002` | `THEMIS_SS_V2_P384` | P-384 | ECDSA-SHA384（需把验签 digest 从固定 `EVP_sha256()` 改为按套件选择，`soter_sign_ecdsa.c:80`） | HMAC-SHA384（`MAX_HMAC_SIZE=64` 已留余量） | AES-256-GCM |
| `0x0003` | 可选后量子混合（如 X25519/ML-KEM 混合，取决于 Soter/第三方后端能力） | 混合 | 同代签名 | SHA-384/512 | AES-256-GCM |

> 注意：当前 Soter 的 ECDSA digest 在 OpenSSL/BoringSSL 后端硬编码 SHA-256（`soter_sign_ecdsa.c:80`、`soter_verify_ecdsa.c:68`），KDF/HMAC 硬编码 SHA-256（`secure_session_utils.c:154`、`soter_kdf.c:86`），AEAD 硬编码 `SOTER_SYM_AES_GCM | SOTER_SYM_256_KEY_LENGTH`（`secure_session_utils.c:224`、`secure_session_message.c:153`）。套件化需要把这些常量改为从 `negotiated_suite` 分派的参数，并让 `secure_session_t` 保存当前套件描述符。

### 8.4 协商顺序与选择规则（建议的状态机）

```
C 配置 policy{min_version, allowed_suites(有序), allow_v1_peer_ids?}
  │  按策略选择首发：v2 → 构造 ClientHello(TSN2)；legacy → 现有 M1(TSPM)
  ▼
S 入口按首标签分派：
  TSPM → 现有 v1 处理器（结果 suite=SS_V1, version=1）
  TSN2 → v2_accept:
     1. 解析 TSNG，校验长度/保留位/版本范围；未知 version/suite → 新错误码 + 可选 alert
     2. common = server_priority ∩ client.offer（均须 ≥ 双方 min_version）
     3. 若 common 为空 → THEMIS_SSESSION_NO_COMMON_SUITE(23)，终止
     4. selected = common 中服务器优先级最高者（不是最低）
     5. 按 selected 初始化 ECDH 曲线/签名 digest/HMAC/AEAD 分派
     6. 回调解析 C_id 公钥；验 ClientHello 签名（覆盖协商块）
     7. 构造 ServerHello，签名覆盖 offer+selection+transcript；进入 v2_finish_server
  ▼
C v2_proceed:
     1. 验证 ServerHello 签名覆盖的 offer 字节 == 自己发出的原始 TSNG（本地缓存）
     2. 校验 selected_version/suite ∈ 自己 offer 且 ≥ policy.min
        —— 若服务器选择被篡改或越界 → THEMIS_SSESSION_NEGOTIATION_MISMATCH(24)
     3. 后续 ECDH/KDF/M3/M4 复用现有结构，KDF context 加入协商绑定
  ▼
双方 derive message keys（按套件）→ STATE_ESTABLISHED，
  触发带 {version, suite_id, peer_id} 的状态事件 / 可经新 API 查询
```

关键不变量：**协商结果的每一个字节都被至少一方的签名或最终 MAC 覆盖，且客户端保留自己的 offer 原文用于比对**。这样主动攻击者即使能篡改网络中的协商块，也无法让双方在「一方以为选了强套件、另一方以为选了弱套件」下完成握手；任何裁剪都会导致签名覆盖内容与对端持有的 transcript 不一致而失败。

### 8.5 抗主动降级的具体威胁模型对照

| 攻击 | 现状 v1 | v2 建议设计的防护 |
|---|---|---|
| 篡改/删除客户端套件列表，迫使选弱套件 | 无列表，不适用 | 列表原始字节进入 M2/M3 签名 transcript；客户端比对服务器签名覆盖的 offer 与本地原文（8.4 步 C-1） |
| 篡改服务器选择为弱套件 | 无选择字段 | selection 被服务器签名覆盖；客户端校验 selection ∈ offer 且 ≥ 本地下限 |
| 把 v2 客户端的首报文改写成 v1 M1（协议剥除） | 无 v2，不适用 | v2 客户端的策略下限 `min_version=2` 时不接受 v1 完成；是否允许 v1 仅由应用策略/遗留 ID 白名单决定；可选 downgrade marker（8.10）做纵深防御 |
| 重放旧版握手报文 | 签名含临时 ECDH 公钥（每会话新生成），重放 M1 的 ECDH 是旧会话临时密钥但... 注意 M1 本身无 nonce 除 ECDH 公钥外；服务器每次生成新 ECDH，M2 签名绑定双方 ECDH，重放旧 M1 会触发新 M2，客户端若为重放者... 属标准握手重放范畴 | v2 在协商块中加入客户端随机数/时间戳并纳入 transcript，进一步明确抗重放 |
| 降级到不存在的「更弱算法」 | 无算法字段 | 套件 ID 空间由实现固定，未知 ID 直接 22/23 失败，不允许「猜测式」回退 |

### 8.6 可解释的未知版本/套件错误与告警

建议在 `include/themis/themis_error.h` 追加（22 起，避开已用 19–21）：

```c
#define THEMIS_SSESSION_UNKNOWN_PROTOCOL_VERSION   22  /* 首标签/版本号无法识别 */
#define THEMIS_SSESSION_NO_COMMON_SUITE           23  /* 版本/套件交集为空或低于策略下限 */
#define THEMIS_SSESSION_NEGOTIATION_MISMATCH      24  /* 协商 transcript 绑定校验失败（疑似篡改/降级） */
#define THEMIS_SSESSION_PEER_VERSION_TOO_OLD      25  /* 对端仅支持低于本地 min_version */
#define THEMIS_SSESSION_ALERT_RECEIVED            26  /* 收到对端告警帧（可选） */
```

配套：

- 在握手失败路径增加结构化日志（受 `DEBUG` 或新日志回调控制）：`role, peer_id(若已解析), expected/actual tag, version range, offered suites, selected, failing checkpoint, themis status`。注意现有 `THEMIS_ERROR_OUT` 只在 `DEBUG` 下输出到 stderr（`soter_error.h:60-66`），建议增加可注册的日志回调或至少在各绑定层把 C 码映射为带上下文的异常消息（Rust 的 `ErrorKind` 映射可作为范本，`error.rs:60-79`）。
- 可选告警帧 `TSAL`：在握手早期（尚无会话密钥）以「容器 + 明文错误码 + 可选描述」发送，CRC 保护帧完整性；接收方映射为 26 并连同错误码上报。告警本身不认证（与 TLS 早期 alert 类似），因此**安全决策仍以本地校验为准**，告警只用于可解释性与快速断连，不能作为降级依据。

### 8.7 状态机与失败传播硬化（建议与 v2 一并落地，v1 也可受益）

1. 增加 `STATE_FAILED`（或在 `secure_session_t` 中增加 `bool failed`）：任何握手校验失败即进入失败态，后续 `receive/unwrap` 直接返回原错误码，禁止同一对象静默重试；如需重试由应用 `destroy` 后重建（与测试/绑定的生命周期假设一致）。
2. 修正 `ESTABLISHED` 时序：在回调驱动路径中，**最终确认报文成功发送后**再触发 `STATE_ESTABLISHED`（可让状态处理函数只返回「待发送 M4」，由 `secure_session_receive` 发送成功后再置空 handler/回调）；或新增 `STATE_ESTABLISHED`（密钥就绪）与 `STATE_CONFIRMED`（最终报文已送达）两个事件。修复 `secure_session.c:930-935` 与 `:1124-1139` 的回滚不一致。
3. 删除/修正 `secure_session_connect` 发送失败后把客户端重置为 `accept/is_client=false` 的逻辑（`secure_session.c:291-297`），改为标记失败并返回 20。
4. 让 `secure_session_send/receive` 的错误返回符合 socket 习惯（失败返回 `-1` 并通过线程/对象内 last-error 或新 API 取码），或在头文件中明确文档化「返回值为 themis_status_t」并推动所有绑定改用 `wrap/unwrap` 状态码 API。
5. 显式校验 ECDH 密钥容器曲线后缀与协商套件一致（检查 tag 第 4 字节，而非仅 3 字节前缀，`secure_session.c:367,572`）；所有报文解析改为带剩余长度的 reader，消除「剩余字节即签名」和 HMAC 长度探针切分（`:373-375,808-815`）。
6. MAC/签名比较统一使用常量时间比较（Soter 应已有/可加 `soter_constant_time_compare`）；数据面增加有界重放缓存（如固定窗口位图）或至少文档化当前窗口语义。
7. 尺寸探测的副作用收口：状态处理函数在「长度查询」模式下应只计算长度、不落地派生状态（或重试时显式重置），避免 `proceed_client` 探测调用写入 Km/session_id 的脆弱顺序（`secure_session.c:707-712`）。

### 8.8 API 与可观测性建议

- 新增配置型创建 API（保留 `secure_session_create` 原样）：

```c
typedef struct {
    uint16_t min_protocol_version;          /* 默认 1（兼容现状）；安全敏感部署可设 2 */
    const uint16_t* allowed_suites;         /* 有序；NULL = 全部内置 */
    size_t allowed_suites_count;
    const uint8_t** allowed_legacy_peer_ids;/* v1 遗留对端白名单（可选） */
    size_t allowed_legacy_peer_ids_count;
    bool enable_alert_frame;
    /* 日志回调等 */
} secure_session_policy_t;

secure_session_t* secure_session_create_ex(const void* id, size_t id_len,
                                          const void* sign_key, size_t sign_key_len,
                                          const secure_session_user_callbacks_t* cb,
                                          const secure_session_policy_t* policy);

themis_status_t secure_session_get_negotiated_info(const secure_session_t*,
                                                   uint16_t* version,
                                                   uint16_t* suite_id);
```

- `state_changed` 回调增加事件载荷（或新增 `protocol_event` 回调）上报 `NEGOTIATED(version, suite)` 与 `FAILED(code, detail)`，使 Go/Rust/Java 绑定能把「协商到哪个边界」暴露给应用与监控。
- 各语言绑定同步映射新错误码与协商信息（Rust `error.rs` 的 `ErrorKind` 与 Go `session.go` 的 switch 是两个需要同步的点）。

### 8.9 新旧客户端灰度迁移路径（参考项目自身的兼容传统）

Themis 有过成熟的「默认兼容 → 开关 → 周期移除」先例：Secure Cell 0.9.6 长度 bug 的兼容 workaround 在 0.10 引入、0.13 起默认关闭（`NO_SCELL_COMPAT` / `WITH_SCELL_COMPAT`），并给出迁移建议（`CHANGELOG.md:671-677`）。Secure Session 版本协商可照搬该节奏：

- **阶段 0（当前 0.15.0 及之前）**：只有 `SS_V1`；文档明确兼容边界 = 同线格式 + EC 身份密钥；RSA 身份密钥不支持（代码事实）；建议运维盘点对端 Themis 版本与密钥类型。
- **阶段 1（发布 v2 协商，默认双栈）**：新版本同时实现 v1/v2；客户端默认发 `TSN2` 但策略允许 v1 回退（仅限配置的遗留对端）；服务器双标签分派；输出协商版本/套件指标；新增错误码与日志。
- **阶段 2（默认安全姿态收紧）**：一段时间后把 `min_protocol_version` 默认提为 2，v1 仅能通过显式 `allow_legacy` 策略/编译开关启用；推动旧对端升级或密钥迁移（RSA→EC 已是硬前提）。
- **阶段 3（移除 v1）**：按项目 LTS/弃用政策删除 v1 处理器与 `TSPM` 路径（保留序列化 `TSSC` 与数据帧格式的兼容评估）。

### 8.10 关于「协议内自动回退 + downgrade sentinel」的备选说明

若未来希望在**同一握手内**支持多版本自动协商（而非 8.2 的并行标签），应采用 TLS 式设计而非简单「客户端列版本、服务器选最低」：

- 客户端在最高版本握手的固定字段中放置 **downgrade sentinel**（如 RFC 7507 的 `TLS_FALLBACK_SCSV` / TLS 1.3 的随机数哨兵）；当服务器因策略回选低版本时，若它检测到客户端在更高版本中携带哨兵，应按降级攻击处理并失败。
- 但 sentinel 只能防护「服务器被诱导回退」的一类场景；在 Themis 当前无版本字段、旧解析器固定偏移的现实下，**并行标签 + 应用策略白名单 + transcript 绑定**（8.2/8.5）是改动面更小、安全论证更直接的路线。任何情况下，回退决策都不能由未认证的线上报文单独驱动。

---

## 9. 事实与建议对照总表

| 议题 | 当前实现事实（可核对） | 本报告建议（未实现） |
|---|---|---|
| 版本协商 | 无版本字段/枚举/报文；`STATE_NEGOTIATING` 仅指密钥协商（`secure_session.h:60-64`；全仓 grep 无 protocol version） | v2 新增 `TSN2/TSNG` 版本区间+套件列表；v1 冻结为 `SS_V1`；并行标签分派 |
| 协商顺序 | 固定四报文状态机 M1→M2→M3→M4，处理器函数指针逐级推进（`secure_session.c` 全文） | v2 增加 ClientHello/ServerHello/Finished 的协商-选择-校验顺序与客户端 offer 回比 |
| 套件模型 | 单一编译期套件：P-256/ECDSA-SHA256/HMAC-SHA256/AES-256-GCM；签名分派按密钥标签但会话层强制 EC（`utils.c:29-69`；`secure_session.c:107-111`） | 套件 ID 表 + 按协商结果分派曲线/digest/HMAC/AEAD；新增 P-384 等套件 |
| 未知套件 | 无套件概念；未知 tag/密钥/曲线统一 12/16/21，CRC 失败也折成 12（`secure_session.c:341-402`） | 新增 22–26 错误码、`TSAL` 告警、结构化日志与协商结果 API |
| 降级防护 | 无协商参数故无协商降级面；签名/MAC 绑定 ECDH 公钥与 ID（第 3.5 节矩阵） | 协商字节入 transcript 签名；服务器选最强共同套件；客户端校验 selection；策略下限 + 可选 sentinel |
| 兼容边界 | 隐式二进制格式匹配；RSA 身份密钥被拒；跨代/异曲线硬失败（第 5.3 节矩阵） | 显式 `policy`（min version、允许套件、遗留对端白名单）+ 灰度迁移四阶段 |
| 失败传播 | C 返回码清晰（wrap/unwrap）但 send/receive 以正码作 ssize_t；ESTABLISHED 回调早于 M4 发送且回滚不一致；绑定层折叠错误；无告警/日志（第 6 节） | `STATE_FAILED`、通知时序修正、socket 风格错误约定、常量时间比较、错误码全链路映射、可选告警帧 |
| 可观测性 | 仅 `state_changed` 三态回调，测试中空实现；无协商信息查询 | 协商事件/`secure_session_get_negotiated_info`、失败上下文日志/回调、跨语言绑定同步 |

---

## 10. 复核指引与验证建议

**代码复核入口**（按优先级）：

1. `src/themis/secure_session.c`：四个状态处理器与 `connect/receive` 驱动——本报告第 3、6 节的全部行为结论可逐行对照。
2. `src/themis/secure_session_utils.c`：算法常量、签名/MAC、密钥派生。
3. `src/themis/secure_session_message.c`：数据帧布局与窗口校验；注意 `TSWM` 未使用。
4. `tests/themis/themis_secure_session.c`：两条驱动路径与拒绝用例；可作为行为基线。
5. 绑定映射：`gothemis/session/session.go`、`src/wrappers/themis/rust/src/error.rs`、`src/wrappers/themis/java/com/cossacklabs/themis/`。

**若要在本环境验证现状行为**（可选，非本报告交付前提）：

- 构建 C 核心与测试（仓库使用 Makefile，依赖系统 OpenSSL 或 `third_party/boringssl` 子模块；本任务未要求构建，故未执行）：
  ```bash
  make -j$(nproc)
  make test_themis   # 目标名以 Makefile / tests/test.mk 为准
  ```
- 建议新增的负向测试（当前缺失，可用于验证第 4–6 节结论并作为 v2 设计的回归基线）：
  1. 篡改 M1/M2/M3/M4 任意字节 → 期望非 0 且不进入 ESTABLISHED；
  2. 用 RSA 身份密钥（本机/对端回调返回）→ 分别断言创建失败与握手错误码 12/21；
  3. 对端 ECDH 容器改用 `UEC3`（P-384）→ 断言派生失败；
  4. 首报文替换为未知 4 字节标签 → 断言 12；
  5. 回调式路径下让 `send_data` 在 M4 时短写 → 观察 `ESTABLISHED` 回调与 `is_established()` 的当前不一致行为（对应 6.3 缺陷）；
  6. 用 `secure_session_send/receive` 直接接收一个握手错误码，确认返回正值而非 `-1`（对应 6.2）。
- 对第 8 节建议方案，落地时应补充协商降级专项测试：裁剪/篡改 offer、篡改 selection、未知 suite/version、v2↔v1 策略允许/拒绝两态、跨语言互通（参考 `tests/_integration` 与 `tests/themis/wrappers` 的多语言测试组织）。

**分析局限**：本报告基于单一快照提交的静态分析，未执行动态抓包/模糊测试，也未深入审计 `third_party` 中 OpenSSL/BoringSSL 后端的所有分支；关于 RSA 曾在更早版本 Secure Session 中可用的具体版本，本地浅历史无法考证，报告已按「代码残留 + 当前策略事实」表述。外部上游文档（Cossack Labs Secure Session 理论页）在本次环境中无法抓取，未作为事实依据。

---

## 11. 参考资料（代码内依据为主）

- 本仓库：`include/themis/secure_session.h`、`include/themis/themis_error.h`、`include/soter/soter_error.h`
- 本仓库：`src/themis/secure_session.c`、`secure_session_utils.c/.h`、`secure_session_message.c`、`secure_session_peer.c`、`secure_session_serialize.c`、`secure_session_t.h`
- 本仓库：`src/soter/soter_container.c/.h`、`soter_kdf.c`、`soter_ec_key.h`、`openssl/soter_sign_ecdsa.c`、`openssl/soter_verify_ecdsa.c`、`openssl/soter_asym_ka.c`
- 本仓库：`tests/themis/themis_secure_session.c`、`CHANGELOG.md`、`VERSION`
- 绑定：`gothemis/session/session.go`、`src/wrappers/themis/rust/src/secure_session.rs`、`src/wrappers/themis/rust/src/error.rs`、`src/wrappers/themis/java/com/cossacklabs/themis/SecureSession.java`、`SecureSocket.java`
- 设计原则参考（行业通用，非本仓库代码）：RFC 8446（TLS 1.3，协商参数 transcript 绑定）、RFC 7507（TLS Fallback SCSV 降级防护）

*报告生成方式：对工作区实际代码的静态分析；所有【事实】陈述均可按 `文件:行号` 复核，【建议】为独立设计提案。*
