# GoThemis 安全会话：敏感材料所有权与生命周期分析报告

- 日期：2026-12-02
- 分析对象：仓库 `themis`（分支 `task/711`，提交 `dc37d03`，`VERSION=0.15.0`）中的 Go 封装 `gothemis/` 及其依赖的 Themis Core（C）安全会话实现
- 分析范围：Secure Session 的**密钥导入、会话状态保存（序列化）、销毁/重建**三条实际代码路径，以及 Go 侧缓冲与回调中的材料可达性
- 方法：逐行阅读 Go/cgo/C 源码 + 本地构建（`make -j12 ENGINE=openssl`，系统 OpenSSL 3.0.13、Go 1.24.13）后运行 `gothemis` 全量测试，并用临时探针测试验证关键事实（探针验证后已删除，未改动任何产品代码；报告是本次唯一新增文件）
- 结论性质：代码路径结论均给出 `文件:行号` 证据；运行期行为给出实测结果；凡未取得内存取证证据的残留判断，均在第 8 节明确限定，不作确定性声明

---

## 1. 执行摘要

1. **Go 封装本身不持有任何密钥字节。** `SecureSession` 结构体只有三个字段：C 对象指针 `ctx`、应用回调 `clb`、状态 `state`（`gothemis/session/session.go:64-68`）。长期私钥以应用自有的 `keys.PrivateKey.Value []byte` 形式存在；`session.New` 把该切片的底层数组指针**同步**传入 C，C 层立即 `memcpy` 到自己的打包分配块中，调用返回后 C 不再引用 Go 数组（`src/themis/secure_session_peer.c:51-67`，调用点 `gothemis/session/session.go:93-96`）。
2. **主动 `Close()` 走的是"先擦除、再释放"路径，且擦除是密码学安全的 cleanse。** C 层 `secure_session_destroy → secure_session_cleanup` 会：擦除并释放对端/本端 peer 打包块（其中含本端长期私钥副本）、释放临时 ECDH 密钥对象、用 `soter_wipe`（即 `OPENSSL_cleanse`，编译器不会优化掉）整体擦除 `secure_session_t`（含 32 字节 master key、两个 32 字节消息密钥、序列号），然后 `free`（`src/themis/secure_session.c:55-80`、`src/themis/secure_session_peer.c:23-32`、`src/soter/openssl/soter_wipe.c:21-30`）。Go  shim 随后释放包装结构并把 `ss.ctx` 置 nil（`gothemis/session/session.c:49-58`、`session.go:108-118`）。
3. **"释放"与"擦除"支持的保密承诺不同。** 单纯释放只承诺"库逻辑上不再拥有/使用该对象、内存可被分配器复用"；本仓库的销毁路径在释放前做了 cleanse，因此主动 `Close()` 对**库自己分配的 C 副本**支持"密钥字节在归还分配器前被覆写"的进程内保密承诺。但该承诺**严格不覆盖**应用持有的长期密钥切片、应用保存的会话快照、解密明文缓冲，以及 C 栈上未擦除的握手临时共享密钥（见第 6、8 节）。
4. **会话保存格式是明文主密钥快照。** `secure_session_save` 把 32 字节 `session_master_key` 连同 session id、角色、序列号原样写入 60 字节 `TSSC` 容器，仅有 CRC32 校验（无加密、无密钥认证）。实测主密钥出现在保存块偏移 20 处；用该快照 `load` 出的新会话可被原始对端正常接受消息（第 5.2 节实证）。**Go 封装当前没有暴露 Save/Load**；同仓 JNI 暴露了同名能力但自 0.13 起标记 `@Deprecated`（`src/wrappers/themis/java/com/cossacklabs/themis/SecureSession.java:301-345`，`CHANGELOG.md:1157-1163`）。
5. **现有调用方的材料复用方式是一等约束。** 测试与官方 Go 示例都长期持有同一个 `*keys.Keypair`，把同一个 `PrivateKey.Value` 反复传给 `session.New`，并通过回调返回同一批 `PublicKey.Value`（`gothemis/session/session_test.go:12-27, 165-224`；`docs/examples/go/secure_session_client.go:63-72`）。实测 `Close()` 后同一批密钥字节不变，并可成功建立第二代会话。生命周期方案必须保持"导入即复制、输入切片归应用所有、可跨会话复用"的语义（第 9 节）。
6. **错误返回与 finalizer 会改变承诺的兑现时点与可靠性。** `Close` 失败时 Go 侧保留 C 指针、承诺不兑现但可重试，finalizer 仅提供 GC 时的一次兜底；Go finalizer 时序不确定且进程退出时不保证运行。更严重的是：`Close()` 成功后再调用 `Wrap` 会在 cgo 内空指针解引用并以 `SIGSEGV` 崩溃（实测，`session.go:189`，`addr=0x28`），封装没有 closed 守卫也没有并发序列化（第 7 节）。

---

## 2. 分析方法与证据基础

### 2.1 代码路径

| 环节 | Go 封装 | cgo/C shim | Themis Core |
|---|---|---|---|
| 密钥导入 | `gothemis/keys/keypair.go:103-127`（生成）、`gothemis/session/session.go:82-105`（导入） | `gothemis/session/session.c:27-47` | `src/themis/secure_session.c:95-169`、`src/themis/secure_session_peer.c:34-70` |
| 会话建立/密钥派生 | `session.go:157-253`（ConnectRequest/Wrap/Unwrap 两阶段缓冲） | `session.c:60-113` | `src/themis/secure_session.c:34-1008`（状态机）、`src/themis/secure_session_utils.c:319-391`（KDF）、`src/themis/secure_session_message.c` |
| 会话保存/重建 | **未暴露** | 未包装 | `src/themis/secure_session_serialize.c:58-164`；JNI 参考实现 `jni/themis_session.c:170-259` |
| 销毁 | `session.go:70-72, 108-118`（Close + finalizer） | `session.c:49-58` | `secure_session.c:55-80`、`secure_session_peer.c:23-32`、`src/soter/*/soter_wipe.c`、`src/soter/openssl/soter_asym_ka.c:74-88` |

### 2.2 实证记录

- 用仓库自带 Makefile 以系统 OpenSSL 构建核心库成功（`build/libthemis.so*`、`build/libsoter.so*`）。
- `CGO_ENABLED=1 ... go test ./...`：`cell / compare / keys / message / session` 全部 `ok`；清理探针后 `go test ./session/ -count=1` 仍 `ok`。
- 临时探针（同包测试 + 临时 cgo 辅助文件，运行后已删除，`git status` 恢复干净）验证了：
  - 五步握手后保存会话，保存块长度 60 字节；当次运行的块十六进制为
    `54535343 0000003c 7199c13c 9d18005d 00000001 2376624304ab9abfb76197701feac141e2feddfec6dfd11f0e06b186787914ed 95577ac0 dbe67cff`，
    与活动会话内 `session_master_key`（`23766243…87914ed`）逐字节相同，偏移 **20**；
  - 用该块调用 `secure_session_load` 重建的 C 会话，其 `secure_session_wrap` 产出的密文被**原始对端的 Go `server.Unwrap` 成功解密**（明文 `audit-restored-session-message`）；
  - `Close()` 返回 nil 后 `ss.ctx == nil`；
  - 两次会话世代使用同一对 `kpa.Private.Value` / `kpb.Private.Value`，前后字节完全一致，第二代握手与消息往返成功。
- 独立临时程序验证关闭后使用：`Close` 返回 nil 后调用 `Wrap`，进程在 cgo 执行期间收到 `SIGSEGV`（`sigcode=1 addr=0x28`），栈顶为 `_Cfunc_session_wrap_size` → `session.go:189`，进程退出状态 2。该程序目录与日志已删除。

> 探针中出现的密钥是一次性测试进程随机生成的 EC P-256 Themis 容器密钥，不是真实秘密。

---

## 3. 敏感材料清单：所有权与可达范围

"所有权"在此区分三层：**应用层 Go 对象**（GC 管理、应用持有）、**Go/cgo 边界缓冲**（调用期间借用）、**C 层对象**（`malloc`/OpenSSL 分配、由 Go 包装间接拥有、显式销毁或 finalizer 回收）。

| # | 材料 | 诞生位置 | 法定所有者/持有方 | C 侧副本与可达路径 | 库内终止方式 |
|---|---|---|---|---|---|
| M1 | 长期签名私钥（Themis EC 私钥容器字节，含 PKCS#8/容器结构） | `keys.New` 在 Go 堆 `make([]byte,...)` 中由 C 生成写入（`gothemis/keys/keypair.go:116-126`） | **应用**：`keys.PrivateKey.Value`，常被 `keys.Keypair`、回调结构、配置/文件/KMS 长期持有并跨会话复用 | `session.New` 传入指针 → `secure_session_peer_init(&we,...)` 复制进单一 malloc 块，偏移 `peer->id + id_len`（`secure_session_peer.c:42,59-61`；结构体 `src/themis/secure_session_peer.h:25-34`）。经 `ss.ctx→session→we.sign_key` 可达，用于连接请求与握手签名（`secure_session.c:192,234,405,475,686,720`） | `Close` 时 `secure_session_peer_cleanup(&we)` 对整块 `soter_wipe` 后 `free`（`secure_session_peer.c:23-32`） |
| M2 | 本端临时 ECDH（P-256）私钥标量 | 每次 `secure_session_init` 中 `soter_asym_ka_init + soter_asym_ka_gen_key`（`secure_session.c:125-135`） | C 会话对象（内嵌 `ecdh_ctx`，内含 OpenSSL `EVP_PKEY *pkey/param`，`src/soter/openssl/soter_asym_ka.c:36-88`） | `ss.ctx→session→ecdh_ctx.pkey`；公钥导出后上线（`secure_session.c:188,219,449,601,817,971`） | `soter_asym_ka_cleanup` 释放 `EVP_PKEY`（`soter_asym_ka.c:74-88`）；外层结构体随后被整体 wipe |
| M3 | 会话主密钥 `session_master_key[32]` | 握手 ECDH 共享密钥经 `soter_kdf` 派生（`secure_session.c:671-680` 客户端路径、`867-876` 服务端路径） | C 会话对象内嵌数组（`secure_session_t.h:47`） | `ss.ctx→session→session_master_key`；用于 MAC 与派生消息密钥 | `cleanup` 中 `soter_wipe(session_ctx, sizeof(secure_session_t))` 覆盖（`secure_session.c:66`） |
| M4 | 收发消息密钥 `out_cipher_key[32]` / `in_cipher_key[32]` | `secure_session_derive_message_keys` 由 M3 经 KDF 派生（`secure_session_utils.c:346-366`；长度常量 `secure_session_utils.h:30-32`） | C 会话内嵌数组（`secure_session_t.h:49-50`） | Wrap/Unwrap 的 AES-GCM 直接使用（`secure_session_message.c:79-87,153-159`） | 同 M3，整体结构体 wipe |
| M5 | 序列号 `out_seq/in_seq`（含 KDF 派生初值与运行值） | KDF 派生初值 + 每次收发更新（`secure_session_utils.c:368-388`；`secure_session_message.c:71,93,201,240`） | C 会话内嵌（`secure_session_t.h:52-53`） | 随会话状态；保存块中含当前值 | 整体结构体 wipe |
| M6 | 握手临时共享密钥缓冲（C 栈） | `secure_session_proceed_client` 的 `uint8_t sign_key[1024]`（复用为 ECDH 共享密钥，`secure_session.c:528,657-666`）；`secure_session_finish_server` 的 `uint8_t shared_secret[1024]`（`secure_session.c:788-789,844-851`） | 当次 C 调用栈 | 仅函数内；喂给 KDF 后函数返回 | **源码中未见对这些缓冲的 wipe**；KDF 只擦除自身内部缓冲与失败时的输出（`src/soter/soter_kdf.c:133-141`）。残留判断见第 8 节（限定） |
| M7 | 对端身份 ID 与对端公钥（签名公钥 + ECDH 公钥） | 来自对端握手消息与应用回调返回的 `keys.PublicKey.Value` 拷贝（`session.go:129-140`；C 侧 `secure_session.c:581-629`） | 应用的 `PublicKey.Value`（非秘密）；C `peer` 打包块为库副本 | `ss.ctx→session→peer`；`GetRemoteID` 拷贝回 Go（`session.go:256-273`） | peer 块同样 wipe+free |
| M8 | 会话保存快照（`TSSC` blob，60 字节） | `secure_session_save` 由 M3/M5 等原样序列化（`secure_session_serialize.c:58-108`）；Go 未包装，JNI 经 `jniSave` 生成 Java `byte[]`（`jni/themis_session.c:213-259`） | **调用方/应用**（Go 若自行 cgo 调用则持有 `[]byte`；JNI 下为 Java 托管数组） | 内容含 M3 明文（实测偏移 20）；任何磁盘/日志/缓存副本归应用环境 | 库不管理该缓冲；`save` 是只读拷贝，`Close` 活动会话不会擦除已发出的 blob |
| M9 | 应用明文消息（Wrap 输入 / Unwrap 输出） | Wrap 输入为应用 `[]byte`（`session.go:179-206`）；Unwrap 输出为 Go 新分配切片并返回应用（`session.go:233-247`） | **应用** | Wrap 时 C 先把明文 `memmove` 进 Go 输出缓冲再原地 GCM（`secure_session_message.c:69,79-87`）；Unwrap 明文写入 Go `out` | 库不擦除 Go 切片；失败路径丢弃的输出缓冲由 GC 回收，无显式擦除 |
| M10 | Go 侧 ID 副本 | 回调中 `id := C.GoBytes(idPtr, ...)`（`session.go:126`） | 当次回调/应用回调实现 | 传给 `SessionCallbacks.GetPublicKeyForId` | GC 管理；ID 通常非秘密 |

**可达范围总览**：一个活动 `SecureSession` 的秘密可达图是 `Go ss` → `ss.ctx`（C 包装）→ `ctx->session`（C 会话）→ M1/M2/M3/M4/M5/M7；而应用侧通过 `ss.clb` 还可触达回调对象持有的 M1/M7 原始 Go 切片（典型如 `testCallbacks.a/b *keys.Keypair`，`session_test.go:12-15`）。C 侧任何时刻都不持有 Go 切片的指针越过本次 cgo 调用（回调期间借用的 `&ss.ctx` 与 C 栈 key 缓冲除外，且 shim 在调用返回前把 `callbacks.user_data` 复位为 NULL，`session.c:69-72,89-92` 等）。

---

## 4. 三条关键路径追踪

### 4.1 密钥导入：指针借用 + C 侧深拷贝，应用保留原始副本

`session.New` 的前置校验拒绝 nil/空 ID 与 nil/空私钥（`session.go:85-91`，测试覆盖 `session_test.go:180-204`）。导入调用：

```go
ss.ctx = C.session_init(unsafe.Pointer(&id[0]), C.size_t(len(id)),
    unsafe.Pointer(&signKey.Value[0]), C.size_t(len(signKey.Value)))
```

（`gothemis/session/session.go:93-96`）

C shim `session_init` 分配包装结构 `session_with_callbacks_type`（内含 `secure_session_t *session` 与回调表），设置两个 trampoline 后调用 `secure_session_create`（`gothemis/session/session.c:27-47`）。Core 侧：

1. 先用 `themis_get_asym_key_kind` 强制只接受 **EC 私钥**（RSA 在 Secure Session 中被拒，`secure_session.c:105-111`；Go 测试 `TestInvalidKeyHandling` 实测 RSA 创建失败，`session_test.go:248-268`）。
2. `secure_session_peer_init(&(session_ctx->we), id, id_len, NULL, 0, sign_key, sign_key_length)` 分配**一块** `total_len = id_len + sign_key_len` 的内存，依次 `memcpy` ID 与私钥容器；`peer->id / sign_key` 是同一块内的偏移指针（`secure_session_peer.c:42,51-61`）。这就是 C 层对 M1 的**独立副本**。
3. 初始化并生成临时 ECDH P-256 密钥（M2），初始状态机为 `secure_session_accept`（`secure_session.c:125-138`）。
4. 任一步失败都走 `secure_session_cleanup` 后由 `secure_session_create` `free(ctx)`（`secure_session.c:140-169`）；shim 见 `ctx->session == NULL` 再 `free(包装)` 并返回 NULL（`session.c:40-44`）。Go 侧据此返回 `ErrCreateSession`，且**不注册 finalizer**（`session.go:98-102`）。

关键所有权含义：

- cgo 传递的是 Go 切片后备数组的裸指针，但 C 的使用完全限制在同步调用内并立即深拷贝；**导入后应用对 `signKey.Value` 的任何复用、改写或释放都不影响已建会话**（探针第 4 项实证：跨两代会话复用同一批字节且字节不变）。
- 反过来，库**不会**在 `Close` 时触碰 Go 的 `PrivateKey.Value`——这正是"兼容现有调用方材料复用"所必需的边界：长期密钥归应用，会话只拥有导入时的 C 副本。
- 回调方向上，应用返回的 `*keys.PublicKey.Value` 被 `copy` 进 C 提供的 1024 字节栈缓冲（`session.go:134-140`；C 调用点 `secure_session.c:581-585` 传 `sign_key, sizeof(sign_key)`）。公钥不是秘密，但该 `reflect.SliceHeader` 别名写法（`session.go:137-138`）触发 `go vet` 的 `possible misuse of reflect.SliceHeader` 警告（本次复现），属既有健壮性问题，不影响密钥所有权结论。

### 4.2 会话保存：明文主密钥快照，且 Go 未暴露

**状态产生。** 完整握手在 Go 驱动下是五步消息（探针按此驱动并全部验证）：`ConnectRequest`（C1）→ 对端 `Unwrap` 得 S1 → 本端 `Unwrap(S1)` 得 C2 → 对端 `Unwrap(C2)` 得 S2（服务端 `finish_server` 派生消息密钥、产出 MAC 确认并置 `state_handler=NULL`，`secure_session.c:918-930`）→ 本端 `Unwrap(S2)`（客户端 `finish_client` 校验 MAC、派生密钥、置 established，`secure_session.c:992-1000`）。M3 在 ECDH 共享密钥经 KDF 后写入内嵌数组（`secure_session.c:646-680` 客户端 `proceed_client`；`844-876` 服务端 `finish_server`），M4/M5 由 `secure_session_derive_message_keys` 生成（`secure_session_utils.c:319-391`）。

**保存格式与秘密含量。** `secure_session_save` 仅在 `state_handler == NULL`（已建立）时允许（`secure_session_serialize.c:67-70`）。输出布局（源码注释 `serialize.c:28-53`，与实测一致）：

```
偏移 0  : 容器头 12 字节（packed）：tag "TSSC"[4] + size(u32BE, =数据长+12=60) + crc32(u32BE)
偏移 12 : session_id      u32BE
偏移 16 : is_client      u32BE
偏移 20 : session_master_key[32]   ← 明文 M3（实测与活动会话内存逐字节相同）
偏移 52 : out_seq        u32BE
偏移 56 : in_seq         u32BE
总长度 60
```

（容器结构见 `src/soter/soter_container.h:25-34`；校验和是 **CRC32**，`src/soter/soter_container.c:24-55`，只检意外损坏，不提供机密性，也不是带密钥认证——攻击者可改写后重算 CRC。）

因此保存块的保密级别**等同于长期私钥之外的最高级会话秘密**：持有它即可在序列号窗口内（协议允许 ±8 与 ±1 天时间窗，`secure_session_message.c:30-33,201-209`）以同一 master/消息密钥伪装该会话任一方收发消息；探针实证仅凭快照重建的会话能被原始对端接受。

**加载/重建的语义与缺陷。** `secure_session_load` 校验长度与 CRC 后执行：

```c
memset(session_ctx, 0, sizeof(secure_session_t)); //Правильно ли  ("这样对吗？"——上游自留疑问)
... memcpy(session_master_key, ...);
res = secure_session_derive_message_keys(session_ctx);  // 重新派生 M4/M5 初值
... 覆盖 out_seq/in_seq 为快照值;
session_ctx->user_callbacks = user_callbacks;
```

（`secure_session_serialize.c:137-161`）

两个与生命周期直接相关的事实：

- 加载只恢复 `session_id / is_client / master_key / 序列号 / 回调指针`；**不恢复 `we`（长期私钥副本）与 `peer`（对端 ID/公钥），也不重建 `ecdh_ctx`**。加载后 `state_handler` 为 NULL，即直接处于 established 状态，Wrap/Unwrap 不需要回调；但 `GetRemoteID()` 会因 `peer.id_length==0` 得到空 ID（Go 包装会返回 `ErrBadRemoteIDLength`，`session.go:262-264`）。
- `memset(session_ctx, 0, ...)` 作用在**已初始化的活会话**上时，不会先调用 `secure_session_cleanup`：旧 `we/peer` 指向的打包密钥块与 `ecdh_ctx` 的 OpenSSL 对象将**失去引用且不被擦除/释放**（泄漏 + 旧秘密残留）。同仓 JNI 的正确用法是每次 `jniLoad` 都 `malloc` 一个**全新** `session_with_callbacks_t`，其内嵌 `secure_session_t session` 经 `memset` 零初始化后再 load（`jni/themis_session.c:186-202`），因此不会踩中"覆盖活对象"的问题。Go 封装未来若加 Load，必须沿用"全新零化对象"模式（第 9.3 节）。

**Go 侧现状。** `gothemis/session` 没有任何 Save/Load 绑定（`session.go`/`session.c`/`session.h` 中无对应符号），Go 调用方今天无法经官方封装保存会话；仓内唯一的高层保存/恢复是 Java/JNI，且官方自 0.13 弃用（CHANGELOG 同时记录了 0.13 修复序列化问题 #658 与弃用 #659，`CHANGELOG.md:664,1157-1163`）。这意味着本报告提出的 Go 生命周期方案在"会话保存"上属于**新增设计**，而非修补现有 Go API。

### 4.3 销毁：Close 与 finalizer 两条回收路径

**主动关闭（确定性路径）。**

```
(*SecureSession).Close()                         session.go:108-118
  └─ C.session_destroy(ss.ctx)                   session.c:49-58
       ├─ secure_session_destroy(ctx->session)   secure_session.c:71-80
       │    └─ secure_session_cleanup            secure_session.c:55-69
       │         ├─ secure_session_peer_cleanup(&peer)   擦除+free 对端块
       │         ├─ secure_session_peer_cleanup(&we)     擦除+free 本端私钥块(M1)
       │         ├─ soter_asym_ka_cleanup(&ecdh_ctx)     释放 ECDH 对象(M2)
       │         └─ soter_wipe(session_ctx, sizeof(secure_session_t))  擦除 M3/M4/M5/结构
       │    └─ free(session_ctx)
       └─ free(ctx)                              释放 Go 包装结构（不含秘密，见下）
  └─ 成功则 ss.ctx = nil
```

擦除原语 `soter_wipe` 在 OpenSSL 与 BoringSSL 两个后端都实现为 `OPENSSL_cleanse(data, length)`（`src/soter/openssl/soter_wipe.c:21-30`、`src/soter/boringssl/soter_wipe.c:21-30`），其文档明确"不会被编译器优化掉"（`include/soter/soter_wipe.h:24-31`），且该符号从 `libsoter.so` 导出（实测 `nm -D` 有 `T soter_wipe`）。peer 块擦除长度为 `id_length + ecdh_key_length + sign_key_length`，恰好覆盖同一分配块内的全部三段（`secure_session_peer.c:26-27`）。包装结构 `session_with_callbacks_type` 释放前**没有 wipe**，但它只含一个会话指针与回调函数指针/`user_data`；`user_data` 在每次 cgo 调用返回前已被复位为 NULL（`session.c:71,82,91,101,111`），故包装块内无密钥字节。

**延迟回收（兜底路径）。** `New` 成功后 `runtime.SetFinalizer(ss, finalize)`，而 `finalize` 直接调用 `ss.Close()`（`session.go:70-72,102`）。成功的 `Close` 把 `ss.ctx` 置 nil，此后 finalizer 再跑 `Close` 是空操作，因此**成功路径不会双重释放**。但 finalizer 是 Go 运行时的非确定性机制（第 7.3 节）。

---

## 5. "释放"与"擦除"各自能支持的保密承诺

### 5.1 两种动作的语义差异

| 动作 | 代码对应 | 对"逻辑生命周期"的承诺 | 对"内存机密性"的承诺 |
|---|---|---|---|
| 仅释放 `free`/GC 回收 | 若销毁路径只 `free` 不 wipe | 库不再使用该对象；指针失效；分配器可复用该内存；重复释放/释放后使用属缺陷 | **无**。被释放的密钥字节可能留在分配器空闲块、堆页、core dump、swap 中，或被同进程后续分配/另一漏洞读出；Go GC 也不会清零 Go 堆上的 `[]byte` |
| 擦除后释放（wipe-then-free） | 现有 `Close→cleanup`：`OPENSSL_cleanse` 覆盖 peer 块与整个 `secure_session_t`，再 `free` | 同上 | 对**被擦除的那些精确字节**，支持"在内存归还分配器之前覆写为不可用值"的进程内保密承诺，可抵御普通的释放后堆残留扫描与同进程内存读取；`OPENSSL_cleanse` 的语义保证该写不被优化删除 |
| 应用自行擦除 Go 切片 | 目前 Go 封装**无此 API**；可经导出的 `soter_wipe` 自行 cgo 调用 | 应用声明该材料不再需要 | 对 Go 后备数组支持同等 cleanse 承诺；但无法擦除应用此前复制到字符串、日志、序列化缓冲、磁盘的其他副本 |

### 5.2 现有实现实际兑现到哪一层

- 对 **M1（C 副本）、M3、M4、M5、M7**：只要调用方对一个有效会话调用 `Close()` 且返回 nil，第 4.3 节的 wipe-then-free 即执行，**库范围内最强的内存保密承诺成立**。探针确认 `Close` 后 Go 侧指针清除；源码确认擦除发生在 `free` 之前。
- 对 **M2（ECDH 私钥标量）**：Themis 调用 `EVP_PKEY_free` 释放后端对象，并随后 wipe 了内嵌的 `soter_asym_ka_t` 结构（其中只是指针字段）。私有标量的实际清零取决于密码学后端的释放路径（OpenSSL/BoringSSL 的 EC 私钥释放通常经 `BN_clear_free` 清除私有大数）——**本次未逐行核对所链接的 OpenSSL 3.0.13 源码或内嵌 BoringSSL 子模块（该子模块在本检出中未填充），故不把"M2 一定被后端擦除"作为已验证结论**；可以确定的是对象被释放且 Themis 未在 ka 层显式 cleanse 密钥缓冲。
- 对 **M6（C 栈上的共享密钥临时缓冲）**：源码中握手函数返回前没有对 `sign_key[1024]`/`shared_secret[1024]` 调用 wipe（第 3 节 #M6）。这些栈槽在函数返回后仍可能保留 ECDH 共享密钥字节，直到同一线程栈被后续调用覆盖。这是**有代码证据的"未显式擦除"点**；但"残留可被利用/仍可恢复"没有取证，按第 8 节限定表述。
- 对 **M8（保存块）、M9（明文）、应用持有的 M1 Go 切片及其持久化副本**：`Close` 完全不触及，承诺边界之外（第 6 节）。

一句话：**`Close()` 的擦除承诺是"库拥有的 C 会话副本在主动关闭时被安全覆写"；它不是"进程内所有秘密副本在会话结束后消失"的承诺，更不是对应用数据、操作系统交换/转储或栈残留的承诺。**

---

## 6. 主动关闭对象与应用保存的其他副本（分别交代）

### 6.1 主动关闭的对象（库所有权，Close 覆盖）

`Close()` 一次调用终结并擦除/释放：

1. Go `SecureSession.ctx` 指向的 C 包装 `session_with_callbacks_type`（`malloc`，`session.c:29`）——释放；
2. 包装内 `ctx->session` 指向的 `secure_session_t`（`calloc`，`secure_session.c:154`）——整体 cleanse 后释放，内含 M3/M4/M5；
3. `session->we` 打包块——含本端 ID 与 **M1 长期私钥的 C 拷贝**——cleanse 后释放；
4. `session->peer` 打包块——含对端 ID、对端签名公钥、对端 ECDH 公钥——cleanse 后释放；
5. `session->ecdh_ctx` 的 OpenSSL 密钥对象（M2）——释放；
6. Go 侧 `ss.ctx = nil`，使该 Go 对象此后不再能经正常路径触达 C 对象；finalizer 随后为空操作。

实测：`Close` 返回 nil 后 `ss.ctx == nil`（探针第 3 项）；既有 `session` 测试套件在大量会话创建/握手后正常通过（测试本身未逐个 Close，见 7.3 的 finalizer 路径）。

### 6.2 应用保存的其他副本（库不拥有、不擦除，必须由应用管理）

| 副本 | 典型存放/复用方式 | 与 Close 的关系 | 建议处置（第 9 节方案内） |
|---|---|---|---|
| `keys.PrivateKey.Value`（M1 的 Go 原始切片）及 `*keys.PrivateKey`/`*keys.Keypair` 对象 | 测试与示例中长期持有、跨会话复用；生产中常从文件/环境/KMS/配置载入 Themis 密钥容器 | **Close 不修改、不释放它**（探针实证字节不变、可复用） | 这是复用模式的根基，保持语义；仅在密钥轮换/退役时由应用调用新增的 `PrivateKey.Wipe()`（经导出的 `soter_wipe`）擦除切片并置 nil；若密钥来自文件/KMS，按各自生命周期删除/轮换 |
| 回调对象对密钥的引用 | 如 `testCallbacks{a,b *keys.Keypair}`（`session_test.go:18,178,261`）、示例中的回调闭包 | `SecureSession.clb` 仅持有接口引用；会话 Close 不会清空应用回调 | 应用自行管理回调及其密钥引用的生命周期；避免回调比会话短或反向悬挂 |
| 会话保存快照 M8 | 若应用经 cgo/JNI 使用 `secure_session_save`/`save()`，得到的 `[]byte`/`byte[]` 是含明文 M3 的秘密；可能被写入磁盘、数据库、日志、消息队列 | Close 活动会话不会撤销已发出的快照 | 把快照按私钥同级保护：静态加密（如 Secure Cell + 主密钥/KMS）、最短留存、加载后擦除内存缓冲、用后删除；优先改用重新握手（第 9.3） |
| Unwrap 返回的明文 M9 | 业务消息、凭证、令牌等 | 所有权立即转移给应用；库不擦除 | 应用在使用后按需擦除 `[]byte`（注意 Go 中明文可能被 `string(b)` 转换复制，字符串不可擦除）；避免记入日志 |
| Wrap 输入明文 M9 | 应用构造的 `[]byte`/`[]byte(message)`（示例 `[]byte(message)`，`docs/examples/go/secure_session_client.go:29,108`） | 借用指针期间被 C 读取/复制进输出缓冲；输入切片归应用 | 同上，由应用决定擦除 |
| Go 堆上的临时输出/失败缓冲 | `ConnectRequest` 的 `req`、Wrap/Unwrap 的 `out`（`session.go:168,196,233`）；失败时 Go 返回 nil 但已分配的 `out` 不可达 | 成功路径的密文/明文由调用方持有；失败路径缓冲等待 GC，无 wipe | 这是 Go 内存管理边界；高安全场景可在失败后…（切片已不可达，应用无法擦除）——只能依赖 GC 及时回收与进程隔离；方案中可让绑定在错误时对输出缓冲做 `soter_wipe` 后再丢弃（第 9.2） |
| 应用进程外副本 | 密钥文件、core dump、swap、日志、监控、备份、容器层 | 库完全不可达 | 属于部署/运维保密边界；本报告不对其有效性作取证结论 |

**关键区分**：安全审阅若问"Close 之后哪些秘密仍由应用持有"，答案是——**长期私钥的 Go 原始材料（只要应用还保留 `PrivateKey`/密钥文件）、任何已生成的会话保存块、以及已交付给应用的明文消息，都仍然在应用可达范围内；Close 只清除 C 会话内的副本。**

---

## 7. 错误返回与延迟回收如何影响保密承诺

### 7.1 创建期错误：承诺前的失败，路径干净

- 参数校验失败（空 ID/空私钥）在调用 C 之前返回（`session.go:85-91`），没有 C 对象，也没有 finalizer；应用切片不受影响。
- `session_init` 返回 NULL 时 Go 返回 `ErrCreateSession`（`session.go:98-100`）。C 侧 `secure_session_create` 失败路径已执行 `secure_session_cleanup`（对部分初始化对象也是安全的：零化结构上的 peer 指针为 NULL、ka 清理对 NULL 指针字段安全）并 `free` 会话；shim 释放包装（`secure_session.c:142-168`、`session.c:40-44`）。**该路径下没有需要 Go 侧回收的 C 对象，擦除承诺由 C 失败清理兑现。**

### 7.2 运行期错误：会话存活，擦除承诺顺延

`ConnectRequest/Wrap/Unwrap/GetRemoteID` 的两阶段（先取长度再分配缓冲）任一阶段失败都只返回错误，**不销毁会话**：

- 长度探测以 `NULL` 输出调用 C，Core 在写入任何业务数据前返回 `BUFFER_TOO_SMALL`（如 `secure_session_message.c:55-58,139-142`；握手状态机的尺寸查询同理），不会把明文拷入空缓冲。
- 正式调用失败（如回调取不到公钥 `ErrNoPublicKey`、CRC/签名/GCM 校验失败、参数错误）后，C 会话对象仍有效；部分握手错误路径会清理刚初始化的 `peer`（`secure_session.c:760-762,503-505`），但 `we` 与 master 派生状态保留。调用方可以重试、继续协议或 `Close`。
- 对保密承诺的影响：**C 内 M1/M3/M4 的擦除时点从"错误发生时"顺延到"最终 Close/ finalizer"**。若应用遇到错误后直接丢弃 `SecureSession` 而不 Close，回收与擦除交给 finalizer（7.3）。
- 绑定层的一个缺口：第二次 C 调用失败时，Go 已 `make` 出的 `out` 缓冲（可能含部分明文——例如 GCM 校验失败前 OpenSSL 已把解密明文写入输出，`secure_session_message.c:178-231`）随错误返回而被丢弃，**没有擦除**。这部分残留位于 Go 堆，不在 C cleanup 的 wipe 范围内。

### 7.3 `Close` 错误与 finalizer 延迟回收

- `Close` 仅在 `C.session_destroy` 返回 false 时返回 `ErrDestroySession`，且**不把 `ss.ctx` 置 nil**（`session.go:109-115`）：Go 对象继续拥有 C 对象，调用方可以重试；已注册的 finalizer 仍在，GC 时会再调一次 `Close`。
- 按当前 C 实现，`session_destroy` 失败几乎不可达：`secure_session_cleanup` 对非 NULL 指针恒返回 `THEMIS_SUCCESS`（内部 peer cleanup 为 void、`soter_asym_ka_cleanup`/`soter_wipe` 的返回值被忽略，`secure_session.c:55-69`），而 Go 持有的 `ctx->session` 在创建成功后不会被置空或替换（所有 shim 只通过 `&ss.ctx` 读取，从不重写 `*ctx`）。但**错误契约本身**意味着：若未来 Core 改动使 destroy 可失败，或出现内存破坏，"Close 已擦除"的承诺不能仅凭返回 nil 之外的假设成立——调用方应检查 `Close` 错误并决定重试/告警。
- **finalizer 的时序不提供及时擦除保证**：Go 不保证 finalizer 何时运行（取决于 GC 压力与调度），从 Go 对象不可达直到 finalizer 执行之间，C 对象及其秘密仍完整存在于 C 堆且指针可达；`runtime` 也不保证进程退出时执行 finalizer（主程序退出/`os.Exit`/致命信号路径下不运行）。因此：
  - 显式 `defer ss.Close()` 是唯一确定性的擦除触发点；
  - finalizer 是"防 C 对象泄漏"的安全网，不是保密时效机制；
  - 长生命周期进程中大量短会话若不 Close，C 秘密会延迟到 GC 才被 cleanse（且 C 分配本身也会堆积）。
- 还有一个与 finalizer 相关的小语义：显式 Close 成功后 finalizer 仍注册着，待对象被 GC 时运行一次空 `Close`；Go finalizer 运行一次后自动注销，当前代码没有在 Close 时 `SetFinalizer(ss, nil)`（可选优化）。

### 7.4 关闭后使用与并发：错误返回缺失导致崩溃/潜在 UAF

实测（临时探针，已删除）：

```
PROBE: session created
PROBE: Close returned nil
PROBE: calling Wrap on closed session ...
SIGSEGV: segmentation violation
PC=... m=0 sigcode=1 addr=0x28
signal arrived during cgo execution
... session.(*SecureSession).Wrap(...)
    gothemis/session/session.go:189
```

机理：成功 Close 后 `ss.ctx == nil`，而 `Wrap` 仍把 `&ss.ctx` 传给 `C.session_wrap_size`；C shim 解引用 `(*ctx)->callbacks.user_data = ctx`（`session.c:79`）时对 NULL 包装指针取偏移 0x28 字段，触发空指针解引用。Go 的 `recover` 无法捕获 cgo 内的 SIGSEGV，整个进程终止。对比同仓 Java 绑定：`save()/isEstablished()` 等方法 `synchronized` 且检查 `sessionPtr == 0` 并抛 `IllegalStateException("Secure Session is closed")`（`SecureSession.java:293-298,311-314`）；Go 绑定没有等价的 closed 状态或守卫。

并发方面，`SecureSession` 无任何互斥：

- C 会话自身的序列号、GCM 上下文与 OpenSSL 对象不是为同一会话的并发调用设计的；
- 更具体的绑定层竞态：每个 cgo 包装调用都在同一块 C 包装的共享 `callbacks.user_data` 字段上"设置为 `&ss.ctx` → 调用 → 复位 NULL"（`session.c:69-72,79-82,89-92,99-102,109-112`）。两个 goroutine 并发调用同一会话时，A 的返回复位可能把 B 正在使用的 `user_data` 清空，导致 B 的密钥查询回调以 `ssCtx=NULL` 进入 Go 导出函数，经 `uintptr(ssCtx)-unsafe.Offsetof(ss.ctx)` 反推 `ss`（`session.go:127`，且 `ctx` 恰为结构体首字段、偏移 0）得到错误指针。
- `Close` 与在途调用并发则可能在 cgo 执行期间 `free` 会话（use-after-free），比顺序关闭后的空指针更危险。

这些不属于"秘密所有权"本身，但直接决定生命周期方案必须把"关闭与在途操作的序列化"和"关闭后返回错误而非崩溃"纳入承诺。

---

## 8. 内存残留：有证据的结论与保持限定的部分

### 8.1 有源码/实测证据的陈述

1. **主动 Close 时，库拥有的 C 秘密副本被显式 cleanse 后释放**：peer 打包块（含 M1）与整个 `secure_session_t`（含 M3/M4/M5）均经 `OPENSSL_cleanse` 覆盖（第 4.3、5.2 节）。
2. **保存块是明文主密钥快照**，且可独立重建可互操作会话（探针实测）。
3. **Go 应用密钥切片在会话生命周期中不被库改写或擦除**，可跨世代复用（探针实测）。
4. **握手 C 栈上的共享密钥缓冲（M6）在相关函数返回前没有擦除调用**（源码事实：`secure_session.c:528,788` 声明，`657-680,844-876` 使用，函数内无 `soter_wipe` 覆盖这些数组）。
5. **失败的 Go 输出缓冲（可能含部分明文）被丢弃但未擦除**（`session.go:196-203,233-252`）。
6. **关闭后使用必崩（SIGSEGV）而非返回错误**（探针实测）；并发使用存在绑定层 `user_data` 竞态与 C 对象 UAF 可能（代码机理）。
7. 现有 `gothemis` 全部测试在本机构建下通过（含完整 EC 握手往返），说明上述路径在正常顺序使用下功能正确。

### 8.2 未取得证据、因此保持限定的陈述

以下问题本报告**没有做内存取证、调试器转储或专用残留实验**，不作"已残留/可恢复"或"已彻底消失"的确定性判断：

- Close 的 `OPENSSL_cleanse` 之后，被 `free` 的堆块在具体分配器（glibc malloc）中的后续状态、是否被合并进 unsorted bin 并在 `free` 后仍可被同进程读取——cleanse 发生在 free 之前，因此被擦的是密钥字节本身；但分配器元数据、以及 cleanse 未覆盖的**其他副本**（如 OpenSSL 内部在签名/ECDH/HMAC 过程中分配又释放的临时缓冲、栈上 M6）不在该覆盖范围内。
- 所链接 OpenSSL 3.0.13 与默认分发使用的 BoringSSL（本检出 `third_party/boringssl/src` 子模块未填充）在 `EVP_PKEY_free`/`EC_KEY_free`/HMAC/GCM 上下文释放时对私有标量与中间密钥的清零程度；需对照后端源码或用带消毒/内存扫描的构建另行验证。
- Go 堆上被丢弃的明文/失败输出切片、`C.GoBytes` 产生的 ID 副本、以及 Go 运行时可能的内存复用与 GC 行为；Go 字符串化造成的不可擦除副本。
- 操作系统 swap、core dump、崩溃报告、容器/虚拟机层、页缓存对这些内存的暴露；本次环境未配置也未检测。
- 实际攻击场景下从进程内存或 freed heap 恢复 M1/M3 的可行性与成本。

如需把第 8.2 节升级为确定性结论，建议的后续验证包括：ASan/MSan 构建（仓库支持 `WITH_ASAN=1`）配合自定义分配器污点追踪、gdb 在 Close 后扫描已知密钥字节、对 M6 栈槽做返回后内存比对、以及对 Go 侧缓冲做 `runtime.MemProfile`/外部内存扫描。本报告不声称这些实验已完成。

---

## 9. 兼容现有调用方材料复用方式的生命周期方案

设计目标（按任务约束）：

- **不改变** `session.New(id, *keys.PrivateKey, callbacks)` 签名与"`PrivateKey.Value` 归应用所有、导入时 C 深拷贝、同一密钥可驱动任意多代会话"的既有复用模式（测试与官方示例依赖它）；
- 让"主动关闭"成为确定性的擦除承诺点，并补齐关闭守卫与并发序列化；
- 为应用自有的 Go 密钥/缓冲提供可选擦除手段；
- 对"会话保存"给出与上游弃用决策一致的定位：默认用重新握手实现恢复，确需快照时再提供带安全契约的 Go 绑定。

### 9.1 方案 A（推荐，零破坏性）：显式关闭 + 关闭守卫 + 串行化 + 所有权契约

**API 与语义（对现有调用方完全兼容，纯增量收紧）：**

```go
var ErrSessionClosed = errors.New("secure session is closed")

type SecureSession struct {
    mu     sync.Mutex                 // 序列化所有 cgo 入口与 Close
    ctx    *C.struct_session_with_callbacks_type
    clb    SessionCallbacks
    state  int
    closed bool
}

func (ss *SecureSession) Close() error {
    ss.mu.Lock()
    defer ss.mu.Unlock()
    if ss.closed {
        return nil                    // 幂等：重复 Close 不再进入 C
    }
    if ss.ctx != nil {
        if !bool(C.session_destroy(ss.ctx)) {
            return ErrDestroySession  // 保留 ctx、不置 closed；调用方可重试
        }
        ss.ctx = nil
    }
    ss.closed = true
    runtime.SetFinalizer(ss, nil)     // 显式关闭后撤销兜底 finalizer
    return nil
}

// 每个导出方法入口：
func (ss *SecureSession) Wrap(data []byte) ([]byte, error) {
    ss.mu.Lock()
    defer ss.mu.Unlock()
    if ss.closed || ss.ctx == nil {
        return nil, ErrSessionClosed  // 替代当前的 SIGSEGV
    }
    // ... 原有两阶段 cgo 逻辑
}
```

要点与权衡：

1. **锁覆盖整个 cgo 调用**，同时消除第 7.4 节的共享 `user_data` 竞态与 Close/在途 UAF；`Close` 与业务调用互斥。
2. **回调重入注意**：回调在 cgo 调用内同步执行，应用回调若反过来调用同一 `ss` 的加锁方法会自死锁。需在文档中明确"回调实现不得调用本会话的方法（`GetState` 可改为读取由回调维护的原子状态或提供不加锁的快照）"；`StateChanged` 对 `ss.state` 的写入可改为 `atomic.Int32`，`GetState` 原子读，避免与锁耦合。
3. **保留 finalizer 作为兜底**（构造时注册不变），但 Close 成功后 `SetFinalizer(ss, nil)`；finalizer 内的 Close 仍走同一把锁与 closed 判断。文档明确：**性能敏感/长连接服务应在连接结束时 `defer ss.Close()`，不要依赖 GC 时机获得擦除**。
4. **错误契约**：`Close` 失败返回 `ErrDestroySession` 且对象仍可用（可重试）；业务方法在 closed 后返回 `ErrSessionClosed`。这把当前的进程崩溃转化为可处理的错误，且不改变任何成功路径行为（现有测试不调用 Close，仍由 finalizer 兜底回收，测试应继续通过）。
5. **文档化所有权契约**（写入 `gothemis/session` 包注释与 README）：
   - `New` 会复制密钥材料，调用后 `id` 与 `signKey.Value` 的所有权仍归调用方，库不修改、不擦除；
   - `Close` 擦除并释放库内 C 副本（长期私钥的会话副本、会话密钥、临时 ECDH 密钥），但**不**擦除调用方的 `keys.PrivateKey.Value`、保存的会话状态或业务明文；
   - 会话对象非并发安全（加锁方案后变为"方法串行安全"，但回调约束如上）。

**应用侧使用模式（与现有示例/测试一致，仅增加 defer）：**

```go
ss, err := session.New(clientID, kp.Private, cb) // kp 可长期复用、跨连接共享
if err != nil { ... }
defer ss.Close()                                 // 连接/会话结束即确定性擦除 C 副本
// ... 原有 ConnectRequest / Unwrap / Wrap 不变
```

### 9.2 应用自有材料的可选擦除（新增小工具，不影响复用）

`soter_wipe` 已是导出公共符号且 `keys` 包的 cgo 已链接 `-lthemis -lsoter`（`gothemis/keys/keypair.go:4`）。可在 `keys` 包增加：

```go
/*
#cgo LDFLAGS: -lthemis -lsoter
#include <soter/soter_wipe.h>
*/
import "C"
import "unsafe"

// WipeBytes 以编译器不可优化的方式覆写 b 的后备数组（OPENSSL_cleanse）。
func WipeBytes(b []byte) {
    if len(b) == 0 { return }
    C.soter_wipe(unsafe.Pointer(&b[0]), C.size_t(len(b)))
}

// Wipe 擦除私钥容器字节并使对象失效；调用后不得再用该 PrivateKey 创建会话。
func (k *PrivateKey) Wipe() {
    if k != nil {
        WipeBytes(k.Value)
        k.Value = nil
    }
}
```

语义与复用的兼容性：

- 密钥在**生命周期内持续复用**是默认模式，不需要也不应在每次 `New` 后 Wipe（C 已有独立副本，`Close` 会擦 C 副本）；
- `Wipe` 只用于**密钥退役/轮换/进程内不再需要**的时刻；已打开的会话持有独立 C 副本，其保密不受 Go 切片擦除影响；
- 建议绑定在 Wrap/Unwrap 失败丢弃输出缓冲前，对 Go `out` 调用 `WipeBytes(out)`（成功返回的明文归应用，由应用自行处置）；对 `Unwrap` 成功返回的明文，文档提示应用在用完后 `WipeBytes(plain)`，并避免 `string(plain)` 等产生不可擦除副本。
- 注意 Go 的 `[]byte` 可能因切片共享底层数组（如 `fin()[:]` 对数组的切片、`append` 扩容前的共享）而擦除到超出预期的范围；工具文档应说明"擦除会覆写整个后备数组"。

### 9.3 会话保存/恢复：默认重新握手；确需快照时的安全绑定

**首选：用现有长期密钥重新握手（无需 Save/Load，天然兼容复用）。** 现有模式下应用本就保留 `PrivateKey` 与回调中的公钥目录；连接恢复时直接 `session.New(同一 id, 同一 PrivateKey, cb)` 并跑五步握手即可。每次 `New` 都生成**新的临时 ECDH 密钥与新 master key**（前向安全性质更好），且不引入明文主密钥落盘问题。代价是一次完整密钥协商与消息交换——对绝大多数 Secure Session 用途这是正确权衡，也与上游把 save/restore 弃用、"未来可能提供改进的序列化 API"的方向一致（`CHANGELOG.md:1157-1163`）。

**若产品确需序列号连续的状态恢复**（例如在不可重连的传输上迁移会话），再为 gothemis 增加一对薄绑定，并采用以下约束（本报告给出设计，不在本次任务中改产品代码）：

```go
// Save 仅在 established 时成功；返回的 blob 含明文会话主密钥，按秘密处理。
func (ss *SecureSession) Save() ([]byte, error) { /* 加锁 + closed 检查；
     两阶段调用 C.secure_session_save（经新增 session_save/session_save_size shim）；
     返回新分配 Go 切片，不保留 C 内指针 */ }

// Load 从快照重建一个全新会话；state 可在调用后由调用方 WipeBytes。
func Load(state []byte, cb SessionCallbacks) (*SecureSession, error) {
    // 新增 C shim session_load：malloc 包装 + calloc 一个全新 secure_session_t
    // （不得在已有活会话上 memset），设置回调 trampoline，调用 secure_session_load；
    // 失败时 cleanup? —— load 失败路径 Core 不保证 cleanup，shim 需自行
    // secure_session_cleanup(sess) 或直接 free（load 失败时对象可能半初始化），
    // 再 free 包装；成功后 runtime.SetFinalizer。
}
```

配套安全契约（应写进 API 文档与安全审阅清单）：

1. blob 是**无加密、CRC32 仅防损坏**的 60 字节级主密钥快照（实测与格式分析）；不得直接落盘/日志/跨信任域传输；静态存储必须由应用用 Secure Cell（主密钥或 passphrase API）或 KMS 加密；
2. `Load` 后应用应擦除传入的 `state` 切片；恢复出的 `SecureSession` 与普通会话一样必须 `Close`（其 cleanup 会擦除恢复的 M3/M4/M5）；
3. 恢复会话没有长期私钥/对端 ID，不能再参与重新协商或 `GetRemoteID`；回调仍需提供（Go 结构要求非 nil），但 established 流量不会触发公钥回调；
4. 鉴于上游已弃用该格式且 `secure_session_load` 存在"活对象 memset 不 cleanup"的陷阱（`secure_session_serialize.c:137`），Go 绑定应只暴露"全新对象加载"形态，并考虑在文档中标注实验性；
5. 若未来要根本改善，应由 Core 提供**带认证加密**的序列化（或基于应用托管密钥的 Seal），而不是直接包装现有 TSSC 明文格式。

### 9.4 方案对三类承诺的最终支撑

| 保密承诺 | 方案 A 落地后 | 方案 A + 9.2 | 再 + 9.3（谨慎 Save/Load） |
|---|---|---|---|
| 库内 C 会话副本在主动结束时被擦除 | 已有（Close→cleanse），且守卫/锁保证 Close 不被并发绕过 | 同左 | 恢复会话同样经 Close 擦除 |
| 结束后对象不可再被误用/崩溃 | `ErrSessionClosed` 替代 SIGSEGV；Close 幂等 | 同左 | 同左 |
| 应用自有长期密钥切片可在退役时擦除 | 仍需应用自行管理（默认复用不变） | `PrivateKey.Wipe()` 提供安全擦除 | 同左 |
| 会话快照不成为持久明文秘密 | 不提供 Save，引导重新握手 | — | 提供但强制应用加密/擦除契约，blob 本身仍为明文 |
| 未 Close 时的回收 | finalizer 兜底（时序非确定、退出不保证）；文档要求 defer Close | 同左 | 同左 |

---

## 10. 给安全审阅的检查清单（可直接用于评审结论）

1. 所有 `SecureSession` 使用点是否都有确定性 `defer Close()`（或等价的会话结束钩子）？仅依赖 GC finalizer 的短会话/批量会话需记录风险接受。
2. 应用是否把 `keys.PrivateKey.Value`、密钥文件、KMS 中的长期私钥纳入自身密钥管理与轮换；是否存在把 `PrivateKey.Value` 打印、序列化到日志/配置的路径。
3. 是否有任何代码（含自行 cgo/JNI/其他语言绑定）调用 `secure_session_save`/`save()` 并保存 TSSC blob；若有，核查其静态加密、访问控制、留存与擦除。
4. 高安全场景是否对 Unwrap 明文、失败缓冲、密钥切片在使用后擦除；是否避免 `string(secret)` 等不可擦除转换。
5. 会话对象是否被多 goroutine 共享；在方案 A 合入前，应限制为单 goroutine 归属或外部加锁，并确保 Close 与在途调用不并发。
6. 错误处理是否检查 `Close` 返回值；是否存在 Close 后继续使用的代码（当前会直接崩溃，可作为故障注入测试项）。
7. 部署环境是否有 core dump/swap/日志采集；这些属于第 8.2 节未取证的残余暴露面，应由运维侧控制（如禁用 core、加密 swap、内存限制）。

---

## 11. 关键代码索引

**Go 封装（`gothemis/`）**

- `session/session.go:64-72` — `SecureSession` 结构与 finalizer
- `session/session.go:82-105` — `New`：校验、裸指针导入、`SetFinalizer`
- `session/session.go:108-118` — `Close`：成功才置 nil，失败返回 `ErrDestroySession`
- `session/session.go:120-149` — `onPublicKeyForId` / `onStateChanged` 回调与 `ss` 反推
- `session/session.go:157-253` — `ConnectRequest`/`Wrap`/`Unwrap` 两阶段缓冲
- `session/session.go:256-273` — `GetRemoteID`
- `session/session.c:27-58` — `session_init` / `session_destroy`
- `session/session.c:60-113` — 各操作 shim 的 `user_data` 设置/复位
- `keys/keypair.go:103-127` — 密钥生成到 Go 切片；`keys/symmetric.go` — 对称密钥
- `session/session_test.go:12-27,165-272` — 复用式回调与握手测试；`docs/examples/go/secure_session_client.go:63-72` — 官方复用示例

**Themis Core（`src/`、`include/`）**

- `themis/secure_session_t.h:37-56` — 会话结构（内嵌 master/消息密钥）
- `themis/secure_session.c:55-80` — `cleanup`（wipe+释放顺序）与 `destroy`
- `themis/secure_session.c:95-169` — `init`/`create`（EC 限制、we 副本、ECDH 生成、失败清理）
- `themis/secure_session.c:510-765` — 客户端 `proceed_client`（M6 栈共享密钥）
- `themis/secure_session.c:767-1008` — 服务端 `finish_server` 与客户端 `finish_client`
- `themis/secure_session_message.c:35-249` — Wrap/Unwrap 的缓冲、GCM、序列号
- `themis/secure_session_serialize.c:55-164` — Save（明文 master+CRC）/ Load（memset 重建）
- `themis/secure_session_peer.c:23-70` — peer 打包分配、wipe 清理、深拷贝
- `themis/secure_session_utils.c:30-32,319-391` — 密钥长度与 KDF 派生
- `soter/soter_container.h:25-34`、`soter/soter_container.c:24-55` — TSSC 容器与 CRC32
- `soter/openssl/soter_wipe.c`、`soter/boringssl/soter_wipe.c` — `OPENSSL_cleanse` 实现
- `soter/openssl/soter_asym_ka.c:74-88` — ECDH 上下文释放
- `jni/themis_session.c:170-259`、`wrappers/themis/java/com/cossacklabs/themis/SecureSession.java:293-345` — 保存/恢复的兄弟绑定与关闭守卫参考
- `CHANGELOG.md:664,1157-1163` — 序列化修复与 save/restore 弃用说明

*本报告基于上述提交的静态分析与本机实证；探针代码为验证用临时文件，已全部删除，仓库产品代码未被修改。*
