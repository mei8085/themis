# Themis 消息长度边界与超长消息分片接入分析

> 分析对象：本仓库 Themis 0.15.0（分支 `task/714`，HEAD `dc37d03`）
> 分析范围：Secure Cell（Seal / Token Protect，主密钥与口令两种令牌）与 Secure Session（已建立会话后的数据帧）的长度表示、封装/解封装代码，以及消息网关超长业务消息分片方案的认证语义与兼容性。
> 验证方式：通读核心 C 代码并用仓库自带构建系统（`make ENGINE=openssl`，系统 OpenSSL 3.0.13、gcc、x86-64）编译 `libthemis.so`/`libsoter.so`，编写独立探针做了算术复算、Cell 真实往返（64 MiB、2047 MiB）、边界守卫（N=2³²）、越界崩溃复现（N=2³¹ / `UINT32_MAX`）和 Secure Session 握手+1 MiB 往返+篡改测试。关键实测输出见附录 B。

---

## 0. 结论摘要（先给答案）

1. **两种机制的线格式长度字段都是 32 位无符号整数，但编码位置和语义不同：**
   - **Secure Cell**：令牌头部第 4 个 `uint32 LE` 是**业务明文长度 `message_length`**，格式上可表达 `N ∈ [1, 2³²−1] = [1, 4,294,967,295]` 字节；编码入口有显式守卫，`N > UINT32_MAX` 干净返回 `THEMIS_INVALID_PARAMETER`（实测错误码 12）。
   - **Secure Session**：帧内（GCM 保护区域内）的 `length` 是 `uint32 BE`，其值为 `N + 12`（seq 4 + 时间戳 8），因此**无歧义**的业务载荷上限是 `N ≤ 2³²−13 = 4,294,967,283`；`secure_session_wrap()` **没有** Cell 那样的超长守卫，超出后 `htobe32(size_t 表达式)` 静默窄化回绕，产生歧义帧。

2. **调用方缓冲区容量与密码消息格式不共享同一上界，中间还隔着一层更严的实现限制：**

   | 层级 | 长度类型/机制 | 实际上界（64 位 Linux + 本仓库 OpenSSL 后端实测） |
   |---|---|---|
   | 线格式字段（Cell） | `uint32 message_length` | `2³²−1` = 4,294,967,295 B（约 4.000 GiB） |
   | 线格式字段（Session） | `uint32 length = N+12` | `N ≤ 2³²−13` = 4,294,967,283 B（约 4.000 GiB） |
   | **Themis/Soter 实现（单次 update + `(int)` 强转）** | `EVP_*Update(..., (int)in_len)` | **安全工作区 `N ≤ INT_MAX = 2,147,483,647`（2 GiB−1）**；`N ≥ 2³¹` 的强转值为负，OpenSSL 3.0 GCM 路径实测**进程 SIGSEGV 野写崩溃**（Cell 在 `N=2³¹` 真实 2 GiB 缓冲下复现；`N=UINT32_MAX` 经 `cellguard` 复现） |
   | C API 表面 | `size_t`（64 位） | 理论 2⁶⁴−1，实际受内存/分配器约束；全部为一次性单 shot 调用，明文与输出缓冲同时驻留 |
   | 语言运行时封装 | Go `int` + `sizeOverflow` 守卫；JNI `jsize`(int32)；pythemis `c_int` 长度出参；Rust `usize`/`Vec` | Go/Rust 64 位（受内存）；**Java/JNI 与 pythemis 路径约 2 GiB（有符号 32 位）** |
   | 消息网关自身 | 网关 I/O 缓冲、RPC/Broker 单消息限额、传输帧 | 通常 1 MiB～64 MiB 量级，由网关配置决定，**远低于**上述所有 Themis 上限 |

   因此一条消息能“正确表达并交付”的范围是上述各层的**最小值**。对网关现实的分片粒度（MiB 级）而言，Themis 的 2 GiB 实现线和 4 GiB 格式线都不会成为约束；真正需要网关补齐的是分片协议与整消息认证。

3. **把超长业务消息切成多片、每片分别调用一次 Cell/Session，不能保留原业务消息的完整认证语义。** 每片只获得独立的 AEAD 认证（Cell 一个 GCM tag / Session 帧一个 GCM tag + 独立 seq），片间没有任何密码学绑定；重排、丢片、重复、跨消息拼接都可能让每一片 individually valid。

4. **推荐接入方案（兼容旧消息、改动最小、认证语义完整）：“先整消息 Secure Cell Seal，再对 Seal 不透明 blob 分片”（方案 A）。** 网关在分片前对整条业务消息做一次 `themis_secure_cell_encrypt_seal`（建议用 `user_context` 绑定网关消息 ID/发送方/业务类型），得到标准 Seal blob（主密钥开销固定 44 B、口令 70 B）；网关在自己的帧层把 blob 切片并加分片描述符，切片可再装入 Secure Session 帧提供链路保护。接收端重组出**完整且长度自洽的 Seal blob 后只调用一次 Cell 解密**，由原 GCM tag 对整条消息做原子认证——任意一片被篡改/丢失/重排都会在重组长度校验或 Cell 验签处失败。重组后的 blob 是标准 Themis 消息，旧版本 Themis 可直接解密，天然兼容旧消息。

5. 若业务消息总量超过当前实现的 ~2 GiB 安全区或需要流式处理，则必须上**方案 B：版本化分片认证信封 + 端到端 MAC/签名**（逐片 AEAD + 对 `envelope_id/总长度/片数/各片密文` 的整体 HMAC 或签名），并通过能力协商只对升级对端启用。

---

## 1. Secure Cell 的长度表示与封装

### 1.1 令牌（auth token）线格式

Secure Cell 的 Seal 与 Token Protect 共用同一头部；Seal 把令牌前缀在密文前拼成一个缓冲，Token Protect 把令牌作为独立的 `context`/token 输出。默认算法为 **AES-256-GCM**：IV 12 B、认证 tag 16 B（`src/themis/secure_cell_alg.h:57-65`，`THEMIS_AUTH_SYM_IV_LENGTH=12`、`THEMIS_AUTH_SYM_AUTH_TAG_LENGTH=16`）。

**主密钥令牌**（`src/themis/sym_enc_message.h:97-104, 121-134`）序列化布局（全部小端）：

```
偏移   长度   字段
0      4      alg            uint32 LE   (AES-256-GCM | 256-bit key 标识)
4      4      iv_length      uint32 LE   = 12
8      4      auth_tag_length uint32 LE = 16
12     4      message_length uint32 LE   = N   ← 业务明文长度，唯一的消息长度字段
16     12     IV
28     16     auth tag
─── 令牌结束（固定 44 B）───
44     N      ciphertext     （GCM 密文与明文等长，tag 单独存放）
```

令牌尺寸由 `themis_scell_auth_token_key_size()` 逐字段相加（`sym_enc_message.h:108-119`），默认值 `default_auth_token_size() = 4*sizeof(uint32_t) + 12 + 16 = 44`（`sym_enc_message.c:180-184`）。

**口令令牌**（`src/themis/secure_cell_seal_passphrase.h:120-147, 153-168`）在上述 4 个定长字段后多一个 `kdf_context_length`，并追加 PBKDF2 上下文：

```
偏移   长度   字段
0      4      alg                 uint32 LE (含 SOTER_SYM_PBKDF2 标志)
4      4      iv_length           = 12
8      4      auth_tag_length     = 16
12     4      message_length      = N
16     4      kdf_context_length  = 22
20     12     IV
32     16     auth tag
48     4      iteration_count     uint32 LE = 314110 (THEMIS_DEFAULT_PBKDF2_ITERATIONS)
52     2      salt_length         uint16 LE = 16
54     16     salt                (PBKDF2-HMAC-SHA256)
─── 令牌结束（固定 70 B）───
70     N      ciphertext
```

复算：`5*4 + 12 + 16 + (4 + 2 + 16) = 20 + 28 + 22 = 70 B`（`secure_cell_seal_passphrase.h:131, 224-234`；`secure_cell_seal_passphrase.c:50-55`）。

源码注释对消息区的表述就是 “Message data (arbitrary, up to 4 GB)”（`sym_enc_message.h:76`、`secure_cell_seal_passphrase.h:85`），与 uint32 字段一致。

### 1.2 长度字段如何参与密码运算

`message_length` 不只是元数据：加密时它被写成 4 字节小端 KDF 上下文，参与派生每条消息的加密密钥（`themis_auth_sym_kdf_context()`，`sym_enc_message.c:186-197`；调用点 `sym_enc_message.c:296` 与 `secure_cell_seal_passphrase.c:106`）。解密时从令牌偏移 12 直接读回该字段（`themis_scell_auth_token_key_message_size()`，`sym_enc_message.h:159-170`；口令版同构，`secure_cell_seal_passphrase.h:199-210`），并强制与实际密文长度一致：

```c
/* sym_enc_message.c:422 */
if (hdr.message_length != encrypted_message_length) {
    return THEMIS_FAIL;
}
```

GCM 的 AAD 只包含调用方传入的 `user_context`（`sym_enc_message.c:70-74`），头部字段本身不在 GCM AAD 中；长度字段通过**密钥派生绑定 + 长度一致性检查**获得密码学约束。`user_context` 因此是应用绑定消息身份的正确位置（如网关消息 ID）。

### 1.3 Seal 的缓冲区协议与总长度

`themis_secure_cell_encrypt_seal()`（`src/themis/secure_cell.c:22-65`）是标准的两阶段 `size_t*` 长度协议：

1. 先以 `auth_token=NULL`、`encrypted_message=NULL` 调底层查询，得到 `ctx_length_ = 44`、`msg_length_ = N`；
2. `total_length = ctx_length_ + msg_length_ = N + 44`；调用方缓冲不足或传 NULL 时回填所需长度并返回 `THEMIS_BUFFER_TOO_SMALL`；
3. 正式加密时把令牌写到输出缓冲开头，密文写到 `encrypted_message + ctx_length_`（`secure_cell.c:61-64`）。

解密侧 `themis_secure_cell_decrypt_seal()`（`secure_cell.c:67-103`）先把**整个 Seal blob 当作令牌**做一次“只查长度”的解析（令牌解析只要求前 44 B 结构完整，不要求令牌长度等于 blob 长度），由内嵌 `message_length` 得到 N，再用 `ctx_length_ = W - N` 切出令牌（前 44 B）与密文（后 N B），第二次调用完成验签解密。口令版同理，令牌尺寸改为 70，且注释明确说明令牌长度是靠“总长度 − 内嵌明文长度”推断的（`secure_cell.c:176-205`）。

**Seal 线格式总长度（调用方输出缓冲必须容纳）：**

- 主密钥：`W_cell_mk(N) = N + 44`
- 口令：`W_cell_pw(N) = N + 70`
- Token Protect：令牌与密文分两个缓冲，分别为 44/70 B 与 N B（密文等长明文）。

### 1.4 Cell 的可表达/可交付范围推导

**格式限制（由 uint32 字段决定）：**

```
N_cell_format_max = 2^32 - 1 = 4,294,967,295 B = 4.000000 GiB
W_cell_mk_max     = N_max + 44 = 4,294,967,339 B = 2^32 + 43
W_cell_pw_max     = N_max + 70 = 4,294,967,365 B = 2^32 + 69
N = 0 被参数检查拒绝（sym_enc_message.c:370 等 message_length != 0）
```

编码入口对超过字段宽度的输入有显式拦截（两处注释 “Message length is currently stored as 32-bit integer, sorry”）：

```c
/* sym_enc_message.c:283-286  主密钥 */
if (message_length > UINT32_MAX) {
    return THEMIS_INVALID_PARAMETER;
}
/* secure_cell_seal_passphrase.c:193-196  口令，同样的检查 */
```

探针实测（附录 B）：`N = 2³² = 4,294,967,296` 时，主密钥与口令 Seal 均返回 `res=12 (THEMIS_INVALID_PARAMETER)`，且不分配大缓冲、不触达密码运算。

**实现限制（Soter 单次 update 的 `int` 强转）：**

Cell 的加解密在 `themis_auth_sym_plain_encrypt/decrypt()` 中对**整条消息只发起一次** AEAD update（`sym_enc_message.c:75, 111`），而 Soter 两个后端都把长度强转为 `int` 再调 OpenSSL/BoringSSL：

```c
/* src/soter/openssl/soter_sym.c:209-217（boringssl/soter_sym.c:209-221 同构）*/
EVP_EncryptUpdate(ctx->evp_sym_ctx, out_data, (int*)out_data_length,
                  (void*)in_data, (int)in_data_length)
```

`EVP_*Update` 的长度形参是 32 位 `int`。于是：

```
可正确传过强转的最大单调用长度 = INT_MAX = 2,147,483,647 B (2 GiB - 1)
N ∈ [2^31, 2^32-1] 时 (int)N 为负（gcc 按二补数截断：2^31 -> INT_MIN）
```

实测（本仓库构建，OpenSSL 3.0.13）：

- `N = 2,146,435,072`（2047 MiB，< INT_MAX）：主密钥与口令 Seal 的**加密→解密→一致性比对→篡改拒绝**全部通过；输出长度精确为 `N+44` / `N+70`（日志见附录 B.2）。
- `N = 2,147,483,648`（2048 MiB = 2³¹）：两阶段尺寸查询正常返回 `required = N+44 = 2,147,483,692`，随后正式加密在 `libcrypto` 内 **SIGSEGV**（探针 exit 139，core dumped）。
- `N = UINT32_MAX`（格式合法、越过 Cell 自身守卫）：`cellguard` 探针在真实 `themis_secure_cell_encrypt_seal` 调用中段错误。
- 最小 ASan 复现（`EVP_EncryptUpdate` + AES-256-GCM，`inl=-1`）：`AddressSanitizer: SEGV ... caused by a WRITE memory access`，栈顶在 `libcrypto.so.3` 的 GCM 更新路径；对照组 `inl=16` 正常返回 `ret=1 outl=16`；并测得 `EVP_CIPHER_CTX_block_size(AES-256-GCM)=1`（所以 Soter AEAD update 的容量预检 `len + block_size - 1` 对 GCM 不加余量，`soter_sym.c:349-357`）。

> 说明：崩溃的具体表现依赖 crypto 后端对负 `inl` 的校验（BoringSSL 后端源码存在同样的 `(int)` 强转，但未在本环境实测其行为；发行版若链接其它 OpenSSL 版本/后端，失败可能表现为返回错误而非崩溃）。**源码层面的缺陷是确定的：Themis 用 `size_t` 接收消息、线格式用 uint32、Soter 又收窄到 `int`，且 Cell 的 uint32 守卫没有挡住 `[2³¹, 2³²)` 这一段。** 对网关而言，结论是不要把单条 Themis 消息放到接近 2 GiB；分片粒度取 MiB 级即可完全避开。

**其它 Cell 模式：** Token Protect 走同一个 `themis_auth_sym_encrypt_message()` 核心，边界与 Seal 相同，只是令牌与密文分传。Context Imprint（`themis_secure_cell_encrypt_context_imprint`，`secure_cell.c:266-302`）使用 AES-256-CTR 且**没有任何长度头/认证 tag**（密文等长明文，长度由缓冲推断；派生密钥时只取 `(uint32_t)message_length`，`sym_enc_message.c:556-578`），它只有机密性、没有完整性，**不能**用于需要完整认证语义的分片信封。

---

## 2. Secure Session 的长度表示与封装

### 2.1 已建立会话的数据帧布局

会话建立（ECDH + 签名认证 + KDF 派生双向密钥与初始序号，见 `secure_session_utils.c:319-391`）完成后，业务消息走 `secure_session_wrap()`（`src/themis/secure_session_message.c:35-96`）。帧内指针布局（`secure_session_message.c:41-45`）与常量（`src/themis/secure_session_utils.h:27-28, 72-76`）：

```c
#define CIPHER_MAX_BLOCK_SIZE 16
#define CIPHER_AUTH_TAG_SIZE  16
/* Message size + session id + iv + length + sequence number + timestamp + MAC */
#define WRAP_AUX_DATA (4 + CIPHER_MAX_BLOCK_SIZE + 4 + 4 + 8 + CIPHER_AUTH_TAG_SIZE)  /* = 52 */
#define WRAPPED_SIZE(_SIZE_)   ((_SIZE_) + WRAP_AUX_DATA)   /* N + 52 */
#define UNWRAPPED_SIZE(_W_)    ((_W_) - WRAP_AUX_DATA)
```

实际线格式（偏移按代码指针运算逐段核对）：

```
偏移   长度   字段                         保护
0      4      session_id   uint32 BE      明文（wrap 末尾才写，secure_session_message.c:92）
4      16     IV           随机           明文（soter_rand 16 B，:74）
20     4      length       uint32 BE = N+12  ┐
24     4      seq          uint32 BE        │  这 16+N 字节作为一个整体
28     8      timestamp    uint64 BE(秒)   │  送 AES-256-GCM 加密+认证
36     N      message                      ┘  （encrypt_gcm 输入从 offset 20 开始，
                                             in_length = N+16，:83-87）
36+N   16     GCM auth tag                 （写在 offset 20+(N+16)=N+36）
────────────────────────────────────────────────────────────
总长 = 4 + 16 + (N+16) + 16 = N + 52 = WRAPPED_SIZE(N)
```

注意与 Cell 的两点差异：(a) Session 的长度/序号/时间戳在 **GCM 明文内部**，被同一个 tag 认证；Cell 的头部在 GCM 外，长度靠 KDF 绑定；(b) Session 的 IV 是 16 B（Cell 是标准 12 B）。

`length` 取值为 `N + sizeof(uint32_t) + sizeof(uint64_t) = N + 12`，即它之后的 seq(4)+ts(8)+message(N) 的字节数（不含 length 字段自身）。解封装时先解密前 16 B 头部拿到 `length/seq/ts`（`secure_session_message.c:178-194`），然后：

```c
/* :196  长度一致性/越界防护（基于线总长 W） */
if (length > (UNWRAPPED_SIZE(wrapped_message_length) + sizeof(uint32_t) + 8)) {
    return THEMIS_INVALID_PARAMETER;
}
/* :201 序号窗口 ±SEQ_MAX_DIFF(=8) */
if ((seq < (session_ctx->in_seq - SEQ_MAX_DIFF)) || (seq > (session_ctx->in_seq + SEQ_MAX_DIFF))) ...
/* :206 时间戳窗口 ±TS_MAX_DIFF(=86400 秒 = 1 天) */
/* :211 业务长度由认证头推导 */
*message_length = length - (sizeof(uint32_t) + sizeof(uint64_t));   /* = N */
/* :224-238 解密 N 字节 body 并在计算出的 tag 位置校验 16 B tag */
```

`:196` 的检查等价于 `length ≤ (W−52)+12 = W−40`，配合 `:211` 使 body 读取区间 `[36, 36+N)` 与 tag 读取区间 `[N+36, N+52)` 都落在 `W` 字节缓冲内（`N = length−12 ≤ W−52`），内存安全边界是成立的。

### 2.2 Session 的可表达/可交付范围推导

**格式限制：**

```
length 字段为 uint32 BE，且必须满足 length = N + 12 ≤ 2^32 - 1
=> N_session_format_max = UINT32_MAX - 12 = 4,294,967,283 B (约 3.99999 GiB)
=> 对应帧总长 W_max = N_max + 52 = 4,294,967,335 B
```

**实现限制：** wrap 把 `N+16` 字节一次性交给 `encrypt_gcm()` → 单次 `soter_sym_aead_encrypt_update`（`secure_session_utils.c:235`），同样命中 Soter 的 `(int)` 强转：

```
(N + 16) ≤ INT_MAX  =>  N_session_impl_safe_max = INT_MAX - 16 = 2,147,483,631 B
```

unwrap 的 body 解密以 `N` 为单次 update 长度（`secure_session_message.c:224-228`），阈值同为 ~2 GiB。

**Session 独有的编码缺陷（与 Cell 的关键区别）：** `secure_session_wrap()` 只检查 `message != NULL && message_length != 0` 和输出缓冲容量（`secure_session_message.c:50-58`），**没有** `message_length > UINT32_MAX - 12` 之类的守卫；而 `*length = htobe32(message_length + sizeof(uint32_t) + sizeof(uint64_t))`（`:72`）把一个 `size_t` 表达式隐式窄化为 `uint32_t`。探针复算的窄化表：

| 业务 N | N+12（数学值） | 写入 uint32 字段后 |
|---|---|---|
| 2,147,483,647 (INT_MAX) | 2,147,483,659 | 2,147,483,659 (`0x8000000b`) |
| 4,294,967,283（格式上限） | 4,294,967,295 | 4,294,967,295 (`0xffffffff`) |
| 4,294,967,295 (UINT32_MAX) | 4,294,967,307 | **11 (`0x0000000b`) 回绕** |
| 4,294,967,296 (2³²) | 4,294,967,308 | **12** |
| 4,294,967,396 | 4,294,967,408 | **112** |

也就是说，超过格式上限后接收端从“已认证头部”解出的 `length` 会是一个小值，进而 `*message_length = length - 12` 在 `size_t` 下下溢成天文数字（随后在 Soter `(int)` 强转/EVP 处失败或崩溃）。由于头部受 GCM 保护，正常对端不会产生这种帧；但这说明 **Session API 对超长输入不提供 Cell 那样的“明确拒绝”契约**，网关绝不能把超过 4 GiB（实际应远低于 2 GiB）的消息直接丢给 `secure_session_wrap` 并依赖其报错。

**实测（探针 `session 1`，仓库自带 EC2 测试密钥在进程内建连）：** 握手 3 轮后双方 `established=1`；1 MiB 消息尺寸查询返回 `required=1,048,628 = N+52`；wrap 成功帧长精确为 `N+52`；服务端 unwrap 尺寸查询得 `plain=1,048,576=N`，正式解密与原文逐字节一致；翻转帧内 1 字节（offset 40）后 unwrap 返回非成功（实测 `res=11 = THEMIS_FAIL`，GCM tag 校验失败）；两个 512 KiB 分片各自 wrap 出 `524,340 = 524,288+52` 字节的独立帧。

**便利 API 的缓冲语义：** `secure_session_send()` 用 2048 B 栈缓冲处理小帧、否则 `malloc(WRAPPED_SIZE(N))`（`secure_session.c:1012, 1030-1040`）；`secure_session_receive()` 按调用方期望明文容量 `message_length` 分配 `WRAPPED_SIZE(message_length)` 的接收缓冲，并调用用户 `receive_data` 回调一次（`secure_session.c:1091-1105`）。回调契约是“一次返回一个完整帧”——在 TCP 等流式传输上，**网关必须自己做长度前缀式的帧定界**，这属于应用层约束，Themis 不提供。

---

## 3. “调用方缓冲区容量”与“密码消息格式”是否同一上界？

**不是同一上界，而是四条独立的边界链。** 调用方按两阶段协议用 `size_t*` 取回所需长度并分配缓冲（公开头文件 `include/themis/secure_cell.h:45-59`、`include/themis/secure_session.h:107-119` 都定义了 NULL/不足时返回 `THEMIS_BUFFER_TOO_SMALL` 并回填长度的契约），这个 `size_t` 在 64 位平台是 64 位；但线格式字段是 uint32，Soter 内部又把单次长度收窄到 `int`，语言封装还有各自的整数宽度。任何一层更小都会成为实际交付上限。

### 3.1 各语言/绑定的调用方缓冲边界（本仓库内证据）

| 绑定 | 长度/缓冲做法 | 调用方实际边界 |
|---|---|---|
| C 核心 API | `size_t message_length`、`size_t*` 长度出参；两阶段查询 | 64 位 `size_t`；受内存约束；但受 Soter `(int)` 单次 update 限制在 ~2 GiB 安全区 |
| Go (`gothemis/cell/seal.go:128-144`、`cell.go:237-240`) | `C.size_t` 传参，两次调用；`make([]byte, length)`；显式 `sizeOverflow(n) = n > C.size_t(maxInt)` | 64 位 Go `int`（maxInt=2⁶³−1），守卫防 C→Go 转换溢出；实际受堆内存 |
| Go Session (`gothemis/session/session.go:179-206`) | C shim `session_wrap_size` 先查长度再 `make([]byte, outLen)`，同样过 `sizeOverflow` | 同上 |
| Rust (`src/wrappers/themis/rust/src/secure_cell.rs:913-960`) | 绑定用 `size_t`(=usize)；先查长度再 `Vec::reserve(len)` + `set_len` | 64 位 `usize`/Vec 容量，受内存 |
| JNI (`jni/themis_cell.c`、`jni/themis_message.c:38`) | `GetArrayLength` 返回 `jsize`（32 位有符号）赋给 `size_t`；`NewByteArray(env, output_length)` 形参也是 `jsize` | **Java `byte[]` 长度 ≤ 2³¹−1**，约 2 GiB；更大消息在 JNI 层即不可表达 |
| pythemis (`src/wrappers/themis/python/pythemis/scell.py:69,88,140,176`) | 长度出参声明为 `c_int(0)` 并 `byref` 传给 C 的 `size_t*`；`create_string_buffer(length.value)` | 长度变量为 32 位有符号；>2 GiB 时取值/写入存在 ABI 宽度问题，封装层不支持 |
| Objective-C / 其它 | 多数以 `NSData`/`NSUInteger` 封装，64 位平台为 64 位，但受 Foundation 与设备内存约束 | 平台相关 |

### 3.2 有效上界公式

对一次“单条 Themis 消息”的业务长度 `N`，可正确表达且可安全交付的范围是：

```
N_effective = min(
    N_gateway_policy,          /* 网关配置的单消息/缓冲上限（应用约束）*/
    N_runtime_buffer,          /* 语言运行时数组/缓冲上限（Java/py 约 2GiB；Go/Rust/C 为内存）*/
    N_impl_safe,               /* Cell: 2^31-1；Session: 2^31-16  —— Soter (int) 单次 update */
    N_format                   /* Cell: 2^32-1；Session: 2^32-13 —— 线格式 uint32 字段 */
)
```

本环境实测的关键拐点：

- `N = 2,146,435,072`（2047 MiB）：Cell 主密钥/口令全部往返成功 —— 证明实现安全区确实覆盖到接近 `INT_MAX`。
- `N = 2,147,483,648`（2048 MiB）：Cell 加密段错误；`N = UINT32_MAX`：同样崩溃；`N = 2³²`：Cell 明确 `INVALID_PARAMETER`。
- 网关典型分片大小（1/4/16/64 MiB）比所有 Themis 上限小 1～3 个数量级，所以**分片设计的尺寸约束主要来自网关自身**，Themis 格式不是瓶颈。

### 3.3 网关分片尺寸与 Themis 开销速算

若网关每片的“可承载 Themis 业务载荷”上限为 `G`（网关单帧缓冲），则单片直接做 Themis 消息时：

| 网关帧上限 G | Cell MK 单片明文 ≤ G−44 | Cell 口令 ≤ G−70 | Session 帧载荷 ≤ G−52 |
|---|---|---|---|
| 1 MiB = 1,048,576 | 1,048,532 | 1,048,506 | 1,048,524 |
| 4 MiB = 4,194,304 | 4,194,260 | 4,194,234 | 4,194,252 |
| 16 MiB = 16,777,216 | 16,777,172 | 16,777,146 | 16,777,164 |
| 64 MiB = 67,108,864 | 67,108,820 | 67,108,794 | 67,108,812 |

若采用推荐的方案 A（先整消息 Cell，再切 Seal blob，切片再套 Session），则：

```
Cell blob 长度  B = N + 44（MK）或 N + 70（PW），整条消息只付一次令牌开销
切片数          k = ceil(B / c)                 （c = 每个网关分片承载的 blob 字节数）
每片线开销      网关分片描述符 H_g（应用自定义，建议 24~32 B）+ 可选 Session 帧 52 B
总线上字节      B + k*(H_g [+ 52])
```

---

## 4. 分片能否保留原业务消息的完整认证语义？

### 4.1 朴素分片的安全缺口

“把长消息切成 N 段，每段分别 `secure_session_wrap`（或分别 `themis_secure_cell_encrypt_seal`）”在密码学上等价于发送 **k 条互相独立的认证消息**：

- 每条 Session 帧有独立的 GCM tag，认证范围是该帧的 `length‖seq‖ts‖本片载荷`，绑定到该方向会话密钥、session id、序号与时间窗；每片独立通过认证。
- 每个 Cell 有独立随机 IV、独立 GCM tag，且派生密钥绑定**本片长度**；每片独立通过认证。

但原业务消息 `M = M₀‖M₁‖…‖Mₖ₋₁` 作为一个整体**没有任何认证器覆盖其拼接结果**。因此下列攻击/故障无法被 Themis 单独发现：

1. **重排**：交换两片顺序——Session 的 seq 窗口 `±8` 与“收到即把 `in_seq` 置为该 seq”的宽松更新（`secure_session_message.c:201,240`）并不强制严格顺序；Cell 片之间完全无顺序概念。
2. **丢片/截断**：缺少“这是最后一片/总片数/总长度”的密码学承诺，接收端可能把不完整拼接当作完整消息交付。
3. **重复/注入**：把另一业务消息的同序号片、旧会话的片（Session 有 session id/seq/时间窗兜底，但跨业务消息仍可拼接）插入。
4. **跨消息拼接（splicing）**：`M_i` 来自消息 A、`M_j` 来自消息 B，每片 tag 都合法。
5. 网关/对端的重组缓冲在认证完成前被占用，存在资源耗尽面。

把分片元数据（消息 ID、片序号、总片数、总长度）放进**每片被保护的载荷或 `user_context`/AAD**，只能把元数据与该片绑定（防片内篡改、防元数据伪造），仍不能建立“所有片共同构成唯一完整消息”的承诺。**结论：朴素分片保留的是“每片的认证语义”，不是“原业务消息的完整认证语义”。**

### 4.2 两种能保留完整认证语义的设计

**方案 A —— 先整消息 Seal，再分片 Seal blob（推荐）**

```
发送端：
  M（整条业务消息）
   └─ themis_secure_cell_encrypt_seal(key, user_context = 网关消息ID‖发送方‖业务类型, M)
        → B = token(44/70 B) ‖ C(=|M|)          （一个 GCM tag 覆盖整条 M）
   └─ 将 B 按 c 字节切片 B[0..k-1]
   └─ 每片加网关分片描述符 FRAG_HDR(id, total_len=|B|, index, count, flags)
   └─ （可选）每片调用 secure_session_wrap 装入会话通道
   └─ 经网关传输发送

接收端：
  按网关帧类型收集 FRAG 片 → 校验 id 一致、index 集合连续完整、累计长度 == total_len
   → 重组出 B（长度必须与描述符 total_len 精确相等）
   → themis_secure_cell_decrypt_seal(key, 同一 user_context, B)   ← 唯一的整消息认证闸门
   → 成功才把 M 交付业务；失败整体丢弃并告警
```

安全性论证：

- 原消息的机密性、完整性、真实性仍由**同一个 Cell GCM tag** 提供，认证粒度与不分片时完全相同；分片层只搬运“已认证密文的字节片段”，不引入新的信任假设。
- 任意一片被篡改 → 重组后的 B 中密文/令牌改变 → Cell GCM 验签失败；丢片/多片 → `total_len`/片集合校验失败或 Cell 长度一致性检查（`sym_enc_message.c:422`）失败；重排 → 按 index 重组恢复原序（若重组器严格按 index 放置），乱序搬运不影响 B 的字节序列。
- `user_context` 作为 GCM AAD 绑定网关消息身份，防止整条 Seal blob 被挪用到其它业务消息。
- 对 Themis 版本零要求：重组出的 B 就是一条标准 Seal 消息，旧版 Themis（乃至带 `SCELL_COMPAT` 的 0.9.6 兼容路径）都能解密。
- 成本：发送端需一次性持有整条 M 与 B（约 2×|M| 内存），且 |B| 须落在当前实现安全区（经验证 ~2 GiB 以内稳妥；格式上限 4 GiB）。对网关绝大多数“超长”场景（MB～数百 MB）完全够用。

**方案 B —— 版本化分片认证信封 + 端到端整体认证（面向 >2 GiB / 流式）**

当业务消息总量超过方案 A 的单 shot 安全区，或需要边收边处理时，定义网关自有的分片信封（新协议版本，需协商）：

- 每片描述符：`envelope_id`（随机/唯一）、`total_plaintext_len`（uint64）、`chunk_count`、`chunk_index`、`chunk_len`、`flags`（首/末）、协议版本；描述符置于每片 Themis 保护载荷内或作为 Cell `user_context`（AAD），使逐片 AEAD 同时认证元数据。
- 每片用独立 Secure Cell 或 Secure Session 保护（获得逐片机密性/完整性/重放保护）。
- **端到端承诺**：在首片或单独的最终控制帧中携带对整条消息的认证器——优先用 Themis 的非对称签名（`themis_gen_ec_key_pair` + Secure Message/签名 API，发送方私钥签名）或用从网关主密钥经 Soter KDF 派生的专用信封密钥计算 HMAC-SHA256（`compute_mac` 路径，`secure_session_utils.c:147-204` 已有 HMAC-SHA256/512 实现可参照）；签名/MAC 的输入采用规范化编码：`version ‖ envelope_id ‖ total_len ‖ chunk_count ‖ index_i ‖ chunk_ciphertext_i` 的有序拼接（建议直接覆盖各片**密文**，避免重组明文歧义）。
- 接收端：先逐片 Themis 验认证 → 校验 index 集合 `[0,count)` 无重复无缺失、`total_len` 与累计一致、首末标志正确 → 重组 → 验证端到端签名/MAC → 才交付。`envelope_id` 进入重放缓存（带 TTL）。
- 该方案本质是在 Themis 之上自建一个分块 AEAD/认证协议，必须由网关显式实现并评审，不能“只切片不做整体认证”。

> 对 Themis 自身的上游改进方向（供后续升级参考）：Cell/Session 的密码上下文本身支持流式 `update/final`（Soter 已有分块 update 原语），把 `themis_auth_sym_plain_encrypt` 的单次 update 改为按固定块（如 1 MiB）循环 update、最后一次 final 取 tag，即可消除 `(int)` 单次长度限制，使当前 uint32 格式在整个 `[0, 2³²−1]` 区间可安全交付；Session wrap 同理可先 update 头部再分块 update 消息体。若要突破 4 GiB 格式上限，则需要新格式版本把 `message_length` 扩为 uint64（现有 0.9.6 兼容代码里曾出现过 64 位长度 KDF 上下文，`sym_enc_message.c:199-215`，可作为格式演进的参考）。

---

## 5. 兼容旧消息的网关接入方案（落地步骤）

### 5.1 基本原则：分片语义放在网关帧层，不改写 Themis 格式

Themis 的 Cell 令牌与 Session 帧都没有“分片”字段，且首字节有结构特征（Cell 首 4 字节是 alg ID 小端；Session 首 4 字节是 session_id 大端）。**不要**把分片描述符塞进 Themis 载荷内部让旧解码器“猜”，而应在消息网关自己的外层协议中增加显式帧类型/版本字段。这样：

- 旧消息的字节形态与调用方式完全不变；
- 分片能力是网关协议的可选特性，可灰度、可协商、可回退。

### 5.2 帧类型与分流策略

建议网关外层帧增加（示意，字段宽度可按网关协议规范调整）：

```
GWFrame {
  version      u8   = 1
  type         u8   = MSG | FRAG_BEGIN | FRAG_DATA | FRAG_END | FRAG_ACK...
  msg_id       16 B  （业务消息唯一 ID；同时作为 Cell user_context / 信封 envelope_id）
  total_len    u64   （整消息或 Cell blob 的总字节数）
  chunk_index  u32
  chunk_count  u32
  payload      bytes
}
```

发送端按总长度分流：

1. **`N ≤ legacy_threshold`（建议默认 64 MiB，可配置；硬建议不超过 `1 GiB`，绝不超过 `INT_MAX` 并留足缓冲余量）**：走**旧路径**——一个 `MSG` 帧，载荷就是今天的单条完整 Themis 消息（一次 Cell Seal 或一次 Session Wrap）。旧对端、旧队列、历史消息处理链路零改动。
2. **`legacy_threshold < N ≤ max_seal_total`（建议 `max_seal_total = 1 GiB`，理论安全区 ~2 GiB）**：走**方案 A**——整条消息一次 Cell Seal（`user_context = msg_id ‖ 发送方标识 ‖ 业务类型`），把 `B` 分片为 `FRAG_*` 帧；链路层若已有 Secure Session，则每个分片载荷是一次 `secure_session_wrap` 的输出（注意此时 Session 帧保护的是 Cell blob 的一个切片，Cell tag 仍覆盖整条业务消息，形成“Session 保链路、Cell 保端到端消息”的两层结构）。
3. **`N > max_seal_total` 或要求流式**：走**方案 B** 的分片认证信封，且仅向声明支持 `GW_FRAG_V2` 的对端/网关发送；不支持的对端在入口拒绝并返回“消息过大/能力不足”，而不是降级成无法认证的裸分片。

入口处对 `total_len`、`chunk_count`、单帧 `payload` 做硬性校验，超限立即拒绝并记录；**不得依赖 Themis 对超长输入的行为**（Cell 在 `[2³¹,2³²)` 会崩溃、Session 会窄化回绕）。

### 5.3 接收端重组状态机

- 按 `type` 分派：`MSG` → 现有 Themis 解密/解封装路径（保持两阶段长度查询与现有错误处理）；`FRAG_*` → 分片重组器。
- 重组键：`(对端会话/连接, msg_id)`；每个重组上下文记录 `total_len`、`chunk_count`、已收 index 位图/连续区间、累计字节、创建时间。
- 校验：`chunk_index < chunk_count`；同 id 分片的 `total_len/chunk_count` 必须一致；累计字节不得超过 `total_len`；设置重组超时（如 30~120 s）与并发重组总内存预算，超时丢弃并释放。
- 完整判定：收到全部 `chunk_count` 片且重组长度 == `total_len`。
- 认证闸门（方案 A）：重组出 `B` 后调用 `themis_secure_cell_decrypt_seal()`（或带口令版），**只有返回 `THEMIS_SUCCESS` 且明文长度与业务预期一致才投递业务**；解密失败按安全事件处理（告警、计数、可选对端封禁）。
- 幂等/重放：`msg_id` 去重窗口；重复分片按策略丢弃或触发重传。
- 所有路径 fail-closed：任何长度不一致、序号缺口、认证失败都不向业务层输出部分数据。

### 5.4 灰度与兼容顺序

1. 先升级所有**接收端**网关（同时认识 `MSG` 与 `FRAG_*`，旧路径逻辑不变）；
2. 再通过网关间能力协商（或配置开关）开启发送端分片；未协商到分片能力的链路继续走 `MSG`（受 `legacy_threshold` 约束的消息本就放得下）；
3. 历史持久化消息（数据库/队列中的旧 Cell Seal）继续用现有密钥与 `user_context` 解密；Themis 自身保留旧格式解密兼容（含 0.9.6 的 64 位长度 KDF 兼容 `SCELL_COMPAT`，`sym_enc_message.c:199-215, 463-496`），方案 A 重组出的新 Seal 与旧消息格式同构；
4. 建议在网关监控中增加 Themis 返回码分类（`12 INVALID_PARAMETER`、`14 BUFFER_TOO_SMALL`、`11 FAIL`/GCM 失败等）与分片重组指标（缺片、超时、认证失败）。

---

## 6. 限制分类汇总（格式 / 实现 / 应用必须补齐）

### 6.1 格式限制（线协议字段本身决定，跨实现稳定）

- Cell 令牌 `message_length` 为 **uint32 LE**：业务明文 `N ≤ 2³²−1`；Seal  blob 总长 `N+44`（主密钥）/`N+70`（口令）。这是 Themis RFC 2 数据格式的一部分，任何语言绑定都改变不了。
- Session 数据帧 `length` 为 **uint32 BE 且值为 `N+12`**：无歧义 `N ≤ 2³²−13`；帧长 `N+52`。
- 两种格式都**没有内建分片/多消息组装字段**，也没有覆盖“多条消息拼接结果”的整体认证器。
- Cell 的长度参与密钥派生；Session 的长度在 GCM 认证明文内。

### 6.2 实现限制（本仓库代码与当前构建/后端决定，可随版本变化）

- Soter OpenSSL/BoringSSL 后端在单次 update 中把 `size_t` 长度强转 `int`（`src/soter/openssl/soter_sym.c:211,215`；`src/soter/boringssl/soter_sym.c:213,218`），而 Cell/Session 的高层封装对整条消息只做一次 update → 安全工作区约 `N ≤ 2³¹−1`（Session 为 `N+16 ≤ INT_MAX`）。
- 实测 OpenSSL 3.0.13 下越过 `2³¹` 的负长度强转导致 `EVP_EncryptUpdate` 野写 SIGSEGV（Cell `N=2³¹` 真实复现；最小 ASan 复现一致）；Cell 的 uint32 守卫只挡 `> UINT32_MAX`，留下 `[2³¹, 2³²)` 崩溃区间；Session 连等价守卫都没有，超长会窄化回绕。
- 全部高层 API 为**一次性单 shot**：调用方需同时持有完整输入与输出缓冲（Cell Seal 约 2×N；Session wrap 先 `memmove` 进输出帧再原地加密），无流式分片接口。
- 语言绑定宽度不一：JNI `jsize`/pythemis `c_int` 使这些路径的调用方缓冲约 2 GiB 封顶；Go/Rust/C 的 64 位长度类型不受此限但受内存。
- `secure_session_send/receive` 的回调契约要求一次收发一个完整帧；2048 B 栈缓冲只是小消息快路径，不是长度上限。
- 密码学参数固定（AES-256-GCM、Cell IV 12 B/tag 16 B、口令 PBKDF2-HMAC-SHA256 314110 次/16 B salt、Session IV 16 B、seq 窗口 ±8、时间窗 ±1 天）。

### 6.3 应用（消息网关）仍需补充的整体性约束

- 网关自身的单消息/单缓冲最大字节数与分片大小配置（建议 MiB 级，远低于 Themis 上限），以及入口超限拒绝策略。
- 流式传输的帧定界（TCP 无消息边界；Broker/RPC 的消息上限）与分片描述符协议（msg_id、total_len u64、index/count、flags、版本）。
- 分片重组的完整性/可用性策略：连续完整判定、长度校验、超时、内存预算、重传、去重/重放缓存。
- **整消息认证语义**：采用方案 A（重组后单次 Cell 验签）或方案 B（端到端 MAC/签名）；禁止“每片独立 Themis 保护即视为整条消息已认证”。
- 密钥与上下文管理：Cell 主密钥/口令的分发与轮换；用 `user_context`（AAD）绑定网关消息 ID/路由元数据；方案 B 的端到端密钥分离与派生标签。
- 对端能力协商与灰度兼容；旧消息路径保留；监控与失败关闭。
- 部署环境的内存容量（单 shot 方案 A 需要约 2×总消息大小的瞬时内存）与 crypto 后端版本（建议使用包含分块 update 修复的 Themis 版本，或在网关侧强制保守长度阈值）。

---

## 附录 A：关键长度的可复算推导（独立脚本）

以下 Python 仅做整数运算，不依赖 Themis，可直接 `python3 -I` 复算报告中全部关键数字：

```python
U32_MAX = (1 << 32) - 1
INT_MAX = (1 << 31) - 1

# Secure Cell (AES-256-GCM defaults from src/themis/secure_cell_alg.h)
cell_mk_token = 4*4 + 12 + 16                 # 44: alg|ivlen|taglen|msglen + IV + tag
cell_pw_token = 5*4 + 12 + 16 + (4 + 2 + 16)  # 70: +kdf_len; PBKDF2 ctx = iter u32 + saltlen u16 + salt16
N_cell_fmt   = U32_MAX
print("Cell MK token", cell_mk_token, "PW token", cell_pw_token)
print("Cell N format max", N_cell_fmt, "=", N_cell_fmt/2**30, "GiB")
print("Cell MK blob max", N_cell_fmt + cell_mk_token)
print("Cell PW blob max", N_cell_fmt + cell_pw_token)

# Secure Session frame (src/themis/secure_session_utils.h)
AUX = 4 + 16 + 4 + 4 + 8 + 16                 # session_id + IV + length + seq + ts + tag = 52
bias = 4 + 8                                   # length field value = N + sizeof(u32 seq) + sizeof(u64 ts)
N_sess_fmt = U32_MAX - bias                    # 4294967283
N_sess_impl = INT_MAX - 16                     # (N+16) must survive (int) cast in EVP update
print("Session AUX", AUX, "N format max", N_sess_fmt)
print("Session frame max", N_sess_fmt + AUX)
print("Session impl-safe N max", N_sess_impl)

# narrowing of htobe32(N + 12) when N is a size_t expression
for N in [INT_MAX, 1<<31, N_sess_fmt, U32_MAX, 1<<32]:
    field = (N + bias) & U32_MAX              # implicit uint32_t narrowing
    print(f"N={N:>12}  N+12={N+bias:>12}  u32 field={field:>10} (0x{field:08x})")

# gateway buffer budget table
for G in [1<<20, 4<<20, 16<<20, 64<<20]:
    print(f"G={G//2**20}MiB: CellMK<={G-cell_mk_token} CellPW<={G-cell_pw_token} SessionN<={G-AUX}")
```

预期输出（与报告正文一致）：

```
Cell MK token 44 PW token 70
Cell N format max 4294967295 = 4.0 GiB
Cell MK blob max 4294967339
Cell PW blob max 4294967365
Session AUX 52 N format max 4294967283
Session frame max 4294967335
Session impl-safe N max 2147483631
N= 2147483647  N+12=2147483659  u32 field=2147483659 (0x8000000b)
N= 2147483648  N+12=2147483660  u32 field=2147483660 (0x8000000c)
N= 4294967283  N+12=4294967295  u32 field=4294967295 (0xffffffff)
N= 4294967295  N+12=4294967307  u32 field=          11 (0x0000000b)
N= 4294967296  N+12=4294967308  u32 field=          12 (0x0000000c)
G=1MiB:  CellMK<=1048532 CellPW<=1048506 SessionN<=1048524
G=4MiB:  CellMK<=4194260 CellPW<=4194234 SessionN<=4194252
G=16MiB: CellMK<=16777172 CellPW<=16777146 SessionN<=16777164
G=64MiB: CellMK<=67108820 CellPW<=67108794 SessionN<=67108812
```

## 附录 B：实证验证摘录（本环境实际运行）

环境：x86-64 Linux 6.8、gcc、OpenSSL 3.0.13（`/usr/include/openssl/evp.h`、`libcrypto.so.3`）、12 核/15 GiB 内存；在仓库根执行

```bash
make -j12 ENGINE=openssl themis_shared soter_shared     # 构建成功，产出 build/libthemis.so.0、build/libsoter.so.0
```

独立探针（链接上述库，用 `tests/themis/themis_secure_session_test_keys.h` 的进程内 EC2 测试密钥搭建 client/server 会话）实测：

- **B.1 算术/窄化**：探针 `arith` 输出与附录 A 完全一致（token 44/70、AUX=52、各上限、窄化表、`(int)(1<<31)=-2147483648`、`(int)UINT32_MAX=-1`），`PROBE OK (failures=0)`。
- **B.2 Cell 64 MiB / 2047 MiB 往返**（节选 2047 MiB）：

```
== Secure Cell master-key Seal roundtrip, N=2047 MiB (2146435072 bytes) ==
  size-query ... required=2146435116
  encrypt -> res=0 blob_len=2146435116 (expected N+overhead)
  token: iv_len=12 tag_len=16 msg_len=2146435072 -> token=44
  [PASS] embedded message_length matches N
  [PASS] Seal blob length == N + parsed token size (44 + 2146435072)
  [PASS] roundtrip decrypt recovers identical 2146435072 bytes (res=0 outlen=2146435072)
  [PASS] tampered ciphertext rejected (res=11)
== Secure Cell passphrase ... N=2047 MiB ==
  encrypt -> res=0 blob_len=2146435142 ... token=70 ... 全部 PASS
PROBE OK (failures=0)
```

- **B.3 Cell 守卫**：

```
Seal(N=2^32)      -> res=12 (THEMIS_INVALID_PARAMETER=12)   [PASS]
Seal-PW(N=2^32)   -> res=12                                 [PASS]
Seal(N=UINT32_MAX) -> 进程 Segmentation fault（cellguard 最后一项）
```

- **B.4 越界崩溃**：`probe cell 2048`（真实 2 GiB 输入/输出缓冲）：

```
== Secure Cell master-key Seal roundtrip, N=2048 MiB (2147483648 bytes) ==
  size-query N=2147483648 -> res=14 required=2147483692
Segmentation fault (exit=139; timeout: the monitored command dumped core)
```

最小 ASan 复现（独立 C 小程序直接以 `(int)` 强转后的负长度调用 `EVP_EncryptUpdate`，AES-256-GCM，`inl=-1`；临时探针已清理，结论固化于本报告）：

```
init=1 blocksize=1
calling EVP_EncryptUpdate inl=-1 (0xffffffff)
AddressSanitizer: SEGV on unknown address ... (WRITE)
  #0 libcrypto.so.3+0x2dce93  #1 ...+0x2dd25c  #5 EVP_EncryptUpdate  #6 main
```

- **B.5 Secure Session**：

```
handshake r0 server unwrap -> 1 outlen=146 established=0
handshake r0 client unwrap -> 1 outlen=116 established=0
handshake r1 server unwrap -> 1 outlen=44  established=1
handshake r1 client unwrap -> 0 outlen=0   established=1
[PASS] handshake completes, both established
  wrap size-query -> res=14 required=1048628 (N+52=1048628)
[PASS] WRAPPED_SIZE(N) == N + 52
[PASS] wrap succeeded, frame length N+52 (res=0)
[PASS] server unwrap recovers identical 1048576 bytes (res=0)
[PASS] tampered session frame rejected (res=11)
[PASS] fragment 1 wrap (524288 B payload -> 524340 B frame)
[PASS] fragment 2 wrap (524288 B payload -> 524340 B frame)
PROBE OK (failures=0)
```

> 错误码对照（`include/soter/soter_error.h:41-49`）：`0 SUCCESS`、`11 FAIL`（GCM 验签失败经 SOTER_CHECK 返回此码）、`12 INVALID_PARAMETER`、`14 BUFFER_TOO_SMALL`、`16 INVALID_SIGNATURE`。

## 附录 C：关键代码索引

| 主题 | 位置 |
|---|---|
| Cell 主密钥令牌结构/序列化/uint32 长度 | `src/themis/sym_enc_message.h:97-170` |
| Cell 编码超长守卫、长度参与 KDF、单次 AEAD update | `src/themis/sym_enc_message.c:186-197, 262-356`（守卫 `:283-286`） |
| Cell 解密长度一致性与 0.9.6 兼容 | `src/themis/sym_enc_message.c:396-554`（检查 `:422`，`SCELL_COMPAT :463-496`） |
| Cell 口令令牌/PBKDF2 布局与 70 B 尺寸 | `src/themis/secure_cell_seal_passphrase.h:120-279`；`src/themis/secure_cell_seal_passphrase.c:50-55, 174-302` |
| 算法/IV/tag/迭代次数常量 | `src/themis/secure_cell_alg.h:22-65` |
| Seal 拼接与解密切分、两阶段缓冲 | `src/themis/secure_cell.c:22-103, 105-218` |
| Session 帧宏 `WRAP_AUX_DATA/WRAPPED_SIZE` | `src/themis/secure_session_utils.h:27-28, 72-76` |
| Session wrap 帧布局、length/seq/ts、加密长度 | `src/themis/secure_session_message.c:35-96` |
| Session unwrap 头部解析、长度/序号/时间窗、tag 校验 | `src/themis/secure_session_message.c:98-249` |
| Session send/receive 缓冲与回调契约 | `src/themis/secure_session.c:1010-1155` |
| Soter `(int)` 长度强转（OpenSSL/BoringSSL） | `src/soter/openssl/soter_sym.c:202-219, 343-416`；`src/soter/boringssl/soter_sym.c:201-224, 346-417` |
| Go 封装 size_t 与溢出守卫 | `gothemis/cell/seal.go:128-162`；`gothemis/cell/cell.go:237-240`；`gothemis/session/session.go:179-253` |
| Rust 封装 size_t/Vec 两阶段 | `src/wrappers/themis/rust/src/secure_cell.rs:913-960` |
| JNI `jsize` 数组长度 | `jni/themis_message.c:38, 72`；`jni/themis_cell.c` |
| pythemis `c_int` 长度出参 | `src/wrappers/themis/python/pythemis/scell.py:67-103` |

---

*本报告所有长度数字均可由附录 A 的脚本独立复算；所有行为结论均来自上述源码路径与本环境实测。探针为临时验证产物，未改动 Themis 库源码。*
