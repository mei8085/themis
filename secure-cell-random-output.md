# SecureCell 双阶段加密与随机源失败语义分析报告

- **分析对象**：Themis（C/C++ 核心库，SecureCell Seal 模式，含主密钥与口令两条加密路径）
- **代码版本**：`VERSION` = `0.15.0`；git 提交 `dc37d03`（`update list of supported debian/ubuntu versions (#1059)`），分支 `task/789`
- **分析日期**：2026-12-04
- **分析场景**：通信服务按 Themis 惯例**先调用一次取得加密输出尺寸（NULL 输出缓冲），再为同一请求分配缓冲执行正式加密**；需要判定随机源失败时，尺寸查询的结果与输出缓冲区中的旧内容能否被当作“本次加密成功”
- **验证方式**：静态代码追踪 + 本地编译 `libthemis`/`libsoter`（OpenSSL 3.0.13 后端）+ `LD_PRELOAD` 拦截 `RAND_bytes` 做随机失败注入实测（实验程序与注入 shim 为分析临时产物，结果已记录于第 6 节）

---

## 0. 结论摘要（TL;DR）

1. **尺寸查询阶段不调用任何随机源、不执行加密**。它在内部长度预检处被短路，返回 `THEMIS_BUFFER_TOO_SMALL(14)` 并写回所需长度。该状态只承诺“尺寸已测得”，**对随机源是否可用、输出字节是否有效没有任何承诺**（`include/themis/secure_cell.h:117-119` 明确：传 `NULL` 时 “no encryption is performed”）。
2. 正式加密阶段的随机调用有明确的两个/一个点：
   - 口令 Seal（`themis_secure_cell_encrypt_seal_with_passphrase`）：每次加密调用 **2 次** `soter_rand`——PBKDF2 盐（`src/themis/secure_cell.c:86`，16 字节）与 AES-GCM IV（`src/themis/secure_cell.c:220`，12 字节）。
   - 主密钥 Seal（`themis_secure_cell_encrypt_seal`）：每次加密调用 **1 次** `soter_rand`——AES-GCM IV（`src/themis/sym_enc_message.c:313`，12 字节）。
   - 随机源经 OpenSSL `RAND_bytes` 落地；失败被映射为 `THEMIS_FAIL(11)`（`RAND_bytes` 返回 0）或 `THEMIS_NOT_SUPPORTED(17)`（返回 -1），见 `src/soter/openssl/soter_rand.c:33-45`。
3. **只有正式加密调用返回 `THEMIS_SUCCESS(0)` 才承诺输出可交付**：完整认证令牌（算法头、IV、认证标签、PBKDF2 参数/盐）与密文已写入调用方缓冲，且输出长度被精确回写。任何非 0 状态（尤其 11/17 随机失败）都不承诺缓冲内容可用。
4. 失败后材料归属清晰但责任分两层：
   - **后端（Themis）负责清理自己拥有的临时密码材料**：栈上 `salt/prekey/derived_key/iv/auth_tag` 在所有返回路径经 `soter_wipe`（`OPENSSL_cleanse`）擦除；`soter_rand` 失败时还会先擦除自己的目标缓冲；Soter/EVP 上下文每条路径都销毁。**Themis 不清理调用方提供的输出缓冲**（API 契约下失败时缓冲内容未定义）。
   - **上层服务负责丢弃本次结果**：必须以返回状态为唯一成功判据，禁止发送/落盘该缓冲；对复用/池化缓冲应自行擦除并复位长度。实测证明：盐随机失败时 Themis 对调用方缓冲**零写入**，复用缓冲中保留的是**上一条请求的完整密文**——若服务忽略错误继续发送，对端会成功解密出**旧请求明文**（本报告第 6.3 节复现了该链路）；IV 随机失败（口令路径）时，调用方缓冲偏移 48..70 已被写入**本次新生成的 PBKDF2 上下文（含新盐）**，其余区域为旧内容，构成混合残缺数据。
5. 保留现有尺寸查询接口的安全交付方案是：**服务侧封装一个严格的“查询→分配→正式加密→仅在 SUCCESS 时交付、失败即擦除丢弃”的助手**（第 8.1 节给出可直接采用的 C 实现）；Themis 官方高层绑定（Rust/C++）已是这一范式。库侧可选加固为：正式加密硬失败时由后端擦除调用方输出区，或新增内部自动分配的一次性 API，**均不改变现有两阶段接口与返回码语义**（第 8.4 节）。

---

## 1. 通信服务使用的两阶段调用形态

Themis SecureCell Seal 的 C API 采用经典的“长度查询 + 定长输出”协议。通信服务的典型写法（也是 Themis 自带测试 `tests/themis/themis_secure_cell.c:1471-1498` 与 Rust/C++ 封装的写法）为：

```c
size_t out_len = 0;
/* 阶段 1：output = NULL，查询所需尺寸；期望返回 THEMIS_BUFFER_TOO_SMALL */
rc = themis_secure_cell_encrypt_seal_with_passphrase(pass, pass_len,
                                                     ctx, ctx_len,
                                                     msg, msg_len,
                                                     NULL, &out_len);
if (rc != THEMIS_BUFFER_TOO_SMALL) { /* 尺寸查询本身失败 */ }

uint8_t *out = malloc(out_len);
/* 阶段 2：按测得尺寸分配缓冲，执行真正的加密 */
out_len = out_len;                 /* in/out：传入容量 */
rc = themis_secure_cell_encrypt_seal_with_passphrase(pass, pass_len,
                                                     ctx, ctx_len,
                                                     msg, msg_len,
                                                     out, &out_len);
if (rc != THEMIS_SUCCESS) { /* 必须丢弃 out，禁止发送 */ }
send(fd, out, out_len);            /* 只有这里 out 才有效 */
```

本次分析涉及两个公开入口（均在 `src/themis/secure_cell_seal_passphrase.c`）：

| 公开 API | 密码材料 | 随机点 | 输出构成（默认 AES-256-GCM） |
|---|---|---|---|
| `themis_secure_cell_encrypt_seal`（`:22-65`） | 调用方直接提供主密钥 | 1 × IV(12B) | 认证令牌 44B + 密文 `message_length` |
| `themis_secure_cell_encrypt_seal_with_passphrase`（`:105-159`） | 口令经 PBKDF2-HMAC-SHA256（314110 次迭代）+ 二级 KDF 派生密钥 | 2 × salt(16B) + IV(12B) | 认证令牌 70B + 密文 `message_length` |

尺寸常量来自 `src/themis/secure_cell_alg.h:22-65`（`THEMIS_DEFAULT_PBKDF2_ITERATIONS=314110`、`THEMIS_AUTH_SYM_IV_LENGTH=12`、`THEMIS_AUTH_SYM_AUTH_TAG_LENGTH=16`、`THEMIS_AUTH_SYM_PBKDF2_SALT_LENGTH=16`）；令牌布局与尺寸见 `src/themis/secure_cell_seal_passphrase.h:48-147,224-234` 与 `src/themis/sym_enc_message.h:106`（主密钥令牌最小头 `4*uint32=16B`）。

**实测尺寸（23 字节明文）**：口令路径 `need=93 = 23 + 70`；主密钥路径 `need=67 = 23 + 44`，与代码推算逐字节一致（见第 6 节 hex）。

---

## 2. 实际随机调用链

### 2.1 随机源抽象与失败映射

所有 SecureCell 加密随机数都经由 Soter 的 `soter_rand()`，OpenSSL 后端实现（`src/soter/openssl/soter_rand.c:25-46`）：

```c
soter_status_t soter_rand(uint8_t* buffer, size_t length)
{
    int result;
    if (!buffer || !length || length > INT_MAX) {
        return SOTER_INVALID_PARAMETER;          /* 12 */
    }
    result = RAND_bytes(buffer, (int)length);
    if (result == 1) {
        return SOTER_SUCCESS;                    /* 0 */
    }
    /* 失败时先擦除可能被部分填充的目标缓冲 */
    soter_wipe(buffer, length);
    return (result < 0) ? SOTER_NOT_SUPPORTED     /* 17 */
                       : SOTER_FAIL;             /* 11 */
}
```

BoringSSL 后端（`src/soter/boringssl/soter_rand.c:23-46`）逻辑相同。状态码数值定义于 `include/soter/soter_error.h:36-44`，Themis 别名见 `include/themis/themis_error.h:44-54`：

| 码值 | 常量 | 含义（与本报告相关部分） |
|---|---|---|
| 0 | `THEMIS_SUCCESS` | 成功，输出可用 |
| 11 | `THEMIS_FAIL` | `RAND_bytes` 返回 0（PRNG/熵源错误）等通用失败 |
| 12 | `THEMIS_INVALID_PARAMETER` | 参数非法（如空口令/空消息/长度指针 NULL） |
| 13 | `THEMIS_NO_MEMORY` | 分配失败 |
| 14 | `THEMIS_BUFFER_TOO_SMALL` | 缓冲不足；**长度已写入**，是尺寸查询的正常返回 |
| 15 | `THEMIS_DATA_CORRUPT` | 数据损坏（解密侧） |
| 17 | `THEMIS_NOT_SUPPORTED` | `RAND_bytes` 返回 -1（随机源不支持） |
| 18 | `THEMIS_ENGINE_FAIL` | 密码引擎失败 |

两个关键事实：

- `soter_rand` 失败时只擦除**它自己的输出目标**（调用方传给它的栈数组 `salt`/`iv`），**不会、也无法擦除服务的输出缓冲区**。
- `soter_wipe` 在 OpenSSL 后端就是 `OPENSSL_cleanse`（`src/soter/openssl/soter_wipe.c:27-37`），按其头文件契约“不会被编译器优化掉”（`include/soter/soter_wipe.h:29-33`）。

### 2.2 口令 Seal 的两次随机调用与写入时序

内层实现 `themis_auth_sym_encrypt_message_with_passphrase_()`（`src/themis/secure_cell.c:174-264`）的严格顺序：

| 步骤 | 代码位置 | 动作 | 随机调用 | 对**调用方输出缓冲**的写入 |
|---|---|---|---|---|
| 1 | `secure_cell.c:194-196` | `message_length > UINT32_MAX` 直接返回 12 | — | 无 |
| 2 | `secure_cell.c:206-218` | 派生密钥（PBKDF2 路径） | — | 无 |
| 2a | `secure_cell.c:81-84` | 令牌 KDF 区尺寸预检（不足则回写长度返回 14） | — | 无 |
| 2b | `secure_cell.c:86-89` | `soter_rand(salt, 16)` | **第 1 次 RAND** | 无（salt 是栈数组） |
| 2c | `secure_cell.c:91-100` | `soter_pbkdf2_sha256(...)` → `prekey[32]` | — | 无 |
| 2d | `secure_cell.c:106-125` | 构造 KDF context（4B 消息长度）并二级派生 `derived_key[32]` | — | 无 |
| 2e | `secure_cell.c:131-134` | `themis_write_scell_pbkdf2_context(...)` 序列化 PBKDF2 上下文 | — | **写入令牌区偏移 48..70（22B：迭代数 4 + salt 长度 2 + salt 16）** |
| 3 | `secure_cell.c:220-223` | `soter_rand(iv, 12)` | **第 2 次 RAND** | 无（iv 是栈数组） |
| 4 | `secure_cell.c:226-241` | `themis_auth_sym_plain_encrypt`（AES-256-GCM）：AAD=user_context，密文直写调用方密文区，tag 写入栈 `auth_tag[16]` | — | **写入密文区偏移 70..（`EVP_EncryptUpdate` 直接写调用方缓冲，`sym_enc_message.c:75-78`）** |
| 5 | `secure_cell.c:244-250` | 计算真实令牌长度；若 `*auth_token_length` 不足则回写并返回 14 | — | 密文已写、完整令牌头未写 |
| 6 | `secure_cell.c:251-254` | `themis_write_scell_auth_token_passphrase(...)` 写完整令牌（头+IV+tag，KDF 上下文已单独写） | — | 写入令牌区偏移 0..48（头/IV/tag/长度字段） |
| 7 | `secure_cell.c:255-256` | 回写 `*auth_token_length=70`、`*encrypted_message_length=msg_len` | — | 长度出参（内层局部指针） |
| 8 | `secure_cell.c:258-263` | `error:` 标签擦除 `iv/auth_tag/derived_key`（成功路径也会落到这里） | — | — |

PBKDF2 派生函数自身的清理在 `secure_cell.c:136-140`：无论成功失败，`soter_wipe(salt)` 与 `soter_wipe(prekey)` 都会执行（salt 随机失败时 `soter_rand` 已擦过一次，属于重复擦除，无害）。

### 2.3 主密钥 Seal 的一次随机调用

`themis_auth_sym_encrypt_message_()`（`src/themis/sym_enc_message.c:262-356`）顺序更短：

1. 确定性 KDF 上下文与密钥派生（`:296-311`，无随机）；
2. **`soter_rand(iv, sizeof(iv))`（`:313-316`，唯一随机点）**；
3. AEAD 加密，密文直写调用方缓冲（`:318-333`）；
4. 令牌尺寸检查（`:338-342`）；
5. **最后**才写完整令牌 `themis_write_scell_auth_token_key`（`:343-346`）；
6. `error:` 擦除 `iv/auth_tag/derived_key`（`:350-353`）。

因此主密钥路径在 IV 随机失败时，**对调用方输出缓冲的任何写入都尚未发生**。

### 2.4 尺寸查询阶段被长度预检短路，不触碰随机源

外层第一次调用把 `auth_token=NULL`、`encrypted_message=NULL` 传给内部 gate。口令 gate（`secure_cell.c:266-302`）与主密钥 gate（`sym_enc_message.c:358-394`）在参数检查后立即执行同一类短路：

```c
/* secure_cell.c:285-290（口令）；sym_enc_message.c:377-382（主密钥）同构 */
if (!auth_token_length || !encrypted_message
    || *auth_token_length < default_auth_token_size()
    || *encrypted_message_length < message_length) {
    *auth_token_length = default_auth_token_size();   /* 口令 70 / 主密钥 44 */
    *encrypted_message_length = message_length;
    return THEMIS_BUFFER_TOO_SMALL;
}
return themis_auth_sym_encrypt_message_(...);          /* 只有缓冲齐备才进 _ */
```

第一次查询时 `encrypted_message == NULL`，条件恒真，**直接返回 14，根本不会进入 `_`，因此没有任何 `soter_rand` 调用**。这与公共头文件契约一致（`include/themis/secure_cell.h:117-119`：“You can pass NULL for `encrypted_message` … In this case **no encryption is performed** … `THEMIS_BUFFER_TOO_SMALL` is returned.”）。

> 附带发现（纵深防御，不影响公开 API 的既定用法）：上述条件中的 `!auth_token_length` 检查的是**长度指针**（该指针已由 `THEMIS_CHECK_PARAM(auth_token_length != NULL)` 保证非空，宏见 `include/themis/themis_error.h:85` → `include/soter/soter_error.h` 的 `SOTER_CHECK_PARAM`），疑似本意是检查令牌缓冲 `!auth_token`。公开的两个 `themis_secure_cell_*` 外层包装在两次调用中都保证令牌缓冲与密文缓冲同时为 NULL 或同时有效，因此不会触发；但若有调用方直接使用内部 `themis_auth_sym_encrypt_message*` 且传入 `auth_token=NULL`、其余参数充足，可能在后续 `stream_write_*` 处解引用 NULL。建议把条件收紧为 `!auth_token || !encrypted_message`（见第 8.4 节）。

---

## 3. 双阶段包装层的状态流转与长度归属

### 3.1 口令 Seal 外层 `themis_secure_cell_encrypt_seal_with_passphrase`（`secure_cell_seal_passphrase.c:105-159`）

```c
themis_status_t res = THEMIS_FAIL;
size_t auth_token_length = 0, ciphertext_length = 0, total_length = 0;

/* 阶段 A：向内层查询令牌/密文尺寸（内层 gate 直接返回默认尺寸 70/23） */
res = themis_auth_sym_encrypt_message_with_passphrase(...,
        NULL, &auth_token_length, NULL, &ciphertext_length);   /* :125-134 */
if (res != THEMIS_BUFFER_TOO_SMALL) {
    return res;                                                 /* :135-137 */
}
total_length = auth_token_length + ciphertext_length;          /* = 93 */

/* 阶段 A'：服务自身缓冲不足（首次调用 out=NULL）→ 把总长写给服务的 out_len */
if (!encrypted_message || *encrypted_message_length < total_length) {
    *encrypted_message_length = total_length;                  /* :141 */
    return THEMIS_BUFFER_TOO_SMALL;                            /* :142 */
}

/* 阶段 B：正式加密。同一服务缓冲被复用为 [令牌区 | 密文区] */
res = themis_auth_sym_encrypt_message_with_passphrase(...,
        encrypted_message,                       &auth_token_length,       /* :151-152 */
        encrypted_message + auth_token_length,   &ciphertext_length);      /* :153-154 */
if (res == THEMIS_SUCCESS || res == THEMIS_BUFFER_TOO_SMALL) {
    *encrypted_message_length = auth_token_length + ciphertext_length;     /* :155-157 */
}
return res;                                                    /* :158 */
```

要点：

- 服务第一次调用看到的 14 来自 **`:142`**，此时 `*encrypted_message_length`（服务的长度变量）被赋值为 `total_length=93`。这是“尺寸查询成功”的全部含义。
- 阶段 B 失败（包括随机失败 11/17）时，`:155` 条件为假，**服务的 `*encrypted_message_length` 不会被本函数改写**，保持调用前传入的容量值（通常就是 93）。
- 阶段 B 理论上仍可能返回 14：内层在加密完成后发现真实令牌长度大于入参（`secure_cell.c:246-250`）。当前默认尺寸与真实尺寸都为 70，正常两阶段流程不会触发；一旦触发，说明需要更大缓冲重试，且**那次调用已经消耗随机数并写出了密文/部分令牌，输出同样不可用**。

### 3.2 主密钥 Seal 外层 `themis_secure_cell_encrypt_seal`（`secure_cell_seal_passphrase.c:22-65`）

```c
size_t ctx_length_, msg_length_, total_length;
THEMIS_CHECK_PARAM(encrypted_message_length != NULL);
THEMIS_STATUS_CHECK(themis_auth_sym_encrypt_message(...,
        NULL, &ctx_length_, NULL, &msg_length_),              /* :36-45 */
        THEMIS_BUFFER_TOO_SMALL);                              /* 宏：非 14 即原样返回 */
total_length = ctx_length_ + msg_length_;                      /* = 44 + 23 = 67 */
if (!encrypted_message || *encrypted_message_length < total_length) {
    *encrypted_message_length = total_length;                  /* :50 */
    return THEMIS_BUFFER_TOO_SMALL;                            /* :51 */
}
*encrypted_message_length = total_length;                      /* :54 ← 注意：正式调用前就回写 */
return themis_auth_sym_encrypt_message(...,
        encrypted_message, &ctx_length_,                       /* :61-62 */
        encrypted_message + ctx_length_, &msg_length_);        /* :63-64 */
```

与口令路径的一个重要差异：**主密钥包装在正式加密调用之前（`:54`）就把服务的 `*out_len` 置为预期总长**。因此即使阶段 B 因 IV 随机失败返回 11，服务的长度变量仍显示 67——这进一步说明**长度值在失败时没有任何证据效力**。`THEMIS_STATUS_CHECK` 宏（`include/soter/soter_error.h:164-171`）的语义是“表达式结果必须等于期望值，否则直接返回该结果”。

### 3.3 输出字节布局（实测 hex 印证）

口令 Seal 成功输出 93 字节（23B 明文），布局与 `secure_cell_seal_passphrase.h:48-111` 的格式图完全对应：

```
偏移  长度  字段                         实测字节（本次运行）
0     4    alg (LE)                     00 01 01 41   (AES-256-GCM | PBKDF2 位)
4     4    iv_length = 12               0c 00 00 00
8     12   IV（第 2 次 RAND）            d1 63 8b 62 9f 1d 4f 24 96 0f 04 80
20    4    auth_tag_length = 16          10 00 00 00
24    16   GCM 认证标签                  4f e0 d7 46 d4 15 2a f6 d5 26 85 46 73 da 30 c4
40    4    message_length = 23           17 00 00 00
44    4    kdf_context_length = 22       16 00 00 00
48    4    PBKDF2 迭代数 = 314110        fe ca 04 00   (0x0004cafe)
52    2    salt_length = 16             10 00
54    16   PBKDF2 盐（第 1 次 RAND）     bc db 3a a2 3a 35 51 a2 88 8b 91 e4 39 d1 0e cc
70    23   密文（GCM，与明文等长）        1c a1 e3 f9 ... 64 79 c8
```

主密钥 Seal 67 字节：`alg=00 01 01 40`（无 PBKDF2 位），偏移 8..19 为 IV、24..39 为 tag、40..43 为消息长度，**令牌在偏移 44 结束**，其后 23 字节为密文。解密往返 `match=1`，证明 `THEMIS_SUCCESS` 时整个布局自洽且可验证。

---

## 4. 各阶段返回状态对“输出可用性”的承诺（核心判定）

| 调用阶段 | 返回状态 | 库实际做了什么 | 对调用方输出缓冲的承诺 | 服务应采取的动作 |
|---|---|---|---|---|
| 参数校验（任一公开入口） | `THEMIS_INVALID_PARAMETER`(12) | 空长度指针/空口令/空消息/context 与长度矛盾等，在任何加密前返回（`secure_cell.c:277-283`、`sym_enc_message.c:369-375`、`secure_cell_seal_passphrase.c:119`） | **无承诺**；输出缓冲不应被使用；长度出参可能未被写入 | 修参数/拒绝请求；不得重试同一非法输入 |
| **阶段 1：尺寸查询**（`out=NULL` 或容量不足） | `THEMIS_BUFFER_TOO_SMALL`(14) | 仅做确定性尺寸计算，写回所需长度（口令 93 / 主密钥 67）；**无随机调用、无加密、无输出字节生成** | **只承诺“`*out_len` 是本次参数下所需的精确尺寸”**；不承诺随机源健康，不承诺后续加密会成功，更不承诺任何缓冲内容 | 把 14 当作“可以分配/准备缓冲”的信号；**绝不能把它当作加密成功**；若收到其他状态则直接失败 |
| 阶段 1 异常 | 非 14（11/17/12/13…） | 尺寸探测路径本身失败（当前代码的纯尺寸短路不会触发随机，但外层参数校验/未来实现可能） | 无尺寸承诺 | 按加密失败处理 |
| **阶段 2：正式加密** | `THEMIS_SUCCESS`(0) | salt+IV 随机、KDF、GCM 加密、完整令牌序列化全部完成；栈秘密已擦除；`*out_len` 为精确总长 | **唯一的“输出可用”承诺**：`out[0..*out_len)` 是完整、自洽、可被同参数解密并通过认证的 SecureCell 输出（第 6.1 节往返验证） | 仅在此状态下发送/落盘**恰好 `*out_len` 字节** |
| 阶段 2：缓冲仍不足 | `THEMIS_BUFFER_TOO_SMALL`(14)（防御性，`secure_cell.c:246-250`） | 加密可能已执行、密文可能已写入，但完整令牌未写/长度大于容量 | **输出不可用**；`*out_len` 被更新为更大的所需尺寸（口令外层 `:156`） | 用新缓冲按新长度重试；旧缓冲丢弃 |
| 阶段 2：随机源失败 | `THEMIS_FAIL`(11)（`RAND_bytes=0`）或 `THEMIS_NOT_SUPPORTED`(17)（`=-1`） | 在 salt（第 1 次）或 IV（第 2 次）处 `goto error`；后端擦除栈临时材料；返回错误 | **无可用承诺**；缓冲可能零写入（salt 失败/主密钥 IV 失败）或含部分新材料（口令 IV 失败时已有 22B PBKDF2 上下文）或部分密文（AEAD 失败）；复用缓冲则可能仍是旧请求数据 | 丢弃/擦除缓冲，复位长度，上报随机源故障，按策略重试（全新缓冲） |
| 阶段 2：KDF/AEAD/内存等失败 | `THEMIS_FAIL`(11)、`THEMIS_NO_MEMORY`(13) 等 | 各失败分支销毁 Soter 上下文并跳转统一清理 | 同上，无承诺；密文区可能有部分写入 | 同上 |

**判定原则（报告的核心结论）**：

> 在“先查尺寸、再加密”的两阶段协议中，**尺寸查询返回 14 是测量完成信号，不是加密成功信号；缓冲区里的字节（无论是未初始化垃圾、部分写入的新令牌，还是复用缓冲中上一条请求的完整密文）都不是本次加密成功的证据。本次请求输出是否可交付，有且仅有一个判据：阶段 2 的返回值严格等于 `THEMIS_SUCCESS`，并且交付长度取该次调用回写的 `*out_len`。**

---

## 5. 失败后的材料与输出归属追踪

### 5.1 临时密码/密钥材料：后端（Themis）拥有并已负责清理

| 材料 | 载体 | 产生位置 | 清理点与方式 | 归属 |
|---|---|---|---|---|
| PBKDF2 盐 `salt[16]` | `secure_cell.c:70` 栈数组（零初始化） | `soter_rand` `:86` | 派生函数 `error:` 标签 `soter_wipe(salt,…)``:137`；随机失败时 `soter_rand` 内部先 `soter_wipe`（`soter_rand.c:43`） | Themis 后端 |
| PBKDF2 中间密钥 `prekey[32]` | `secure_cell.c:71` 栈 | `soter_pbkdf2_sha256` `:91` | `:138` `soter_wipe(prekey,…)` | Themis 后端 |
| 最终派生密钥 `derived_key[32]` | `secure_cell.c:188`（口令）/ `sym_enc_message.c:277`（主密钥）栈 | 二级 KDF | 口令 `:261`、主密钥 `sym_enc_message.c:353` `soter_wipe`；解密侧 `secure_cell.c:460` 同样擦除 | Themis 后端 |
| GCM IV `iv[12]` | `secure_cell.c:186` / `sym_enc_message.c:275` 栈 | `soter_rand` | 口令 `:259`、主密钥 `:351`；随机失败时 `soter_rand` 内部擦除 | Themis 后端 |
| GCM 认证标签 `auth_tag[16]` | `secure_cell.c:187` / `sym_enc_message.c:276` 栈 | `EVP_CTRL_GCM_GET_TAG`（`soter_sym.c:378-381`） | 口令 `:260`、主密钥 `:352` | Themis 后端 |
| Soter AEAD/EVP 上下文 | 堆（`soter_sym_ctx_t` + `EVP_CIPHER_CTX`） | `soter_sym_aead_encrypt_create` | `themis_auth_sym_plain_encrypt` 每个失败分支与成功路径都调用 `soter_sym_aead_encrypt_destroy`（`sym_enc_message.c:71-82`）→ `soter_sym_ctx_destroy` 释放 EVP 上下文与 `ctx`（`soter_sym.c:251-256`） | Themis 后端 |
| 调用方口令 `passphrase` | 服务提供的 `const uint8_t*` | — | Themis 只读取并传给 PBKDF2，**不保存指针、不复制到持久结构、不擦除** | **调用方/通信服务** |
| 调用方主密钥 `master_key` | 服务提供 | — | 同上，Themis 不擦除调用方密钥 | **调用方/通信服务** |

也就是说，Themis 在失败路径上对**自己帧内的秘密**做了完整的 `wipe + destroy`，且这些清理位于统一 `error:` 标签，成功返回前也会执行（清理不依赖成功）。这部分责任后端已经承担。

### 5.2 调用方输出缓冲：调用方拥有，后端不在失败时擦除

公开 API 的契约只在 `THEMIS_SUCCESS` 时承诺输出（`include/themis/secure_cell.h:127-141`）；对失败时缓冲的内容**没有定义**，代码中也不存在任何“失败后擦除 `encrypted_message`”的路径——所有 `soter_wipe` 的目标都是 Themis 自己的栈数组。结合写入时序，随机失败时服务缓冲有三种实测可复现的状态：

1. **盐随机失败（口令路径第 1 次 RAND）**：发生在任何调用方输出写入之前（`secure_cell.c:86` 先于 `:131` 的令牌序列化）。
   - 新分配缓冲：内容为分配器残留/未初始化数据；
   - 复用/池化缓冲：**完整保留上一次使用的内容**。实测标记缓冲 93/93 字节保持 `0xCD`；`stale` 场景中缓冲与上一条 `OLD-REQUEST-PAYLOAD-001` 的成功密文**逐字节相同**（第 6.3 节）。
2. **IV 随机失败（口令路径第 2 次 RAND）**：PBKDF2 上下文已在 `secure_cell.c:131` 写入令牌区偏移 48..70。实测该 22 字节变为 `fe ca 04 00 10 00 <16B 新随机盐>`，其余 71 字节仍为旧标记（`71/93` 保持 `0xCD`）。这是“本次失败尝试留下的部分认证材料”，其中盐并非秘密（本就属于令牌明文格式），但结构残缺（缺算法头后的 IV/tag/长度字段与完整封装），**绝不可交付**。
3. **AEAD 加密阶段失败**（非随机失败，但同属阶段 2 硬失败）：`EVP_EncryptUpdate` 已把（可能部分的）密文写入调用方密文区（`sym_enc_message.c:75` → `soter_sym.c:211`），标签只写栈数组并被擦除，完整令牌在最后才序列化（`secure_cell.c:251` / `sym_enc_message.c:343`），故缓冲是“旧内容/部分密文 + 可能的部分 KDF 上下文”的混合体。
4. **主密钥路径 IV 失败**：随机点早于一切调用方写入，实测 67/67 字节保持旧标记。

长度出参的归属同样不能作为有效性依据：

- 口令外层仅在阶段 B 返回 `SUCCESS` 或 `BUFFER_TOO_SMALL` 时回写服务的 `*out_len`（`secure_cell_seal_passphrase.c:155-157`）；随机失败时它保留调用方传入的容量值。
- 主密钥外层在阶段 B **之前**就把 `*out_len` 赋为预期总长（`:54`）；失败后该值依然“看起来正确”。
- 内层使用的 `auth_token_length`/`ciphertext_length` 是外层栈局部变量，随调用返回销毁，不构成服务可见状态。

### 5.3 责任划分总表

| 事项 | 所有权/生命周期 | 失败时的责任方 | 已实现的机制 |
|---|---|---|---|
| 栈上 salt/prekey/derived_key/iv/auth_tag | Themis 调用帧 | **后端清理** | 统一 `error:` 标签 `soter_wipe`（`OPENSSL_cleanse`），成功路径也执行 |
| `soter_rand` 目标缓冲（栈随机数组） | Themis | **后端清理** | 失败即 `soter_wipe`（`soter_rand.c:43`） |
| Soter/EVP 密码上下文 | Themis 堆对象 | **后端清理** | 所有分支 `destroy` → `EVP_CIPHER_CTX_free` |
| 调用方口令/主密钥源缓冲 | 通信服务 | **上层（服务）** | Themis 不擦除；服务应在不需要时自行擦除其密钥/口令存储 |
| 调用方输出缓冲（`out`，含池化复用） | 通信服务 | **上层丢弃结果** | API 仅在 `SUCCESS` 承诺内容；失败后库不擦除、内容未定义；服务必须检查返回值、禁止交付，并自行 `wipe`/复位/归还 |
| 服务的 `out_len` 变量 | 通信服务 | **上层维护** | 仅以阶段 2 `SUCCESS` 后回写的值为准；调用前复位为容量；失败后不得用于 `send` |
| 是否发送/落盘/重试 | 通信服务业务逻辑 | **上层决策** | 库只返回状态；交付门禁在服务 |
| 随机源健康监控/降级 | 部署与服务运维 | **上层/运维** | 库如实返回 11/17；服务应计数告警、限次重试、必要时熔断 |

---

## 6. 实测验证（随机失败注入）

### 6.1 方法

- 在本仓库执行 `make -j12` 构建出 `build/libthemis.so`/`build/libsoter.so`（OpenSSL 3.0.13 后端，构建成功）。
- 编写仅用于分析的 `LD_PRELOAD` shim：拦截 `RAND_bytes`，通过导出的 `rand_shim_fail_on_call(n)` 令**第 n 次**调用返回 0（模拟 `RAND_bytes` 失败；真实 `soter_rand` 据此返回 11 并擦除目标）。
- 验证程序复刻通信服务的两阶段调用（先 NULL 查询、再缓冲正式加密），覆盖正常往返、salt 失败、IV 失败、主密钥 IV 失败、复用缓冲陈旧结果、安全助手擦除六类场景。

### 6.2 正常路径

| 场景 | 尺寸查询返回/长度 | 正式加密返回/长度 | 解密往返 |
|---|---|---|---|
| 口令 Seal（23B 明文） | `14`，`need=93`（=23+70） | `0 SUCCESS`，`outlen=93` | `14` 查尺寸 → `0` 解密，`match=1` |
| 主密钥 Seal（23B 明文） | `14`，`need=67`（=23+44） | `0 SUCCESS`，`outlen=67` | — |

hex 布局与第 3.3 节一致，PBKDF2 迭代数字段实测为 `fe ca 04 00` = 314110。

### 6.3 随机失败注入结果

| 场景（注入点） | 尺寸查询 | 正式加密返回 | 服务 `out_len` | 调用方 93/67B 缓冲实测状态 |
|---|---|---|---|---|
| `salt`：口令路径第 1 次 RAND（salt）失败 | `14`，need=93 | **`THEMIS_FAIL(11)`** | 仍为 93（未回写） | **93/93 保持预置标记 `0xCD`——Themis 零写入** |
| `iv`：口令路径第 2 次 RAND（IV）失败 | `14`，need=93 | **`THEMIS_FAIL(11)`** | 仍为 93 | 71/93 保持 `0xCD`；偏移 48..70 被写入 `fe ca 04 00 10 00 43 f5 75 59 c2 d1 79 e5 ba 47 bd 81 db 17 b1 e6`（本次 PBKDF2 上下文+新盐） |
| `key-iv`：主密钥路径第 1 次 RAND（IV）失败 | `14`，need=67 | **`THEMIS_FAIL(11)`** | 仍为 67（外层 `:54` 已预置） | **67/67 保持 `0xCD`——零写入** |
| `stale`：复用同一缓冲，先成功加密 OLD（23B），再令 NEW（等长 23B）的 salt RAND 失败 | 两次查询均 `14`，need=93 | NEW 加密 **`11`** | 仍为 93 | 失败后缓冲与 OLD 成功密文 **`memcmp == 0`（逐字节相同）** |
| `safe-iv`：经第 8.1 节严格助手处理 IV 失败 | 助手内部完成查询 | 助手返回 **`11`**，对外 `out_len=0` | 0 | 上层擦除后 **0/93 字节非零** |

`stale` 场景的端到端危险链路（验证程序模拟“忽略错误状态直接交付”的缺陷服务）：

```
[stale] OLD encryption -> THEMIS_SUCCESS(0), len=93
[stale] NEW encryption with salt RAND failure -> THEMIS_FAIL(11), caller outlen=93
[stale] buffer identical to OLD ciphertext: YES (stale result retained)
[stale] peer decrypt -> THEMIS_SUCCESS(0), plaintext="OLD-REQUEST-PAYLOAD-001"
[stale] => delivered bytes correspond to the OLD request, not the NEW one
```

这直接证实了任务关切：**尺寸查询成功（拿到 93）与缓冲里的旧密文，在随机源失败时都可能被误判为本次加密成功**；在上下文（AAD）恒定的服务中，对端会把旧请求当作新请求成功解密（静默错配/重放）；若服务按请求使用唯一上下文（如消息 ID），对端 GCM 认证会失败——表现为认证失败/可用性告警，但根因同样是上层未按状态丢弃结果。

> 注入 shim 令 `RAND_bytes` 返回 0，对应 `SOTER_FAIL(11)`；源码中返回 -1 的分支映射 `SOTER_NOT_SUPPORTED(17)`（`soter_rand.c:45`），对服务的判定含义相同：非 `SUCCESS` 即不可交付。

---

## 7. 通信服务中的典型错误写法

```c
/* 反例 1：只查一次尺寸、第二次调用后不检查状态 */
size_t n = out_cap;
themis_secure_cell_encrypt_seal_with_passphrase(pw, pwlen, ctx, ctxlen,
                                               msg, msglen, out, &n);
send_all(sock, out, n);          /* 随机失败时 n 仍是容量/预期值，
                                   out 可能是上一条请求的完整密文 */

/* 反例 2：把尺寸查询的 14 或“非 SUCCESS 即放行”逻辑带到正式调用 */
rc = themis_secure_cell_encrypt_seal_with_passphrase(..., NULL, &n);
if (rc == THEMIS_BUFFER_TOO_SMALL) { /* 以为“加密 OK” */ }
rc = themis_secure_cell_encrypt_seal_with_passphrase(..., out, &n);
if (rc != THEMIS_SUCCESS && rc != THEMIS_BUFFER_TOO_SMALL) { /* 只挡了部分？*/ }
send_all(sock, out, n);          /* 正式调用若返回 14（防御性尺寸不足），
                                   输出同样不完整，也不能直接发送 */

/* 反例 3：池化固定缓冲跨请求复用，失败后不擦除、长度变量不复位 */
uint8_t pool[4096]; size_t n = sizeof(pool);
for (each_request) {
    themis_secure_cell_encrypt_seal_with_passphrase(..., pool, &n); /* n 未重置为容量 */
    publish(pool, n);               /* 任何一次随机失败都会泄露/重放上一条数据 */
}
```

这些写法的共同根因是把**长度/缓冲内容/尺寸查询返回码**当成了加密成功的证据，而没有把“阶段 2 严格返回 `THEMIS_SUCCESS`”作为唯一交付门禁。

---

## 8. 保留现有尺寸查询接口的安全交付方案

方案原则：**不改动 Themis 公开 API 与两阶段协议（NULL 查尺寸 → 定长加密），在通信服务侧增加一个强制状态门禁与结果归属管理的交付助手**；库侧的可选加固保持 ABI/契约不变。

### 8.1 服务侧推荐实现：严格的“查询—分配—加密—成功交付/失败擦除”助手（C）

```c
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <themis/secure_cell.h>
/* 若服务同时链接 Soter，优先使用 Themis 自带、基于 OPENSSL_cleanse 的
 * soter_wipe()（#include <soter/soter_wipe.h>，静态链接需同时链接
 * build/libthemis.a 与 build/libsoter.a；动态链接 libthemis 会传递依赖
 * libsoter.so）。下面给出不依赖 Soter 头文件的可移植擦除： */

/* 不可被优化掉的内存擦除 */
static void secure_wipe(void *p, size_t n)
{
    if (!p || n == 0) return;
#if defined(__GLIBC__)
    explicit_bzero(p, n);                 /* glibc >= 2.25，随 _GNU_SOURCE 声明 */
#else
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) *vp++ = 0;               /* volatile 写阻止编译器消除 */
#endif
}

/*
 * 对“同一请求”完成 SecureCell 口令 Seal 加密并交付一块归调用方所有的缓冲。
 * 完整保留现有尺寸查询接口的用法：内部先以 NULL 查询，再按测得尺寸分配，
 * 最后执行正式加密。
 *
 * 返回 THEMIS_SUCCESS 时：*out_buf 指向 malloc 的精确输出，*out_len 为
 *   本次调用回写的精确长度，调用方负责 send 后 secure_wipe + free。
 * 返回其他状态时：*out_buf=NULL、*out_len=0；内部缓冲已擦除并释放，
 *   任何失败的部分结果都不会离开本函数。
 */
themis_status_t scell_seal_pp_encrypt_deliver(
    const uint8_t *passphrase, size_t passphrase_len,
    const uint8_t *context,    size_t context_len,   /* 可为 NULL/0 */
    const uint8_t *message,   size_t message_len,
    uint8_t **out_buf, size_t *out_len)
{
    if (!out_buf || !out_len) return THEMIS_INVALID_PARAMETER;
    *out_buf = NULL;
    *out_len = 0;

    /* ---- 阶段 1：尺寸查询。14 是唯一可继续的状态；它不代表加密成功 ---- */
    size_t need = 0;
    themis_status_t rc =
        themis_secure_cell_encrypt_seal_with_passphrase(
            passphrase, passphrase_len,
            context, context_len,
            message, message_len,
            NULL, &need);
    if (rc != THEMIS_BUFFER_TOO_SMALL) {
        return rc;   /* 12 参数错误 / 11、17 等：没有可交付尺寸，直接失败 */
    }
    if (need == 0) return THEMIS_FAIL;

    uint8_t *buf = malloc(need);
    if (!buf) return THEMIS_NO_MEMORY;

    /* ---- 阶段 2：正式加密。长度入参传容量；成功判据严格为 SUCCESS ---- */
    size_t cap = need;
    rc = themis_secure_cell_encrypt_seal_with_passphrase(
        passphrase, passphrase_len,
        context, context_len,
        message, message_len,
        buf, &cap);

    if (rc != THEMIS_SUCCESS) {
        /*
         * 上层结果丢弃责任：Themis 只清理自己的栈密钥材料，不擦除
         * 调用方缓冲；这里必须主动擦除（可能含新 salt/部分密文/旧数据）
         * 并释放，确保失败产物不可能被发送、日志或池化复用带走。
         */
        secure_wipe(buf, need);
        free(buf);
        /* 若 rc == THEMIS_BUFFER_TOO_SMALL（防御性尺寸不符），
         * 可按第 8.2 节用回写的 cap 重新分配重试一次；此处保守按失败处理。 */
        return rc;   /* 11/17 = 随机源失败；13 = 内存；14 = 尺寸异常 */
    }

    /* 仅在 SUCCESS 时提交长度与缓冲所有权 */
    *out_buf = buf;
    *out_len = cap;
    return THEMIS_SUCCESS;
}
```

通信服务发送侧的门禁：

```c
uint8_t *pkt = NULL; size_t pkt_len = 0;
themis_status_t rc = scell_seal_pp_encrypt_deliver(
    passphrase, passphrase_len, ctx, ctx_len, msg, msg_len,
    &pkt, &pkt_len);

if (rc != THEMIS_SUCCESS) {
    if (rc == THEMIS_FAIL || rc == THEMIS_NOT_SUPPORTED) {
        metrics_inc("scell.random_failure");      /* 随机源告警/熔断依据 */
        log_error("themis random source failed: rc=%d", (int)rc);
    }
    /* 对客户端返回 503/内部错误；按业务决定是否用“全新助手调用”有限重试。
       切勿在同一缓冲上重试，也切勿使用阶段 1 的长度自行发送。 */
    return handle_encrypt_failure(rc);
}

if (send_all(sock, pkt, pkt_len) != 0) { /* 发送失败按连接错误处理 */ }

secure_wipe(pkt, pkt_len);   /* 发送副本中的密文虽非秘密，但保持卫生 */
free(pkt);
```

主密钥路径把助手内的 API 换成 `themis_secure_cell_encrypt_seal` 即可，门禁完全相同。

### 8.2 缓冲池/预分配场景的附加规则

若服务为吞吐复用固定缓冲（而非每次 `malloc`），必须满足：

1. 每次请求调用前把长度变量**复位为缓冲容量**（不要沿用上一次的 `out_len`）。
2. 阶段 2 后**只接受 `THEMIS_SUCCESS`**；收到任何其他状态：
   - 立即 `secure_wipe(pool_buf, capacity)`（或至少擦除 `total_length` 区域）；
   - 把该缓冲标记为“不可用/待清洁”，擦除完成前不得放回池中供下一次加密使用（更不能用于发送）。
3. 成功投递后、缓冲归还池中前，同样擦除（可选但推荐，避免下一次失败时旧密文成为残留）。
4. 重试随机失败时使用**另一个已擦除的缓冲或全新分配**；一次失败调用产生的部分 PBKDF2 上下文/salt/密文不得参与重试。
5. 若阶段 2 返回 `THEMIS_BUFFER_TOO_SMALL`，以回写长度重新分配并**重新走完整两阶段**（新的 salt/IV），不要在原缓冲上续写。

### 8.3 随机源与运维配套

- 服务启动时做一次 `soter_rand`/`RAND_bytes` 健康探测；运行期对 `11`/`17` 计数并告警。OpenSSL 3 在容器/精简环境中依赖系统熵（`getrandom`）正常，随机源持续失败通常意味着熵源/引擎异常而非单请求抖动。
- 随机失败可按**瞬时故障**有限重试（建议 ≤2 次、指数退避）；注意口令路径每次尝试都执行 314110 次 PBKDF2-SHA256，重试有明确 CPU 成本，需要限次与并发控制。
- 上下文（`user_context`/AAD）应绑定请求级唯一信息（如连接 ID + 消息序号），这样即使发生上层误投递，对端认证也会失败而不会静默解密旧请求；但这只是纵深防御，不能替代状态门禁。

### 8.4 库侧可选加固（不破坏现有尺寸查询接口）

以下加固均可在不改变 `themis_secure_cell_*` 签名、返回码与“NULL 查询返回 14”契约的前提下进行：

1. **失败即擦除调用方输出区**：在 `themis_secure_cell_encrypt_seal_with_passphrase`（`secure_cell_seal_passphrase.c:145-158`）与 `themis_secure_cell_encrypt_seal`（`:55-64`）中，当阶段 2 返回既非 `SUCCESS` 也非 `BUFFER_TOO_SMALL` 的硬失败时，由后端 `soter_wipe(encrypted_message, total_length)` 后再返回。这样把“失败后缓冲内容未定义”收紧为“失败后输出区已清零”，与后端已有的栈秘密清理策略一致；长度/返回码语义不变。
2. **新增一次性分配式 API**（推荐的长期形态），例如：
   ```c
   themis_status_t themis_secure_cell_encrypt_seal_with_passphrase_alloc(
       const uint8_t *passphrase, size_t passphrase_length,
       const uint8_t *user_context, size_t user_context_length,
       const uint8_t *message, size_t message_length,
       uint8_t **encrypted_message, size_t *encrypted_message_length);
   ```
   内部完成查询→`malloc`→正式加密；任何失败都擦除并 `free`、置空出参。现有两阶段 API 原样保留，C 服务可直接迁移到该助手；这与 Rust 封装 `encrypt_seal_with_passphrase`（`src/wrappers/themis/rust/src/secure_cell.rs:1013-1064`：查询只接受 `BufferTooSmall`、正式调用只接受 `Success`、失败返回 `Err` 且 `Vec` 随错误丢弃）和 C++ 封装 `secure_cell_seal_with_key`（`src/wrappers/themis/themispp/secure_cell_seal.hpp:212-247`）与 `secure_cell_seal_with_passphrase`（同文件 `:470-505`：查询非 14 即抛异常、`resize` 后正式调用非 `SUCCESS` 即抛异常，局部容器栈展开销毁）的既有安全范式一致。
3. **收紧内部 gate 的空指针检查**：把 `secure_cell.c:285` 与 `sym_enc_message.c:377` 的 `!auth_token_length` 改为同时检查 `!auth_token`（见 2.4 附带发现），消除直接调用内部 `themis_auth_sym_encrypt_message*` 时的潜在 NULL 解引用。
4. **增加随机失败注入回归测试**：在 `tests/themis/themis_secure_cell.c` 中以链接期/弱符号或测试钩子拦截 `RAND_bytes`（或 `soter_rand`），分别在第 1/第 N 次随机调用注入 0/-1，断言返回 11/17、服务长度变量不被当作成功长度、（若采用加固 1）输出区被擦除，并增加“复用缓冲 + 失败 + 忽略状态”的负向用例，防止后续重构破坏该契约。

---

## 9. 给通信服务的最终判定清单

- [ ] 尺寸查询调用只接受 `THEMIS_BUFFER_TOO_SMALL`，并仅用其写回长度分配缓冲；不把 14 称为/当作“加密成功”。
- [ ] 正式加密调用后**严格判断 `rc == THEMIS_SUCCESS`**；`14`（二次）、`11`、`17`、`13`、`12` 等全部走失败路径。
- [ ] 交付长度只取正式成功后回写的 `*out_len`；发送恰好该长度。
- [ ] 任何失败都不发送/不落盘输出缓冲；对自有或池化缓冲执行擦除（`soter_wipe`/`explicit_bzero`），复位长度，必要时释放/隔离缓冲。
- [ ] 不在失败后复用同一输出缓冲或同一部分产物；重试使用全新/已擦除缓冲且限次。
- [ ] 对 `THEMIS_FAIL(11)`/`THEMIS_NOT_SUPPORTED(17)` 做随机源故障监控与告警。
- [ ] 请求级 AAD/上下文绑定请求标识，提供认证层纵深防御。
- [ ] 优先采用第 8.1 节助手或语言绑定（Rust/C++/Go 等）的等价范式，使“状态门禁 + 结果丢弃”成为不可绕过的结构性行为，而不是依赖每个调用点的自觉。

**一句话结论**：Themis 的尺寸查询接口是纯确定性的“量尺”，随机数只在正式加密阶段产生；库对后端临时密钥材料的清理是完整的，但调用方输出缓冲在失败后的归属与处置责任在通信服务自身——服务必须以正式加密的 `THEMIS_SUCCESS` 为唯一交付承诺，失败即丢弃并擦除结果，绝不能让尺寸查询的成功或缓冲区里的旧内容冒充本次加密的成功。
