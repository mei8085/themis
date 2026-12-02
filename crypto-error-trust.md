# Themis 解密返回码与可信明文边界分析

> 范围：Themis Core（C 库）Secure Message 与 Secure Cell Seal 的解密路径，以及 Go / JNI(Java) /
> Python / C++(themispp) / Rust / Node.js 各语言封装层。Secure Session、Secure Comparator 是
> 独立的有状态协议，不在本报告范围，但其底层对称原语与本报告结论一致。
>
> 表述约定：
> - **【源码可证】** 表示结论由当前仓库源码的控制流/数据流直接推出，附 `文件:行号` 证据。
> - **【未经测量】** 表示属于时序侧信道推断；本仓库没有任何恒定时间承诺或计时测量，
>   这类结论只能作为待验证假设，不得当作已证实事实写入安全论证。

---

## 1. 从尺寸协商到解密：两层调用各自能证明什么

### 1.1 两阶段调用契约

所有带输出缓冲的 Themis 加解密 API 都采用同一契约（公开头文件明确记载）：

1. 第一次调用传入 `output == NULL`（或长度不足），库计算所需长度，写回
   `*output_length` 并返回 `THEMIS_BUFFER_TOO_SMALL`；
2. 调用方按该长度分配缓冲，第二次调用执行真正的运算，成功返回
   `THEMIS_SUCCESS`。

错误码数值（`include/soter/soter_error.h`）：

| 宏 | 值 | 含义 |
|---|---|---|
| `THEMIS_SUCCESS` | 0 | 完整成功 |
| `THEMIS_FAIL` | 11 | 通用失败（认证失败、OAEP 填充失败等均落入此码） |
| `THEMIS_INVALID_PARAMETER` | 12 | 参数/前置条件不满足 |
| `THEMIS_NO_MEMORY` | 13 | 分配失败 |
| `THEMIS_BUFFER_TOO_SMALL` | 14 | 缓冲不足，同时承担“尺寸协商”信号 |
| `THEMIS_DATA_CORRUPT` | 15 | 数据损坏（当前解密路径基本未使用，多为 `FAIL`） |
| `THEMIS_INVALID_SIGNATURE` | 16 | 签名无效（Secure Message 验签路径未实际区分，仍报 `FAIL`） |

### 1.2 EC Secure Message 解密的完整调用链

入口 `themis_secure_message_decrypt()`（`src/themis/secure_message.c:98-129`）先做六项
`THEMIS_CHECK_PARAM` 前置校验（密文非空、长度至少为头部、密钥有效且类型匹配、消息类型为
加密型），随后进入 `themis_secure_message_ec_decrypter_proceed()`
（`src/themis/secure_message_wrapper.c:501-539`）：

```
第一次（message==NULL 或缓冲不足）:
  themis_secure_cell_decrypt_seal(..., NULL, &computed_length)
      └─ themis_auth_sym_decrypt_message()  sym_enc_message.c:510
           └─ themis_scell_auth_token_key_message_size()  sym_enc_message.h:159-170
                · 仅检查 token 长度 >= 16 字节
                · 直接从偏移 12 读取 uint32 message_length（攻击者可控字段）
                · 不使用任何密钥，不触碰 auth_tag
           → THEMIS_BUFFER_TOO_SMALL，computed_length = 头中声明的明文长度
  → ec_decrypter_proceed 第 523-526 行把 BUFFER_TOO_SMALL 原样上抛

第二次（缓冲足够）:
  themis_secure_cell_decrypt_seal(..., message, message_length)
      └─ themis_auth_sym_decrypt_message_()  sym_enc_message.c:396
           · themis_read_scell_auth_token_key() 解析 alg/iv/tag/len
           · 校验 hdr.message_length == 密文实际长度（sym_enc_message.c:422）
           · KDF 派生密钥
           · themis_auth_sym_plain_decrypt()  sym_enc_message.c:90
                ├─ soter_sym_aead_decrypt_update()  EVP_DecryptUpdate（产生未认证中间明文）
                └─ soter_sym_aead_decrypt_final()   soter_sym.c:426-439
                     ├─ EVP_CIPHER_CTX_ctrl(EVP_CTRL_GCM_SET_TAG, ...)
                     └─ EVP_DecryptFinal_ex != 0   ← GCM 标签验证的唯一位置
           → 标签不匹配时 SOTER_CHECK 失败，返回 THEMIS_FAIL（sym_enc_message.c:115-117）
```

BoringSSL 后端同构：`src/soter/boringssl/soter_sym.c:427-439` 同样在 `decrypt_final` 里
SET_TAG 后调用 `EVP_DecryptFinal_ex`。

### 1.3 RSA Secure Message 解密的差异点

`themis_secure_message_rsa_decrypter_proceed()`（`secure_message_wrapper.c:328-394`）：

- **第一次调用与接收方私钥完全无关**：探测长度用的是硬编码字符串 `"123"` 作为
  Secure Cell 口令（第 350 行），只解析容器结构。
- **第二次调用才使用私钥**：`soter_asym_cipher_decrypt()`（RSA-OAEP 解包对称口令，
  第 374-380 行）发生在长度探测通过之后；OAEP 填充/标签错误在此处才暴露，
  经 `THEMIS_CHECK` 映射为 `THEMIS_FAIL`。

### 1.4 各层返回状态的证据效力

| 返回状态 | 出现阶段 | 【源码可证】它能证明什么 | 不能证明什么 |
|---|---|---|---|
| `BUFFER_TOO_SMALL`（第一次） | 尺寸协商 | 输入具备**最小结构可解析性**（头部长度、token ≥16B 等），并给出一个长度值 | 不证明密钥正确、不证明发送方身份、不证明完整性；长度取自未认证头部字段，是攻击者可控值 |
| `INVALID_PARAMETER` | 任一阶段的前置检查 | 调用契约被违反（空指针、密钥类型不匹配、头部长度字段不一致等） | 不区分“调用方编程错误”与“恶意构造报文”，二者命中同一检查 |
| `FAIL`（第二次） | 实际运算 | 运算未通过：GCM 标签不符、RSA-OAEP 失败、长度一致性检查失败等 | 不区分失败子原因；不说明失败发生在哪个密码学步骤 |
| `SUCCESS`（第二次，Seal/Token Protect） | 完成 | AES-GCM `EVP_DecryptFinal_ex` 通过，即 auth tag 验证通过，输出缓冲区内容为通过认证的明文 | 仅对 Seal/Token Protect 有效（见 1.5） |

### 1.5 重要例外：Context Imprint 模式没有认证

`themis_secure_cell_decrypt_context_imprint()`（`secure_cell.c:285-302`）走
`themis_sym_decrypt_message_u()`，全链路没有 auth tag、没有 `decrypt_final` 标签检查。
Rust 封装的测试明确固化了这一语义：损坏的报文**照样返回 `SUCCESS` 和垃圾明文**
（`src/wrappers/themis/rust/tests/secure_cell.rs:120-139`，测试名即
`not_detects_corrupted_data`）。因此“`SUCCESS` = 可信明文”仅在带认证的模式下成立。

### 1.6 上层何时才能把输出作为可信明文交付

**【源码可证】唯一可信交付点：第二次调用（真实输出缓冲）返回 `THEMIS_SUCCESS`，
且原语处于带认证模式（Seal / Token Protect / Secure Message 加密）。**

需要同时满足的工程纪律：

1. 第一次调用的 `BUFFER_TOO_SMALL` 只驱动内部分配，**其长度值不得作为业务判断依据，
   更不得向对端回显**（它是未认证长度预言，见第 3 节）。
2. 第二次调用返回非 `SUCCESS` 时，输出缓冲可能已被 `EVP_DecryptUpdate` 写入
   **未认证中间明文**（GCM 在 final 前不阻断输出）。封装层必须整体丢弃该缓冲，
   不得部分交付。
3. 最终长度以第二次调用写回的 `*output_length` 为准（仓库内存在历史封装按第一次偏大
   长度分配并返回超长缓冲的兼容包袱，见 `secure_message_wrapper.c:166-187` 的注释；
   验签路径因此被迫允许尾部多余字节）。

---

## 2. 语言封装层如何消解错误码

六个封装全部机械重复“两阶段 + 错误折叠”模式：

| 封装 | 尺寸协商处理 | 第二次失败后的映射 | 证据 |
|---|---|---|---|
| Go (gothemis) | 非 `BUFFER_TOO_SMALL` → 单一 `ErrGetOutputSize`（码固定为 `Fail`） | 解密失败 → 单一 `ErrDecryptMessage`（同样固定 `Fail` 码），**真实 C 错误码被丢弃** | `gothemis/message/message.go:138-174`；`gothemis/errors/error.go:59-64` |
| JNI / Java | 非 `BUFFER_TOO_SMALL` → `goto err` → 返回 `null` | 任何失败均 `null`，Java 侧抛**无消息无类型**的空 `SecureMessageWrapException` | `jni/themis_message.c:119-121,180-217`；`SecureMessageWrapException.java:19-21` |
| Python (pythemis) | 非 `BUFFER_TOO_SMALL` → `ThemisError(res, "Secure Message failed to decrypt")` | 保留数值码，但消息是固定文案 | `pythemis/smessage.py:60-75` |
| C++ (themispp) | 非 `BUFFER_TOO_SMALL` → `exception_t(..., status)` | 保留 status，消息固定 | `themispp/secure_message.hpp:138-160` |
| Rust | 非 `BufferTooSmall` → 保留枚举 `ErrorKind`；非 `Success` → 错误 | 区分度最高，但测试证明错误密钥只得到 `Fail`、损坏报文得到 `InvalidParameter`，**码与失败原因不对应** | `rust/src/secure_message.rs:201-237`；`rust/tests/secure_message.rs:45-70` |
| Node.js (jsthemis) | 非 `BUFFER_TOO_SMALL` → `ThrowError(domain, status)` | 保留数值 `code`，描述为通用字典文案 | `jsthemis/secure_message.cpp:227-256`；`jsthemis/errors.cpp:50-72` |

### 统一远端错误消息是否已经提供同等防护？

**对“明文内容泄露”这一目标：是，前提是封装层遵守只在 `SUCCESS` 交付输出的纪律。**

- 【源码可证】所有封装在第二次调用非成功时都不返回输出缓冲（Go 返回 nil error、
  JNI 返回 null、C++/Python/Rust/JS 抛异常）。未认证的 GCM 中间明文不会越过语言边界。
  因此把 `FAIL / INVALID_PARAMETER / DATA_CORRUPT / INVALID_SIGNATURE` 统一折叠成一个
  “远端错误”，不会削弱对**业务明文内容**的保护——真正的防线是“非 SUCCESS 不交付”，
  而不是错误文案本身。
- **但统一消息没有覆盖、也无法覆盖以下三类信息泄露：**
  1. **状态码本身的区分度**：Python/C++/JS/Rust 仍把数值码或枚举暴露给调用方。
     若应用把该码透传到响应体/日志/指标，攻击者仍可区分“参数畸形”与“认证失败”。
     真正的统一必须在**应用边界**把码也归一，而不仅是文案归一。
  2. **未认证长度预言**：第一次调用对（结构可解析的）篡改报文仍返回
     `BUFFER_TOO_SMALL` 加头中声明长度。若应用把“尺寸协商失败 vs 成功”或协商出的长度
     反映给对端，等于提供一个无需密钥的长度/结构 oracle。统一文案若不把
     `BUFFER_TOO_SMALL` 与其它失败同等对待，此通道依然敞开。
  3. **时序差异**：见下节，错误消息统一对时序侧信道毫无作用。

---

## 3. 时序侧信道：源码可证部分与未经测量部分的严格切分

### 3.1 【源码可证】控制流差异客观存在

- 前置 `THEMIS_CHECK_PARAM` 失败时函数**立即返回**（如 `secure_message.c:107-116`），
  根本不会创建密码学上下文；而进入第二次调用的失败要经过 ECDH 派生、KDF、
  `EVP_DecryptUpdate`、`EVP_DecryptFinal_ex`。两条路径执行的指令数量差异是源码层面的事实。
- RSA 路径中，OAEP 私钥解密只在第二次调用发生（`secure_message_wrapper.c:374`）；
  第一次调用对任何结构合法的报文成本近似恒定且不碰私钥。
- 标签失败在 `EVP_DecryptFinal_ex` 处短路返回，与成功路径相比少了尾部处理。
- 全仓库检索不到任何 constant-time / timing 相关注释或封装（`src/themis`、
  `src/soter/openssl/soter_sym.c` 均无命中），库没有作出恒定时间承诺。

### 3.2 【未经测量】不能从控制流直接断言可利用性

以下命题**本仓库无法证实，只能作为待测量假设**，不得写进安全结论：

- “攻击者可通过响应时间区分密钥错误、标签错误、参数错误”——是否可观测取决于
  OpenSSL/BoringSSL 内部实现（GCM 标签比较本身在 OpenSSL 内是恒定时间的，但
  外层 KDF/ECDH/OAEP 的耗时差异、分支提前返回仍可能主导整体时延）、系统调度、
  网络抖动与统计样本量。
- 具体泄露多少比特、需要多少请求、是否可跨网络利用——全部需要实测（如基于
  `clock_gettime` 的本地微基准 + 远程统计采样）才能下结论。
- 任何“统一错误文案即可/即不可阻断时序攻击”的说法都不成立：文案归一改变的是
  返回内容，不改变执行路径。

建议的验证手段（属于后续工作，不是本报告的既有结论）：固定报文长度，分别构造
(a) 畸形头部 (b) 结构合法但标签翻转 (c) 错误密钥 (d) 合法报文四类输入，各做万次级
计时，比较分布；在应用层增加失败路径填充/延迟前先测量基线，避免凭直觉引入
反而降低吞吐的“安慰剂”防护。

---

## 4. 保留正常调用兼容性的错误处理方案

设计目标：**不改变 C ABI、不改变两阶段协议、不改变既有成功路径行为**，只在错误分类与
交付纪律上明确三类责任，并为应用层提供统一远端错误的清晰落点。

### 4.1 三类责任的划分

| 责任类别 | 触发情形（源码对应） | 处置责任 | 对调用方的可观察行为 |
|---|---|---|---|
| **A. 调用条件不满足（Usage/本地错误）** | 空指针、空消息、密钥缺失/类型不匹配、算法不支持、内存分配失败（`INVALID_PARAMETER` / `NO_MEMORY` / `NOT_SUPPORTED`） | **调用方自身 bug 或资源问题**，不应归因于对端，不应重试同一报文 | 本地异常类型（如 `UsageError`），可含细节；不进入“远端错误”统计 |
| **B. 认证/完整性失败（Remote 错误）** | 第二次调用返回 `FAIL` / `DATA_CORRUPT` / `INVALID_SIGNATURE`：GCM 标签不符、RSA-OAEP 失败、长度一致性失败 | **报文不可信**，销毁输出缓冲，计入安全事件 | 对外统一为单一不透明 `RemoteDecryptionError`，**不带码、不带原因、不带长度** |
| **C. 证据尚不完整（In-progress，非错误）** | 第一次调用 `BUFFER_TOO_SMALL`；以及任何在拿到第二次 `SUCCESS` 之前的中间态 | **库/封装内部状态**，驱动分配与重试，绝不向业务层或网络暴露 | 对业务不可见；封装内部自动完成第二阶段 |

关键不变量：

1. **只有“第二次调用 == `SUCCESS` 且模式带认证”才允许产出明文**（见 1.6）。
2. **`BUFFER_TOO_SMALL` 永远不是面向业务的错误**。它是两阶段协议的控制信号；
   若第一次调用返回的是其它任何码，按 A/B 类处理且不再发起第二次调用。
3. 未认证长度（第一次写回的长度）只用于 `malloc`，不进入日志、异常消息或响应。
4. Context Imprint 模式因其无认证（见 1.5），封装层应在文档与类型上明确
   “`SUCCESS` 不附带真实性保证”，禁止把该模式的输出走与 Seal 相同的可信交付通道。

### 4.2 兼容的落地方式（不改 ABI，分层实施）

**第 1 层：应用/封装边界做归一映射（零 ABI 影响，推荐首先实施）**

在封装层保留两阶段调用原样，仅替换错误出口的分类逻辑。以 Go 风格示意
（同样适用于各语言的 try/catch 边界）：

```go
func decryptOnce(sm *message.SecureMessage, wrapped []byte) (plain []byte, err error) {
    plain, err = sm.Unwrap(wrapped)
    if err == nil {
        return plain, nil // 唯一可信交付点
    }
    // 封装内部已消费 BUFFER_TOO_SMALL；能冒到这里的都是终态错误
    var te *errors.ThemisError
    switch {
    case errors.As(err, &te) && isUsageError(te.Code()): // INVALID_PARAMETER/NO_MEMORY/...
        return nil, fmt.Errorf("local usage error: %w", err) // A 类：本地可诊断
    default:
        // B 类：FAIL/DATA_CORRUPT/INVALID_SIGNATURE 及一切未知码
        // 统一、不透明、不带长度/原因/码
        return nil, ErrRemoteDecryption // var ErrRemoteDecryption = errors.New("decryption failed")
    }
}
```

- 既有调用签名、返回值形状、成功路径完全不变；老代码继续工作。
- Java 侧把空 `SecureMessageWrapException` 细分为 `InvalidArgumentException`（A 类，
  构造/入参问题已在 API 层抛出，保持不动）与不透明 `SecureMessageException`
  （B 类），通过**新增子类而非修改既有异常类型**保证旧 `catch` 仍能捕获。
- Rust 侧已有 `ErrorKind`，在应用边界用 `matches!(kind, Fail | DataCorrupt |
  InvalidSignature | UnknownError(_))` 收敛为 B 类，其余为 A 类；无需改库。

**第 2 层（可选，库演进而非兼容性修复）：在不破坏旧码的前提下增强可分类性**

- 现状缺陷是 `THEMIS_FAIL` 过度承载（Rust 测试已实证：错误密钥→`Fail`、
  损坏报文→`InvalidParameter`，码与原因错位，见 `rust/tests/secure_message.rs:45-70`）。
  可新增**更具体的新码**（如 `THEMIS_AUTH_FAIL`），旧码保留且旧调用方按原逻辑处理；
  新封装优先识别新码、回退旧码。头文件中现有的 `DATA_CORRUPT(15)`、
  `INVALID_SIGNATURE(16)` 已为这种演进预留了命名空间。
- 不改变 `BUFFER_TOO_SMALL(14)` 的双重职责，避免破坏全部现有封装的两阶段假设。

**第 3 层：文档与测试固化纪律**

- 在公开头文件 `secure_message.h` / `secure_cell.h` 的返回值说明中显式写明：
  “尺寸协商阶段不执行认证，其长度输出不可信；仅第二次调用 `SUCCESS` 表示认证通过”。
- 增加回归测试：对标签翻转、错误密钥、截断、伪造 `message_length` 四类报文，断言
  (i) 第一次调用可能返回 `BUFFER_TOO_SMALL` 但封装不交付任何数据；
  (ii) 第二次调用绝不返回 `SUCCESS`；(iii) 对外错误类型归一且不含长度信息。
  Rust 测试里关于损坏报文可致 SIGBUS 的 TODO（`rust/tests/secure_message.rs:61-63`）
  说明健壮性仍有缺口，这类输入应在前置检查层被 A 类拦截，而不是落入密码学路径。

### 4.3 方案对既有防护的净影响评估

- 明文内容保护：**不降低**。防线“非 SUCCESS 不交付”保持不变，且本方案把它从
  隐含纪律升级为显式分类不变量。
- 调用兼容性：**完全保留**。C ABI、两阶段协议、成功路径、既有异常的可捕获性均不变；
  变化仅限错误出口的归类与对外文案。
- 长度/结构 oracle：由“C 类不得外泄”的纪律闭合；这是统一错误消息 alone 做不到的增量。
- 时序侧信道：本方案**不主张**解决它；第 3.2 节已将其列为未经测量的开放问题，
  需独立的测量工作驱动，避免把错误归一误当成时序防护。

---

## 附：关键证据索引

| 事实 | 位置 |
|---|---|
| 解密前置参数检查 | `src/themis/secure_message.c:107-116` |
| EC 解密两阶段，第一次仅探测长度 | `src/themis/secure_message_wrapper.c:512-526` |
| RSA 第一次探测用硬编码 `"123"`，不碰私钥 | `src/themis/secure_message_wrapper.c:349-367` |
| RSA OAEP 私钥解密仅在第二次 | `src/themis/secure_message_wrapper.c:374-380` |
| Seal 解密长度推断不认证 | `src/themis/secure_cell.c:76-92` |
| 长度仅取自 token 头部 16B 之后的 uint32 | `src/themis/sym_enc_message.h:159-170` |
| GCM 标签验证唯一位置 | `src/soter/openssl/soter_sym.c:426-439`（BoringSSL 同构 `src/soter/boringssl/soter_sym.c:427-439`） |
| 标签失败 → THEMIS_FAIL | `src/themis/sym_enc_message.c:115-117` |
| Context Imprint 无认证，SUCCESS 也可能是垃圾 | `src/themis/secure_cell.c:285-302`；`rust/tests/secure_cell.rs:120-139` |
| 错误码与原因错位的实证 | `src/wrappers/themis/rust/tests/secure_message.rs:45-70` |
| Go 错误折叠、真实码丢弃 | `gothemis/message/message.go:138-174` |
| JNI 全失败 → null → 空异常 | `jni/themis_message.c:198-217` |
| 历史超长缓冲兼容（验签容忍尾部冗余） | `src/themis/secure_message_wrapper.c:166-190` |
