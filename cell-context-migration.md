# Secure Cell 上下文绑定与模式迁移分析报告

- 分析对象：Themis `0.15.0`（分支 `task/675`，提交 `dc37d03`）
- 代码范围：`src/themis/secure_cell.c`、`src/themis/sym_enc_message.c`、`src/themis/secure_cell_seal_passphrase.c`、`src/themis/sym_enc_message.h`、`src/soter/soter_kdf.c`、`src/soter/openssl/soter_sym.c`、`include/themis/secure_cell.h`，以及各语言封装（Python `scell.py`、Rust `secure_cell.rs`）
- 验证方式：静态阅读 + 用本仓库构建的 `libthemis.a`/`libsoter.a` 编写独立探针实测（探针位于仓库外 `/tmp/cell-demo/`，未改动项目代码）
- 场景设定：同一应用用 Secure Cell 保存"带租户 ID 与记录 ID 的加密对象"，并在三种模式之间迁移，要求旧密文保持可读且不扩大认证范围

---

## 1. 执行摘要（先看结论）

1. **只有 Seal 与 Token Protect 能把"对象身份（租户/记录上下文）"与"明文真实性"共同绑定**。二者是同一套 AES-256-GCM AEAD 代码，user context 同时进入密钥派生（KDF 输入）和 GCM 的 AAD，GCM 认证标签对密文与 AAD 一并做完整性认证。
2. **Context Imprint（CI）只做保密、不做认证**。它是确定性 AES-256-CTR，无 IV 随机性、无认证标签；context 只决定 IV，篡改密文或调换上下文时解密**仍返回成功**，输出静默变为垃圾明文或被定向改写。它对身份的"绑定"仅是密钥学上的混淆，不构成可验证的认证。
3. **业务身份成立始终是应用协议层的责任**。即便在 Seal 模式下，密码学也只证明"持有相同主密钥与相同 context 字节串的人产生了该密文"；context 与租户/记录的对应关系、context 字节的规范化、防重放/行交换的业务裁决，都由应用保证。CI 模式下连明文真实性都需要应用自行兜底。
4. **混用模式没有密码学互操作性，只有格式上的偶然可解析性**。CI 能"吃下"任意等长字节（包括 Seal 密文）并返回垃圾明文且不报错；Seal/TP 会拒绝 CI 密文。模式区分必须由应用自己存储。
5. **推荐迁移目标：Seal（master key）**，对旧 CI 数据走"只读兼容 + 惰性重封装"，对旧 Seal/TP 数据原地保持信任。旧 CI 数据在重封装前**不新增、也不假装具备认证性**，从而不扩大认证范围。

---

## 2. 三种模式的实际机制（基于代码）

### 2.1 分发层：`secure_cell.c`

| API | 实际调用 | 底层算法 |
|---|---|---|
| `themis_secure_cell_encrypt_seal` | `themis_auth_sym_encrypt_message`，并把认证令牌前置拼接进同一缓冲区（`secure_cell.c:22-65`） | AES-256-GCM |
| `themis_secure_cell_encrypt_token_protect` | 同一个 `themis_auth_sym_encrypt_message`，但认证令牌作为独立输出 `context` 返回（`secure_cell.c:220-241`） | AES-256-GCM |
| `themis_secure_cell_encrypt_context_imprint` | `themis_sym_encrypt_message_u`（`u` = unauthenticated，`secure_cell.c:266-283`） | AES-256-CTR |
| `..._seal_with_passphrase` | PBKDF2-SHA256（314110 次迭代，16 字节盐）派生后走同一 GCM 流程（`secure_cell_seal_passphrase.c`） | AES-256-GCM |

关键事实：**Seal 与 Token Protect 是同一份认证加密代码、同一个令牌格式**（`sym_enc_message.h:36-42` 的格式图明确写出"cut here to get Token Protect mode"）。区别仅在令牌与密文是拼在一起还是分开存储。

### 2.2 Seal / Token Protect：context 的双重绑定

加密路径 `themis_auth_sym_encrypt_message_`（`sym_enc_message.c:262-356`）：

1. **密钥派生绑定**：`themis_auth_sym_derive_encryption_key` → `themis_sym_kdf`，KDF 输入为 `(master_key, 标签 "Themis secure cell message key", kdf_context=消息长度, user_context)`（`sym_enc_message.c:217-260`、`29-51`）。context 不同 → 派生出的 GCM 密钥不同。
2. **AAD 绑定**：`themis_auth_sym_plain_encrypt` 中先 `soter_sym_aead_encrypt_aad(ctx, user_context, ...)` 再加密正文（`sym_enc_message.c:68-74`），最终由 OpenSSL `EVP_CTRL_GCM_GET_TAG` 取出 16 字节标签（`soter_sym.c:368-384`）。GCM 标签覆盖密文与 AAD。
3. **随机 IV**：每次 `soter_rand(iv, 12)`（`sym_enc_message.c:313`），同一明文两次加密产生不同密文。
4. 令牌结构（`sym_enc_message.h:97-157`）：`alg(4) | iv_len(4) | tag_len(4) | msg_len(4) | iv(12) | tag(16)`，共 44 字节开销；解密时先校验 `hdr.message_length == encrypted_message_length`（`sym_enc_message.c:422-424`），GCM 验签失败返回 `THEMIS_FAIL`。

因此，context（即租户/记录身份）被**两处独立机制**绑定：派生密钥不同 + AAD 标签不同。任一字节不符，GCM 验签必然失败。

### 2.3 Context Imprint：只有保密，没有认证

路径 `themis_sym_encrypt_message_u`（`sym_enc_message.c:658-687`）：

1. 消息密钥仅由 `(master_key, 消息长度)` 经 KDF 派生（`themis_sym_derive_encryption_key`，`sym_enc_message.c:556-578`）——**与 context 无关**。
2. IV 由 `(master_key, 标签 "Themis secure cell message iv", context)` 经 KDF 确定性派生（`themis_sym_derive_encryption_iv`，`sym_enc_message.c:604-617`）。源码注释直说："Context Imprint mode needs to be completely deterministic. That's why it has lower security than Seal or Token Protect."
3. 算法是 AES-256-CTR（`secure_cell_alg.h:88-93`），**无 GCM、无标签、无 MAC**；密文与明文等长，无任何头部。
4. context 强制非空（`sym_enc_message.c:631-632`），但解密端不做任何比对——它只是重新派生出同一个 IV。
5. CTR 是流密码：密文翻转 1 位 → 明文对应位翻转，且没有任何机制能发现。

Rust 封装的官方文档对此毫不含糊（`secure_cell.rs:1651-1653, 1765-1767`）：

> "In Context Imprint mode no authentication token is computed or verified. This means that integrity of the data is not enforced ... the returned message might not be the original one even if it has been decrypted 'successfully'."

### 2.4 Soter KDF 的绑定性质

`soter_kdf`（`soter/soter_kdf.c:28-145`）本质是单次 `HMAC-SHA256(master_key, 计数器 || label || 0x00 || context...)`。它是 PRF：不同 context 产生不可关联的输出，但 **HMAC 的单向性不等于认证**——CI 模式下没有任何 MAC 值被存储或复核，KDF 在这里只承担"把 context 混入 IV"的角色。

---

## 3. 实测证据

用仓库静态库实测（Themis 0.15.0，OpenSSL 后端），完整输出由 `/tmp/cell-demo/cell_probe.c`、`cell_migration.c` 复现：

| 探针 | 实测结果 |
|---|---|
| Seal 加密 33 字节明文 | 77 字节（+44：16 头 + 12 IV + 16 标签），同一明文两次加密密文不同（随机 IV） |
| Seal 篡改密文末字节后解密 | `THEMIS_FAIL(11)`，拒绝 |
| Seal 用错误 context 解密 | `THEMIS_FAIL(11)`，拒绝 |
| TP 密文长度 | 与明文等长（33 字节），令牌独立 44 字节；篡改密文**或**令牌均 `FAIL` |
| CI 密文长度 | 与明文等长（33 字节），无头部无标签 |
| CI 确定性 | 同 key+message+context 两次加密**逐字节相同** |
| CI 密文翻转 1 位后解密 | **返回 SUCCESS**，明文对应位被改写：`acme` → `acle`，无任何报错 |
| CI 用错误 context 解密 | **返回 SUCCESS**，输出 33 字节垃圾，与原文不同但无错误信号 |
| Seal 密文喂给 CI 解密器 | **返回 SUCCESS**，输出垃圾（CI 不做任何格式校验） |
| CI 密文喂给 Seal 解密器 | `THEMIS_FAIL`（头部/标签校验失败） |
| 行交换攻击（同库两条记录，context 分别为 `record=1/2`） | Seal：交换后用 record=1 解密 → `FAIL`；CI：交换后用 record=1 解密 → SUCCESS + 垃圾明文 |
| 口令模式 Seal | 5 字节明文 → 75 字节（+70：多出 16 字节盐与 PBKDF2 上下文） |

---

## 4. 三类结论（按要求分层）

### 4.1 第一层：格式可读（syntactic readability）

只回答"字节能否被某种 API 解析、长度是否保持、头部是否自洽"，**不蕴含任何安全保证**。

| 事实 | 结论 |
|---|---|
| Seal 输出 = 44 字节认证令牌 + 等长 GCM 密文，单缓冲区 | 可自描述：解密端靠令牌内 `message_length` 切分（`secure_cell.c:76-103`） |
| TP 输出 = 等长密文 + 独立 44 字节令牌，二者分开存储 | 密文长度保持，但**令牌丢失即永久不可解密**（密钥派生依赖消息长度等字段，且无标签无法验真） |
| CI 输出 = 与明文严格等长的裸 CTR 流，无头部、无算法标识、无版本号 | 格式上可读但**不可自识别**：任何等长字节都是"合法 CI 密文"，CI 解密器永远不会因为内容格式报错 |
| 三种模式的字节流互不包含模式标识 | **模式判别是应用的存储责任**：必须在记录旁保存 mode/version 字段，不能靠试探解密来区分（CI 试探永远"成功"） |
| 口令版令牌比密钥版多 26 字节（盐 + PBKDF2 参数） | 密钥版与口令版格式不同，但同样可由令牌头部解析 |
| `SCELL_COMPAT`（默认关闭，`Makefile:379-381`） | 仅在编译期开启时额外兼容 Themis 0.9.6 的错误 KDF（64 位长度字段）；属于格式兼容垫片，不改变现格式安全属性 |

### 4.2 第二层：密码认证（cryptographic authentication）

回答"库是否对明文真实性与 context 绑定给出可验证的密码学保证"。

| 保证 | Seal（密钥/口令） | Token Protect | Context Imprint |
|---|---|---|---|
| 机密性 | ✅ AES-256-GCM | ✅ AES-256-GCM | ✅ AES-256-CTR（确定性，见下） |
| 明文完整性/真实性 | ✅ GCM 16 字节标签，篡改即 `FAIL` | ✅ 同左（标签在令牌内） | ❌ 无任何标签/MAC，篡改后解密仍 SUCCESS |
| context 被认证绑定 | ✅ 同时进入 KDF 与 GCM AAD，错 context 即 `FAIL` | ✅ 同左 | ❌ 仅决定 IV；错 context 不报错，输出垃圾 |
| 语义安全（随机化） | ✅ 每消息随机 12 字节 IV | ✅ 同左 | ❌ 确定性：同 key+context+明文 → 同密文，等同位置泄露相等前缀，且 CTR 密钥流复用使 `C1⊕C2 = P1⊕P2` |
| 防密文互换/拼接 | ✅ 标签 + 长度字段双重校验 | ✅ 同左（但令牌与密文必须成对，交换令牌会被标签拒绝） | ❌ 流密码可逐位定向篡改（实测 `acme→acle`） |
| 抗行交换（同库不同 context） | ✅ 实测拒绝 | ✅ 同源码保证 | ❌ 实测静默返回错误明文 |
| 身份与真实性"共同绑定" | **✅ 本场景唯一满足项** | **✅ 同左** | ❌ 只混淆、不认证 |

补充：Seal/TP 的保证前提是主密钥（或口令）未泄露、GCM 单次 IV 不重复（库内随机 IV 已处理）。CI 还额外要求"每次加密使用不同 context"以缓解确定性与密钥流复用——Rust 文档（`secure_cell.rs:1659-1660`）明确建议如此，但这是使用约束而非强制机制。

### 4.3 第三层：业务身份成立（business identity）

回答"解密成功后，应用能否据此认定该对象属于租户 X 的记录 Y"。**这一层全部属于应用协议，库不替你裁决。**

1. **context 与身份的映射是应用定义的**。库看到的只是字节串；把 `acme|42` 解释为"租户 acme 的 42 号记录"、规定分隔符、编码（UTF-8）、大小写与空白规范化，都是协议设计。Seal/TP 保证的是"该字节串与密文被同一密钥认证绑定"，不保证该字节串在业务上正确。
2. **context 的可得性与防篡改存储是应用责任**。若 context 存放在攻击者可写的列中，攻击者可以把 context 与密文整体替换为另一组合法数据（重放/整行替换），GCM 验签仍会通过。防重放需要版本号、单调标记或行级访问控制配合。
3. **CI 模式下业务身份还需额外承担完整性兜底**。由于库不报错，应用必须在解密后自行校验明文结构（固定 schema、内部 HMAC、冗余字段、记录 ID 与请求上下文比对等），且要清楚该兜底的强度取决于应用设计，不等于 AEAD。
4. **多租户隔离不是 context 单独提供的**。所有租户共用同一 master_key 时，context 绑定防止的是"同库内密文跨 context 搬运"；租户级密钥分离仍是更强的隔离手段，属于密钥管理协议。
5. **TP 模式多出一项应用责任**：令牌与密文的配对存储。两者分开存放后，应用必须保证取回的是同一对；库能拒绝错配（实测），但不会帮你找到正确令牌。

---

## 5. 混用模式与兼容旧密文时的信任变化

### 5.1 混用模式

- **不存在跨模式密码学兼容**。三种模式算法（GCM vs CTR）、输出布局（带令牌 vs 裸流）完全不同，密文不能互通。
- **存在危险的单向"宽容"**：CI 解密器接受任意等长输入并返回 SUCCESS。若应用用"先试 CI、失败再试 Seal"的方式自动判别模式，那么任何数据在 CI 路径上都不会失败，判别逻辑永远走错分支且无异常——这会把垃圾明文注入业务层。**模式必须显式标记，禁止试探式解密。**
- 同一 master_key 跨模式使用在密码学上没有直接交叉危害：虽然两者的消息密钥派生使用同一 KDF 标签（`"Themis secure cell message key"`），但 KDF 输入构成不同——Seal/TP 把 `user_context` 作为第二个 context 缓冲并入派生气泡（`sym_enc_message.c:247-256`），CI 的消息密钥只绑定消息长度、context 仅进入独立的 `"Themis secure cell message iv"` 派生（`sym_enc_message.c:556-617`），输出密钥因而相互独立。但 CI 的确定性密钥流仍是整条链路的最弱环节：一旦同 context 加密两条等长明文，其异或即可被离线分析；建议新模式独立使用版本化的 context 命名空间（如加 `v2|` 前缀）做域分离。

### 5.2 兼容旧密文时的信任边界

| 旧数据来源 | 旧数据实际具备的保证 | 兼容读取时允许声称的信任 | 禁止的做法 |
|---|---|---|---|
| 旧 CI 密文 | 仅机密性；无完整性、无身份认证、确定性 | 仅"可还原出历史明文"；身份认定必须依赖应用层校验 | 禁止把 CI 解密成功当作"验真通过"；禁止在重封装前让新业务逻辑依赖其真实性 |
| 旧 Seal/TP 密文 | 机密性 + 完整性 + context 认证 | 信任级别与新数据相同，可原样保留 | 无需重封装；不要在转换中丢失原 context 字节 |
| 0.9.6 旧 KDF 密文（仅 `SCELL_COMPAT` 构建可读） | 同上，算法等价 | 同左 | 兼容垫片只用于读取，新写路径绝不能再产出旧格式 |

核心原则：**兼容性只解决"读得出"，不提升"信得过"的级别**。旧 CI 密文在被 AEAD 重封装之前，其认证范围保持为空——应用必须显式记录这一状态，而不是让统一接口把所有解密成功都呈现为同等可信。

### 5.3 迁移本身引入的新风险点

1. 重封装窗口期内同一对象存在两份密文（旧 CI + 新 Seal），需要版本字段与原子更新，避免回退到旧副本。
2. 重封装时若 context 字符串构造规则发生变化（哪怕只是分隔符变化），新密文的 AAD 与旧 context 不再是同一字节串；需把"context 规范化规则"纳入版本协议冻结。
3. 若主密钥同时轮换，旧 CI 数据需要旧密钥先解、新密钥再封，密钥轮换与模式迁移应分两步执行，避免一次性变更导致不可归因的失败。

---

## 6. 迁移方案：保持旧数据可读，且不扩大认证范围

### 6.1 目标模式选择

- **默认选 Seal（master key）**：单缓冲区、自带认证、context 经 KDF+AAD 双重绑定，满足"对象身份与明文真实性共同绑定"的核心诉求，应用侧存储最简单。实测 44 字节固定开销。
- 仅当存储列严格禁止膨胀时选 **Token Protect**：安全强度与 Seal 等同（同一 AEAD），但需为令牌建独立存储并保证配对，增加应用协议复杂度。
- **不再用 Context Imprint 承接新数据**。仅当存在无法改造的定长遗留存储且短期不能扩列时，才允许 CI 继续存在，并强制：每对象唯一 context、应用层独立完整性校验、列入技术债清单。
- 人机记忆的口令场景才用 passphrase 版 Seal；机器间存储统一用随机 master key（口令版 +70 字节开销且每次解密承担 314110 轮 PBKDF2）。

### 6.2 记录格式（应用协议建议）

在密文旁新增两个明文字段（不要把它们塞进 context 里指望库保护其真实性——context 不回显）：

```
record = {
  version:   uint8,        // 1 = legacy CI, 2 = Seal(master key), 3 = TP ...
  ctx_id:    bytes,        // context 的规范化身份串，如 "acme|rec|42"，与密文同事务写入
  payload:   bytes         // v1: 裸 CI 密文(等长)；v2: Seal 单缓冲区；v3: 密文，令牌另列
  auth_state: enum         // NONE(仅v1历史数据) / AEAD_VERIFIED(v2/v3)
}
```

context 构造规则随 `version` 冻结：v2 起统一前缀做域分离，例如 `v2|acme|rec|42`，与旧 CI 的 context 字节不再混用。

### 6.3 读取路径（按版本显式分派，禁止试探）

```
v1 (legacy CI):
  1. 用 CI API + 旧 context 规则解密 → 得到明文（库只保证机密性）
  2. 执行应用层结构校验（schema/内部校验值/记录 ID 与请求租户比对）
  3. 标记 auth_state = NONE：本次响应不得把该对象作为"已认证数据"参与安全决策
  4. 触发惰性重封装（见 6.4），失败不阻断读取，留待重试
v2 (Seal) / v3 (TP):
  1. 用对应 API + 版本对应 context 解密；GCM 失败立即拒绝并告警
  2. 解密成功即 auth_state = AEAD_VERIFIED，身份绑定在密码层成立
  3. 仍执行业务层授权检查（库不负责"该用户能否访问该租户"）
```

### 6.4 写入与惰性重封装

1. **所有新写、更新写一律 Seal**，version=2，context 用冻结的 v2 规则。
2. 旧 CI 记录在**每次被读取且校验通过后**惰性重封装：CI 解密 → 应用校验 → Seal 加密（同一 master_key，新 context 规则）→ 同事务替换 payload、更新 version 与 auth_state。实测该往返可行（36 字节 CI → 80 字节 Seal，身份篡改被 GCM 拒绝）。
3. 后台对账任务扫描长期未被访问的 v1 记录批量重封装，设置截止日期；到期后 v1 路径降级为只告警不解密，最终移除 CI 调用。
4. 重封装是单向状态机 `NONE → AEAD_VERIFIED`，**绝不允许反向**；任何解密错误都不得自动回退到 CI 路径重试（防止 5.1 的"CI 永远成功"吞掉真实告警）。
5. 旧 Seal/TP 数据不需要重封装；如涉及密钥轮换，先封后切、分步上线。

### 6.5 该方案如何满足"不扩大认证范围"

- 旧 CI 数据的认证状态被显式标注为 `NONE`，接口层不允许把它呈现为已认证；重封装前没有任何代码路径声称其真实性——认证范围没有被兼容性扩大。
- 新 Seal 数据的认证范围**精确等于** GCM 标签实际覆盖的内容：密文全文 + context 字节串。应用协议中所有超出该范围的断言（租户归属、授权、防重放）仍由业务层独立实施，不把 AAD 误当作业务授权令牌。
- 迁移完成后，系统的实际信任边界以最终采用的 Seal（或 TP）模式为准：**"同 master_key + 同 context 字节串认证的密文"**，再叠加应用层的身份映射与授权协议。

---

## 7. 结论速查表

| 问题 | 答案 |
|---|---|
| 哪种模式能共同绑定对象身份与明文真实性？ | **Seal 与 Token Protect**（同一 AES-256-GCM，context 同时进 KDF 与 AAD） |
| Context Imprint 是否认证身份？ | **否**。context 只派生 IV；错 context、篡改密文均静默成功，仅提供机密性且为确定性加密 |
| 哪些保证属于应用协议？ | context 的身份语义与规范化、模式/版本标记、防重放与整行替换、CI 数据的应用层完整性兜底、TP 令牌配对、租户授权 |
| 模式间密文能否互通？ | 不能。CI 可"解析"任意字节但输出垃圾且不报错，故必须显式存储模式，禁止试探解密 |
| 旧 CI 数据怎么兼容？ | 只读 CI 路径 + 应用层校验 + 惰性重封装为 Seal；重封装前认证状态标注为无，不提升信任级别 |
| 迁移后的信任范围依据什么？ | 实际采用的 Seal/TP 的 GCM 认证范围（密文 + context 字节），业务身份结论另由应用协议成立 |

---

## 附：代码依据索引

- 模式分发：`src/themis/secure_cell.c:22-65`（Seal 拼接）、`220-264`（TP 分离）、`266-302`（CI 调 `_u` 系列）
- AEAD 加密与 AAD：`src/themis/sym_enc_message.c:53-88`、`262-356`；`src/soter/openssl/soter_sym.c:360-384`
- GCM 验签失败路径：`src/themis/sym_enc_message.c:446-508`
- CI 确定性 IV 与无认证：`src/themis/sym_enc_message.c:556-578`（密钥仅绑定长度）、`604-617`（IV 绑定 context）、`619-786`
- 令牌格式：`src/themis/sym_enc_message.h:32-170`
- 口令派生：`src/themis/secure_cell_seal_passphrase.c:57-141`、`304-366`
- KDF 构造：`src/soter/soter_kdf.c:28-145`
- 算法常量：`src/themis/secure_cell_alg.h:56-93`（GCM 256/12B IV/16B tag；CTR 256/16B IV）
- 0.9.6 兼容垫片（编译期开关）：`src/themis/sym_enc_message.c:199-215, 463-496, 761-782`；`Makefile:376-381`
- 封装层无附加认证（直通 C API）：`src/wrappers/themis/python/pythemis/scell.py:244-288`
- 官方无认证声明：`src/wrappers/themis/rust/src/secure_cell.rs:1641-1693, 1758-1768`
