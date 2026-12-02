# KDF 上下文与域分离分析：Themis Secure Session 的 Soter 派生链、兼容性限制与升级方案

- 分析对象：Themis（C/C++ 核心 + 各语言绑定）Secure Session 通信协议与 Soter `soter_kdf()`
- 代码基线：分支 `task/702`，提交 `dc37d03`（*update list of supported debian/ubuntu versions (#1059)*），`VERSION=0.15.0`，CHANGELOG 顶部为 Unreleased（含 0.15.1 之后的主干快照）
- 分析日期：2026-12-02
- 验证环境：Linux x86_64（小端）、gcc、系统 OpenSSL（`/usr/include/openssl/evp.h`）、`make soter_static themis_static` 全量构建通过；另用独立 Python（`hmac`/`hashlib`，`python3 -I`）与直接编译真实 C 源文件的测试桩双向复算
- 产物约定：本报告只新增 `kdf-context-separation.md`；所有数值结论均来自下列代码引用或本次实际运行的复算

---

## 1. 结论速览

1. **Soter KDF 是一个单轮 HMAC-SHA-256 的 ZRTP 风格 KDF**（`src/soter/soter_kdf.c:28`）。实际送入 HMAC 的字节串是：

   ```
   00 00 00 01 || label(不含 NUL 的 ASCII 字节) || 0x00 || context[0] || context[1] || ...
   ```

   输出为该 HMAC 摘要的前 `L` 字节，`1 ≤ L ≤ 32`；**RFC 6189 形式中的尾部长度字段 `L` 被有意省略**（`src/soter/soter_kdf.c:116-119`）。该构造与仓库自带测试向量、Go 参考实现向量、以及本次独立 Python 复算三者逐字节一致。

2. **Secure Session 的四个流量用途派生**（`src/themis/secure_session_utils.c:319-391`）使用**同一个 HMAC 密钥** `session_master_key`（32 B）和**同一个上下文**——`session_id` 的 4 字节原生内存表示——用途之间的域分离**完全依赖 4 个不同的英文标签字符串**：

   | 用途 | 标签（逐字） | 输出长度 | 落入字段 |
   |---|---|---:|---|
   | 客户端→服务器流量密钥 | `Themis secure session client key` | 32 | `client.out_cipher_key` / `server.in_cipher_key` |
   | 服务器→客户端流量密钥 | `Themis secure session server key` | 32 | `server.out_cipher_key` / `client.in_cipher_key` |
   | 客户端方向初始序号 | `Themis secure session client initial sequence number` | 4 | `out_seq`/`in_seq`（`uint32_t`） |
   | 服务器方向初始序号 | `Themis secure session server initial sequence number` | 4 | 同上 |

   客户端/服务器通过 `is_client` 分支互换标签角色，双方各自算出全部四组值并按方向对调使用。

3. **三个输入维度提供的域分离是不对称的**：
   - **标签**提供强而完整的用途/方向分离（HMAC 输入不同 → PRF 输出独立），但它是**公开、无版本号、无长度框架的冻结常量**，不承载协议版本或上下文身份；改标签即改写密钥调度，与所有已部署对端和已保存会话硬不兼容。
   - **上下文结构**提供每会话绑定，但多段 context 是**无长度前缀、无分隔符的裸拼接**（本次用真实 C 代码实证 `[AA BB CC DD]` 与 `[AA BB][CC DD]` 派生结果完全相同）；流量密钥的上下文只有 4 字节、且由 `key=NULL` 的**非标准隐式 XOR 路径**产生的 32 位 `session_id` 充当，它是公开关联标识，不是有密码学强度的上下文身份。完整协商 transcript 只通过 ECDH 共享秘密、签名覆盖的段顺序和这个截断 SID 间接进入密钥链。
   - **输出长度**只做摘要截断，**不进入 KDF 输入**，因此不提供任何域分离；同一 `(key,label,context)` 下 `L=4` 的结果就是 `L=32` 结果的前 4 字节（已实证）。当前因为每个用途都有独立标签且子 32 字节输出只用作计数器而非密钥，前缀嵌套没有造成实际问题，但长度绝不能被当作用途分隔手段。

4. **公开派生标识与秘密流量密钥的责任在现状中是清楚的，但文档化程度不足、且存在两个工程隐患**：`session_id`（公开、明文出现在每个数据帧头、32 位、可公开复算）只负责解复用与上下文关联；`session_master_key`（秘密，源自 P-256 ECDH + 标签 KDF）是根密钥；两个 `out/in_cipher_key`（秘密 AES-256-GCM）负责单向流量保护。隐患是：(a) 数据面 GCM **未使用 AAD**，明文帧头中的 SID/IV/序号没有被 AEAD 显式绑定；(b) SID/序号的 KDF 输出按主机序 memcpy 进 `uint32_t` 再以大端编码上线，**跨端序对端能完成握手并算出相同密钥，却会在数据帧的 SID 解复用/序号窗口处失败**（主流目标均为小端，属潜在问题）。

5. **兼容性限制的根源**是现有"可读格式"没有版本协商位：握手外层是固定 4CC `TSPM` 容器且对 tag 做精确匹配（`src/themis/secure_session.c:341`），数据帧是无 magic/无版本的裸布局（`TSWM` 标签宏定义了但从未使用，`src/themis/secure_session_message.c:27`），持久化是固定布局的 `TSSC` 容器（`src/themis/secure_session_serialize.c`）。握手消息也没有可安全追加的扩展 TLV 位置——签名长度被推断为"ECDH 容器之后的全部剩余字节"，并整体送入 `EVP_DigestVerifyFinal`。

6. **升级建议（本报告第 8 节给出完整规范）**：把 v1 密钥调度与全部标签**冻结为永久遗留 profile**，新协议 v2 采用"**v1 握手字节不变作为通用引导 + 在 v1 已认证加密通道内带内升级到 v2**"的主路径（新-旧对端继续走 v1，新-新对端协商出由**长度框架化的完整协商 transcript 哈希 `ctx_id_v2`** 背书的上下文身份），v2 用 HKDF-SHA256（或新增带长度框架与尾部长度绑定的 `soter_kdf2`）按"版本化命名空间 + 用途枚举 + 方向 + 输出长度"派生独立密钥，并使用带 `TSW2` magic 与 AAD 绑定的新帧；公开的 `session_id_v2/ctx_id` 只承担标识与上下文责任，秘密 IKM/PRK/流量密钥承担全部保密责任。未来主版本再走"`TSP2` 版本化首消息 + 旧 tag 回退"的双栈路径。本次已用真实库验证了 v1 全流程、双向回声和 `TSSC` 保存/加载恢复，可作为双栈互操作测试的基线。

---

## 2. 分析范围与代码地图

| 关注点 | 文件 | 关键位置 |
|---|---|---|
| KDF 原语实现（核心） | `src/soter/soter_kdf.c` | `soter_kdf()` 定义于 `:28-145`；隐式密钥 `:66-81`；HMAC 消息拼装 `:88-114`；省略长度注释 `:116-119`；截断 `:126-131` |
| KDF 接口契约 | `include/soter/soter_kdf.h` | `soter_kdf_context_buf_t` `:60-64`；参数文档与 `output_length ∈ [1,32]` `:75,:97-109`；key=NULL 不安全警告 `:85-88` |
| HMAC 纯 C 实现 | `src/soter/soter_hmac.c` | 标准 HMAC（基于 `soter_hash_*`），`:37-216` |
| 后端差异 | `src/soter/openssl/soter_kdf.c`、`src/soter/boringssl/soter_kdf.c` | 仅实现 `soter_pbkdf2_sha256`；`soter_kdf()` 本身后端无关 |
| 会话密钥调度（方向标签） | `src/themis/secure_session_utils.c` | `secure_session_derive_message_keys()` `:319-391`；MAC/GCM 辅助 `:147-288` |
| 会话结构与常量 | `src/themis/secure_session_t.h`、`src/themis/secure_session_utils.h` | `TSID/TSPM` tag `:27-29`；`session_id`/master/keys/seq 字段 `:46-55`；密钥长度 `utils.h:27-32`；帧辅助尺寸 `:73-76` |
| 握手状态机 | `src/themis/secure_session.c` | 标签常量 `:31-32`；client hello `:171-262`；server accept `:307-508`；client proceed（SID/MK 派生）`:510-765`；server finish（SID/MK 派生与 MAC 验证）`:767-938`；client finish `:940-1008` |
| 数据帧封装/解封装 | `src/themis/secure_session_message.c` | 帧布局 `:41-45`；wrap `:35-96`；unwrap/序号与时间窗 `:98-249`；未使用的 `TSWM` `:27` |
| 会话持久化 | `src/themis/secure_session_serialize.c` | `TSSC` 布局注释 `:28-53`；save `:58-108`；load 先重派生再覆盖序号 `:110-164` |
| 对端材料拷贝 | `src/themis/secure_session_peer.c` | `secure_session_peer_init()` 拷贝 id/签名公钥/ECDH 容器 `:34-70` |
| 容器格式 | `src/soter/soter_container.h` |  packed 头 `tag[4] + size(BE32) + crc(BE32)`，共 12 B，`:25-32` |
| KDF 测试向量 | `tests/soter/soter_kdf_test.c:143-162`、生成器 `tests/soter/test_vectors/soter_kdf.go` | ZRTP 风格向量 |
| 跨语言参考实现 | `docs/reference-implementation/soter/soter-kdf.go`、`soter-kdf_test.go` | Go 版逐字节同构实现与两组多段向量 |
| 会话集成测试模式 | `tests/themis/themis_secure_session.c` | 共享内存 transport 回调 + 客户端/服务器驱动模式 `:98-161` |

> 说明：官方所有语言绑定（JNI/Java、Objective-C/Swift、Go cgo、Python、Ruby、PHP、C++ 等）都构建并链接同一个 C 核心；仓库内没有第二份 Secure Session 密钥调度实现。`docs/reference-implementation` 只复刻了 Soter 容器/KDF/算法层。因此 C 核心中的标签与字节编码就是事实上的跨语言协议契约。

---

## 3. Soter KDF 的实际派生构造（可复算）

### 3.1 字节级算法

`soter_kdf(key, key_length, label, context, context_count, output, output_length)` 的真实计算流程（`src/soter/soter_kdf.c:28-145`）：

1. 参数校验：`label != NULL`、`output != NULL`、`output_length ∈ [1,32]`（运行时在 HMAC final 后以 `output_length > out_length(=32)` 再次拦截，`:126-129`）；`key==NULL` 时要求 `key_length==0`，进入隐式密钥分支（见 3.3）。
2. `label_length = strlen(label)`——标签是 NUL 结尾 C 字符串，**标签字节中不可能含 NUL**。
3. 以 `key` 为 HMAC 密钥创建 **HMAC-SHA-256** 上下文（`:83`）。
4. 依次向 HMAC 写入（即被哈希的消息 `T`）：

   | 顺序 | 字节 | 代码 |
   |---|---|---|
   | ① 固定计数器 | `00 00 00 01`（4 B；复用初始化为 `{0,0,0,1}` 的 `out` 缓冲前 4 字节） | `soter_kdf.c:38,89` |
   | ② 标签 | `label` 的 `strlen` 个字节（**无长度前缀**） | `:95` |
   | ③ 分隔符 | 单个 `0x00`（此时 `out[0]` 仍为初始化的 0，故传 `out,1`） | `:101` |
   | ④ 上下文段 | 按数组顺序把每个 `context[i].data[0..length)` **裸拼接**；`data==NULL` 的段跳过 | `:107-114` |

   即：

   ```text
   T = 0x00000001 ‖ label_bytes ‖ 0x00 ‖ C_0 ‖ C_1 ‖ … ‖ C_{n-1}
   digest = HMAC-SHA256(K = key, message = T)          # 恒为 32 字节
   output = digest[0 : output_length]                   # 直接 memcpy 前缀
   ```

5. 不做计数器迭代（计数器恒为 1），不追加输出长度；输出是单个 HMAC 摘要的前缀截断。

### 3.2 与 RFC 6189（ZRTP KDF, §4.5.1）的异同

代码与文档自称"similar to ZRTP KDF defined by RFC 6189 4.5.1"（`include/soter/soter_kdf.h:78-79`），测试生成器写出的公式是 `KDF(KI, label, context, L) = HMAC(KI, i || label || 0x00 || context || L)`（`tests/soter/test_vectors/soter_kdf.go:38-54`）。对应关系：

- 保留：32 位大端计数器 `i=1` 前缀、`label ‖ 0x00` 分隔、context 拼接、HMAC-SHA-256。
- **省略：尾部的长度绑定 `L`**。C 源码注释明确："Here RFC 6189 also appends `out_length` as big-endian 32-bit integer. Soter KDF historically did not do this."（`src/soter/soter_kdf.c:116-119`）；Go 生成器注释同样说明 "Here ZRTP KDF appends 'length', but Soter KDF omits it"（`soter_kdf.go:49`）。
- 后果：输出长度不参与域分离（见 5.3），且该 KDF 不是严格意义上的 RFC 6189 KDF，跨实现复算必须按 Soter 的省略形式，不能套用带 `L` 后缀的 ZRTP 公式。

### 3.3 `key=NULL` 的隐式密钥路径（会话 SID 派生在用）

当调用方不传密钥时（`secure_session.c:646` 与 `:853` 派生 `session_id` 正是此路径），`soter_kdf` 先构造一个 32 字节"隐式密钥"（`src/soter/soter_kdf.c:66-81`）：

```text
K' = 0x00 × 32
memcpy(K', label, min(32, strlen(label)))          # 标签前缀拷入
for 每个 context 段 C_i:
    for j in 0 .. min(32, len(C_i))-1:
        K'[j] ^= C_i[j]
K = K'  (key_length = 32)
```

随后仍走 3.1 的 HMAC 流程（HMAC 消息里照样包含完整标签与**完整** context 段）。头文件对此路径的定性非常直白：以非秘密参数派生的密钥 **"are insecure and must not be used to exchange any secret data"**（`include/soter/soter_kdf.h:85-88`）。在 Secure Session 中该路径仅用于生成**公开的 32 位会话标识**（输出 4 字节），不用于保护任何秘密；真正的根密钥 `session_master_key` 来自 ECDH 共享秘密的显式密钥 KDF（见 4.2）。

### 3.4 可复算验证：向量、脚本与本次实测

**(a) 仓库官方向量**（`tests/soter/soter_kdf_test.c:143-162`，由 Go 生成器产出）：

```text
K       = AD EA DB EE 01 02 03 04                          (8 B)
label   = "ZRTP KDF test vectors"                           (21 B)
context = 43 83 F3 27 0E 11                                 (6 B)
T (32 B)= 00 00 00 01
          5A 52 54 50 20 4B 44 46 20 74 65 73 74 20
          76 65 63 74 6F 72 73            # "ZRTP KDF test vectors"
          00
          43 83 F3 27 0E 11
```

期望输出（L=1/2/4/8/16/32，互为前缀）：

```text
L=1  : 93
L=2  : 93 F1
L=4  : 93 F1 61 F7
L=8  : 93 F1 61 F7 D0 86 BA 6D
L=16 : 93 F1 61 F7 D0 86 BA 6D 02 FB 0A 24 BF 5E 7C 45
L=32 : 93 F1 61 F7 D0 86 BA 6D 02 FB 0A 24 BF 5E 7C 45
       32 27 7E F9 1C 4F B4 F2 90 68 0E 3F 4D F5 E5 92
```

本次验证做了两层独立复算，均逐字节命中：

1. 独立 Python（不依赖 Themis）：

```python
import hmac, hashlib
def soter_kdf(key, label, contexts, L):
    msg = b"\x00\x00\x00\x01" + label.encode() + b"\x00" + b"".join(contexts)
    return hmac.new(key, msg, hashlib.sha256).digest()[:L]

K = bytes.fromhex("ADEADBEE01020304")
T = soter_kdf(K, "ZRTP KDF test vectors", [bytes.fromhex("4383F3270E11")], 32)
assert T.hex().upper() == ("93F161F7D086BA6D02FB0A24BF5E7C45"
                            "32277EF91C4FB4F290680E3F4DF5E592")
```

2. 直接编译**真实 C 源文件**（`src/soter/soter_kdf.c` + `soter_hmac.c` + openssl 后端 `soter_hash.c`/`soter_wipe.c`，链接 `-lcrypto`）写测试桩调用 `soter_kdf()`，六个长度输出与上表完全一致。

**(b) Go 参考实现的多段向量**（`docs/reference-implementation/soter/soter-kdf_test.go`）也用同一 Python 公式复算命中：显式密钥向量输出 `d5f5be45fd6eab6dcbf93c21c3d2d1e3e888fa20ef38f2f4a121c196382342dd`；`key=nil`、context 为两段 `["2020-12-20","11:18:24"]` 的隐式向量输出 `cf9846b8026c5b76a0641aa85f4152ff02c15ad45b726c6e578be52afdfd6930`。这同时验证了"多段裸拼接"在参考实现与 C 核心间的一致性。

---

## 4. Secure Session 的实际调用链

### 4.1 线格式与容器

- Soter 容器头为 packed 12 字节：`char tag[4]` + `uint32 size`（**网络大端**，语义为"数据长度 + 头长"）+ `uint32 crc`（`src/soter/soter_container.h:25-32`；CRC 为 `soter_crc32`）。
- 握手外层容器 tag 固定为 `TSPM`（`THEMIS_SESSION_PROTO_TAG`，`secure_session_t.h:29`）；内嵌对端身份容器 tag 为 `TSID`（`:27`）；ECDH 临时公钥本身是带 `EC_PUB_KEY_PREF` tag 的 Soter 密钥容器；持久化会话状态容器 tag 为 `TSSC`（`secure_session_serialize.c:26`）。
- 数据帧（`secure_session_wrap`，`secure_session_message.c:35-96`）**不是容器、没有 tag**，内存布局为：

  ```text
  offset 0   : session_id      uint32 大端，4 B，明文
  offset 4   : iv              16 B，每帧 soter_rand 随机（CIPHER_MAX_BLOCK_SIZE=16）
  offset 20  : 加密区起点（原地加密）:
               length uint32 BE (= M + 12) ‖ seq uint32 BE ‖ timestamp uint64 BE (time(NULL)) ‖ message[M]
  尾部       : GCM auth tag 16 B
  ```

  辅助尺寸 `WRAP_AUX_DATA = 4+16+4+4+8+16 = 52`（`secure_session_utils.h:73`）。实测 28 B 消息 → 80 B 帧、17 B → 69 B、13 B → 65 B，均吻合。`#define THEMIS_SESSION_WRAP_TAG "TSWM"`（`secure_session_message.c:27`）**全仓无任何引用**。

### 4.2 三次握手中的派生与多段协商上下文

握手是"签名认证的临时 ECDH + 转录绑定"结构。以下段顺序经逐行核对（客户端与服务器两侧必须一致，本次端到端运行也证实双方得到相同 SID/MK/密钥）：

**消息 1 — 客户端 Hello**（`secure_session_generate_connect_request`，`secure_session.c:171-262`）

```text
TSPM 容器 { TSID 容器(客户端 ID 原始字节) ‖ 客户端临时 P-256 ECDH 公钥容器 C_ecdh ‖ 客户端对 C_ecdh 容器字节的 ECDSA 签名 }
```

- 签名数据只有 1 段：`sign_data[0] = C_ecdh 容器完整字节`（`:227-240`）。
- 生成后置 `is_client=true`、状态机切到 `secure_session_proceed_client`（`:253-254`）。
- 本次实测消息长度 145 B，tag 字节确认为 `TSPM`。

**消息 2 — 服务器响应**（`secure_session_accept`，`:307-508`）

1. 校验外层 `TSPM` tag 精确相等（`:341`）、容器长度与 CRC（`:345-352`）；解析 `TSID`、客户端 ECDH 容器、尾部签名（签名长度 = proto 数据末地址 − 签名起点，即"ECDH 容器之后的全部字节"，`:373-375`）。
2. 通过回调 `get_public_key_for_id(客户端 ID)` 取得客户端长期 EC 公钥容器（`:376-382`），验证消息 1 签名（`:396-402`）。
3. `secure_session_peer_init` 把客户端 ID、签名公钥、ECDH 容器**拷贝**进 `session_ctx->peer`（`secure_session_peer.c:42-69`）。
4. 构造消息 2：`TSPM { TSID(服务器 ID) ‖ S_ecdh(服务器临时公钥容器) ‖ 服务器签名 }`；签名覆盖 **4 段规范顺序**（`:459-481`）：

   ```text
   sign_data = [ S_ecdh容器, C_ecdh容器(收到的拷贝), S_id(服务器 ID 负载), C_id(客户端 ID 负载) ]
   ```

   即"响应方临时公钥在前、发起方在后；本方 ID 在前、对端 ID 在后"。

**消息 3 — 客户端 Finish**（`secure_session_proceed_client`，`:510-765`）

1. 客户端用同样 4 段顺序验证服务器签名（`:606-621`）：`[S_ecdh(收到), C_ecdh(自己重新导出), S_id(peer_id 负载), C_id(we.id)]`，与服务器签名输入逐字节对应。
2. 初始化 `peer`（服务器材料拷贝，`:623-632`）。
3. **派生会话 ID**——`key=NULL` 隐式路径，标签 `Themis secure session unique identifier`（常量 `:31`），4 个上下文段被显式重排为**发起方优先的规范转录顺序**（`:634-655`）：

   ```text
   SID = soter_kdf(NULL, 0,
                   "Themis secure session unique identifier",
                   [ C_ecdh(本机导出), S_ecdh(线上容器), C_id(we.id), S_id(peer ID 负载) ],
                   4, &session_ctx->session_id, 4)
   ```

   输出 4 字节经 `memcpy` 直接落入 `uint32 session_id`（`soter_kdf.c:131`）。
4. 用本机 ECDH 私钥与 `S_ecdh` 做 P-256 ECDH，得到共享秘密（`:659-666`）。
5. **派生主密钥**（`:668-680`）：

   ```text
   MK = soter_kdf(ECDH_shared_secret, shared_secret_length,
                  "Themis secure session master key",
                  [ &session_id, 4 ],          # 注意：是 uint32 的原生内存 4 字节
                  1, session_master_key, 32)
   ```

6. 客户端对消息 3 的 ECDSA 签名复用同一 4 段数组 `[C_ecdh, S_ecdh, C_id, S_id]`（`:683-728`）——**SID 的派生输入正是客户端签名、服务器验签覆盖的那份转录**。
7. 用 MK 对 `[peer.ecdh_key（即拷贝的 S_ecdh 容器）, &session_id(4 B)]` 计算 HMAC-SHA256（32 B），追加在签名之后（`:731-747`）。消息 3 实际为 `TSPM { ECDSA 签名 ‖ MAC(32) }`，本次实测 115 B。

**消息 4 — 服务器确认**（`secure_session_finish_server`，`:767-938`；客户端 `secure_session_finish_client` `:940-1008`）

1. 服务器先查询 MAC 长度（HMAC-SHA256 = 32），据此把消息 3 数据切成"签名 ‖ MAC"（`:807-815`）。
2. 用 4 段 `[C_ecdh(peer 拷贝), S_ecdh(本机导出), C_id(peer.id), S_id(we.id)]` 验证客户端签名（`:822-842`）——与客户端签名顺序一致。
3. 服务器做 ECDH（`:844-851`），并用**相同标签、相同 4 段顺序**派生 SID（`:853-862`），再用 `[&session_id,4]` 上下文派生 MK（`:864-876`）。两侧 SID/MK 一致由本次端到端运行证实。
4. 验证客户端 MAC：服务器计算输入为 `[S_ecdh(本机导出), &session_id]`（`:878-892`），对应客户端 MAC 输入 `[session_ctx->peer.ecdh_key（=S_ecdh 拷贝）, &session_id]`（`:733-744`）。**两个握手 MAC 用"哪一方的临时公钥放在第一段"实现角色绑定**。
5. 服务器计算自己的确认 MAC，输入 `[C_ecdh(peer 拷贝), &session_id]`（`:894-909`），生成仅含 32 B MAC 的消息 4（`TSPM` 容器，实测 44 B），随后调用 `secure_session_derive_message_keys()` 派生四组流量材料（`:918`），状态置 NULL（ESTABLISHED）。
6. 客户端收到消息 4，用 `[本机重新导出的 C_ecdh, &session_id]` 验 MAC（`:971-990`），通过后同样调用 `secure_session_derive_message_keys()`（`:992`），协商完成。

**证据链小结**：长期签名密钥经应用回调按 ID 解析（Themis 不内置证书/PKI，信任模型由应用管理）；ECDSA 签名把"双方 ID + 双方临时 ECDH 公钥容器 + 规范段顺序"绑定到长期身份；P-256 ECDH 提供临时共享秘密；SID 是该转录的公开 32 位派生摘要；MK 把 ECDH 秘密与 SID 上下文混合；流量密钥再由方向标签 + SID 从 MK 派生。

### 4.3 会话密钥调度（方向标签 + 多段上下文的实际落点）

`secure_session_derive_message_keys()`（`src/themis/secure_session_utils.c:319-391`）是题述"把方向标签与多段协商上下文交给 Soter 派生不同用途密钥"的直接代码：

```c
soter_kdf_context_buf_t context = { (const uint8_t*)&(session_ctx->session_id),
                                    sizeof(session_ctx->session_id) };   // 4 B, 原生序

if (session_ctx->is_client) {
    out_key_label = "Themis secure session client key";
    in_key_label  = "Themis secure session server key";
    out_seq_label = "Themis secure session client initial sequence number";
    in_seq_label  = "Themis secure session server initial sequence number";
} else { /* 四个标签整体对调 */ }

soter_kdf(master_key, 32, out_key_label, &context, 1, out_cipher_key, 32);
soter_kdf(master_key, 32, in_key_label,  &context, 1, in_cipher_key,  32);
soter_kdf(master_key, 32, out_seq_label, &context, 1, &out_seq, 4);
soter_kdf(master_key, 32, in_seq_label,  &context, 1, &in_seq,  4);
```

注意三点：

- 四次调用的 HMAC 密钥都是同一个 32 B `session_master_key`，context 都是同一个 4 B SID；**唯一的差异输入是标签字符串和输出长度**（而长度不进消息）。
- 双方都派生全部四组值；客户端 `out_*` 对应"客户端发送方向"，服务器侧通过 `is_client=false` 让自己的 `out_*` 使用 `server` 标签——于是 `client.out_cipher_key == server.in_cipher_key`，反之亦然（本次 harness 用 `memcmp` 断言通过）。
- 序号派生的 4 个原始字节被 `memcpy` 进 `uint32_t out_seq/in_seq`；之后 wrap 时 `htobe32(out_seq)` 上线、unwrap 时 `be32toh` 解码比较（`secure_session_message.c:71,193,201`）。

同一 KDF 原语的其他调用方（说明标签命名空间是全库共享的）：Secure Cell/Secure Message 对称层使用标签 `"Themis secure cell message key"`（30 字符）与 `"Themis secure cell message iv"`（29 字符），context 为两段 `[context, context2]`（`src/themis/sym_enc_message.c:25-46`）；Secure Cell 口令模式另有自己的 context 拼装与 PBKDF2 路径（`secure_cell_seal_passphrase.c`）。

### 4.4 数据面如何使用这些派生结果

- 流量加密固定 **AES-256-GCM**（`SOTER_SYM_AES_GCM | SOTER_SYM_256_KEY_LENGTH`，`secure_session_utils.c:224`），密钥为 32 B 方向密钥，IV 为每帧随机 16 B。
- **会话代码从未调用 `soter_sym_aead_encrypt_aad()`**（该 API 存在于 `include/soter/soter_sym.h:302`）；`encrypt_gcm` 中传给 create 的 `NULL,0` 是 `salt/salt_length`（`secure_session_utils.c:224-230`）。因此 GCM 认证覆盖的只是被加密的 `length‖seq‖ts‖message` 流与尾部 tag，**明文帧头的 SID、IV 本身、长度字段的明文位置……**（长度/序号/时间戳在加密区内）——其中 SID 与 IV 不在 AAD 中：篡改 SID 会在解复用处被拒（`:149`），篡改 IV 会使 GCM 校验失败，但协议没有把公开标识显式绑定进 AEAD。
- 接收侧策略：SID 必须精确相等（`:149-151`）；序号允许相对期望值 ±8（`SEQ_MAX_DIFF`，`:30,201-204`）；时间戳允许 ±86400 秒（`TS_MAX_DIFF`，`:33,206-209`）；解密后 `in_seq = seq`（`:240`）。这是一种带宽松窗口的重放/乱序容忍，不是严格 anti-replay 缓存。

### 4.5 持久化（save/load）与历史会话

`secure_session_save()` 写 `TSSC` 容器，数据区 48 B（`secure_session_serialize.c:55-56,84-105`）：

```text
session_id(BE32) | is_client(BE32) | session_master_key(32 B 裸拷贝) | out_seq(BE32) | in_seq(BE32)
```

加 12 B 容器头，本次实测 `sl=60`。`secure_session_load()` 先清零上下文、读字段，**先调用 `secure_session_derive_message_keys()` 用保存的 MK + SID 重算出四组密钥与 KDF 初始序号，再用 blob 中的 `out_seq/in_seq` 覆盖**（`:149-159`，注释明确说明顺序原因）。实测：保存客户端（已发送 1 条消息，`out_seq` 从派生初值 +1）→ load 到全新结构 → 重算密钥与原会话逐字节相同、`out_seq` 恢复为推进后的值 `3465571522` → 用恢复的会话 wrap 消息，原服务器成功 unwrap，**保存/加载恢复互通通过**。

> 责任边界提示：`TSSC` 只靠容器 CRC32 防损坏，**不加密**；MK 以明文形式落盘，其机密性依赖应用对存储的保护（这是现有 API 的既定契约，升级时应在文档中重申或提供加密存储选项）。

### 4.6 真实运行记录与独立复算（本次生成的可发布向量）

为避免只做纸面推断，本次用仓库源码完整构建了静态库（`make soter_static themis_static -j4` 退出码 0），编写测试桩通过 `themis_gen_ec_key_pair` 生成两对真实 P-256 密钥、用回调按 ID 返回对端公钥，直接驱动 `secure_session_generate_connect_request` + 三次 `secure_session_unwrap`，并做双向回声与 save/load 恢复。一次本地随机运行记录如下（密钥为本次随机生成，可作为公开复算向量；不同运行 ECDH 随机不同，但下列值之间的派生关系固定）：

```text
role            : client (is_client=1)，OpenSSL 后端，x86_64 小端
session_id      : 数值 0x23CA9114
SID 上下文字节  : 14 91 CA 23          # 即 &session_id 在小端主机上的 4 字节内存
session_master  : 633E05CCF553B5D2C71EB5B8A50C68304411B2443B48323793883248076A1BCD
client out key  : 1B152A68D24AC4DBF25EB255FA8FDF686A8C5FB637725B1D1A228552854012AE
                  (= server in_cipher_key，AES-256-GCM，客户端→服务器)
client in key   : C43B3C98E91248F45ADB674CACBE98EDFDAF5AACD74846C27CC4336C91CE9AA5
                  (= server out_cipher_key，服务器→客户端)
client out_seq  : 原始 4 字节 C1 6C 90 CE → 小端 uint32 = 0xCE906CC1 = 3465571521
client in_seq   : 原始 4 字节 76 31 DF 07 → 小端 uint32 = 0x07DF3176 = 132067702
```

用 3.4 的独立 Python 公式，以 `MK` 为 HMAC 密钥、`14 91 CA 23` 为唯一 context，复算四个用途，**全部与 C 结构体内存值逐字节一致**：

```text
OK  client out_cipher_key  1B152A68...4012AE   (label "Themis secure session client key", L=32)
OK  client in_cipher_key   C43B3C98...9CE9AA5  (label "Themis secure session server key", L=32)
OK  client out_seq raw     C16C90CE             (label "...client initial sequence number", L=4)
OK  client in_seq raw      7631DF07             (label "...server initial sequence number", L=4)
```

例如客户端→服务器密钥的完整 HMAC 输入（41 B，可直接复算）：

```text
00 00 00 01
54 68 65 6D 69 73 20 73 65 63 75 72 65 20 73 65 73 73 69 6F 6E
20 63 6C 69 65 6E 74 20 6B 65 79            # "Themis secure session client key" (32 B)
00
14 91 CA 23                                  # session_id 原生 4 字节
```

复算脚本（保存为 `repro.py` 即可运行，无需 Themis）：

```python
import hmac, hashlib, struct

def soter_kdf(key: bytes, label: str, contexts, out_len: int) -> bytes:
    msg = b"\x00\x00\x00\x01" + label.encode("ascii") + b"\x00" + b"".join(contexts)
    return hmac.new(key, msg, hashlib.sha256).digest()[:out_len]

mk  = bytes.fromhex("633E05CCF553B5D2C71EB5B8A50C68304411B2443B48323793883248076A1BCD")
sid = bytes.fromhex("1491CA23")
assert soter_kdf(mk, "Themis secure session client key", [sid], 32).hex().upper() == \
       "1B152A68D24AC4DBF25EB255FA8FDF686A8C5FB637725B1D1A228552854012AE"
assert soter_kdf(mk, "Themis secure session server key", [sid], 32).hex().upper() == \
       "C43B3C98E91248F45ADB674CACBE98EDFDAF5AACD74846C27CC4336C91CE9AA5"
assert soter_kdf(mk, "Themis secure session client initial sequence number", [sid], 4).hex().upper() == "C16C90CE"
assert soter_kdf(mk, "Themis secure session server initial sequence number", [sid], 4).hex().upper() == "7631DF07"
print("session schedule reproduced")
```

---

## 5. 三维域分离评估

### 5.1 标签（label）提供的域分离

**提供的分离（强）**

- 在 HMAC-SHA256 安全假设下，不同标签使被哈希消息不同，从而在同一 MK 下产出相互独立的派生密钥；这是当前调度中**唯一**的用途/方向分离机制。
- 方向分离是协议安全的关键属性：客户端发送密钥使用 `client key` 标签、接收使用 `server key` 标签，服务器角色互换。两个方向密钥不同、序号空间也各自独立派生，使"把收到的密文反射回发送方"这类反射攻击无法直接复用同一密钥/IV/序号。
- 标签采用统一产品前缀与自然语言用途，构成一个扁平但可辨识的命名空间，把 Secure Session、Secure Cell 等子系统的派生在源码层面区分开。
- 标签是 NUL 结尾 C 字符串，而编码中标签后紧跟唯一一个 `0x00` 分隔符；对**编译期固定的字面量标签**，标签/上下文边界在单次 KDF 调用内无歧义。

**不提供或弱化的分离**

- **无版本/算法/角色结构**：标签里没有协议版本（v1/v2）、KDF 算法、AEAD 套件或显式方向枚举；`"Themis secure session client key"` 同时隐含了"协议=Secure Session、版本=历史所有版本、方向=客户端发送、用途=流量密钥、长度=32"五重信息，但全部压在一个不可解析的字符串里。
- **公开且冻结**：标签随开源代码和所有二进制分发，任何人都能读出；它的安全职责只是"域分离参数"，不是秘密、不是认证凭证。
- **无长度框架**：标签本身没有长度前缀，边界依赖 C 字符串约定与 `0x00` 分隔。当前调用点标签全是代码内常量、不受消息输入控制，因此不可被攻击者利用；但 `soter_kdf()` 是公开 API，若未来用攻击者可控字符串作标签或在新协议中复用该编码，缺乏自描述框架会埋下编码歧义。
- **变更即不兼容**：标签是事实上的线协议常量。分两类失效（均可由代码路径推断）：
  - 改 `unique identifier` 或 `master key` 标签：SID 字节变化 → MK 的 context 变化 → MK 不同 → 握手消息 3/4 的 HMAC-MAC 校验失败，**握手直接失败**（新老对端无法建立会话）。
  - 只改四个流量标签：握手 MAC 仍通过（MAC 用 MK 与转录段，不经过流量标签），但建立后 GCM 密钥不一致，**首条数据消息即认证失败**。
  - 改标签还会使所有已保存的 `TSSC` 会话在 load 后重算出不同密钥（load 依赖同一套标签与 context 字节），历史会话恢复失效。

### 5.2 上下文结构（context）提供的域分离

**提供的分离**

- 四个流量派生都混入 4 B SID，使密钥调度与具体会话标识绑定：即使密钥根相同（实际不会，见下），不同 SID 的派生结果也不同；SID 同时是数据帧明文解复用键，形成"帧头标识 ↔ KDF 上下文"的对应。
- 握手阶段的多段上下文不是随意拼接：SID/MK/MAC/签名使用的段数组遵循统一的发起方优先顺序，且 SID 的 4 段输入正是客户端签名、服务器验签的转录（4.2），因此上下文与**有长期签名背书的协商证据**在结构上对齐。
- MK 的 HMAC 密钥是 ECDH 共享秘密（每会话新建临时 P-256 密钥对，`secure_session_init` 中 `soter_asym_ka_gen_key`，`secure_session.c:131`），所以即使忽略 SID，不同会话的根密钥也由 ECDH 秘密区分；这是当前上下文分离之外的一道更强的秘密层。

**不提供的分离 / 结构缺陷（均有实证或代码依据）**

1. **段边界无框架，拼接可歧义**。context 数组各段仅按 `data/length` 依次 `hmac_update`，没有长度前缀、类型标签或分隔符。本次用真实 C 代码验证：

   ```text
   context = [AA BB CC DD]                 -> 80ACAB551DC45606...04AC4FE
   context = [AA BB] + [CC DD]（两段）      -> 80ACAB551DC45606...04AC4FE  （IDENTICAL）
   ```

   即 KDF 输入对"同一段字节流的切分方式"不敏感。当前 Secure Session 的调用点要么 `context_count=1`（流量/MK 派生），要么段边界由容器解析和固定代码顺序确定、双方一致，所以**没有现实互操作故障**；但原语层面不提供结构化域分离，任何把可变长度字段拆成多段的新用途都可能产生跨布局等价输入。
2. **会话身份只有 32 位且来自弱路径**。`session_id` 是 `key=NULL` 隐式 XOR 密钥 + 单轮 HMAC 的前 4 字节，本质是公开转录的截断摘要，碰撞空间约 2³²，且隐式密钥构造本身被头文件标注为 insecure。它适合做解复用/关联标识，**不适合充当"有证据的上下文身份"的唯一载体**：它不是完整 transcript 哈希、不绑定协议版本/算法套件、也没有长度框架。
3. **流量 KDF 的上下文不包含完整协商上下文**。`derive_message_keys` 只拿到 SID；双方 ID、ECDH 公钥、签名、算法等对流量密钥的影响是间接的（经 ECDH 秘密进 MK、经 SID 进 context）。这在密码学上可接受（MK 已绑定 ECDH 与 SID），但从"依据有证据的上下文身份区分用途"的升级目标看，缺少一个显式、完整、可复算的 `context identity`。
4. **原生字节序编码**。context 取 `&session_id` 的 4 字节内存而非规范大端编码。对"握手期由 KDF 输出 memcpy 填充"的 SID 而言，这 4 个字节在任意端序主机上都相同（memcpy 按地址递增写字节），所以**跨端序握手与密钥派生本身一致**；但 SID 随后被当作数值做 `htobe32` 上线（`secure_session_message.c:92`）、TSSC 用 BE 持久化（`secure_session_serialize.c:87,140`），派生序号也被 memcpy 进 `uint32` 后再按主机序解释并 BE 编码（4.4）。在大端对端上，同一批摘要字节的数值解释不同，导致数据帧 SID 比较（`:149`）与序号窗口（`:201`）失败。结论：**协议事实假设所有对等点同端序（现实中 x86/ARM 小端全覆盖，故为潜伏问题）**；v2 应统一使用规范大端/长度框架编码并把这一点写入规范。
5. **上下文不携带协议版本**，新老协议若共用 KDF 命名空间，无法仅凭 context 区分 profile。

### 5.3 输出长度（output length）提供的域分离

- 它的全部作用是选择 HMAC-SHA256 32 字节摘要的前 `L` 字节，并把 API 限制在 1..32（`soter_kdf.h:97-109`、`soter_kdf.c:126-129`）。对 AES-256 密钥 `L=32` 恰好取满；对序号 `L=4`。
- **`L` 不参与 HMAC 消息**（RFC 6189 的尾部长度被省略，见 3.2），所以长度不是域分离输入。本次真实 C 代码实证：同一 `(MK, label="Themis secure session client key", ctx=SID)` 下，`L=4` 输出 `1B152A68` 正是 `L=32` 输出 `1B152A68D24A...` 的前缀（harness 打印 `L4 == prefix(L32)`）。
- 因此"用不同输出长度派生不同用途"在该 KDF 下只会得到**相关的嵌套密钥**，而不是独立密钥。当前调度安全是因为：四个用途各有独立标签；且唯一的 `L<32` 输出是两个初始序号（用作计数器初值，不是密钥、不参与加解密）。这一约定没有被代码强制（没有断言"序号派生不得被当作密钥"），属于依赖调用纪律的安全边界。
- 升级含义：v2 若沿用单 HMAC 截断风格，必须把 `L` 框架化进输入（RFC 6189 式 `‖ u32be(L)` 或明确 `L` 的单位），或改用 HKDF-Expand（按 `info` 分离用途、按 `L` 扩展），并坚持"不同用途 = 不同 info/label"，长度只决定取多少字节。

### 5.4 域分离矩阵（现状）

| 派生关系 | 标签不同？ | 上下文不同？ | 输出长度不同且入输入？ | 实际独立性来源 | 评价 |
|---|---|---|---|---|---|
| client key vs server key | 是（方向字符串） | 否（同 SID） | 否（都 32；长度不入输入） | 标签 | 充分（标签唯一且固定） |
| 流量 key vs 初始 seq | 是（用途字符串） | 否 | 是（32 vs 4）但**长度不入输入** | 标签；seq 非密钥 | 安全，但靠用途纪律 |
| 不同会话的同名 key | 标签相同 | SID 不同（4 B） | 否 | SID context + **ECDH 秘密不同导致 MK 不同** | 充分（MK 层） |
| SID 派生 vs MK 派生 | 是 | 段结构不同（4 段 vs 1 段） | 4 vs 32 | 标签 + 密钥路径不同（隐式公钥 vs ECDH 秘密） | 合理；SID 路径本身弱但只产公开值 |
| Secure Session vs Secure Cell 同名原语 | 标签前缀不同 | 段数/内容不同 | 视调用 | 标签命名空间 + 各自密钥 | 合理 |
| 同输入不同切分的 context | 相同 | 字节流相同、分段不同 | 相同 | —— | **原语层面不可区分**（已实证），当前调用点无触发 |
| 同输入不同 L | 相同 | 相同 | 长度不入输入 | —— | **输出嵌套相关**（已实证），当前无密钥/计数器混用 |

### 5.5 相邻但影响升级设计的观察

- 握手 MAC 比较使用 `memcmp`（`verify_mac`，`secure_session_utils.c:199`），长度固定 32；理论上的短电路计时在网络协议场景下难以利用，但 v2 建议统一常量时间比较。
- 数据帧无 AAD（4.4），公开 SID/IV 未被 AEAD 绑定；v2 应把帧头标识、方向、序号纳入 AAD。
- 时间戳窗口长达 1 天且序号窗口 ±8，配合无状态 GCM IV（随机 16 B）提供的是粗粒度抗重放；v2 可改为显式计数器 IV + 接收窗口/缓存。

---

## 6. 公开派生标识与秘密流量密钥的责任划分（现状与 v2 原则）

| 材料 | 可见性 | 密码学角色 | 明确承担的责任 | 明确**不**承担的责任 |
|---|---|---|---|---|
| KDF 标签字符串 | 公开（源码、二进制可读） | 域分离参数 | 声明用途/方向/产品命名空间，进入 KDF 输入 | 不是秘密；不是认证器；不可随会话协商改变（v1） |
| 协商上下文段（双方 ID、ECDH 容器等） | 线上公开（ID/公钥容器在握手消息中明文） | 转录证据 | 经签名与 ECDH 成为密钥派生的上下文与认证依据 | 自身不提供机密性；完整性由 ECDSA 签名保证 |
| `session_id`（u32，SID） | 公开；每数据帧前 4 字节明文 | 公共派生标识 | 传输解复用、会话关联、KDF context 分量、TSSC 字段 | 不是密钥、不是授权凭证；32 位空间不抗碰撞搜索；其派生路径不要求保密 |
| ECDH 共享秘密 | 秘密（P-256，每会话临时） | 协商密钥 | 作为 MK KDF 的 HMAC 密钥（IKM） | 不直接加密应用数据 |
| `session_master_key`（32 B） | 秘密（内存；TSSC 中明文落盘，依赖应用存储保护） | 根会话密钥 | 派生四个方向/序号材料；计算握手 MAC | 不直接用于应用数据加密 |
| `out_cipher_key` / `in_cipher_key`（各 32 B） | 秘密 | 流量密钥 | 单方向 AES-256-GCM 机密性与完整性 | 不跨方向复用；不用于握手认证；互不相同（由标签保证） |
| 派生初始 `out_seq/in_seq`（4 B） | 随 MK 派生但序号本身在帧中明文 | 计数器初值 | 让初始序号"看起来随机"（实际无安全收益） | 不是秘密；不提供重放保护本身（窗口校验才提供） |
| IV（16 B/帧） | 公开随机 | AEAD nonce | 保证同密钥下 GCM 不重用 IV | 不需要保密；v2 建议改 12 B 计数器式 nonce 并入 AAD |

**责任原则（升级方案必须保持并显式化）**：

1. **公开派生标识**（标签、用途码、context、`session_id`、v2 的 `session_id_v2`/`ctx_id`）是 KDF 的**输入身份**，可以且应当公开、可复算、规范编码；它们解决"这组密钥是为谁、什么用途、哪份协商上下文派生的"。
2. **秘密流量密钥**是 KDF 的**输出责任**，其保密性唯一来源于秘密 IKM（ECDH 共享秘密或受保护的 MK/PRK）；公开标识的复杂度或不可猜测性不能替代密钥秘密，隐藏标签也不能作为安全边界。
3. 域分离强度 = **编码无歧义性**（长度框架）× **用途/方向命名空间的唯一性与版本化** × **IKM 熵**；三者缺一，就会出现本报告指出的分段歧义、长度嵌套或标签硬编码风险。
4. 公开标识的**完整性/证据性**必须来自协议内的认证机制（v1 是 ECDSA 签名 + ECDH；v2 在此基础上把完整转录哈希化为 `ctx_id` 并绑定策略），而不是来自 KDF 本身。

---

## 7. 现有"可读格式"下的兼容性限制

这里的"可读格式"指当前协议刻意采用的可检视编码：ASCII 四字符标签（`TSID/TSPM/TSSC`，保留未用的 `TSWM`）、packed 容器（BE 长度 + CRC32）、源码中可读的英文用途标签，以及有 Go 参考实现和固定测试向量的 KDF 字节格式。它带来的兼容性边界如下：

1. **没有版本协商机制，tag 是精确门控**。服务器入口 `secure_session_accept` 第一处协议判断就是 `memcmp(proto_message->tag, "TSPM", 4)`，不匹配直接 `THEMIS_INVALID_PARAMETER`（`secure_session.c:341-343`）；CRC/长度校验随后。新增 `TSP2` 首消息给旧库会被直接拒绝，且错误发生在任何密钥逻辑之前。
2. **状态机与消息形状硬编码**。四个 state handler 分别假定消息布局（容器内嵌 `TSID` + EC 容器 + 尾部签名/MAC）；数据面假定"首 4 字节 SID + 16 B IV + 固定头"。没有版本字段可供新解析器分叉。
3. **握手消息没有安全的扩展位**。签名长度由"proto 数据长度 − 签名起点"推断（`secure_session.c:373-375` 等），签名缓冲区是 ECDH 容器之后的全部尾部，验签走 `EVP_DigestVerifyFinal(ctx, signature, signature_length)`（`src/soter/openssl/soter_verify_ecdsa.c:118`）。在签名后追加扩展字节会改变送入验签的 DER 缓冲区长度与边界（即使个别 OpenSSL 版本对尾部宽容，也不应依赖）；在签名覆盖区内插入字段则会改变被签转录。因此"静默追加 TLV 让旧端忽略"在当前结构下不可行。
4. **标签/上下文编码是跨实现契约**。所有官方绑定共用 C 核心；Go 参考实现逐字节复制了 KDF 且带固定向量；任何第三方审计/实现都可能钉住这些英文字符串与 `00000001‖label‖00‖ctx` 编码。单方面修改 = 与整个已部署生态断链，也使跨语言互操作向量失效。
5. **持久化格式无版本号**。`TSSC` 只有 tag 没有 format version；load 的正确性依赖 v1 标签调度永久存在。升级若替换调度，必须能识别并继续加载旧 `TSSC`（本次已验证当前 load→derive→覆盖序号→恢复发送的链路可用）。
6. **端序假设**（5.2-4）：跨端序数据互通在现状下不成立；任何 v2 规范都应统一大端/长度框架，顺带消除该隐患。
7. **时间/序号策略是宽松窗口**，升级若收紧（严格计数/缓存）需考虑与旧对端的混跑期——但混跑期按定义走 v1 帧，v2 帧只在新-新协商后出现，互不影响。
8. **历史互通的硬要求**：升级后的库必须仍能 (a) 作为客户端/服务器与仅支持 v1 的旧版本完成完整三次握手并收发消息；(b) 加载旧版本写出的 `TSSC` 会话并继续与旧对端通信；(c) 复现本报告第 3、4 节的全部向量。这些应成为 CI 互操作测试的固定夹具。

---

## 8. 升级方案：保留历史会话互通的 v2 上下文身份与密钥调度

### 8.1 设计目标

- **G1 历史互通（硬约束）**：v1 线协议、v1 标签/编码、v1 `TSSC` 持久化路径原样保留并长期维护；新库与旧库互通时行为与今天逐字节一致。
- **G2 有证据的上下文身份**：v2 不再以 32 位弱 SID 作为上下文身份，而使用**长度框架化的完整协商转录哈希 `ctx_id_v2`**，其每个输入字段都有协议内证据（长期签名覆盖的 ID/临时公钥、握手消息、版本与套件、双方随机数、v1 会话证据）。
- **G3 用途分离制度化**：版本化命名空间 + 长度前缀编码 + 显式用途/方向枚举 + 输出长度绑定；不同用途必然产生独立密钥，长度不再制造嵌套相关。
- **G4 责任清晰**：公开标识（label/purpose/sid_v2/ctx_id）只作输入身份与 demux/AAD；秘密根（IKM/PRK/MK）与流量密钥承担保密。
- **G5 可协商、可回退、可测试、防静默降级可选**。

### 8.2 推荐主路径：v1 引导 + 带内 v2 升级（方案 A）

核心思路：**v1 握手一个字节都不改，先获得与任意旧对端的互通能力和一条已认证加密通道；v2 作为该通道内的控制面升级完成协商与密钥切换。** 这样新-旧组合天然走 v1（无需旧端理解任何新字段），新-新组合在同一连接内升级到 v2。

```
新客户端                                  新服务器
  │── msg1 TSPM (v1 原样) ───────────────▶│  （旧服务器也能处理）
  │◀── msg2 TSPM (v1 原样) ──────────────│
  │── msg3 TSPM (v1 原样) ───────────────▶│
  │◀── msg4 TSPM MAC (v1 原样) ──────────│
  │         === v1 ESTABLISHED，双方持有 MK/方向密钥 ===
  │── TSPU1 升级请求（作为 v1 加密通道内的控制消息）──▶│
  │     version=2, suites, n_c(32B), policy, [可选 v2 ECDH 公钥]
  │◀── TSPU2 升级响应（v1 加密通道内）────────────────│
  │     version=2 selected, n_s(32B), [可选 v2 ECDH 公钥], 证据 MAC
  │         === 计算 ctx_id_v2 与 v2 密钥集，切换 TSW2 ===
  │── TSW2 数据帧（AAD 绑定帧头/序号）──────────────▶│
  │◀── TSW2 数据帧 ──────────────────────────────────│
```

要点与为什么兼容：

- 升级控制消息复用 `secure_session_wrap` 的 v1 AES-GCM + 序号 + 时间戳通道，因此**自带认证、完整性与抗重放**；MITM 篡改 `TSPU*` 会导致 v1 GCM/序号校验失败。控制载荷用一个保留的控制前缀（如首字节 `0x00` + `TSPU` 容器 tag）与应用数据区分，由库内部拦截，不交付应用。
- 旧对端收到无法识别的控制消息时，其 v1 实现会把它当作普通应用密文解密成功并上交给应用（或应用协议忽略）；**升级方在超时/无 `TSPU2` 响应后保持 v1**——这正是新-旧互通所需的行为。实现上应把升级设计为库 API（如 `secure_session_upgrade()`）而非自动强制，避免改变现有应用的消息流。
- 升级消息中绑定 **v1 证据**：双方计算 `v1_transcript_hash = SHA-256(canonical(m1‖m2‖m3‖m4 的完整线上容器字节))` 与 `v1_sid`（现有 4 B），纳入 `ctx_id_v2`。这样 v2 上下文与刚完成的 v1 签名/ECDH 证据是同一会话，不存在"升级通道被搬到另一条会话"的混淆。
- 可选叠加**第二次 ECDH**（推荐新部署启用 P-256 或 Soter 已支持的曲线）：`IKM_v2 = ECDH(n_c 私钥, n_s 公钥)`，使 v2 密钥独立于 v1 MK；最小实现也可直接以 `IKM_v2 = v1_MK`（或 `HKDF-Extract(salt=ctx_id_v2, IKM=v1_MK)`）作为密钥根——因为 v1 MK 已是秘密且升级通道受其保护。两种选择都写入套件协商。

降级策略（诚实说明边界）：

- 默认 `opportunistic`：尝试升级，失败/对端不支持则永久使用 v1。对"新-旧"这是正确且唯一可行的互通。
- 对安全要求高的部署提供 `require_v2`（按对端 ID/回调配置，复用现有 `get_public_key_for_id` 同款应用级信任配置）：升级失败或对端策略不匹配则中止会话。由于阻断升级在网络上与"旧对端"不可区分，**防降级必须依赖应用侧的对端能力钉扎/策略配置**，协议内只能保证升级消息本身不被篡改，不能强迫一个不支持 v2 的对端升级。`TSPU1/2` 互相通报 `require_v2` 并把双方策略字节纳入 `ctx_id_v2`，可防止新-新对等方被中间人降级到 v1 后双方误以为已升级。

### 8.3 v2 上下文身份与密钥调度规范（建议稿，可复算）

**(a) 规范的上下文身份（长度框架化，消除 5.2 的分段歧义）**

所有字段用 TLV/长度前缀编码，多段不再裸拼接：

```text
ctx_id_v2 = SHA-256(
    "THEMIS-SECURE-SESSION/CTX/v2"        # 版本化域分隔 magic（28 B）
    ‖ u16be(len(protocol)) ‖ "ThemisSecureSession" ‖ u16be(2)          # 协议名+版本
    ‖ u16be(len(role)) ‖ "initiator"       # 本方角色（发起方/响应方各算各自视角？
                                              #  建议统一用 initiator/responder 二元，
                                              #  密钥 info 再区分方向，避免双方 ctx 不一致）
    ‖ TLV(id_initiator) ‖ TLV(id_responder)            # 双方应用 ID，u16be 长度前缀
    ‖ u32be(v1_sid) ‖ v1_transcript_hash(32 B)         # v1 证据锚点
    ‖ TLV(C_ecdh_v1_container) ‖ TLV(S_ecdh_v1_container)
    ‖ TLV(n_c) ‖ TLV(n_s)                             # 升级随机数（各 32 B）
    ‖ u16be(kdf_suite) ‖ u16be(aead_suite) ‖ u16be(hash_suite)
    ‖ [可选 TLV(C_ecdh_v2) ‖ TLV(S_ecdh_v2)]
    ‖ u8be(policy_init) ‖ u8be(policy_resp)
)
```

`TLV(x) = u32be(len(x)) ‖ x`（ID/容器可能较长；随机数/哈希定长也统一走 TLV 或显式定长，规范中二选一即可，关键是**任何可变字段都有长度边界**）。该哈希的输入全部可由双方在握手后独立重建且一致（段顺序沿用 4.2 的发起方优先约定），因此它是"有证据的上下文身份"：任何字段变动（换 ID、换临时密钥、换套件、回退尝试）都会改变 `ctx_id_v2`。

**(b) 密钥派生：HKDF-SHA256（RFC 5869），用途/方向进入 info**

```text
PRK = HKDF-Extract(salt = ctx_id_v2, IKM = IKM_v2)
K(direction, purpose, L=32) =
      HKDF-Expand(PRK,
                  info = "themis/secure-session/v2"
                       ‖ u8(0x01)                       # 调度版本
                       ‖ u8(purpose)                    # 1=traffic-key, 2=control-mac, ...
                       ‖ u8(direction)                  # 1=initiator→responder, 2=responder→initiator
                       ‖ u16be(L),                      # 输出长度绑定
                  L = 32)
```

- 两个方向流量密钥用不同 `direction`，不再依赖四段英文标签的角色对调；角色到方向的映射在**一处**定义，并在派生后断言 `K(i2r) != K(r2i)`。
- 每个用途独立 `info`；需要计数器时用 `purpose=initial-seq` 单独派生（或直接取消随机初值，见 8.4），**绝不再从流量密钥截断子长度**。
- 若希望延续 Soter 自研 KDF 的形态，可新增 `soter_kdf2()`（保留 `soter_kdf()` 原实现不动）：

  ```text
  T2 = u32be(1) ‖ u16be(label_len) ‖ label
       ‖ u32be(ctx_len) ‖ ctx            # ctx 为单个规范 TLV/blob
       ‖ u32be(output_length)            # 补上 RFC 6189 式长度绑定（单位约定为字节）
  OKM = HMAC-SHA256(K, T2) 截断 L
  ```

  并在文档与测试向量中钉死字节；推荐优先采用标准 HKDF，便于跨语言与审计。

**(c) 公开标识的派生与职责**

- `session_id_v2`：建议 `u64be( random 64-bit )` 或 `ctx_id_v2[0:8]`；明文置于 `TSW2` 帧头，仅用于多会话解复用与日志关联。它**可以**由 `ctx_id` 截断得到（公开可算），但不参与 HMAC 密钥、不作为授权依据。
- `ctx_id_v2`：公开（输入均为公开 transcript + 随机数；`IKM_v2` 才是秘密），作为 HKDF salt/info 分量与 AEAD AAD 分量。
- 秘密链：`IKM_v2`（ECDH 秘密或 v1 MK）→ `PRK`（内存）→ 各方向/用途 `K`（内存，用后 `soter_wipe`）。任何公开标识都不进入 HMAC 的密钥位置。

### 8.4 v2 数据帧 `TSW2` 与 AEAD 绑定

```text
"TSW2"(4 B magic) ‖ u8 version=2 ‖ u8 flags ‖ u64be(session_id_v2)
‖ u32be(seq) ‖ nonce(12 B 推荐；或沿用 16 B) ‖ AES-256-GCM(ciphertext ‖ tag16)
```

- AAD = `magic ‖ version ‖ flags ‖ session_id_v2 ‖ seq`（可再含 `ctx_id_v2` 前 16 B），把公开标识、方向（由会话角色 + 密钥方向隐含）、序号全部纳入 GCM 认证，补上 v1 无 AAD 的缺口。
- 序号从 **0** 开始每帧 +1（不再 KDF 派生随机初值），接收侧维护严格连续或小窗口 + 位图重放缓存；nonce 用 `(固定基 ‖ seq)` 或随机但保证同密钥不重用。
- 会话内版本由 `secure_session_t` 的协商状态决定（一个 Secure Session 对应一条传输，无需在收包时嗅探 magic；magic 主要用于调试、抓包辨识与未来多路复用）。

### 8.5 持久化兼容

- 保留 `secure_session_save()`/`load()` 的 `TSSC` 路径作为 v1 存档格式（行为不变，本报告 4.5 已验证）。
- 新增 `TSS2` 容器：`tag="TSS2"` + 版本 + `session_id_v2` + `ctx_id_v2` + 持久化根（v2 PRK 或 IKM，建议与 v1 一样明确"本地存储需应用保护"，可选增加由应用密钥加密的密封层）+ 双方计数器。
- `secure_session_load()` 按容器 tag 分叉：`TSSC` → 现有 v1 重派生 + 序号覆盖；`TSS2` → 恢复 v2 调度与计数。这样历史会话文件与新会话文件都可恢复。

### 8.6 备选/长期路径：版本化首消息 + 双栈回退（方案 B）

在下一个大版本允许协议标签演进时，引入带版本头的新握手 `TSP2`：

- 新客户端首消息即携带 `magic/version`、套件列表与完整规范 transcript 字段，直接运行 v2 KDF（无需嵌套升级）；新服务器同时接受 `TSPM`（v1）与 `TSP2`（v2）。
- 旧服务器对 `TSP2` 返回 tag 不匹配错误（现状即如此）；新客户端收到失败后**销毁/重置会话并用 `TSPM` 重新发起 v1**（现有 `secure_session_connect` 的状态回退模式可参考 `secure_session.c:291-297`）。代价是新-旧连接多一次往返与一次会话重建，且需要把四个 state handler 参数化为版本化调度；收益是 v2 握手从第一消息起就有完整上下文身份，架构最干净。
- 建议：**近期落地方案 A**（改动集中、零线格式风险、完整保留互通）；**方案 B 作为 v3 协议重构**，届时可把容器头升级为显式 `magic+version`，并考虑 X25519、HKDF、严格重放等现代套件。

### 8.7 实施与测试矩阵

工程落点（供后续实现参考，本报告不修改代码）：

1. 将 `secure_session_derive_message_keys` 更名为 `..._v1` 并保留全部标签常量与编码；新增 `secure_session_kdf_v2`/HKDF 封装（可在 `src/soter` 新增 `soter_kdf2.c` 与 `include/soter/soter_kdf2.h`，复用 `soter_hmac`/hash）。
2. `secure_session_t` 增加 `uint16_t protocol_version`、v2 上下文与密钥字段（或组合一个 `secure_session_v2_state_t`），握手/数据路径按版本分派 wrap/unwrap。
3. 新增升级控制消息的构造/处理与 `secure_session_upgrade()` API；回调结构可增加能力协商/策略字段（保持旧回调二进制兼容：新字段追加在结构体末尾）。
4. save/load 增加 `TSS2` 分支与 tag 分派。
5. 测试（复用 `tests/themis/themis_secure_session.c` 的共享内存 transport 模式与本次的直接驱动桩）：
   - **原语回归**：把 3.4 的 ZRTP 向量、Go 多段向量、4.6 的真实会话向量加入 `tests/soter` 或跨语言夹具；增加"分段等价/长度前缀"差异测试，钉死 v1 编码永不改变。
   - **双栈互通**：新库（v2 能力）客户端 ↔ 当前基线库（作为冻结 v1 对端）服务器完成握手 + 双向回声 + `TSSC` 恢复；反向亦然。
   - **新-新 v2**：协商 `TSPU` → `TSW2` 回声；断言使用的是 v2 密钥与 AAD；抓包确认无 v1 流量标签出现在线（标签本就不上线，主要确认帧 magic）。
   - **持久化**：用 0.15.x 风格 `TSSC` 夹具加载并通信；`TSS2` 保存/恢复。
   - **安全负例**：篡改 `TSPU` 任一字节、重放 `TSPU`、篡改 `TSW2` AAD/帧头、`require_v2` 下模拟旧对端（不响应升级）→ 必须失败且不回退到不安全状态。
   - **端序**：若可用 qemu-user 大端或交叉编译，验证 v1 现状的 SID/序号端序现象与 v2 规范编码的一致性；至少在 CI 中用显式 BE 编码单元测试覆盖 KDF context 构造。
   - **跨语言**：用 `docs/reference-implementation` 的 Go KDF 对 v2 `soter_kdf2` 向量做独立复算（延续本报告的双实现验证方式）。
6. 文档：在 `docs/` 新增 Secure Session 协议规范页，把本报告第 3、4、8 节的字节布局、标签表、向量与版本协商状态机固化；在 `include/themis/secure_session.h` 注释中写明标签为稳定协议常量、不得修改。

### 8.8 升级方案如何满足题述目标的对照

| 题述要求 | 方案对应 |
|---|---|
| 分析实际派生及会话调用代码 | 第 3、4 节逐函数/逐调用点核对，并用真实构建 + 独立复算验证 |
| 判断标签、上下文结构、输出长度各自的域分离 | 第 5 节三维评估 + 矩阵 + 实证碰撞/嵌套 |
| 评估现有可读格式下的兼容性限制 | 第 7 节（tag 门控、无版本、无扩展位、标签契约、TSSC、端序） |
| 可复算的派生输入解释 | 3.1/3.4/4.6 给出完整字节布局、hex 输入、可运行 Python 与真实会话向量 |
| 保留历史会话互通的升级方案 | 8.2 方案 A（v1 不变引导 + 带内升级）、8.5 TSSC/TSS2、8.6 方案 B 回退 |
| 新协议依据有证据的上下文身份区分用途 | 8.3 的 `ctx_id_v2`（长度框架、绑定签名转录/v1 证据/随机数/套件/策略）+ HKDF info 用途/方向枚举 |
| 公开派生标识与秘密流量密钥责任清楚 | 第 6 节责任表 + 8.3(c)/8.4 的职责与 AAD 设计 |
| 生成 `kdf-context-separation.md` | 本文件 |

---

## 9. 本次分析的验证步骤（可重复）

报告的核心结论有两条独立复算路径：**(A)** 第 3.4/4.6 节内嵌的自包含 Python 脚本（`python3 -I` 即可，不依赖 Themis），已在本次分析中实际执行并断言通过；**(B)** 用仓库真实 C 源码与完整构建的静态库做动态验证。下面的 `harness.c`/`e2e.c` 是本次分析在工作区临时目录中编写的验证桩（不属于交付物，验证后已清理），读者可按相同源文件清单自行重建；仓库自带的 `tests/soter/soter_kdf_test.c` 与 `tests/themis/themis_secure_session.c` 是等价的官方回归入口。

```bash
# 0) 官方 KDF 向量回归（仓库自带）
#    构建后运行 tests/soter 的测试套件；向量源见 tests/soter/soter_kdf_test.c:155-162

# 1) 构建基线库（本次环境已验证通过）
make soter_static themis_static -j4

# 2) 原语层：用真实 C 源编译测试桩，复算 tests/soter/soter_kdf_test.c 的六组向量
#    （桩直接调用 src/soter/soter_kdf.c，链接 soter_hmac.c、openssl/soter_hash.c、
#      openssl/soter_wipe.c 与 -lcrypto）
gcc -std=c99 -Iinclude -Isrc harness.c \
    src/soter/soter_kdf.c src/soter/soter_hmac.c \
    src/soter/openssl/soter_wipe.c src/soter/openssl/soter_hash.c \
    -lcrypto -o harness && ./harness
# 观测：六组 ZRTP 向量逐字节命中；分段切分碰撞 IDENTICAL；L4 为 L32 前缀

# 3) 端到端：链接 build/libthemis.a build/libsoter.a，驱动真实三次握手 +
#    双向 wrap/unwrap + secure_session_save/load 恢复（本次结果 ALL E2E CHECKS PASSED）
gcc -std=c99 -Iinclude -Isrc e2e.c build/libthemis.a build/libsoter.a \
    -lcrypto -lpthread -o e2e && ./e2e

# 4) 独立复算会话密钥调度：运行本报告 4.6 的 Python 片段，四个断言全部 OK
```

复算结论汇总：

- 官方 KDF 向量：C 测试、真实 C 源测试桩、独立 Python、Go 参考向量四方一致。
- 真实 Secure Session 运行：握手双方 SID/MK/方向密钥完全一致；双向回声成功；`TSSC` 保存/加载恢复后与原服务器互通成功。
- 报告中记录的会话派生值可由任意第三方用 4.6 的脚本从公开的 MK/SID 复算——其中 MK 是本次本地随机运行的秘密（一次性、已随进程结束失效），在报告中充当可复算向量；真正的协议安全不依赖该值保密。

## 10. 关键结论一句话

现状的域分离**在 v1 固定调用纪律下是有效的**：方向与用途由唯一公开标签充分分离，会话间安全由每会话 ECDH 秘密与 SID 上下文共同保证；但 KDF 编码本身缺少长度框架与长度绑定、上下文身份只是 32 位弱公开摘要、线格式没有版本协商，因此它**不具备"按可验证上下文身份系统化区分用途"的演进能力**。升级应以**冻结 v1、双轨共存**为前提：用字节不变的 v1 握手兜底历史互通，用带内协商的 v2 引入长度框架化的完整转录身份 `ctx_id_v2` 与 HKDF 用途/方向调度，并让公开标识只做身份与 AAD、秘密密钥只承担流量保护——从而在不破坏任何历史会话的前提下，把域分离从"字符串约定"升级为"有证据、可复算、可协商的协议结构"。
