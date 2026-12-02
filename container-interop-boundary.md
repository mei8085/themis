# Themis 跨语言容器互操作边界分析报告

- 分析对象：Cossack Labs Themis 仓库（本工作区，`VERSION=0.15.0`，HEAD `dc37d03`，分支 `task/689`）
- 对照实现：
  - **实际 C 实现**：`src/soter/`、`src/themis/`（本环境用系统 OpenSSL 3.0.13 执行 `make` 全量构建成功，后端为 OpenSSL 3 路径 `src/soter/openssl/soter_*_3.c`；容器/格式层代码与后端无关）
  - **Go 参考编码**：`docs/reference-implementation/soter/`（纯 Go、无 cgo 的规范参考实现，含 `soter-container.go`、`soter-alg.go`、`soter-kdf.go`）
  - **Go 生产绑定**：`gothemis/`（cgo 薄封装，`#cgo LDFLAGS: -lthemis -lsoter`，本身不重新解释容器）
- 分析方法：逐行追踪格式代码 → 用真实 C 构建生成密钥/消息向量 → 用真实 C CRC 代码与 Go 参考解析器对同一批字节做双侧判定 → 对 12 类畸形/篡改容器和 20 类消息变异做 oracle 实测 → 用 GoThemis 端到端消费 C 向量并运行仓库自带跨语言集成测试。
- 结论性质：报告中每一条接受/拒绝规则都给出 `文件:行号` 代码依据，并附本次实测结果作为佐证。

---

## 0. 结论速览

1. **Themis 密钥容器（Soter Container）的 C 与 Go 参考编码在字节层完全兼容**：同样的 12 字节头、同样的“长度含头、大端”约定、同样的 CRC32C（Castagnoli）及其特有的字节序处理。对仓库文档中的 UEC2 固定向量，C 实算线 CRC 与 Go 参考实现都得到 `6cd56ef8`，C 校验返回成功；本次生成的 5 个真实 C 密钥容器（EC 私/压缩公/非压缩公、RSA 私/公）被 Go 解析器接受且**重新序列化后逐字节相同**（GoThemis 另生成的 EC/RSA 两对键也被同一解析器接受，见 §4.3 末）。
2. **但“Go 参考解析器解析成功”只证明第一层（成帧 + CRC 完整）**。它不校验标签语义、不校验长度矩阵、不导入密码学密钥，且对 `size < 12` 的畸形头会 **panic**（`soter-container.go:71` 的 `buffer[12:length]`）。C 的公开密钥校验门 `themis_is_valid_asym_key()` 在此之外还要求：标签前缀属于四类密钥、`实际长度 == 大端 size`、CRC 通过、标签第 4 字节（算法/尺寸身份）与精确长度矩阵匹配；之后还要经过 OpenSSL 引擎导入才证明密钥可用。
3. **存在三类容易被误判为“同一格式”的编码家族，端序约定互不相同**，跨语言服务必须分别处理：
   - Soter 密钥容器：整数字段**大端**，CRC 是“标准 CRC32C 值的小端字节序”（C 与 Go 用不同写法得到同一线字节）；
   - Secure Message 受保护消息信封：**不是 Soter 容器、没有 CRC**，头是原生结构体按**小端**内存布局直接 `memcpy`（x86_64 实测），类型常量 `0x26042620` 在线上是 `20 26 04 26`；
   - Secure Cell 认证头：4 个 `uint32` 全部**小端**（算法 ID、IV 长、tag 长、明文长），算法 ID `0x40010100` 在线上为 `00 01 01 40`。
   把 Secure Message 信封喂给 `ParseSoterContainer` 会对全部 4 种真实消息返回 `nil`（长度字段按大端解释成天文数字）——这证明两类容器不能混用同一解析入口。
4. **属于合法历史格式、必须继续接受的差异**（均有代码注释/长度分支与实测支持）：
   - EC 私钥容器比“正规标量长度”多 1 字节（P-256 为 45 字节总长、负载 33 字节，首字节为补零），C 同时接受历史形状与 Themis NG 的正规 32 字节形状；
   - EC 公钥同时接受压缩（默认导出，33/49/67 负载）与非压缩（65/97/133 负载，`THEMIS_GEN_EC_KEY_PAIR_UNCOMPRESSED=1` 或 Themis NG 产出）；
   - RSA 1024/2048/4096/8192 四种尺寸标签 `1/2/4/8` 与固定 CRT 布局；
   - **签名类 Secure Message 尾部允许超出头声明的多余字节**（旧 Go/Java/C++ 包装器按首次测量长度分配、多返回 1–2 字节的历史 bug），实测追加 1/2 字节后 EC 与 RSA 签名均仍验证成功；加密类消息则严格要求 `message_length == 实际长度`，追加即拒；
   - CRC 的特殊字节序是双方约定的线格式，不是 bug。
5. **会产生不一致信任结论的差异**（如果跨语言服务把 Go 参考解析器的“解析成功”当作密钥有效/消息可信）：
   - Go 解析器接受 `XXXX` 任意标签、`UEC2`+32 字节负载、`UEC9` 未知尺寸、真实密钥 +5 尾随字节、CRC 合法但曲线上不存在的 EC 点；这些在 C 侧分别被 `themis_is_valid_asym_key` 或引擎导入拒绝（实测矩阵见 §4.3）；
   - CRC 是**无密钥校验和**，任何人都可改字节后重算 CRC；它只能防意外损坏，不提供来源认证。实测“翻转负载并重算 CRC 的非法 EC 点”能通过 C 的**容器级**校验门，但在 OpenSSL 引擎导入时失败——说明即便 C 的 `themis_is_valid_asym_key` 成功也只是格式门，密钥可用性依赖引擎导入与实际运算；
   - 信封 `message_type` 与密钥算法身份的绑定检查（EC↔ECDSA、RSA↔RSA-PSS）只在 C 消息层执行；篡改类型或跨算法配钥一律安全失败（实测全部 `INVALID_PARAMETER`）。
6. **接入建议（详见 §7）**：跨语言交换应传递 C/GoThemis 产出的**原始容器字节的标准 Base64**（仓库文档与示例的既有可读材料约定）；Go 侧密码操作一律走 `gothemis`（cgo 即 C 实现，本次已用它成功验证/解密全部 C 向量并拒绝篡改签名）；纯 Go 参考解析器只适合作格式审计/规范参照，若用于服务入口必须补齐 §6.3 的全部闸门；任何“信任结论”必须分别建立在 **格式完整、密钥可用、内容认证** 三层各自的证据上，不能由一次 `ParseSoterContainer` 成功替代。

---

## 1. 分析范围与两个“Go 编码”的区分

仓库里存在两个性质完全不同的 Go 代码，任务中的“Go 参考编码”特指前者：

| 组件 | 路径 | 性质 | 是否重新解释容器 |
|---|---|---|---|
| Go 参考实现 | `docs/reference-implementation/soter/` | 规范配套的纯 Go 教学/测试实现，模块 `github.com/cossacklabs/themis/docs/reference-implementation` | 是，自行实现了 Soter 容器解析/序列化、AlgorithmID 位域、Soter KDF |
| GoThemis 绑定 | `gothemis/` | 生产绑定，cgo 链接 `libthemis`/`libsoter` | 否，`keys.PrivateKey.Value` / `PublicKey.Value` 与消息字节原样传给 C（`gothemis/keys/keypair.go:4-54`、`gothemis/message/message.go:19-61,115-177`，返回时切片到 C 给出的长度 `output[:outputLength]`，`message.go:176`） |

参考实现自身明确声明：“**This is not a production-grade implementation**”、“Robustness does not matter… may cut some corners with input validation… Errors might be signaled with panics”（`docs/reference-implementation/README.md:8-37`）。仓库 CI 的做法也印证了分工：先在 `docs/reference-implementation` 跑纯 Go 单测（不需 Themis Core），再 `make && make install` 后在 `tests/reference-implementation` 跑与 GoThemis/C 的集成测试（`.github/workflows/test-go.yaml:133-142`）。

本次复现了这两层测试：

- `cd docs/reference-implementation && go test ./...`：`TestExampleContainer`、`TestExampleAlgorithmID`、`TestExplicitKey`、`TestImplicitKey` 全部 PASS；
- 用临时 Go workspace 把 `tests/reference-implementation` 对到本地 `gothemis` 与参考模块、CGO 指向本次构建的 `build/` 后，`go test -v ./soter/`：`TestECKeyHeaders`、`TestRSAKeyHeaders`、`TestSecureCellHeader` 等 5 项全部 PASS。

---

## 2. 三种二进制格式的精确解释

### 2.1 Soter 密钥容器（C 与 Go 参考的共同格式）

C 头定义（紧凑结构，12 字节）：

```c
#define SOTER_CONTAINER_TAG_LENGTH 4
#pragma pack(push, 1)
struct soter_container_hdr_type {
    char     tag[4];      // 4 字节 ASCII 身份标签
    uint32_t size;        // 总长 = 头(12) + 数据；网络字节序
    uint32_t crc;         // CRC32C，线格式见下
};
#pragma pack(pop)
```

依据：`src/soter/soter_container.h:23-32`。长度语义在 `soter_container_data_size()` 中落地：`be32toh(hdr->size) < 12` 时数据长度按 0 处理（`src/soter/soter_container.c:73-84`）；写入侧 `soter_container_set_data_size()` 写 `size + 12` 的大端（`soter_container.c:86-92`）。

**CRC 的精确约定（最容易被第三方实现写错的地方）**：

- 多项式为 Castagnoli `0x1EDC6F41`，反射表，初值 `0xFFFFFFFF`，终值取反（`src/soter/soter_crc32.c:21-22,64-81`）；
- `soter_crc32_final()` 在取反后又对结果做了一次**字节交换**（`soter_crc32.c:82-105`），返回的主机序 `uint32` 实际是“标准 CRC32C 校验值的字节交换”；
- 写校验和时 `hdr->crc = htobe32(soter_crc32(hdr, be32toh(hdr->size)))`（`soter_container.c:30-31`）。在小端机器上，线字节等价于“**标准 CRC32C 校验值按小端排列**”；
- 校验覆盖范围：头前 8 字节（tag+size）+ 4 个零字节（占位 crc）+ 全部数据（`soter_container.c:45-48`），与写入时“crc 字段先清零再对整段计算”等价。

Go 参考实现的写法是：用 `crc32.Castagnoli` 计算标准 CRC32C，`Sum(nil)` 得到大端序的标准值，然后把 4 个字节**整体反转**再作为线校验和（`docs/reference-implementation/soter/soter-container.go:37-51`，注释明确写 “Soter uses *reflected* Castagnoli CRC”）。两种写法在字节层等价。

实测（探针直接编译链接仓库真实 `soter_crc32.c`/`soter_container.c`）：

```
文档夹具(45B): tag=UEC2 size=45 crc线字节=6cd56ef8
C 重算线 CRC 字节 : 6cd56ef8        # 与夹具完全一致
夹具线 CRC 字节   : 6cd56ef8
soter_verify_container_checksum(夹具) = 0 (SUCCESS)
soter_crc32("123456789") 原始返回 = 0x839206e3
  （标准 CRC32C 校验值为 0xe3069283，二者恰为字节交换关系）
```

Go 侧 `TestExampleContainer` 用同一 Base64 夹具（`VUVDMgAAAC1s1W74A6Sx9yhDygNh4YEb0LShLZrEgTosYF2yRVG4pHGoaa6N`，解码为 `UEC2` + size 45 + crc `6cd56ef8` + 33 字节压缩 P-256 公钥，负载首字节 `0x03`）断言标签与 33 字节负载（`soter-container_test.go:15-36`），PASS。

**Go 解析器的实际接受语义**（`soter-container.go:55-80`）：

1. `len(buffer) < 12` → 返回 `nil, buffer`（` :57-59`）；
2. 读 tag/大端 length/checksum；
3. 仅检查 `len(buffer) < int(length)` → `nil`（`:68-70`），**没有 `length >= 12` 的下限检查**；
4. `payload := buffer[12:length]`（`:71`）——当 `length < 12` 且缓冲区 ≥12 字节时触发 `slice bounds out of range [12:8]` panic（本次矩阵实测复现，见 §4.3）；
5. `remaining := buffer[length:]`（`:72`）——支持把缓冲区当作**容器流**解析，允许同一缓冲区后面还有字节；
6. 校验和不等 → `nil`（`:76-78`）；通过则返回容器与剩余字节。
7. 全程**不检查 tag 取值、不检查负载长度与标签是否匹配、不做任何密码学导入**。

### 2.2 Secure Message 受保护消息信封（与容器不同的格式）

Secure Message（`themis_secure_message_*`）**不使用 Soter 容器**，也没有 CRC 字段。其头是普通 C 结构体：

```c
#define THEMIS_SECURE_MESSAGE 0x26040000
#define THEMIS_SECURE_MESSAGE_SIGNED      (THEMIS_SECURE_MESSAGE ^ 0x00002600) // 0x26042600
#define THEMIS_SECURE_MESSAGE_RSA_SIGNED  (... ^ 0x00000010)                    // 0x26042610
#define THEMIS_SECURE_MESSAGE_EC_SIGNED  (... ^ 0x00000020)                    // 0x26042620
#define THEMIS_SECURE_MESSAGE_ENCRYPTED   (THEMIS_SECURE_MESSAGE ^ 0x00002700)     // 0x26042700
#define THEMIS_SECURE_MESSAGE_RSA_ENCRYPTED (... ^ 0x00000010)                 // 0x26042710
#define THEMIS_SECURE_MESSAGE_EC_ENCRYPTED (... ^ 0x00000020)                  // 0x26042720

struct themis_secure_message_hdr_type      { uint32_t message_type; uint32_t message_length; }; // 8B
struct themis_secure_signed_message_hdr_type { ...message_hdr; uint32_t signature_length; };    // 12B
struct themis_secure_rsa_encrypted_message_hdr_type { ...message_hdr; uint32_t encrypted_passwd_length; }; // 12B
```

依据：`src/themis/secure_message_wrapper.h:24-55`。序列化是把栈上结构体**原样 `memcpy` 到输出**（签名：`secure_message_wrapper.c:92-111`；RSA 加密：`:296-299`；EC 加密：`:465-468`），解析侧直接把线缓冲区强转为结构体指针读字段（`:157`、`:335-338`、`:509-511`），**全程没有任何 `htobe32/le32` 转换**。Themis 官方从不承诺大端架构（`CHANGELOG.md:676-685` “Themis is known to be broken on big-endian architectures”），所有官方语言绑定运行在小端平台并原样透传字节，因此事实线格式就是**主机小端布局**。

本次 C 实测线字节（与常量的小端表示一一对应）：

| 消息 | 前 12/8 字节（hex） | 原生 u32 解释 | 结构长度核对 |
|---|---|---|---|
| EC 签名 | `20260426 22000000 47000000` + `7468656d…`("them") | type=`0x26042620` EC_SIGNED；msg_len=34；sig_len=71 | 12+34+71=**117**（实测总长 117） |
| RSA 签名 | `10260426 22000000 00010000` | type=`0x26042610` RSA_SIGNED；msg=34；sig=256 | 12+34+256=**302** |
| EC 加密 | `20270426 56000000` + Cell 头 | type=`0x26042720` EC_ENCRYPTED；length=86（**含 8B 头**） | 8+78(Cell)=**86** |
| RSA 加密 | `10270426 5a010000 00010000` | type=`0x26042710` RSA_ENCRYPTED；length=346；enc_pw_len=256 | 12+256+78=**346** |

注意 EC 签名的长度测量现象：首次 `NULL` 输出测量返回 118（测量签名长 72，OpenSSL DER ECDSA 最大长度口径，见 `src/soter/openssl/soter_sign_ecdsa.c:162-167` 与包装层测量调用 `secure_message_wrapper.c:77-85`），第二次实际产出 117、头内 `signature_length=71`。这正是代码注释中历史包装器“多分配 1–2 字节”的根源（`secure_message_wrapper.c:166-187`）。

### 2.3 Secure Cell 认证头（被 EC/RSA Secure Message 内嵌）

EC 加密消息的负载、RSA 加密消息中被 RSA 包裹的随机口令之后的部分，都是 Secure Cell **Seal（主密钥）** 格式。其认证头布局在 `src/themis/sym_enc_message.h:48-89` 有逐字节图，且明确 “**All numerical fields are unsigned integers encoded in little-endian format**”（`:86`）：

```
offset 0  alg            u32LE   算法 ID
offset 4  iv_length      u32LE   固定 12
offset 8  auth_tag_length u32LE  固定 16
offset 12 message_length u32LE   明文长度
offset 16 IV[12]
offset 28 auth_tag[16]
offset 44 ciphertext[message_length]
```

写/读分别用 `stream_write_uint32LE` / `stream_read_uint32LE`（`sym_enc_message.h:121-157`）。默认算法常量为 `SOTER_SYM_AES_GCM | SOTER_SYM_256_KEY_LENGTH = 0x40010000 | 0x100 = 0x40010100`（`src/themis/secure_cell_alg.h:57-65`；位域定义 `include/soter/soter_sym.h:50-97`），IV 12 字节、GCM tag 16 字节。实测 EC 消息内嵌 Cell 头首 16 字节为 `00 01 01 40 0c 00 00 00 …`，即 LE 算法 ID `0x40010100`、IV 长 12；78 = 16 头 + 12 IV + 16 tag + 34 密文，与布局完全吻合。

Go 参考的 `soter-alg.go` 用同一套位域（algorithm 在 28–31 位、kdf 在 24–27、padding 在 16–19、keyBits 在 0–11，`soter-alg.go:7-74`），集成测试把 GoThemis 产出的 Cell 数据前 4 字节按 `binary.LittleEndian.Uint32` 解码，断言 `AesGCM(4)/NoKDF(0)/PKCS7(1)/KeyBits=256`（`tests/reference-implementation/soter/algorithm_ID_test.go:27-39`），本次运行 PASS。

值得注意：主密钥 Seal 路径下头里 KDF 位是 `NoKDF`，但实现**仍然调用 Soter KDF** 从主密钥派生 32 字节 AES 密钥（注释：“`SOTER_SYM_NOKDF` means Soter KDF in this context. This is the only KDF allowed for master key API.”，`src/themis/sym_enc_message.c:241-259`；派生调用 `:300-308`）。Go 参考的 `SoterKDF`（HMAC-SHA256，前缀 `00 00 00 01` + label `"Themis secure cell message key"` + `0x00` 分隔 + 各 context 拼接、截断输出，`docs/reference-implementation/soter/soter-kdf.go:12-40`）与 C 的 `soter_kdf()`（`src/soter/soter_kdf.c:28-145`）逐条对应，且参考 KDF 测试通过。EC Secure Message 把 ECDH 原始共享密钥（P-256 为 32 字节 X 坐标，`src/soter/openssl/soter_asym_ka.c:278-292`）直接作为该主密钥；RSA Secure Message 则生成 70 字节随机口令（`secure_message_wrapper.c:27-28,271-272`），经 RSA-OAEP（SHA-1/MGF1-SHA1，`src/soter/openssl/soter_asym_cipher.c:31,237-243`）包裹后，把 70 字节口令作为 Cell 主密钥。

### 2.4 端序/校验约定对照表（跨语言实现最容易踩的边界）

| 字段族 | 整数端序 | 完整性机制 | 依据 |
|---|---|---|---|
| Soter 容器 `size` | 大端 BE32（含头） | CRC32C，线 crc 字节 = 标准 CRC32C 值的字节反序（C 经 final byteswap + htobe32；Go 经 Sum 后反转） | `soter_container.h:26-31`；`soter_crc32.c:79-105`；`soter-container.go:37-51` |
| Soter 容器 `crc` 覆盖 | tag+size+4 零 crc+data | 无密钥，可重算 | `soter_container.c:45-48` |
| Secure Message 头 `message_type/length/signature_length` | **小端（原生结构体）**，无转换 | 无 CRC；认证靠签名/AEAD | `secure_message_wrapper.h:40-55`；`secure_message_wrapper.c:92-111,157` |
| Secure Cell 认证头全部 u32 | **小端 LE** | AES-GCM 16B tag（认证加密） | `sym_enc_message.h:86,121-157` |
| RSA 容器内 `pub_exp` | 线格式为网络序（BE）存储（`00 01 00 01`=65537） | 容器 CRC + 引擎导入 | `soter_rsa_key.h:52-53,70`；实测尾部 |

---

## 3. 长度与算法身份如何驱动密钥导入

### 3.1 标签文法与精确长度矩阵（接受范围的代码依据）

标签是 4 字节 ASCII：前 3 字节标识密钥类/算法族，第 4 字节是**尺寸/曲线身份**。

- EC：私钥前缀 `"REC"`、公钥前缀 `"UEC"`；第 4 字节 `'2'/'3'/'5'` ↔ P-256/P-384/P-521（`src/soter/soter_ec_key.h:24-37`）。
- RSA：私钥前缀 `"RRA"`、公钥前缀 `"URA"`；第 4 字节 `'1'/'2'/'4'/'8'` ↔ 1024/2048/4096/8192（`src/soter/soter_rsa_key.h:23-34`）。

由宏 `EC_BYTE_SIZE`/`EC_PUB_SIZE`/`EC_PUB_UNCOMPRESSED_SIZE`/`EC_PRIV_SIZE`（`soter_ec_key.h:44-48`）与 RSA 结构体布局（`soter_rsa_key.h:48-73`）推得、并经本次真实生成核对的**总长度矩阵**（总长 = 12B 头 + 负载）：

| 标签 | 身份 | 标准导出负载 | 标准总长（本次实测） | C 额外接受的合法长度 |
|---|---|---|---|---|
| `UEC2` | P-256 公钥，压缩（默认） | 33（`02/03`+X32） | **45**（实测 `ec_pub.key`=45） | 非压缩 65（`04`+X+Y）→ 总长 **77**（实测 `ec_pub_uncompressed.key`=77） |
| `UEC3` | P-384 公钥，压缩 | 49 | 61 | 非压缩 97 → 109 |
| `UEC5` | P-521 公钥，压缩 | 67（坐标 66 + 前缀 1） | 79 | 非压缩 133 → 145 |
| `REC2` | P-256 私钥，**历史形状** | 33（`BN_bn2binpad` 到公钥尺寸，**首字节为 0** + 32B 标量；实测负载首字节 `00`） | **45**（实测 `ec_priv.key`=45） | 正规标量 32B → 总长 **44**（Themis NG 形状；本次剥掉首零字节重封，C 校验+导入均 SUCCESS） |
| `REC3` | P-384 私钥，历史形状 | 49 | 61 | 正规 48 → 60 |
| `REC5` | P-521 私钥，历史形状 | 67 | 79 | 正规 66 → 78 |
| `URA1/2/4/8` | RSA 公钥 `mod(k)+exp(4,BE)` | k+4，k=128/256/512/1024 | **144 / 272（实测 URA2=272）/ 528 / 1040** | 无（精确 `sizeof` 匹配） |
| `RRA1/2/4/8` | RSA 私钥固定 CRT 布局 `d(k)+p/q/dp/dq/qp(各 k/2)+mod(k)+exp(4)` | 3.5k+4 | **592 / 1168（实测 RRA2=1168）/ 2320 / 4624** | 无（精确 `sizeof` 匹配） |

长度分支的权威代码：

- EC 公钥：压缩与非压缩两种总长都返回 SUCCESS，其他一律 `SOTER_INVALID_PARAMETER`（`src/soter/soter_ec_key.c:29-65`，注释 `:31-35` 明确 “Backends can import both compressed and uncompressed public keys. Themis exports public keys in compressed format, but Themis NG uses uncompressed one. Make sure to accept both.”）；
- EC 私钥：历史的 `头+EC_PUB_SIZE`（多 1 字节）与正规的 `头+EC_PRIV_SIZE` 都接受（`soter_ec_key.c:68-106`，注释 `:70-76` 说明历史错误与 Themis NG 正规序列化）；
- RSA 公私钥：按 `tag[3]` 选尺寸后要求 `key_length == sizeof(对应结构体)`（`src/soter/soter_rsa_key.c:22-81`）。

默认密钥生成只产 P-256 EC（`themis_gen_ec_key_pair` → `SOTER_SIGN_ecdsa_none_pkcs8`，底层 `soter_ec_gen_key` 硬编码 `NID_X9_62_prime256v1`，`src/soter/openssl/soter_ecdsa_common.c:46`；本次生成的 EC 键全部是 `REC2/UEC2` 与 32/33 字节形状）。`tag[3]='3'/'5'` 主要服务于导入 Themis NG 或其他来源的 P-384/P-521 容器。压缩/非压缩公钥导出由环境变量 `THEMIS_GEN_EC_KEY_PAIR_UNCOMPRESSED=1` 切换（`src/themis/secure_keygen.c:44-58,105-107`；`CHANGELOG.md:17-18,35-36`）。

### 3.2 C 的三层密钥验收链

**第一层——公共校验门 `themis_is_valid_asym_key()`**（`src/themis/secure_keygen.c:186-220`），被 `themis_secure_message_sign/verify/encrypt/decrypt` 的 `valid_private_key/valid_public_key` 前置调用（`src/themis/secure_message.c:22-50,80-83,110-113,141,166`）：

1. 非空且 `length >= 12`（`secure_keygen.c:191-193`）；
2. `themis_get_asym_key_kind()` 仅按**前 3 字节前缀**分类（`:162-184`），未知前缀 → `THEMIS_KEY_INVALID`；
3. **`length != be32toh(container->size)` → `INVALID_PARAMETER`**（`:199-201`）——单个密钥对象要求缓冲区长度与声明总长严格相等，尾随字节直接拒绝；
4. `soter_verify_container_checksum()` 必须 SUCCESS，否则返回 `DATA_CORRUPT`（`:202-204`）；
5. 按 kind 调用 §3.1 的精确长度矩阵（`:206-217`）。

注意：这一层**不验证曲线点是否在曲线上、标量是否合法、RSA 模数/CRT 是否自洽**。本次实测的“CRC 合法 + 长度正确但点非法”容器在这一层返回 SUCCESS（见 §4.3 D7 行）。

**第二层——引擎导入**。EC 路径（OpenSSL 3 后端 `src/soter/openssl/soter_ec_key_3.c`，OpenSSL 1.x 后端 `soter_ec_key.c` 同构）：

- 再次要求 `key_length == be32toh(key->size)`（`soter_ec_key_3.c:216-218,290-292`）、前缀匹配（`:221-223,295-297`）、CRC 通过（`:225-227,299-301`）；
- `tag[3]` → 曲线 NID/名称，未知字符拒绝（`:229-241,303-318`）；
- 公钥：把**整个负载**交给 `EVP_PKEY_fromdata(OSSL_PKEY_PARAM_PUB_KEY)`（`:243-267`）；OpenSSL 1.x 路径用 `EC_POINT_oct2point`（`soter_ec_key.c:245-253`），因此压缩/非压缩点都能解码，非法点返回失败；
- 私钥：`BN_bin2bn(key+1, key_length-12, …)` 把**整个负载当大端整数**（`soter_ec_key_3.c:335`；OpenSSL1 同 `soter_ec_key.c:336`）。历史 REC2 的 33 字节负载首字节为 0，多出的高位零不改变标量值，因此历史形状与 32 字节正规形状都导入成功（代码 `:341-353` 的注释还专门讨论了跳过首字节的替代写法与字节序坑）；
- RSA 路径由 `soter_rsa_pub/priv_key_to_engine_specific()` 按固定布局手工装载 `BN`（OpenSSL 3 后端 `src/soter/openssl/soter_rsa_key_3.c:297,418`，其中 `:323,:451` 按 `tag[3]` 选模长，`:364` 装模数、`:501-536` 依次装 `d/p/q/dp/dq/qp/n`；OpenSSL 1.x 对应 `src/soter/openssl/soter_rsa_key.c`；公共布局辅助在 `soter_rsa_common.c`），在消息运算中被实际使用（本次 RSA 签名/解密全部成功即证明）。

**第三层——实际密码运算**。导入成功的密钥只有在签名/验证、ECDH、OAEP、AEAD 中产出成功结果，才算“密钥可用且信任结论成立”。

### 3.3 算法身份如何绑定到消息认证

消息层有两处身份绑定：

1. **密钥族匹配**（公共 API）：`matching_key_kinds()` 要求 EC 私↔EC 公、RSA 私↔RSA 公（`src/themis/secure_message.c:52-66,82-83,112-113`）。注意它只比对 EC/RSA 大类，**不比对 EC 曲线标签**；跨曲线 EC 配对（如 REC2 + UEC3）能过这道门，但会在 `soter_asym_ka_derive` 的 `EVP_PKEY_derive_set_peer` 处失败（`secure_message_wrapper.c:428-436`；`soter_asym_ka.c:262-276`），表现为初始化失败、安全拒绝。
2. **信封类型 ↔ 验证上下文算法**（验证/解密 worker）：
   - 签名验证时，若头是 `RSA_SIGNED` 而密钥导入算法不是 `SOTER_SIGN_rsa_pss_pkcs8`，或头是 `EC_SIGNED` 而算法不是 `SOTER_SIGN_ecdsa_none_pkcs8`，直接 `INVALID_PARAMETER`（`secure_message_wrapper.c:158-165`）；
   - 公共 `themis_secure_message_verify` 还先用 `IS_THEMIS_SECURE_MESSAGE_SIGNED(type)` 过滤家族（`secure_message.c:168-169`），`decrypt` 同理过滤 ENCRYPTED（`secure_message.c:115-116`、`unwrap` 两者皆可，`:255-257`）；
   - 加密 worker 初始化要求私钥与对端公钥经 `get_alg_id()` 得到同一算法（`secure_message_wrapper.c:561-563,638-640`）。`get_alg_id()` 只看标签前 3 字节（`secure_message_wrapper.c:34-49`），即算法族身份来自容器标签前缀。

认证的密码学实质（本次均有对应后端代码与变异实测）：

- **EC 签名**：ECDSA over SHA-256，输出 **DER** 编码签名（`src/soter/openssl/soter_sign_ecdsa.c:80`；验证 `src/soter/openssl/soter_verify_ecdsa.c:68`）。验证时对信封内偏移 `12` 起、长度 `message_length` 的**内层消息**做 `soter_verify_update`，对其后 `signature_length` 字节做 `soter_verify_final`（`secure_message_wrapper.c:195-203`）；成功后把内层消息拷贝给调用方（`:204-207`）。
- **RSA 签名**：RSASSA-PSS + SHA-256，MGF1 同摘要，salt 长度取摘要长度（`saltlen=-2`）（`src/soter/openssl/soter_sign_rsa.c:82-88`；验证 `src/soter/openssl/soter_verify_rsa.c:73-79`）。RSA-2048 签名长 256（实测）。
- **EC 加密消息**：发送方静态 EC 私钥与接收方静态 EC 公钥做 P-256 ECDH（无临时密钥，**无前向保密**），原始共享密钥经 Soter KDF 派生 AES-256-GCM 密钥；每消息随机 12B IV，GCM 16B tag 认证密文（`secure_message_wrapper.c:410-482`；`sym_enc_message.c:289-330`）。解密时先解析 Cell 头、核对 `hdr.message_length == 密文长度` 与保留位（`sym_enc_message.c:416-427`），再派生密钥并 `EVP` AEAD 收尾验 tag（`sym_enc_message.c:446` 起；`secure_message_wrapper.c:513-537`）。
- **RSA 加密消息**：随机 70B 口令经接收方 RSA 公钥 OAEP 包裹（RSA-2048 下 256B），再以该口令为 Cell 主密钥走同一 AES-256-GCM Seal；解密先用 RSA 私钥 OAEP 解出口令，再解 Cell（`secure_message_wrapper.c:250-301,328-394`）。RSA 加密路径对信封长度是**严格相等**检查（`:337-338`）并有防下溢处理（`:344-347`）。

---

## 4. 差异分类：合法历史格式 vs 会分裂信任结论的解释分歧

### 4.1 属于合法历史/兼容格式（互操作必须接受，有代码依据）

| # | 差异 | 为什么合法 | 代码/实测依据 |
|---|---|---|---|
| H1 | CRC32C 的字节反序线编码 | C 的 `soter_crc32_final` byteswap + `htobe32` 与 Go 参考的 `Sum` 后反转是同一线约定；双方对真实夹具互验通过 | `soter_crc32.c:82-105`；`soter-container.go:46-49`；§2.1 实测 |
| H2 | REC 私钥多 1 个前导零字节（45/61/79 总长） | 导出时复用公钥尺寸缓冲、`BN_bn2binpad` 左补零的历史错误，已被长度检查显式接受；导入按大端整数读全负载，前导零不改变标量 | `soter_ec_key.c:70-84`；`soter_ec_key_3.c:142-188,335`；实测 45B REC2 与剥零 44B REC2 均导入 SUCCESS |
| H3 | UEC 公钥压缩/非压缩两种负载 | 旧版默认压缩、Themis NG 与 `THEMIS_GEN_EC_KEY_PAIR_UNCOMPRESSED=1` 产非压缩；后端 `oct2point`/`fromdata` 两者都吃 | `soter_ec_key.c:31-62`；`soter_ec_key.c:245-253`；实测 45B 压缩与 77B 非压缩均 SUCCESS |
| H4 | REC 私钥正规长度（32/48/66 负载） | Themis NG 正规序列化，C 显式接受 | `soter_ec_key.c:82-84` 等三曲线分支；实测 `ec_priv_proper_32.key`（44B）校验+导入 SUCCESS，Go 解析 roundtrip 一致 |
| H5 | RSA 四种尺寸标签 1/2/4/8 与 CRT 布局 | 长期支持矩阵；默认 2048，其余仍在长度 switch 与后端中 | `soter_rsa_key.h:31-34,79-82`；`soter_rsa_key.c:24-79`；实测 URA2/RRA2 |
| H6 | **签名消息尾部多余字节** | 旧 Go/Java/Kotlin/C++ 包装器按首次测量长度分配缓冲、使用第二次返回长度不一致导致多带 1–2 字节；C 验证器特意允许并注释“MUST be kept this way for the sake of compatibility” | `secure_message_wrapper.c:166-190`；实测 EC 追加 1/2B、RSA 追加 2B 验证均 SUCCESS 且恢复 34B 明文 |
| H7 | Go 解析器把容器当流、返回 `remaining` | 这是解析器 API 的设计（可解析拼接流），对“单密钥对象”调用方则应要求 `remaining==0` 或直接用 `Payload` | `soter-container.go:53,72,79`；仓库集成测试对单个密钥断言 `len(remaining)==0`（`tests/reference-implementation/soter/container_test.go:18-19,25-26`） |

### 4.2 不是合法格式差异、而是会造成不一致信任结论的分歧

| # | 情形 | Go 参考解析器判定 | C 实际判定（代码+实测） | 信任后果 |
|---|---|---|---|---|
| D1 | 未知标签 `XXXX` + 合法 CRC + 33B | **ACCEPT**（`XXXX`, p33） | `themis_get_asym_key_kind=INVALID` → `INVALID_PARAMETER`（`secure_keygen.c:170-183,196-198`） | Go 服务若据此当密钥，会把无算法身份的字节送入自定义密码栈；C 服务直接拒绝。两端对“这是不是 Themis 密钥”结论相反 |
| D2 | `UEC2` 但负载 32B（长度矩阵不符），CRC 合法 | **ACCEPT**（payload=32） | `soter_ec_pub_key_check_length` 仅接受 33/65 → `INVALID_PARAMETER`（`soter_ec_key.c:37-44`） | 长度/算法身份错配被 Go 解析层掩盖 |
| D3 | `UEC9` 未知尺寸字符 + 33B，CRC 合法 | **ACCEPT** | 长度 switch 无 `'9'` 分支 → `INVALID_PARAMETER`；引擎导入曲线 dispatch 同样 default 拒绝（`soter_ec_key.c:36-64`；`soter_ec_key_3.c:229-241`） | 算法身份伪造/未来标签在 Go 侧无感知 |
| D4 | 真实 UEC2 密钥 + 5 尾随字节（50B） | **ACCEPT**，`remaining=5` | 公共门 `length(50) != size(45)` → `INVALID_PARAMETER`（`secure_keygen.c:199-201`）；引擎导入同样严格 | 把“容器流的第一个对象”误当成“完整密钥对象”会产生歧义；C 单对象语义拒绝 |
| D5 | 声明 `size=8/0`（<12）且缓冲区 ≥12B | **PANIC**（slice `[12:length]`） | 公共门 `length>=12` 过但 `length != size` → `INVALID_PARAMETER`；即使 12B 文件 size=8 也在长度等式处拒绝 | Go 服务若不 recover 会被畸形输入打崩；这是参考实现 README 声明的“robustness 非目标”，不能直接当服务端解析器 |
| D6 | CRC 错误/负载翻转 | REJECT `nil` | `themis_is_valid_asym_key=15 DATA_CORRUPT`；引擎导入也因 CRC 前置失败 | 两端结论一致（拒绝），但错误分类不同 |
| D7 | CRC 合法、长度正确，但 EC 点不在曲线上（`02`+`ff*32`；`04`+全零 64B） | **ACCEPT**（解析器不做密码学解释） | `themis_is_valid_asym_key` 返回 **SUCCESS**（格式门全过），但内部引擎导入 **FAIL**（`EC_POINT_oct2point`/`EVP_PKEY_fromdata` 拒绝） | 关键警示：**“格式校验成功”不等于“密钥可用”**；若某语言实现只做到 C 公共门那一层就宣布密钥有效，会把不可用/恶意密钥带入运算。正确结论必须以引擎导入/运算为准 |
| D8 | 把 Secure Message 信封当 Soter 容器解析 | 对 4 种真实消息全部 REJECT `nil`（LE 长度字段被 BE 解释为超大值） | C 消息层按原生 LE 结构体正确解析并完成认证 | 两类格式入口混用必然失败；自研 Go 消息栈必须按 §2.2/§2.3 单独实现，不能复用 `ParseSoterContainer` |
| D9 | 信封类型与密钥算法不匹配（EC 消息改标 RSA；用 RSA 公钥验 EC 签名等） | 参考实现无消息概念 | 全部 `INVALID_PARAMETER`（实测 8 个跨类型/跨算法用例） | 算法身份绑定是认证链的一部分；忽略类型字段直接按密钥尝试验签可能造成算法混淆 |
| D10 | 误以为 CRC 提供来源认证 | 解析成功 + CRC 正确常被误读为“数据可信” | CRC 无密钥；攻击者可改内容并重算（D7 的构造方式即证明）；真正认证来自 ECDSA/PSS 验签或 GCM/OAEP | 信任结论层级混淆是跨语言服务最大的安全语义缺口 |

### 4.3 实测验收矩阵摘要（同一批字节的双侧判定）

**密钥容器矩阵**（Go 参考 `ParseSoterContainer` vs 本仓库 C 真实代码；下表数值均来自本次对同一批字节的实际运行，复现方法见 §7）：

| 文件 | 字节 | Go 参考解析 | C `themis_is_valid_asym_key` | C EC 引擎导入 |
|---|---|---|---|---|
| `vectors/ec_pub.key`（真实 UEC2 压缩） | 45 | ACCEPT UEC2/p33/rem0，roundtrip 相同 | SUCCESS(0) | SUCCESS |
| `vectors/ec_priv.key`（真实 REC2 历史） | 45 | ACCEPT REC2/p33，roundtrip 相同 | SUCCESS | SUCCESS |
| `vectors/ec_pub_uncompressed.key` | 77 | ACCEPT UEC2/p65，roundtrip 相同 | SUCCESS | SUCCESS |
| `vectors/rsa_pub.key` / `rsa_priv.key` | 272 / 1168 | ACCEPT URA2/p260、RRA2/p1156，roundtrip 相同 | SUCCESS | （经消息运算证明可用） |
| `corpus/ec_priv_proper_32.key` | 44 | ACCEPT REC2/p32，roundtrip 相同 | SUCCESS | SUCCESS |
| `corpus/bad_crc.key` | 45 | REJECT nil | DATA_CORRUPT(15) | FAIL |
| `corpus/trailing_ecpub.key` | 50 | ACCEPT UEC2/p33/rem5 | INVALID_PARAMETER(12) | FAIL（长度严格） |
| `corpus/uec2_payload32.key` | 44 | ACCEPT UEC2/p32 | INVALID_PARAMETER(12) | FAIL |
| `corpus/uec9_p33.key` | 45 | ACCEPT UEC9/p33 | INVALID_PARAMETER(12) | FAIL |
| `corpus/xxxx_p33.key` | 45 | ACCEPT XXXX/p33 | INVALID_PARAMETER(12, kind=INVALID) | —（非 EC 前缀不进入 EC 导入） |
| `corpus/decl_size8_crcok.key` | 12 | **PANIC [12:8]** | INVALID_PARAMETER(12) | FAIL |
| `corpus/decl_size8_badcrc.key` | 45 | **PANIC [12:8]** | INVALID_PARAMETER(12) | FAIL |
| `corpus/decl_size_huge.key` | 12 | REJECT nil（缓冲 < 声明长度） | INVALID_PARAMETER(12, 长度不等) | FAIL |
| `corpus/short_11.key` | 11 | REJECT nil（<12） | 公共门长度检查拒绝（代码 `secure_keygen.c:191`） | FAIL（`key_length<12`） |
| `corpus/ec_pub_badpoint_compressed.key` | 45 | ACCEPT（CRC 合法） | **SUCCESS** | **FAIL** |
| `corpus/ec_pub_badpoint_uncompressed.key` | 77 | ACCEPT（CRC 合法） | **SUCCESS** | **FAIL** |

**消息变异矩阵**（C 公共 API 实测，密钥均为本次真实生成的配对密钥）：

| 用例 | 操作 | 结果 |
|---|---|---|
| EC 签名翻转最后 1 字节（签名） | `themis_secure_message_verify(ec_pub)` | **FAIL**（ECDSA 验签失败） |
| EC 签名翻转内层消息首字节 | 同上 | **FAIL**（签名覆盖内层消息） |
| EC 签名追加 1 / 2 字节 | 同上 | **SUCCESS**，恢复 34B 明文（H6 历史容差） |
| EC 签名截断 1 字节 / 截短签名至 60B | 同上 | `INVALID_PARAMETER`（`wrapped_length < total`） |
| EC 签名头类型改为 RSA_SIGNED / EC_ENCRYPTED | 同上 | `INVALID_PARAMETER`（家族/算法绑定） |
| RSA 签名翻转签名末字节 | `verify(rsa_pub)` | **FAIL**（PSS 验签失败） |
| RSA 签名追加 2 字节 | 同上 | **SUCCESS**（H6） |
| RSA 签名用 EC 公钥验 / EC 签名用 RSA 公钥验 | 交叉 | 均 `INVALID_PARAMETER`（`secure_message_wrapper.c:158-165`） |
| EC 加密消息翻转密文字节 / 翻转 GCM tag | `decrypt(ec_priv,ec_pub)` | **FAIL**（GCM 认证失败） |
| EC 加密追加 1 字节 / 截断 1 字节 / 类型改 RSA_ENCRYPTED | 同上 | `INVALID_PARAMETER`（严格长度/类型） |
| RSA 加密翻转 OAEP 包裹口令字节 | `decrypt(rsa_priv,rsa_pub)` | **FAIL**（OAEP 解密失败） |
| RSA 加密翻转 GCM tag / 密文字节 | 同上 | **FAIL**（Cell 认证失败） |
| RSA 加密追加 1 字节 | 同上 | `INVALID_PARAMETER`（`message_length==length` 严格） |
| EC 消息用 `ec_priv+rsa_pub` / `rsa_priv+rsa_pub` / RSA 消息用 EC 对 | 交叉 | 均 `INVALID_PARAMETER`（密钥族/类型不匹配） |

**GoThemis 端到端**（CGO 链接本次构建的 `build/libthemis.so`）：

```
GoThemis EC 密钥 -> 参考解析器: pub tag="UEC2" payload=33 rem=0; priv tag="REC2" payload=33 rem=0
GoThemis RSA 密钥 -> 参考解析器: pub tag="URA2" payload=260; priv tag="RRA2" payload=1156
GoThemis Verify C EC-signed msg:  err=<nil> recovered="themis-interop-cross-language-2026"
GoThemis Verify C RSA-signed msg:  err=<nil> recovered="themis-interop-cross-language-2026"
GoThemis Unwrap C EC-encrypted msg: err=<nil> recovered="themis-interop-cross-language-2026"
GoThemis Unwrap C RSA-encrypted msg: err=<nil> recovered="themis-interop-cross-language-2026"
GoThemis Verify tampered EC signature: err=failed to verify message（拒绝）
```

---

## 5. 对“解析成功应有明确格式与密码含义”的形式化边界

跨语言服务在收到一段字节并得到“解析成功”时，必须能回答下面三个互不等价的问题；本次代码与实验给出的判定证据如下。

### 5.1 证据层 A：格式完整（Framing & Integrity of the Container）

- **含义**：字节流符合某一家族的二进制成帧规则，且容器校验和自洽。
- **Soter 密钥容器的充分证据**：`len≥12`；4 字节标签；BE32 `size` 满足 `12 ≤ size ≤ len`（单对象交换要求 `size == len`）；按 §2.1 的 CRC32C 线约定校验通过；若作为流解析，显式处理 `remaining` 且不得忽略。
- **代码依据**：`soter_container.h:23-32`、`soter_container.c:36-92`、`soter_crc32.c:64-112`、`soter-container.go:55-80`。
- **能推出什么**：“这是一个未发生意外损坏、按 Themis 容器约定封装的字节块”。
- **不能推出什么**：标签对应的密钥在密码学上有效（D7）；数据来自可信方（CRC 无密钥，D10）；负载长度与标签匹配（D1–D3）。
- **对 Secure Message/Cell**：格式完整的证据是头字段可解析、长度自洽（消息头长度与实际缓冲关系按 §3.3 各模式规则）、Cell LE 头四个长度字段与 IV/tag/密文边界不越界（`sym_enc_message.h:136-157`）。

### 5.2 证据层 B：密钥可用（Key Usability / Algorithm Identity）

- **含义**：容器标签声明的算法身份与长度矩阵一致，且密码库能把负载导入为可用密钥对象，并在一次真实运算中成功。
- **充分证据链**：A 层通过 → 标签前缀 ∈ {REC,UEC,RRA,URA} 且 `tag[3]` ∈ 对应尺寸字符 → 总长命中 §3.1 矩阵（含 H2–H5 历史分支）→ `themis_is_valid_asym_key` SUCCESS → 引擎导入 SUCCESS（EC 点/标量、RSA 模数与 CRT）→ 与对端完成一次签名/验证或 ECDH/OAEP 运算。
- **代码依据**：`secure_keygen.c:162-220`；`soter_ec_key.c:29-106`；`soter_rsa_key.c:22-81`；`soter/openssl/soter_ec_key_3.c:203-392`；`soter/openssl/soter_ec_key.c:180-368`；消息层 `secure_message.c:22-66`。
- **实测反例**：D7 两个 CRC 合法非法点容器通过公共门但引擎导入失败——证明 B 层不能由 A 层或仅公共门替代。
- **信任前提**：Themis 密钥容器**不含签名或证书**，容器 CRC 不是密钥认证。密钥的真实性必须来自带外认证渠道或固定/钉扎（pinning）；跨语言服务交换公钥时应把“公钥指纹/带外确认”作为部署流程的一部分，而不是从容器本身获得。

### 5.3 证据层 C：内容认证（Message Authentication / Confidentiality）

- **含义**：收到的受保护消息确实由持有对应私钥的一方产生（签名），或只有持有对应私钥/共享密钥的一方能解密且内容未被篡改（加密消息的 AEAD）。
- **充分证据**：信封家族与类型字段可识别；`message_type` 与所用密钥算法族一致（C 的绑定检查）；长度字段界定的消息/签名/密文边界满足该模式规则；随后密码运算返回成功：
  - 签名：ECDSA-SHA256(DER) 或 RSA-PSS-SHA256 验证 SUCCESS，且验证输入严格是头声明的内层消息与签名字节；
  - EC 加密：ECDH → Soter KDF → AES-256-GCM tag 校验 SUCCESS；
  - RSA 加密：OAEP 解出随机口令 → AES-256-GCM tag 校验 SUCCESS。
- **代码依据**：`secure_message_wrapper.c:147-209`（验证）、`:328-394`（RSA 解密）、`:501-539`（EC 解密）；`secure_message.c:68-182`；`sym_enc_message.c:53-120,396-449`；`secure_cell_alg.h:57-65`；签名后端 `soter_sign_ecdsa.c:80`、`soter_sign_rsa.c:82-88` 及对应 verify 文件。
- **历史兼容例外**：仅签名消息允许尾部多余字节（H6），且被认证的内容始终是头 `message_length` 划定的内层消息；加密消息无此容差。
- **实测**：§4.3 消息矩阵中所有篡改/错配用例均被拒绝，只有 H6 追加用例通过。

---

## 6. 互操作接入建议（保持现有可读材料兼容）

### 6.1 传输与表示：沿用既有 Base64 容器材料约定

仓库既有的“可读材料”约定是：`themis_gen_*_key_pair`/GoThemis `keys.New` 产出的**原始容器字节**直接 `base64.StdEncoding.EncodeToString` 打印/交换（`docs/examples/go/secure_keygen.go:15-16`；`tools/go/keygen.go` 则把原始字节写文件）；文档规范夹具也是 Base64 容器串（`soter-container_test.go:15`）。建议：

1. 跨语言线上载荷统一为 **标准 Base64（或等价的原始二进制通道）承载“完整容器/信封字节”**，解码后按本报告 §2 的家族识别，不要对内部标量/点/模数做二次编码或裁剪；
2. 一个 Base64 串对应**一个完整对象**：密钥对象要求解码长度 == 容器 `size`（C 单对象语义）；若协议需要拼接流，必须显式按 `size` 切分并用 Go 解析器的 `remaining` 语义或自行循环，不得把剩余字节丢弃后仍宣称完整；
3. 消息同样交换 C/绑定产出的完整信封字节（GoThemis `Sign/Verify/Wrap/Unwrap` 的输入输出即此格式），不要用 Base64 之外的自定义 JSON 字段重组头。

### 6.2 Go 服务的首选路径：GoThemis（cgo），不要用参考解析器做密码判定

- `gothemis` 就是本 C 实现的绑定：密钥生成、Secure Message 四种操作、Secure Cell 全部走同一套已被本次实验验证的代码路径；本次用 GoThemis 消费 C 生成的 EC/RSA 签名与加密消息全部成功，篡改签名被拒。
- 部署时保持 GoThemis 链接的 libthemis/libsoter 与文档/构建版本一致（本工作区为 0.15.0 树；生产建议使用与语言绑定匹配的官方发行版并核对 `themis` 版本），并确保运行时能找到 `libsoter.so.0`（本次探针需 `LD_LIBRARY_PATH=build` 或 rpath；正式 `make install` 后由 ldconfig 处理，见 `.github/workflows/test-go.yaml:137-142`）。
- 对跨语言互通的回归测试，直接采用仓库既有模式：GoThemis 生成密钥 → 纯 Go 参考 `ParseSoterContainer` 核对标签/长度（`tests/reference-implementation/soter/container_test.go`）；C 侧生成向量 → GoThemis 验证/解密（本次 `gocheck` 即此模式）；Cell 头用 `soter.AlgorithmID` 解码（`algorithm_ID_test.go`）。

### 6.3 若必须在纯 Go 中使用/扩展参考解析器：把它加固成“带语义的入口”

`docs/reference-implementation` 的定位是规范与教学（README 明示非生产、可 panic）。若服务端要用 `ParseSoterContainer` 处理不可信输入，应在其外层补齐与 C 对齐的闸门（建议直接按 §3.1 矩阵实现）：

1. **消除 panic**：`length < 12` 一律返回错误而不是切片（对应 D5）；对 `length` 做 `uint64`/整数溢出与 `len` 双重检查；
2. **单对象严格性**：密钥交换场景要求 `len(buf) == length`（或显式定义流语义并消费 `remaining`）；
3. **标签白名单与身份矩阵**：前缀 ∈ `REC/UEC/RRA/URA`；`tag[3]` 与精确总长矩阵匹配，且把 H2/H3/H4/H5 的历史分支列入接受集；未知标签/未知尺寸拒绝（D1–D3）；
4. **CRC 按线约定验证**：复用其 `Checksum()` 的字节反转约定（或等价的“标准 CRC32C 小端”比较），不要改用 `crc32.Checksum` 的直接大端值；
5. **解析成功后必须做密码学导入与运算**：EC 用 Go 标准库 `crypto/ecdsa`（注意 Themis EC 私钥是“大端标量、可能带前导零”，直接 `new(big.Int).SetBytes(payload)` 即可容忍前导零；公钥负载是 SEC1 压缩/非压缩点，用 `elliptic.UnmarshalCompressed`/`Unmarshal` 并核对曲线与 `tag[3]` 一致）；RSA 按 §3.1 布局手工取 `mod/e/d/CRT` 或直接以 PKCS#1/PKCS#8 重建——但更稳妥仍是交给 GoThemis；
6. **消息与 Cell 不要复用容器解析器**：按 §2.2/§2.3 单独实现小端头解析，并复刻 §3.3 的类型↔算法绑定、严格长度规则与签名/AEAD 验证；复刻 H6 时只对签名消息允许尾部多余字节，且认证范围仅限头声明的内层字节。

### 6.4 对所有跨语言服务的通用接入清单（验收范围）

接入方在代码评审/联调时应能逐条出示证据：

- [ ] **格式完整**：对每个收到的字节块能指认它属于 Soter 容器 / Secure Message 信封 / Secure Cell 头中的哪一种，并通过该家族的成帧与校验（容器 CRC 线字节序正确；消息/Cell 端序正确）。
- [ ] **长度与算法身份**：标签第 4 字节与总长度命中 §3.1 矩阵（含历史分支）；消息 `message_type` 与密钥算法族匹配；长度边界用于密码运算而非仅凭缓冲区剩余。
- [ ] **密钥可用**：密钥通过库的正式导入（C/GoThemis/其他语言绑定）并完成一次运算；不以 CRC 或 `Parse` 成功作为密钥有效依据；公钥真实性通过带外认证/钉扎建立。
- [ ] **内容认证**：签名验证或 AEAD 解密返回密码学成功；篡改签名/密文/tag/类型/跨算法用例在联调中全部被拒（可直接用 §4.3 矩阵作为测试用例清单）。
- [ ] **历史兼容**：接受 H1–H7（CRC 字节序、REC 多零字节、压缩/非压缩 EC 公钥、正规 REC、RSA 四尺寸、签名尾部多余字节、Base64 材料约定）；新生产端按当前 C 的精确长度输出（签名消息使用第二次调用返回的实际长度，避免再制造 overlength）。
- [ ] **失败语义一致**：畸形/篡改输入在所有语言端都应安全失败（错误码/异常可不同，但不得“解析成功并继续信任”）；Go 参考解析器的 panic 面必须在服务封装中 recover 或替换。

### 6.5 给“纯 Go 参考编码继续演进”的建议（面向仓库维护者）

- 在 `soter-container.go` 中把 `length < 12` 作为解析错误而非切片 panic，并增加“严格单容器”模式（要求消费完全部输入），与 C `themis_is_valid_asym_key` 的 `length == size` 对齐；
- 可在参考模块中新增**密钥标签/长度矩阵**与 `ValidateKeyContainer(tag, payloadLen)` 辅助函数，把 `src/soter/soter_ec_key.c:29-106`、`soter_rsa_key.c:22-81` 的接受范围变成可机器测试的 Go 代码（现有 `tests/reference-implementation/soter/container_test.go` 只验证了正常键头，未覆盖畸形矩阵；本次 §4.3 的用例可直接转化为表驱动测试）；
- 若参考实现目标扩展到 Secure Message，应按本报告 §2.2/§3.3 实现小端头与类型绑定，并以本报告生成的 C 向量（EC/RSA 签名与加密、变异集）作为跨语言测试向量；在那之前，文档应明确声明“参考容器解析器不覆盖 Secure Message 信封，消息互操作请使用 GoThemis”。

---

## 7. 验证方法与可复现性说明

本次分析在工作区内完成了以下实证（均使用仓库自身代码与工具链，未使用容器）：

1. `make -j` 全量构建 Themis 0.15.0（OpenSSL 3.0.13、gcc 13.3、Go 1.24.13），产出 `build/libthemis.a/.so`、`build/libsoter.a/.so`；
2. 编写临时 C 探针链接真实静态库：(a) 直接编译 `src/soter/soter_crc32.c`+`soter_container.c` 核对夹具 CRC；(b) 调用公共 API 生成 EC（默认压缩 + 非压缩环境变量）/RSA-2048 密钥与 4 类 Secure Message，落盘原始向量并打印头解码与自往返；(c) 对 12 个构造容器语料与 5 个真实密钥向量运行 `themis_is_valid_asym_key` 及内部 EC 引擎导入；(d) 对 20 个消息变异文件和 5 个跨算法配对用例运行 `themis_secure_message_verify/decrypt`；
3. 编写临时 Go 探针（模块通过 `replace` 指向本地 `docs/reference-implementation` 与 `gothemis`）：运行参考解析器矩阵、构造 12 个语料、以 CGO 调用 GoThemis 消费 C 向量；并通过临时 `go.work` 运行仓库自带 `tests/reference-implementation` 全部测试；
4. 所有关键判定结果已汇总进 §4.3 矩阵；报告中的代码引用均来自当前 checkout 实际文件行号。

> 说明：上述探针为本次分析的临时脚手架（C 探针直接链接 `make` 产出的静态库，Go 探针通过本地 `replace` 引用参考模块与 `gothemis`），原始判定输出已汇总进 §4.3 矩阵；报告的接受/拒绝范围以 §8 索引的当前 checkout 代码行号为持久依据，按本节方法可重新构建复现。`build/` 是 `make` 的 gitignore 产物。本报告是任务要求的交付物 `container-interop-boundary.md`。

---

## 8. 代码依据索引（按主题）

**容器与 CRC**
- `src/soter/soter_container.h:23-32`（头结构与标签长度）
- `src/soter/soter_container.c:24-55`（校验和更新/验证覆盖）、`:57-92`（数据指针与长度）
- `src/soter/soter_crc32.c:21-22,64-112`（CRC32C 表、初值、final byteswap）
- `docs/reference-implementation/soter/soter-container.go:25-51`（长度与 CRC 线编码）、`:55-100`（解析/序列化）
- `docs/reference-implementation/soter/soter-container_test.go:8-37`（UEC2 固定向量）

**密钥标签与长度矩阵**
- `src/soter/soter_ec_key.h:23-73`（EC 标签、尺寸字符、长度宏、结构体）
- `src/soter/soter_rsa_key.h:23-82`（RSA 标签、尺寸字符、CRT 布局）
- `src/soter/soter_ec_key.c:29-106`（EC 公/私长度接受矩阵与历史注释）
- `src/soter/soter_rsa_key.c:22-81`（RSA 精确 sizeof 校验）
- `src/themis/secure_keygen.c:44-58,150-220`（压缩默认/环境开关、键种类分类、公共校验门）

**密钥导入与运算**
- `src/soter/openssl/soter_ec_key_3.c:37-201`（导出）、`:203-392`（OpenSSL3 导入、tag 曲线分派、私钥大端标量）
- `src/soter/openssl/soter_ec_key.c:108-178,180-368`（OpenSSL1 对应路径）
- `src/soter/openssl/soter_rsa_key_3.c:297-380,418-560`（RSA 公/私容器导入与 CRT 装载）；`src/soter/openssl/soter_rsa_key.c`（OpenSSL1 对应路径）
- `src/soter/openssl/soter_ecdsa_common.c:46,80-103`（默认 P-256 生成与导入分派）
- `src/soter/openssl/soter_asym_ka.c:156-202,229-301`（ECDH 导入分派与原始共享密钥）
- `src/soter/openssl/soter_sign_ecdsa.c:80,137-167`；`src/soter/openssl/soter_verify_ecdsa.c:68`
- `src/soter/openssl/soter_sign_rsa.c:82-88`；`src/soter/openssl/soter_verify_rsa.c:73-79`（RSA-PSS/SHA-256）
- `src/soter/openssl/soter_asym_cipher.c:31,225-243,318-330`（RSA-OAEP/SHA-1）

**Secure Message 信封与认证**
- `src/themis/secure_message_wrapper.h:24-55`（类型常量与头结构）
- `src/themis/secure_message_wrapper.c:34-49`（前缀算法识别）、`:66-121`（签名序列化/测量）、`:138-209`（验证、类型绑定、尾部容差、验签范围）、`:218-394`（RSA 加解密）、`:401-544`（EC 加解密）、`:546-708`（总装与算法一致性）
- `src/themis/secure_message.c:22-66`（键有效性/族匹配）、`:68-182`（四个公共 API 与家族检查）、`:199-284`（旧 wrap/unwrap）

**Secure Cell 格式与 AEAD**
- `src/themis/sym_enc_message.h:48-89`（布局图与 LE 约定）、`:106-170`（LE 头读写）
- `src/themis/secure_cell_alg.h:22-65,95-110`（默认 AES-256-GCM、IV/tag 长度、位域访问）
- `include/soter/soter_sym.h:49-99`（算法 ID 位域常量）
- `src/themis/sym_enc_message.c:53-120`（AEAD 加解密）、`:186-260`（长度上下文与 KDF 派生）、`:262-394`（Seal 加密编排）、`:396-449`（Seal 解密与头一致性）
- `docs/reference-implementation/soter/soter-alg.go:7-74`；`docs/reference-implementation/soter/soter-kdf.go:12-40`；`src/soter/soter_kdf.c:28-145`

**Go 侧与跨语言测试/约定**
- `gothemis/keys/keypair.go:4-134`；`gothemis/message/message.go:4-219`
- `docs/examples/go/secure_keygen.go:15-16`（Base64 可读材料约定）
- `docs/reference-implementation/README.md:8-37`（参考实现非生产/健壮性非目标）
- `tests/reference-implementation/soter/container_test.go:12-52`（GoThemis 键 → 参考容器标签）
- `tests/reference-implementation/soter/algorithm_ID_test.go:14-40`（Cell 算法 ID 跨实现）
- `.github/workflows/test-go.yaml:122-142`（参考单测 → 安装 Core → 集成测试的 CI 顺序）
- `CHANGELOG.md:17-18,35-36`（非压缩 EC 公钥）、`:676-685`（大端不受支持）

---

*本报告的接受/拒绝范围以当前 checkout 代码为准；所有实测数值来自本次在该工作区用真实构建产物执行的探针，可按 §7 方法复现。*
