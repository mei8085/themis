# Themis 密钥生成接入可替换密码后端：生成提交语义与历史编码兼容性分析报告

- 分析对象：Themis `0.15.0` 之后的开发线（分支 `task/693`，基线提交 `dc37d03`，`VERSION=0.15.0`，`CHANGELOG.md` 顶部为 Unreleased）
- 工作区：`/srv/fb2/mei8085/0693-themis-4-1943af1e`（git 工作树起始干净）
- 任务命题：把 Themis 密钥生成接到可替换的密码后端；业务**只在取得属于同一次生成的公私钥之后**登记身份
- 代码范围：
  - 公开 API 与 Themis 层：`include/themis/secure_keygen.h`、`src/themis/secure_keygen.c`
  - Soter 生成与后端资源：`include/soter/soter_rsa_key_pair_gen.h`、`include/soter/soter_asym_sign.h`、`src/soter/soter_sign.c`、`src/soter/soter_t.h`、`src/soter/soter_rsa_key.h`、`src/soter/soter_ec_key.h`、`src/soter/soter_rsa_key.c`、`src/soter/soter_ec_key.c`、`src/soter/soter_container.c/.h`、`src/soter/soter_wipe.c`
  - OpenSSL 后端（本机实测）：`src/soter/openssl/soter_rsa_key_pair_gen.c`、`soter_rsa_key_3.c`、`soter_rsa_key.c`、`soter_rsa_key_utils.h`、`soter_ec_key_3.c`、`soter_ec_key.c`、`soter_ec_key_utils.h`、`soter_ecdsa_common.c`、`soter_sign_ecdsa.c`、`soter_engine.h`
  - 对照后端与构建选择：`src/soter/boringssl/soter_rsa_key_pair_gen.c`、`Makefile`、`src/soter/soter.mk`、`src/soter/openssl/soter.mk`、`CMakeLists.txt`
  - 各语言封装与业务用法：Rust `src/wrappers/themis/rust/src/keygen.rs`、Python `.../python/pythemis/skeygen.py`、C++ `.../themispp/secure_keygen.hpp`、Go `gothemis/keys/keypair.go`、JNI `jni/themis_keygen.c`、JS `.../jsthemis/secure_keygen.cpp`、WASM `.../wasm/src/secure_keygen.ts`、PHP7 `.../php7/php_key_generator.c`、`tools/python/keygen.py`、`docs/examples/go/secure_session_server.go`
- 验证方式：**静态阅读 + 用本仓库源码构建静态库编写独立 C 探针实测**。构建命令 `make themis_static ENGINE=openssl -j12 && make soter_static ENGINE=openssl -j12`（工具链 GCC 13.3.0、OpenSSL 3.0.13、Ubuntu 24.04、12 核），产物 `build/libthemis.a`（12 个 Themis 层对象）与 `build/libsoter.a`。探针源码与完整输出在仓库外 `/tmp/keypair-probe/`（`kp_probe.c`、`biz_probe.c`、`reject_probe.c`、`own_probe.c`、`size_probe.c` 及 `probe-out.txt`、`biz-out.txt`、`asan-out2.txt`、`asan-err2.txt`），未改动任何项目源码；本报告是唯一新增的项目文件。

---

## 1. 执行摘要（先看结论）

1. **"同一次生成"在当前 C API 里有精确的提交边界：一次 `themis_gen_rsa_key_pair` / `themis_gen_ec_key_pair` 调用 = 一个后端生成上下文 + 同一个后端密钥对象 + 两次导出 + 一个组合提交器。** 两个输出容器都源自该次调用内创建的同一个 `EVP_PKEY`（RSA 的同一 `n/e`、EC 的同一标量 `d` 与由它算出的点）。组合器 `combine_key_generation_results`（`src/themis/secure_keygen.c:60-83`）保证：**只有两次导出都成功才返回 `THEMIS_SUCCESS`；任一失败时，已写出的那一半被 `OPENSSL_cleanse` 清零，后端上下文无条件销毁**。实测 120 对连续生成的结构配对全部一致、四种"一半缓冲不足/NULL"组合下成功侧材料全部被清零，业务探针中跨两代的私/公钥签名验签被拒绝。因此"单次调用的返回状态与公私材料归属相符"这一要求，在现有 OpenSSL 软件后端上**由代码结构和实测共同成立**。

2. **尺寸协商协商的是"编码几何"，不是"某把待交付密钥的尺寸承诺"；协商调用本身会完整生成一对并随即销毁。** RSA 尺寸是编译期档位 `THEMIS_RSA_KEY_LENGTH`（默认 `RSA_KEY_LENGTH_2048`=选择器 `2`，`secure_keygen.c:32-34`；合法选择器仅 1/2/3/4 → 1024/2048/4096/8192，`soter_rsa_key_pair_gen.c:28-43`）；EC 生成曲线在 `soter_ec_gen_key` 中硬编码为 `prime256v1`（P-256，`soter_ecdsa_common.c:46`）；唯一运行时格式开关是环境变量 `THEMIS_GEN_EC_KEY_PAIR_UNCOMPRESSED=1`（默认压缩公钥、保留历史编码，`secure_keygen.c:51-58`）。所有输出长度都是按尺寸类定宽计算的常量（实测见 §2.3 表）。NULL/过短缓冲的查询调用同样走完整 keygen（实测 RSA-2048 查询耗时 307–361 ms，与正式生成 143–206 ms 同量级；RSA-4096 生成约 1.0–3.8 s），但导出在写数据前就以 `BUFFER_TOO_SMALL` 返回，上下文销毁。**两次调用是两次独立生成，之间没有任何句柄或关联标识**；封装里规范的两阶段用法（Rust/Go/JNI/JS/WASM/PHP）只把第二次（正式）调用的材料交给业务。

3. **部分成功对调用方不可见、也不可交付。** API 不存在"私钥成功、公钥失败"的返回形态：组合器把两个结果折叠为一个状态，并负责回滚。调用方实际能观察到的只有四类结局：`SUCCESS(0)`（成对材料交付，可登记）、`BUFFER_TOO_SMALL(14)`（尺寸协商或缓冲不足，**无可用材料**；若发生在正式调用，已写出的兄弟半已被库清零）、`INVALID_PARAMETER(12)`（长度指针为 NULL 等调用错误）、以及 `FAIL(11)/NO_MEMORY(13)/NOT_SUPPORTED(17)/ENGINE_FAIL(18)`（后端创建/生成/导出拒绝或失败，无交付材料）。业务探针（`biz_probe.c`）实测：失败尝试后身份注册表保持为空；只有 SUCCESS 的同代对被登记，登记后用注册表公钥验签成功；用 A 代私钥签名、B 代公钥验签返回 `FAIL(11)`。

4. **后端拒绝能支持的业务结论是"本次没有产生可登记身份"，但当前状态码在 Themis 层损失了区分度。** `soter_rsa_key_pair_gen_create` 因非法尺寸选择器返回 NULL 时，`themis_gen_rsa_key_pair` 一律映射为 `THEMIS_FAIL`（`secure_keygen.c:132-135`）；实测以 `-DTHEMIS_RSA_KEY_LENGTH=99` 编译真实 `secure_keygen.c` 后，公开 API 返回 `11`，两个 4096 字节缓冲一字节未改、长度出参不变。因此业务可以断定"这次生成被拒绝、不存在半成品身份"，但**不能仅凭返回码区分"构建/配置的尺寸非法（确定性错误，重试无用）"与"后端瞬时故障（可重试）"**。此外头文件明确提示某些后端在无法获得随机数时可能**直接 abort 进程**而非返回错误（`include/themis/secure_keygen.h:74-75`，对称密钥条目；非对称路径代码均返回错误，但没有跨后端的统一失败模式保证）。

5. **历史密钥编码是接入可替换后端时应当冻结的稳定契约，且现状已经把"后端原生对象 ↔ Themis 容器"做成了唯一转换接缝。** Themis 非对称密钥不是 DER/PKCS#1，而是 12 字节定长头（4 字节 tag + 大端 `size` + 大端 CRC32）加按尺寸类定宽排列的分量：RSA 为 `RRA<尺寸位>` 私钥（d/p/q/dp/dq/qp/n/e 位置化、`BN_bn2binpad` 定宽、含 CRT 参数）与 `URA<尺寸位>` 公钥（n/e）；EC 为 `REC<曲线位>` 私钥与 `UEC<曲线位>` 公钥，默认压缩点。代码中两处"历史兼容"被显式保留并注释：EC 私钥历史上按"压缩公钥长度"存放（P-256 为 33 字节字段、首字节恒 0，实际标量 32 字节，`soter_ec_key_3.c:167-176`）；公钥默认压缩、env 可选非压缩；校验侧同时接受历史畸形长度与"Themis NG"的规范长度、压缩与非压缩点（`src/soter/soter_ec_key.c:29-106`）。所有上层（SecureMessage、SecureSession、SecureComparator、全部封装、磁盘上的历史密钥）都消费这套容器，**新后端只需实现同一组"导出到容器 / 从容器导入"函数，即可保持编码与全部上层不变**。

6. **"可替换密码后端"在本仓库当前是编译期源码级后端交换，不是运行时后端框架；硬件接入所需的绝大部分边界尚无实现证据。** 构建期 `ENGINE=openssl|libressl|boringssl` 选择 `src/soter/<engine>/` 源码目录与对应的 `soter_engine.h`（`Makefile:131-150`、`src/soter/soter_t.h:33-39`、`src/soter/openssl/soter.mk:17-31`）；两个现存后端都是 OpenSSL 兼容软件库，内部函数同名同签名。全仓检索 **没有任何 PKCS#11 / HSM / TPM / TEE / Secure Element / OpenSSL ENGINE-provider 句柄化密钥的代码或配置**。硬件场景中"私钥不可导出、只返回不透明句柄"与现有"公私两份字节缓冲都必须交付"的 ABI 存在根本张力；句柄化私钥编码、签名/解密路由、设备侧原子提交与对象补偿删除、会话/PIN 生命周期、设备缺席状态码映射，在本工作区均无实现、无构建、无测试。本报告第 5 节给出接口草图与边界清单，**明确标记为待设计方案，不声称已实现**。

7. **附带发现一个已实测确认的后端资源泄漏（与"后端资源处理"直接相关）：OpenSSL 3.0.13 路径下每次 RSA 密钥生成泄漏一个公指数 `BIGNUM`（32 字节）。** ASan+UBSan 对全部库源码插桩跑完整探针（该探针内共 326 次 RSA 生成、328 次 EC 签名上下文创建，含 200+200 资源循环），无 use-after-free / double-free / 未定义行为；LeakSanitizer 报告 `10432 字节 / 652 个分配`，可与 326 次 RSA 生成**精确对账**：每次泄漏 `BN_new()` 的 24 字节 `BIGNUM` 结构（`soter_rsa_key_pair_gen.c:58`）加 `BN_set_word` 分配的 8 字节 limb（`:63`）。最小所有权实验证明：按 Themis 现状序列（ctrl 传入 `pub_exp` 后不释放）LSan 报 32 字节泄漏；而在 `EVP_PKEY_keygen` 之后由调用方 `BN_free(pub_exp)` 则全程零诊断、且在 `EVP_PKEY_CTX_free` 时**没有双重释放**——即 `/* pub_exp is now owned by pkey_ctx */`（`soter_rsa_key_pair_gen.c:72`）的所有权假设在 OpenSSL 3.0.13 上不成立。该模式在 BoringSSL 后端（`src/soter/boringssl/soter_rsa_common.c:62-75`）与共用 `openssl/` 目录的 LibreSSL 构建中同样存在，但那些库的 ctrl 所有权语义未实测（BoringSSL 子模块 `third_party/boringssl/src` 未检出，环境无网络）。长运行的身份登记服务高频生成 RSA 密钥时会累积该泄漏；接入新后端时必须把资源所有权与失败补偿写成显式契约，避免复制同类问题。

---

## 2. 实际代码路径：生成、尺寸协商、导出与资源处理

### 2.1 公开契约：两阶段长度协商与状态码

`include/themis/secure_keygen.h` 为 RSA（`:113-117`）与 EC（`:152-156`）提供同形 API：

```c
themis_status_t themis_gen_rsa_key_pair(uint8_t* private_key, size_t* private_key_length,
                                        uint8_t* public_key,  size_t* public_key_length);
themis_status_t themis_gen_ec_key_pair(/* 同上 */);
```

契约要点（头文件文档 `:88-112`、`:127-151`）：

- 两个长度参数是**指针**，入参为缓冲容量、出参为实际/所需长度；`private_key_length`/`public_key_length` 为 NULL → `THEMIS_INVALID_PARAMETER`。
- 传 `NULL` 的 key 缓冲（或缓冲不足）时，长度写回出参并返回 `THEMIS_BUFFER_TOO_SMALL`，**不写密钥数据**；这是设计上的尺寸查询阶段。
- 状态码与 Soter 共用同一套数值（`include/themis/themis_error.h:31-44` 全部是 `SOTER_*` 别名；`include/soter/soter_error.h:31-39`）：`SUCCESS=0`、`FAIL=11`、`INVALID_PARAMETER=12`、`NO_MEMORY=13`、`BUFFER_TOO_SMALL=14`、`DATA_CORRUPT=15`、`INVALID_SIGNATURE=16`、`NOT_SUPPORTED=17`、`ENGINE_FAIL=18`。

实测（`kp_probe`）：

```
RSA 查询(NULL/NULL) -> BUFFER_TOO_SMALL(14) lengths priv=1168 pub=272
RSA 正式(精确缓冲) -> SUCCESS(0)        lengths priv=1168 pub=272  tag='RRA2'/'URA2' valid=SUCCESS
EC  查询(NULL/NULL) -> BUFFER_TOO_SMALL(14) lengths priv=45  pub=45
EC  正式(精确缓冲) -> SUCCESS(0)        lengths priv=45  pub=45   tag='REC2'/'UEC2' valid=SUCCESS
NULL 长度指针 -> INVALID_PARAMETER(12)（RSA/EC 均实测）
```

### 2.2 Themis 层：两条生成路径共用一个"提交组合器"

RSA 路径（`src/themis/secure_keygen.c:119-148`）：

```c
if (!private_key_length || !public_key_length) return THEMIS_INVALID_PARAMETER;
ctx = soter_rsa_key_pair_gen_create(THEMIS_RSA_KEY_LENGTH);   // 档位是编译期常量
if (!ctx) return THEMIS_FAIL;                                 // 注意：创建失败被塌缩为 FAIL
private_result = soter_rsa_key_pair_gen_export_key(ctx, private_key, private_key_length, true);
public_result  = soter_rsa_key_pair_gen_export_key(ctx, public_key,  public_key_length,  false);
soter_rsa_key_pair_gen_destroy(ctx);                          // 无条件释放后端资源
return combine_key_generation_results(...);
```

EC 路径（`secure_keygen.c:150-160`）委托给通用 `themis_gen_key_pair(SOTER_SIGN_ecdsa_none_pkcs8, ...)`（`:85-117`）：用 `soter_sign_create(alg, NULL, 0, NULL, 0)` 创建**无预置密钥的签名上下文**——Soter 层据此在上下文内生成新对（见 §2.4）；压缩标志在**每次调用时**经 `should_generate_compressed_ec_key_pairs()` 读环境变量（`:105`）；随后导出私钥（不接受 compressed 参数，恒为历史格式）与公钥（带 compressed），销毁上下文，过同一个组合器。

组合器的真值逻辑（`secure_keygen.c:60-83`）：

| 私钥导出结果 | 公钥导出结果 | 组合器动作 | 最终返回 |
|---|---|---|---|
| SUCCESS | SUCCESS | 不擦除 | `SUCCESS` |
| 非 `BUFFER_TOO_SMALL`（硬失败） | 任意 | `soter_wipe(private_key, *private_key_length)` 清零已写私钥 | 见下优先级 |
| 任意 | 非 `BUFFER_TOO_SMALL`（硬失败） | `soter_wipe(public_key, *public_key_length)` 清零已写公钥 | 见下优先级 |
| `BUFFER_TOO_SMALL` | — | **跳过擦除**（该导出在写数据前返回，缓冲未被写；且出参长度已被改成"所需长度"，按它擦除会越界） | 任一为 14 → `BUFFER_TOO_SMALL`（优先于硬错误） |
| — | `BUFFER_TOO_SMALL` | 同上跳过 | 同上 |
| 两个硬失败 | — | 各自擦除 | 返回第一个非 SUCCESS 结果（私钥结果优先） |

擦除底层是 `OPENSSL_cleanse`（`src/soter/openssl/soter_wipe.c:24-31`），不会被编译器优化掉。注意一个细节：导出函数只在**成功路径**把 `*key_length` 改成实际写入长度；硬失败时该值通常仍是调用方传入的缓冲容量，组合器按此容量擦除仍在调用方分配范围内（探针以 4096 填充 `0xAA` 验证擦除区间精确为已交付长度、其余字节不动）。

**这就是"单次调用返回状态与公私材料归属相符"的实现机制**：状态是两阶段提交的联合结果，失败回滚覆盖所有可能已落进调用方缓冲的材料。

### 2.3 尺寸协商与最终生成如何共同决定可交付材料

可交付材料的字节几何由三层共同决定，且在导出时才最终落定：

**第一层：算法族与尺寸档位（编译期/硬编码）。**

- RSA：`THEMIS_RSA_KEY_LENGTH` 宏默认 `RSA_KEY_LENGTH_2048`（`secure_keygen.c:32-34`）。它不是位数，而是选择器枚举（`src/soter/soter_rsa_key.h:36-39`：`RSA_KEY_LENGTH_1024=1 … _8192=4`），经 `rsa_key_length()` 映射为实际位数（`soter_rsa_key_pair_gen.c:28-43`）；非法值返回 0，`soter_rsa_key_pair_gen_create` 的参数检查失败返回 NULL（`soter_rsa_key_pair_gen.c:47`）。构建时可用 `-DTHEMIS_RSA_KEY_LENGTH=<1..4>` 覆盖。
- EC：生成端只支持 P-256——`soter_ec_gen_key` 显式 `EVP_PKEY_CTX_set_ec_paramgen_curve_nid(param_ctx, NID_X9_62_prime256v1)`（`soter_ecdsa_common.c:46`）。容器层虽定义并可导入 P-384/P-521（tag `REC3/UEC3/REC5/UEC5`，`soter_ec_key.h:29-37`），但**本版公开生成 API 产不出 384/521 的新钥**。
- EC 公钥点格式：默认压缩（历史行为，`should_generate_compressed_ec_key_pairs` 仅在环境变量恰为 `"1"` 时返回 false，`secure_keygen.c:51-58`）。OpenSSL 3.0.8 前后取点参数不同，代码做了版本分支（`soter_ec_key_3.c:82-105`）；本机 3.0.13 走 `OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT` + `OSSL_PKEY_PARAM_PUB_KEY`。

**第二层：容器布局（定长、位置化、tag 携带尺寸类）。** RSA 容器是 `#pragma pack(1)` 的 12 字节头（`tag[4] | uint32 size(BE) | uint32 crc(BE)`，`src/soter/soter_container.h:25-32`）加固定分量结构体（`src/soter/soter_rsa_key.h:48-82`）。RSA 导出用 `BN_bn2binpad` 把每个分量补齐到固定宽度（`soter_rsa_key_3.c:180-272`），因此**同一档位的容器长度逐代恒定**，与整数实际前导零无关。EC 私钥则刻意使用"压缩公钥尺寸"的 33 字节字段存 32 字节标量（`soter_ec_key_3.c:171-188`，注释直言 "This was a historical mistake, now preserved for compatibility"）。

**第三层：导出时的长度检查先于写入。** 每个导出函数先取后端参数算出 `output_length`，然后 `if ((!key) || (output_length > *key_length)) { *key_length = output_length; return SOTER_BUFFER_TOO_SMALL; }`（RSA 公 `soter_rsa_key_3.c:75-80`、私 `:165-170`；EC 公 `soter_ec_key_3.c:73-78`、私 `:172-176`）。所以查询返回的长度就是该规格编码的精确长度（RSA）或当前压缩开关下的精确长度（EC）。

实测全部几何（`size_probe.c` 以 `sizeof` 与宏计算，`kp_probe` 以真实生成长度复核）：

| 算法/规格 | tag | 私钥容器字节 | 公钥容器字节 | 实测来源 |
|---|---|---:|---:|---|
| RSA-1024 | `RRA1`/`URA1` | 592 | 144 | `size_probe`（结构体 sizeof） |
| RSA-2048（默认） | `RRA2`/`URA2` | **1168** | **272** | 探针 60+2 代实测一致 |
| RSA-4096 | `RRA4`/`URA4` | **2320** | **528** | 真实生成导出实测 |
| RSA-8192 | `RRA8`/`URA8` | 4624 | 1040 | `size_probe`（未实生成，8192 耗时过长） |
| EC P-256 私（历史格式） | `REC2` | **45**（=12+33，首数据字节为 `0x00`） | — | 探针 dump：头后 `00 66 57 6e…` |
| EC P-256 公，压缩（默认） | `UEC2` | — | **45**（=12+33，点首字节 `02/03`） | 探针 60+ 代一致 |
| EC P-256 公，非压缩（env=1） | `UEC2` | — | **77**（=12+65，`04‖X‖Y`） | env 切换实测 |
| EC P-384（仅可导入/校验） | `REC3`/`UEC3` | 历史形 61 / 规范形 60 | 压缩 61 / 非压缩 109 | `size_probe` |
| EC P-521（仅可导入/校验） | `REC5`/`UEC5` | 历史形 79 / 规范形 78 | 压缩 79 / 非压缩 145 | `size_probe` |

**协商调用与正式调用是两次独立生成。** 代码上查询调用（key 缓冲为 NULL）照样执行 `soter_rsa_key_pair_gen_create` → `EVP_PKEY_keygen`（`soter_rsa_key_pair_gen.c:128`）或 `soter_sign_create` → `soter_ec_gen_key` → `EVP_PKEY_keygen`（`soter_sign_ecdsa.c:43-47`），只是导出走 `!key` 分支不落数据，随后上下文销毁、后端密钥对象释放。计时佐证：同机 RSA-2048 第一次查询 307–361 ms、第二次正式生成 143–206 ms（查询并不比正式生成"便宜"，且包含 OpenSSL 首次初始化）；RSA-4096 单次 keygen 约 1025 ms（非插桩）/3773 ms（ASan）。**因此长度协商只用于分配缓冲，不携带任何跨调用的密钥关联；"属于同一次生成"的配对关系只存在于最终那次调用的两个导出之间。**

环境变量跨阶段不稳定的坑也被实测复现：先在默认（压缩）下查询得到 `45/45`，再 `setenv(THEMIS_GEN_EC_KEY_PAIR_UNCOMPRESSED,"1")` 后用 45 字节缓冲正式调用 → 返回 `BUFFER_TOO_SMALL(14)`，出参变为私 45/公 **77**，已成功导出的 45 字节私钥被组合器清零（nonzero=0）。规范用法必须让协商与正式调用之间的格式配置保持不变（Rust/Go/JNI 等封装在同一进程内不改变环境，天然安全）。

### 2.4 最终生成：两个导出为何必然属于同一对

- **RSA**：`soter_rsa_key_pair_gen_t` 只含一个 `EVP_PKEY_CTX* pkey_ctx`（`src/soter/openssl/soter_engine.h:24-26`）。`soter_rsa_key_pair_gen_init` 先 `EVP_PKEY_new()` + `EVP_PKEY_set_type(pkey, EVP_PKEY_RSA)`，再 `EVP_PKEY_CTX_new(pkey, NULL)`，`EVP_PKEY_keygen_init` 后显式设置公指数 `RSA_F4`(65537)（`soter_set_default_rsa_pub_exp`，`soter_rsa_key_pair_gen.c:54-75`，注释说明 OpenSSL/LibreSSL 默认指数不一故显式设置）与位数，然后 `EVP_PKEY_keygen(ctx, &pkey)`（`:128`）。导出时 `EVP_PKEY_CTX_get0_pkey(ctx->pkey_ctx)` 取回**同一个** pkey（`:168`），私/公两个导出都从它取参。init 末尾的 `EVP_PKEY_free(pkey)`（`:132`）释放的是调用方局部引用；ASan 全循环下导出与销毁无 UAF，说明 ctx 持有有效引用（OpenSSL 引用计数）。
- **EC**：`soter_sign_ctx_t` 含 `EVP_PKEY* pkey` 与 `EVP_MD_CTX* md_ctx`（`soter_engine.h:28-32`）。无密钥创建时 `soter_sign_init_ecdsa_none_pkcs8` 调 `soter_ec_gen_key(&ctx->pkey)` 直接把新生成的 `EVP_PKEY` 存入上下文（`soter_sign_ecdsa.c:43-47`）；两个导出分别调 `soter_ec_export_private_key`/`..._public_key`，都读 `ctx->pkey`（`:95-114`）。之后还为该 pkey 初始化了 SHA-256 的 `EVP_MD_CTX`（`:74-82`），但密钥生成 API 不使用它。

配对一致性的实测（不依赖库自证，探针用 OpenSSL 独立重建关系）：

- RSA-2048：私钥容器中 modulus 位于偏移 `12+256+5*128=908`（256 字节），公钥 modulus 位于偏移 12（256 字节）；`memcmp` 60/60 次全部相等；公指数 4 字节也相等（私钥偏移 1164 vs 公钥偏移 268，均为大端 `00 01 00 01`）。
- EC P-256：从 `REC2` 容器偏移 13 取 32 字节标量 `d`（偏移 12 的首字节是历史填充 `0x00`），用 `EC_POINT_mul` 算出公钥点并按压缩格式编码为 33 字节，与 `UEC2` 容器偏移 12 的内容 60/60 + 基础 2 次全部一致；非压缩 77 字节形态同样一致。
- 端到端：用交付的私钥调 `themis_secure_message_sign`、用交付的公钥调 `themis_secure_message_verify`，RSA（签名包 317 字节）与 EC（104–133 字节）均往返成功且明文一致；翻转签名 1 字节后验签返回 `FAIL(11)`。

### 2.5 导出编码、校验与下游消费

容器校验链 `themis_is_valid_asym_key`（`secure_keygen.c:186-220`）：非空与最小头长 → `themis_get_asym_key_kind` 比对 4 字节 tag（`:162-184`）→ `length == be32toh(hdr->size)` → `soter_verify_container_checksum`（CRC32，校验时把头中 crc 字段置零参与计算，`src/soter/soter_container.c:42-65`）→ 按种类调长度检查（RSA 要求严格等于结构体 sizeof，`src/soter/soter_rsa_key.c:22-81`；EC 接受历史/规范两种私钥长度与压缩/非压缩公钥，`src/soter/soter_ec_key.c:29-106`）。实测：翻转 EC 私钥载荷 1 字节 → `DATA_CORRUPT(15)`；24 字节 `'X'` 垃圾 → kind `INVALID(0)` + `INVALID_PARAMETER(12)`；NULL → 12；公钥截断到 20 字节 → 12。

下游按 tag 识别密钥种类并要求公私同类配对：SecureMessage 的 `matching_key_kinds` 要求 `EC_PRIVATE↔EC_PUBLIC` 或 `RSA_PRIVATE↔RSA_PUBLIC`（`src/themis/secure_message.c:52-63`），签名/验签入口先 `themis_get_asym_key_kind` 分派（`secure_message.c:25-43`）。这意味着容器 tag 同时是算法、尺寸类和公私方向的自描述，业务存储时无需额外类型字段即可被全栈识别。

### 2.6 后端资源处理：释放路径与一个实测泄漏

正常路径下资源释放是无条件且配对的：RSA 路径 `soter_rsa_key_pair_gen_destroy` → `cleanup` 调 `EVP_PKEY_CTX_free(ctx->pkey_ctx)` 并 `free(ctx)`（`soter_rsa_key_pair_gen.c:143-159`）；EC 路径 `soter_sign_destroy` → `soter_sign_cleanup_ecdsa_none_pkcs8` 释放 `ctx->pkey` 与 `md_ctx` 并 `free(ctx)`（`soter_sign_ecdsa.c:173-187`、`src/soter/soter_sign.c:269-277`）；`soter_sign_create` 在 init 失败时也会 cleanup+free 返回 NULL（`soter_sign.c:232-249`）。Themis 层在导出后总是调用 destroy（`secure_keygen.c:109、140`），即使导出失败。

ASan/UBSan 全源码插桩探针（把 `src/themis/*.c`、`src/soter/*.c`、`src/soter/openssl/*.c`、`src/soter/ed25519/*.c` 与探针一起以 `-fsanitize=address,undefined` 编译，链接系统 libcrypto）完整跑完所有段落（输出含 `PROBE DONE`；探针内 326 次 RSA 生成、328 次 EC 上下文创建）：**无 heap-use-after-free、double-free、buffer-overflow，无任何 `runtime error:`（UBSan 0 条）**；400 次 create/export/destroy 资源循环（200 RSA + 200 EC）无异常。

但 LeakSanitizer 报告唯一一类泄漏，且可精确对账到 RSA 公指数 BIGNUM：

```
SUMMARY: AddressSanitizer: 10432 byte(s) leaked in 652 allocation(s).
  Direct leak 4800B/200 obj  <- BN_new()  soter_rsa_key_pair_gen.c:58
                                (resource loop 200 次 RSA create)
  Direct leak 1440B/60 obj   <- 同站 (stability 60 次正式调用)
  Direct leak 1440B/60 obj   <- 同站 (stability 60 次查询调用)
  Direct leak 24B ×6 组      <- basic/partial/4096 等其余 6 次 create
  Indirect leak 1600B/200 + 480B/60 + 480B/60 + 8B×6
                             <- BN_set_word() 的 limb 分配 (soter_..._gen.c:63)
```

RSA create 总数按探针源码清点恰为 **326**（资源循环 200 + 稳定性 120〔60 轮×查询/正式〕 + 基础 RSA 2 + 半缓冲实验 3 + RSA-4096 拒绝/能力段 1）；每个泄漏 = 24 字节 `BIGNUM` 结构 + 8 字节单 limb = 32 字节，`326×32 = 10432`，分配数 `326×2 = 652`，与 LSan 汇总完全一致。

最小所有权实验（`own_probe.c`，ASan）：

- mode 0 逐字复刻 Themis 序列（`EVP_PKEY_new/set_type(RSA)/CTX_new/keygen_init/BN_new+set_word(F4)/ctrl(PUBEXP)/ctrl(BITS)/keygen(&pkey)/EVP_PKEY_free(pkey)/EVP_PKEY_CTX_free(ctx)`，不释放 `pub_exp`）：LSan 报告 `32 byte(s) leaked in 2 allocation(s)`，栈指向 `own_probe.c:20/22`。
- mode 1 在 `EVP_PKEY_keygen` 成功后立即 `BN_free(pub_exp)`，其余不变：进程退出码 0、stderr 零诊断、**无双重释放**（若 ctx cleanup 释放同一指针，这里必然触发 ASan double-free）。

结论：在本机 OpenSSL 3.0.13 上，`EVP_PKEY_CTX_ctrl(..., EVP_PKEY_CTRL_RSA_KEYGEN_PUBEXP, ..., pub_exp)` 这条路径**没有把传入 BIGNUM 的释放责任转移给 ctx**（无论内部是保存裸指针还是复制，Themis 分配的那个 `BIGNUM` 都不会被释放）；`soter_rsa_key_pair_gen.c:72` 的注释假设与实测不符。修复方向有实验证据支撑：在 keygen 完成、公指数已固化进密钥后由 Themis 侧释放该 BIGNUM（需把 `soter_set_default_rsa_pub_exp` 的局部变量生命周期上提到 init 的错误/成功路径统一管理），但**本报告不修改源码**；且 BoringSSL（`src/soter/boringssl/soter_rsa_common.c:62-75` 同形代码）与 LibreSSL 构建的行为未在本机验证（BoringSSL 子模块为空、无网络），修复需在各后端分别跑 ASan/valgrind 回归。对本任务的主题而言，它证明"后端资源处理"必须在新后端接口里显式约定所有权与失败补偿——这正是 §5 设计的一部分。

---

## 3. 实测证据汇总

所有数字来自上述探针在本机的真实运行；探针可复现（编译命令见附录）。

| # | 实验 | 实测结果 | 支撑的结论 |
|---|---|---|---|
| E1 | RSA/EC 两阶段协商 + 正式生成 | 查询均 `14` 且长度 1168/272、45/45；正式均 `0`；tag/size/CRC/kind/valid 全部正确 | 协商几何确定；交付格式即历史容器 |
| E2 | 60 轮 RSA + 60 轮 EC 连续生成 | 长度与协商值逐轮相等、校验全 SUCCESS、结构配对 120/120 一致、异常 0 | 同代归属稳定；长度不随生成漂移 |
| E3 | RSA 私缓冲足/公缓冲 64B | 返回 `14`，出参 `1168/272`；已写出的私钥前 1168 字节 nonzero=**0**；64B 公缓冲保持 `0xAA`（nonzero=64） | 组合器回滚成功侧；不足侧未被写 |
| E4 | RSA 私缓冲 64B/公缓冲足 | 返回 `14`，出参 `1168/272`；已写出公钥前 272 字节 nonzero=**0**；私缓冲保持 `0xAA` | 反向同理 |
| E5 | 私钥传 NULL/len=0、公钥给 4096B | 返回 `14`，`pl=1168/ul=272`；公钥前 272 字节被清零 | 同一调用内"查询一半 + 导出另一半"也不泄漏材料 |
| E6 | 长度指针传 NULL | RSA/EC 均 `12`，无崩溃 | 参数校验先于后端 |
| E7 | EC env 中途切换压缩开关 | 协商 45/45 → env=1 后 45B 缓冲正式调用得 `14`、出参 45/77、私钥被清零；重新协商后 77B 公钥 SUCCESS 且配对/验签 OK | 协商配置须在两阶段间冻结；env 是运行时变量 |
| E8 | 容器篡改/垃圾/NULL/截断 | 翻转载荷 → `15 DATA_CORRUPT`；垃圾/NULL/截断 → `12` | 校验链有效；tag+size+CRC+长度类四层 |
| E9 | SecureMessage 签名/验签 + 篡改 | RSA/EC 正常往返；篡改签名 → `11 FAIL` | 交付对可直接用于业务密码操作；篡改被拒 |
| E10 | 业务登记状态机（`biz_probe`） | 失败尝试 → `register()` 拒绝、注册表标志 0；SUCCESS 的 EC/RSA 对 → 登记接受；已知 ID 验签 SUCCESS、未知 ID 查表失败；A 私签/B 公验 → `11`，A/A → SUCCESS | 业务登记闸门与同代归属的正确用法 |
| E11 | 非法 RSA 档位（`-DTHEMIS_RSA_KEY_LENGTH=99` 编译真实 `secure_keygen.c`） | 公开 API 返回 `11`；4096B 缓冲零修改、长度出参不变；soter 直调 `create(99)`=NULL、`sign_create(999)`=NULL | 后端/配置拒绝在材料交付前；Themis 层把 create 失败塌缩为 FAIL |
| E12 | RSA-4096 真实生成 | keygen ≈1.0 s（非插桩）；查询长度 2320/528；正式导出 SUCCESS | 大档位几何与耗时；容量规划依据 |
| E13 | 全库源码 ASan+UBSan 探针 | 完整跑完；0 UB、0 内存错误；LSan 仅 RSA pubexp 泄漏 10432B/652 分配，与 326 次生成精确对账 | 资源释放主路径正确；存在每 RSA 生成 32B 的所有权泄漏 |
| E14 | `own_probe` mode0/mode1 | 现状序列泄漏 32B；keygen 后调用方 `BN_free` → 零诊断、无双重释放 | 泄漏机理与安全修复方向 |
| E15 | 各规格 `sizeof` 几何 | RSA 592/144、1168/272、2320/528、4624/1040；EC 各曲线历史/规范长度（§2.3 表） | 封装固定缓冲容量审查依据 |

---

## 4. 返回状态与公私材料归属：真值表与业务结论分层

### 4.1 单次调用状态—材料归属真值表（以本次调用为单位）

| 调用形态 | 返回码 | 调用方缓冲中的材料状态 | 库的处置 | 业务可以得出的结论 |
|---|---|---|---|---|
| `key=NULL, *len=0`（尺寸查询，两键皆 NULL） | `14` | 无（NULL）；长度出参=该规格编码长度 | 内部生成一对→仅算长度→销毁 | 只得到缓冲尺寸；**没有、也不产生可登记身份**；下一步必须重新正式调用 |
| 两缓冲容量 ≥ 实际长度 | `0` | 私/公容器均完整：tag/size/CRC 自洽、长度=实际值、同源同代 | 无擦除；后端 ctx 已销毁 | **唯一可登记状态**：两份材料属于同一次生成；可落盘私钥、登记公钥/身份 |
| 任一缓冲过小（正式调用） | `14` | 不足侧**未写入**（长度检查先于写入，出参被改为所需长度）；成功侧曾写入完整半对 | 组合器 `OPENSSL_cleanse` 成功侧；ctx 销毁 | 本次生成整体作废，调用方不持有可用半对；按新长度重试是**全新一代**密钥，不存在"续用" |
| 长度指针为 NULL | `12` | 不触及后端 | 入口参数返回 | 调用方编程错误；与后端/密钥无关 |
| `soter_*_create` 返回 NULL（非法档位、后端初始化失败、OOM） | `11`（Themis 层映射） | 缓冲通常未被触及（E11 实测） | 无 ctx 需释放（或 create 内部已清理） | 本次调用被拒绝、无材料；见 §4.3 的可推断边界 |
| keygen/导出中后端硬失败 | `11/12/13/17/18` | 失败导出可能已写部分分量；成功兄弟半可能已写 | 导出错误路径自擦（RSA 私钥 `soter_rsa_key_3.c:280-284` 等）+ 组合器擦兄弟半；ctx 销毁 | 无任何可交付材料；不得把缓冲中残留字节（已被清零）当作密钥 |
| SUCCESS 之后的**使用**阶段（签/验、导入历史钥） | `11/15/16` 等 | 与生成调用无关 | — | 容器有效只证明格式与 CRC；跨代错配、篡改、错误密钥在密码操作层被拒（E9/E10） |

### 4.2 "部分成功"在 API 层被有意消除，但业务层仍有三个归属陷阱

1. **不要把两阶段的第一次调用当成生成。** 规范模式是"查询（14）→ 分配 → 正式调用（0）"；Rust（`keygen.rs:79-110`）、Go（`keypair.go:18-51`）、JNI（`themis_keygen.c:44-113`）、JS（`secure_keygen.cpp:89-101`）、WASM（`secure_keygen.ts:150-178`）、PHP（`php_key_generator.c:18-62`）都如此。Python 封装（`pythemis/skeygen.py:31-50`）与 C++ themispp（`secure_keygen.hpp:32-74`）改为一次性传入固定大缓冲（Python 4096B、themispp 10KiB）：默认 RSA-2048/EC-P256 下容量充裕且实测可用，但 **Python 的 4096 < RSA-8192 私钥容器 4624**（E15），若以 `-DTHEMIS_RSA_KEY_LENGTH=4` 构建，Python 单次调用必然得到 14，而封装把任何非 0 都抛成 `ThemisError(FAIL)`（丢失 14 语义）；themispp 的 10KiB 对最大规格仍够。
2. **重试 = 新身份代次。** 正式调用因缓冲不足或后端失败而重试时，上一次的后端对象已销毁、已写出材料已擦除；新调用产生全新随机对。业务存储层必须按"一次成功调用产出的完整对"做原子落库，不能把多次尝试的私/公字节拼接或覆盖式混存（E10 Step4 证明跨代配对密码学失败）。
3. **登记与持久化是应用事务，库不参与。** Themis 不提供身份注册表；参考业务模式（`docs/examples/go/secure_session_server.go`）是：生成 `keys.New(keys.TypeEC)`（`:71`）→ 以 `base64(publicKey.Value)` 作为 SecureSession 的节点 ID（`:83`）→ 对端通过回调 `GetPublicKeyForId(ss, id)` 从业务目录取回公钥（`:16-22`，示例中直接把 base64 ID 解码为 PUB 字节，即"公钥即身份"的演示）。工具脚本写私钥后 `chmod 0o400`（`tools/python/keygen.py:41`）。正确顺序应为：**正式调用 SUCCESS → 双容器 `themis_is_valid_asym_key`（可选再做一次 sign/verify 自测）→ 私钥以受控权限落盘 → 在身份目录登记 `身份↔公钥容器` → 之后才对外宣告身份**。若登记/落盘失败，应删除本次私钥文件并将该对标记为未登记孤儿，而不是重试时复用。

### 4.3 后端拒绝能支持哪些业务结论

- **可以成立的结论**：(a) 该次调用没有交付任何公私材料，身份登记的前置条件未满足，业务状态机必须停在"未登记"（E10 实测）；(b) 若拒绝发生在创建/参数阶段且原因是规格不被后端接受（非法选择器、不支持的曲线/算法、后端编译未启用），则"当前后端配置不具备按该规格交付的能力"是**确定性**结论——同配置重试不会成功，应改配置/换后端/换规格并告警；(c) 若拒绝来自 keygen/随机源/OOM 等运行时路径，则只支持"本次生成失败"，可在条件恢复后整次重试（新对）。
- **不能成立的结论**：(a) 不能从 `FAIL(11)` 反推具体原因——Themis 层把 `soter_*_create` 的 NULL 与导出失败都压成 11（E11），业务需要后端日志/错误栈（OpenSSL error queue）或新接缝的细分状态；(b) 不能把查询阶段返回的长度当作"已生成密钥的尺寸证据"，它只是格式常量；(c) 不能假设所有后端都以返回码报告随机源失败——公开头对对称密钥明确写了 "Some backends might abort the process instead of returning error codes"（`secure_keygen.h:74-75`），硬件/定制后端的失败模式需要在接入设计中显式定义（进程退出、回调错误、设备异常）。

---

## 5. 保留历史密钥编码的可替换后端接入方案评估

### 5.1 现状的后端可替换性：编译期源码接缝，已有两个软件后端

当前架构的分层（据代码与构建脚本整理）：

```
业务应用 / 各语言封装（Rust/Go/Java-JNI/Python/C++/JS/WASM/PHP/ObjC…）
        │  只使用 include/themis/secure_keygen.h 的两个生成 API + kind/valid
        ▼
Themis 策略层  src/themis/secure_keygen.c
   · 规格策略：THEMIS_RSA_KEY_LENGTH 编译档位、EC 固定 P-256、EC 压缩 env
   · 提交组合器 combine_key_generation_results（联合状态 + wipe 回滚）
   · 容器校验 themis_is_valid_asym_key / themis_get_asym_key_kind
        │  内部 SOTER_PRIVATE_API
        ▼
Soter 通用层  src/soter/
   · 容器头/CRC32（soter_container.c、soter_crc32.c）
   · 容器长度校验与历史兼容（soter_rsa_key.c、soter_ec_key.c）
   · sign 上下文分发与生命周期（soter_sign.c）
   · 引擎选择向导 soter_t.h:33-39：
       #include <soter/CRYPTO_ENGINE_PATH/soter_engine.h>   // -DCRYPTO_ENGINE_PATH=openssl|boringssl
        │  同一组同名内部函数
        ▼
引擎转换层  src/soter/openssl/  或  src/soter/boringssl/
   · soter_rsa_key_pair_gen_create/init/destroy/export_key
   · soter_engine_specific_to_rsa_{pub,priv}_key   （后端原生对象 → Themis 容器）
   · soter_rsa_{pub,priv}_key_to_engine_specific （Themis 容器 → 后端原生对象）
   · soter_ec_* / soter_sign_ecdsa / soter_rand / soter_sym …
        │
        ▼
密码库  OpenSSL 3 / OpenSSL 1.1 / LibreSSL（共用 openssl/ 目录） 或 BoringSSL
```

构建选择是**编译期**的：`Makefile:129-152` 中 `ENGINE ?= libressl`（Linux 默认；EMSCRIPTEN 下为 boringssl，`:132-138`），`ENGINE=openssl|libressl` 都把 `CRYPTO_ENGINE_PATH` 指到 `src/soter/openssl` 并定义 `OPENSSL`/`LIBRESSL`（`:139-145`），`ENGINE=boringssl` 指到 `src/soter/boringssl`（`:146-147`）；未知值在 `:148` 直接 `make error`，`:152` 把 `-D$(CRYPTO_ENGINE_DEF) -DCRYPTO_ENGINE_PATH=...` 加入 CFLAGS。`src/soter/soter.mk` 通配 `src/soter/*.c` 并 `include $(CRYPTO_ENGINE)/soter.mk`；`src/soter/openssl/soter.mk:17` 通配该目录全部 `*.c`、链接 `-lcrypto`；`CMakeLists.txt:9` 直接 glob `src/soter/openssl/*.c`（版本差异由文件内 `OPENSSL_VERSION_NUMBER`  guard 选择 `soter_rsa_key.c` vs `soter_rsa_key_3.c`、`soter_ec_key.c` vs `soter_ec_key_3.c`）。

关键判断：**容器编码的拥有者是 Soter 通用层与 `src/soter/*_key.h` 的布局定义，不是某个后端**；后端转换函数的形状已经是"从后端原生密钥对象读取分量/点 → 填入 Themis 定长容器 → 写 tag/size/CRC"。这意味着"保留历史编码接入新后端"在架构上不需要改动格式、公开 API、组合器语义或任何封装——新后端只要实现同一组内部函数并被构建系统选中。这是有两个现存后端（OpenSSL 系与 BoringSSL）作为证据的接缝，而不是纸面设想。

### 5.2 方案 A（推荐优先评估）：在转换层之下替换/增加后端，继续交付完整历史容器

适用范围：新的软件密码后端；以及**允许导出密钥分量**的硬件（HSM/TEE/智能卡通过 PKCS#11 或厂商 API 可读出 RSA 私钥分量或 EC 标量，或通过 OpenSSL 3 provider/ENGINE 把硬件密钥包装成 `EVP_PKEY` 后复用现有转换层）。

接入后的数据路径与今天完全同形：后端生成原生对 → `soter_engine_specific_to_rsa_priv/pub_key`（或 EC 对应函数）写入 `RRA2/URA2/REC2/UEC2` 容器 → Themis 组合器提交 → 业务拿到的字节与历史上逐格式兼容，旧数据与新数据可被同一套 `themis_is_valid_asym_key`、SecureMessage/SecureSession 消费。

若要把"编译期源码交换"升级为"可注册的运行时后端"，需要新增的只是一个后端 vtable（以下为**接口草图，仓库中不存在该代码，属待设计方案**）：

```c
/* 设计草图（无实现证据）：把当前散落在 src/soter/openssl 与 boringssl 的同名函数
 * 收敛为一个后端描述表；Themis 层的规格策略与 combine 提交器保持不变。 */
typedef struct soter_keygen_backend {
    const char *name;
    /* 规格协商：把 Themis 档位/曲线映射为后端能力；返回该规格下的精确容器长度 */
    soter_status_t (*rsa_size)(unsigned selector, size_t *priv_len, size_t *pub_len);
    soter_status_t (*ec_size)(int curve_nid, bool compressed_pub,
                              size_t *priv_len, size_t *pub_len);
    /* 单次生成一个后端密钥句柄（上下文内唯一对象，等同今天的 gen ctx / sign ctx->pkey） */
    soter_status_t (*rsa_generate)(void *be_state, unsigned selector, void **handle);
    soter_status_t (*ec_generate)(void *be_state, int curve_nid, void **handle);
    /* 导出为历史 Themis 容器；语义与现有 soter_engine_specific_to_* 完全一致 */
    soter_status_t (*rsa_export)(void *handle, bool is_private,
                                 soter_container_hdr_t *out, size_t *out_len);
    soter_status_t (*ec_export)(void *handle, bool compressed, bool is_private,
                                soter_container_hdr_t *out, size_t *out_len);
    /* 资源释放：软件后端释放 EVP_PKEY/CTX；硬件后端关闭会话/对象（失败补偿见 5.3） */
    void (*release)(void *handle);
} soter_keygen_backend_t;
```

落地时必须一并处理（这些是从本次代码阅读与 E13/E14 得出的约束，而非已完成的工作）：

- **所有权契约显式化**：每个 BIGNUM/`EVP_PKEY`/会话句柄由谁分配、谁释放、ctrl 类调用是否转移所有权，要在 vtable 文档与实现中写死；现有 OpenSSL3 路径的 pubexp 泄漏（§2.6）正是契约含糊的反例，新实现应以 ASan/valgrind 归零为验收条件。
- **尺寸协商以"规格+编码几何"为准并对同一规格稳定**；运行时格式开关（EC 压缩 env）要在一次生成的查询与正式调用间保持一致，或改为显式参数下沉到 API（当前 env 是进程级隐式状态，探针 E7 证明可变配置会破坏两阶段假设）。
- **状态码保真**：建议把"规格不被后端支持"（可映射 `NOT_SUPPORTED(17)`/`INVALID_PARAMETER(12)`）与"后端运行时拒绝/不可用"（`FAIL(11)`/`ENGINE_FAIL(18)`/`NO_MEMORY(13)`）在新接缝分开，避免重蹈 `secure_keygen.c:132-135` 的塌缩；若新增状态码会改动 `soter_error.h` ABI 与各封装错误表，需作为独立设计评估。

### 5.3 方案 B（仅在私钥不可导出时）：句柄化后端与新私钥承载——整体为待设计方案

当硬件策略要求私钥永不出设备时，现有 ABI 的根本前提（"私钥以字节缓冲返回调用方"）不成立，此时没有"保留全部历史编码"的零成本路径，需要一个跨层设计。**以下边界在本仓库中没有任何实现、测试或配置证据（全仓检索 `pkcs11|hsm|hardware|secure element|tee` 在 C 核心与构建文件中无命中），按任务要求保持为待设计方案，不得视为已具备能力：**

1. **私钥承载格式的选择**（二选一，都需要格式版本化）：
   - B1：新增一类"Themis 句柄私钥"容器标签（例如新 tag 族，载荷为后端标识 + 设备内对象引用/密钥 ID + 必要的公钥分量），公钥仍用标准 `URA/ UEC` 历史容器（公钥总是可导出，格式不变）；
   - B2：不新增持久格式，私钥句柄只存在于进程/会话内，业务持久化的只有公钥与后端密钥标识，重启后通过后端重新打开句柄。
   无论哪种，`themis_is_valid_asym_key`、`themis_get_asym_key_kind`、各语言封装的 key 类型枚举、SecureMessage/SecureSession/Comparator 的私钥导入路径（今天都经 `soter_*_priv_key_to_engine_specific` 把容器分量重建为 `EVP_PKEY`，见 `soter_rsa_key_3.c:418-643`、`soter_ec_key_3.c:278-392`）都要增加"句柄密钥"分支，并把签名/解密操作路由到硬件（PKCS#11 `C_SignInit/C_Sign` with `CKM_RSA_PKCS_PSS`/`CKM_ECDSA`，或厂商 SDK / OpenSSL provider）。
2. **硬件适配层需实现的资源与事务语义**：PKCS#11 初始化、会话与 PIN 管理、token 移除/锁定处理、生成模板（`CKM_RSA_PKCS_KEY_PAIR_GEN` 且显式 `CKA_PUBLIC_EXPONENT`、`CKM_EC_KEY_PAIR_GEN` + `CKA_EC_PARAMS`）、公钥导出与点格式转换（设备常给 DER SPKI 或未压缩点，需转成历史 `URA/UEC` 布局）、签名操作、会话/对象关闭。
3. **设备侧的"提交/回滚"等价物**：软件组合器用 `OPENSSL_cleanse` 回滚内存半对；硬件上若"生成成功但公钥导出/后续登记失败"，必须调用 `C_DestroyObject` 删除本次创建的公/私对象，防止孤儿密钥耗尽令牌容量——这是 `combine_key_generation_results` 语义在设备上的补偿实现，且补偿本身失败要告警。
4. **失败模式与状态映射**：设备缺席、PIN 错误/锁定、会话失效、容量满、操作被策略拒绝，需要映射到明确的 Themis 状态（现有码表可能不够），并定义后端是否允许 abort（头文件已有后端可 abort 的警告）；业务登记闸门仍只认"单次生成调用的联合成功"。
5. **规格协商**：硬件通常只支持固定档位（如 RSA-2048、P-256）；协商结果应映射到现有 tag 尺寸位以复用编码与校验，或在新标签体系中显式声明能力。

方案 B 的最小可验证里程碑（设计建议，非已完成）：先用一个模拟后端（内存 vtable + 现有 OpenSSL 实现作为"假硬件"，私钥分量可导出但强制走句柄接口）跑通 vtable 接缝与组合器；再接入真实 PKCS#11 软令牌（如 SoftHSM）验证对象生命周期与补偿；最后才碰新私钥标签与全消费路径。每一步都应有与本报告同等级的探针/测试证据后，才能把"硬件接入"从待设计改为已实现。

### 5.4 接入方案如何满足"单次调用状态与公私材料归属相符"

无论方案 A/B，新后端接口都应把现有组合器确立的不变量作为验收契约：

1. 一次公开调用对应**一个**后端生成上下文与**一个**后端密钥对象；公/私（或公钥+句柄）两个产出必须同源。
2. 联合状态：两个产出都成功（且在方案 B 中设备对象已持久可用）才返回 `SUCCESS`；否则返回明确错误码并执行对应回滚（内存清零 / 句柄释放 / 设备对象删除）。
3. 长度查询不产生可登记材料、不建立跨调用关联；协商与正式调用使用同一冻结的规格配置。
4. 业务侧登记身份的唯一闸门是该次调用 `SUCCESS` 且容器/句柄校验通过；身份目录（`GetPublicKeyForId` 式回调）只登记同代公钥。
5. 新后端的资源所有权与失败路径必须有 ASan/泄漏检测或设备侧对象计数证据（本报告 E13/E14 即这类证据的范例）。

---

## 6. 给业务接入的操作建议

1. **业务封装统一采用两阶段调用**（NULL 查长度 → 按出参精确分配 → 正式调用），并把 `BUFFER_TOO_SMALL` 仅用于第一阶段；正式调用出现 14 视为集成缺陷（缓冲/配置不一致）而非可重试的正常协商。Rust/Go/JNI/JS/WASM/PHP 封装已符合；若使用 Python `GenerateKeyPair` 或 themispp 固定缓冲路径，默认规格下可直接用，但**不要在自定义 `THEMIS_RSA_KEY_LENGTH` 大档位下使用 Python 4096B 缓冲**，建议先升级为协商式封装。
2. **登记流程做成显式状态机**：`GENERATING → COMMITTED(拿到同代双容器且校验/自测通过) → PRIVATE_PERSISTED(0600/0400) → IDENTITY_REGISTERED(身份↔公钥入目录)`；任一环节失败进入 `ABORTED` 并清理已落盘私钥/未登记对象；`IDENTITY_REGISTERED` 之前不得对外使用该身份。身份 ID 推荐使用公钥容器的稳定编码或其指纹（参考 Go 示例以公钥字节 base64 作为 SecureSession ID），使身份与公钥的绑定可由密码操作持续验证。
3. **容量与性能规划**：RSA-2048 容器 1168/272B、RSA-4096 2320/528B、RSA-8192 4624/1040B；EC P-256 默认 45/45B、非压缩公钥 77B。RSA 生成耗时随档位显著上升（本机 2048 约 0.2–0.4 s 含初始化、4096 约 1 s），登记高峰应预留预算或异步预生成。
4. **后端选型与运维**：当前默认构建引擎在 Linux Make 下是 `libressl` 选择但实际编译 `src/soter/openssl/` 目录并链接系统 `-lcrypto`；本报告全部实测基于显式 `ENGINE=openssl` + OpenSSL 3.0.13。生产构建应明确引擎与密码库版本，并把 §2.6 的 RSA 公指数 BIGNUM 泄漏纳入后端回归（建议上游修复后以 ASan/valgrind 复测；在修复前，高频 RSA 生成服务应评估累积影响或采用进程级轮转）。
5. **硬件路线先 A 后 B**：若合规允许私钥分量离开设备，方案 A 可零格式变更获得硬件加速/密钥生成隔离；只有强制私钥不可导出时才启动方案 B 的格式与路由改造，并按 §5.3 的里程碑取得实现证据。

---

## 7. 结论速查表

| 问题 | 结论 | 证据 |
|---|---|---|
| 一次成功调用交付的公私钥是否属于同一次生成？ | **是**。同一后端上下文内同一 `EVP_PKEY` 的两次导出；结构配对 120/120、端到端签验通过 | §2.4、E2/E9 |
| 返回状态是否与材料归属相符？ | **在现有软件后端上成立**：SUCCESS 才有成对材料；失败时成功侧被清零、后端资源释放，调用方拿不到可用半对 | `combine_key_generation_results`；E3/E4/E5/E13 |
| 尺寸协商决定什么？ | 决定按档位/曲线/点格式的**定长编码几何**；查询调用会完整生成并丢弃一对，与正式调用是两次独立生成 | §2.3；E1/E7；计时 |
| 部分成功业务上能利用吗？ | **不能**。API 不暴露部分成功；组合器联合提交+回滚；任何非 SUCCESS 都不得登记身份 | §4.1/4.2；E10 |
| 后端拒绝支持什么业务结论？ | 支持"本次无材料、未登记"；确定性规格拒绝=配置/能力问题（重试无用），运行时拒绝=可整次重试的新生成；但 11 码丢失细分原因 | §4.3；E11 |
| 历史密钥编码是什么、能否保留？ | Themis 自有容器（tag+BE size+CRC32+定宽分量；RRA/URA、REC/UEC；EC 私钥 33B 历史形、公钥默认压缩）；是跨层稳定契约，**新后端在转换层实现即可原样保留** | §2.3/2.5、§5.1；E8/E15 |
| 现有"可替换后端"到什么程度？ | 编译期源码目录交换（OpenSSL 系/BoringSSL 两套同形实现），无运行时 vtable、无硬件/PKCS#11 代码 | Makefile:131-150、soter_t.h:33-39；全仓检索 |
| 硬件接入还缺什么？ | 句柄化 ABI、不可导出私钥的承载格式与消费路由、设备侧提交补偿、会话/PIN/状态码映射——**均无实现证据，为待设计方案** | §5.3 |
| 发现的资源问题？ | OpenSSL 3.0.13 路径每次 RSA 生成泄漏公指数 BIGNUM 32B（326 次精确对账）；keygen 后释放经验证安全；其他后端未验证 | §2.6、E13/E14 |
| 业务何时登记身份？ | 仅在正式生成调用 SUCCESS、双容器校验通过（建议加签验自测）、私钥安全落盘之后；登记 `身份↔公钥` 是应用事务，库不代劳 | §4.2、§6.1；E10 |

---

## 附 A：探针复现方式（探针位于仓库外 `/tmp/keypair-probe/`）

```bash
R=/srv/fb2/mei8085/0693-themis-4-1943af1e
cd "$R"
make themis_static ENGINE=openssl -j12   # -> build/libthemis.a
make soter_static ENGINE=openssl -j12    # -> build/libsoter.a
# 功能探针（链接静态库）
gcc -O2 -Wall -Wno-deprecated-declarations -I$R/include \
    /tmp/keypair-probe/kp_probe.c \
    $R/build/libthemis.a $R/build/libsoter.a -lcrypto -lpthread \
    -o /tmp/keypair-probe/kp_probe
/tmp/keypair-probe/kp_probe > /tmp/keypair-probe/probe-out.txt 2>&1
# 业务登记状态机探针
gcc -O2 -Wall -Wno-deprecated-declarations -I$R/include \
    /tmp/keypair-probe/biz_probe.c \
    $R/build/libthemis.a $R/build/libsoter.a -lcrypto -lpthread \
    -o /tmp/keypair-probe/biz_probe && /tmp/keypair-probe/biz_probe
# 非法档位拒绝探针（用坏宏编译真实 secure_keygen.c）
gcc -O0 -g -I$R/include -I$R/src -DTHEMIS_RSA_KEY_LENGTH=99 -c \
    $R/src/themis/secure_keygen.c -o /tmp/keypair-probe/secure_keygen_bad.o
gcc -O2 -I$R/include /tmp/keypair-probe/reject_probe.c \
    /tmp/keypair-probe/secure_keygen_bad.o $R/build/libsoter.a -lcrypto -lpthread \
    -o /tmp/keypair-probe/reject_probe && /tmp/keypair-probe/reject_probe
# 全源码 ASan/UBSan（含资源循环与泄漏对账）
gcc -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \
    -Wno-deprecated-declarations -I$R/include -I$R/src \
    /tmp/keypair-probe/kp_probe.c \
    $R/src/themis/*.c $R/src/soter/*.c $R/src/soter/openssl/*.c \
    $R/src/soter/ed25519/*.c -lcrypto -lpthread -o /tmp/keypair-probe/kp_probe_asan
ASAN_OPTIONS=detect_leaks=1:halt_on_error=0 /tmp/keypair-probe/kp_probe_asan \
    > /tmp/keypair-probe/asan-out2.txt 2> /tmp/keypair-probe/asan-err2.txt
```

## 附 B：代码依据索引

- 公开生成 API 与两阶段契约：`include/themis/secure_keygen.h:80-156`；key kind/校验 API：`:161-200`；后端可 abort 提示：`:74-75`
- Themis 生成与提交组合器：`src/themis/secure_keygen.c:32-42`（默认档位/对称钥长度）、`:51-58`（EC 压缩 env）、`:60-83`（combine）、`:85-117`（EC 路径）、`:119-148`（RSA 路径）、`:162-220`（kind/valid）
- 状态码数值与别名：`include/soter/soter_error.h:31-39`、`include/themis/themis_error.h:31-44`
- RSA 生成上下文与公指数设置（泄漏点）：`src/soter/openssl/soter_rsa_key_pair_gen.c:28-52`（档位映射/create）、`:54-75`（pubexp，BN_new:58、ctrl:68、所有权注释:72）、`:85-141`（init/keygen/释放局部引用）、`:143-159`（destroy）、`:161-180`（导出分派）
- RSA 容器布局与 tag/选择器：`src/soter/soter_rsa_key.h:23-46`（tag/选择器/尺寸宏）、`:48-82`（定长结构体）；长度工具 `src/soter/openssl/soter_rsa_key_utils.h:24-99`；严格长度校验 `src/soter/soter_rsa_key.c:22-81`
- RSA OpenSSL3 导出（尺寸检查/分量顺序/擦除）：`src/soter/openssl/soter_rsa_key_3.c:36-117`（公）、`:119-293`（私，clear_key:280-284）；OpenSSL<3 路径 `src/soter/openssl/soter_rsa_key.c:132-327`
- EC 容器布局与历史兼容：`src/soter/soter_ec_key.h:24-73`；长度兼容校验 `src/soter/soter_ec_key.c:29-106`；曲线/尺寸工具 `src/soter/openssl/soter_ec_key_utils.h:26-96`
- EC P-256 硬编码生成：`src/soter/openssl/soter_ecdsa_common.c:25-78`（曲线设置 :46）
- EC OpenSSL3 导出（点格式版本分支、私钥历史 33B 形）：`src/soter/openssl/soter_ec_key_3.c:37-130`（公）、`:132-201`（私，历史注释 :167-176）；导入 `:203-392`
- EC 签名上下文生成/导出/清理：`src/soter/openssl/soter_sign_ecdsa.c:30-114`、`:173-187`；通用创建/分发/销毁 `src/soter/soter_sign.c:81-134、232-277`；算法枚举 `include/soter/soter_asym_sign.h:30-63`
- 容器头与 CRC32：`src/soter/soter_container.h:23-52`、`src/soter/soter_container.c:31-65`；擦除 `src/soter/openssl/soter_wipe.c:24-31`
- 引擎选择与后端目录接缝：`Makefile:129-152`（引擎分支与 `-DCRYPTO_ENGINE_PATH`）；`src/soter/soter_t.h:33-40`；`src/soter/soter.mk:35-50`（源码通配与 `include $(CRYPTO_ENGINE)/soter.mk` 在 :50）；`src/soter/openssl/soter.mk:17-29`；`CMakeLists.txt:9`；引擎上下文结构 `src/soter/openssl/soter_engine.h:22-33`；BoringSSL 同形 pubexp 处理 `src/soter/boringssl/soter_rsa_common.c:44-80` 与 `src/soter/boringssl/soter_rsa_key_pair_gen.c:36-110`
- 下游按 key kind 分派与同类配对：`src/themis/secure_message.c:25-63`；签名/验签 API `include/themis/secure_message.h:110-139`
- 封装协商方式：Rust `src/wrappers/themis/rust/src/keygen.rs:73-175`；Go `gothemis/keys/keypair.go:18-51`；JNI `jni/themis_keygen.c:31-124`；Python 固定缓冲 `src/wrappers/themis/python/pythemis/skeygen.py:29-56`；C++ 固定 10KiB `src/wrappers/themis/themispp/secure_keygen.hpp:30-74`；JS `src/wrappers/themis/jsthemis/secure_keygen.cpp:89-101`；WASM `src/wrappers/themis/wasm/src/secure_keygen.ts:150-178`；PHP `src/wrappers/themis/php7/php_key_generator.c:18-62`
- 业务登记范式与私钥权限：`docs/examples/go/secure_session_server.go:16-22、65-85`；`tools/python/keygen.py:27-44`；跨语言 keygen 集成测试 `tests/tools/check_keygen.sh`；Python 测试 `tests/pythemis/test_skeygen.py`
- 编码规范外部链接（代码内引用）：`https://docs.cossacklabs.com/themis/spec/asymmetric-keypairs/rsa/`（`soter_rsa_key_3.c:62、152`）；Go 参考实现 `docs/reference-implementation/soter/soter-container.go`

> 边界声明：本报告的全部运行证据来自本机 OpenSSL 3.0.13 + `ENGINE=openssl` 构建；BoringSSL/LibreSSL 后端与任何硬件/PKCS#11 后端的行为未取得实现或运行证据，相关接入设计（§5.2 vtable、§5.3 方案 B）为待设计方案。报告未修改项目源码；探针与原始输出保存在仓库外 `/tmp/keypair-probe/`。
