# `llvm-vault` 源码透明解密修改计划与算法规格文档

> **适用代码库**：`llvm-vault`（基于 Arkari LLVM 23.1.1，commit `a25eabd84927`）  
> **核心目标**：实现**源码明文不落盘**，本机加密源码并打包上传至云端，云端通过 **VS 2022 (`ClangCL`) / CMake + Ninja + LLVM** 在编译期透明解密。

---

## 目录

1. [设计目标与核心决策](#1-设计目标与核心决策)
2. [与官方 `age` 的对比与协议隔离](#2-与官方-age-的对比与协议隔离)
3. [加密协议与算法详细规格（`LVLT v1`）](#3-加密协议与算法详细规格lvlt-v1)
4. [LLVM VFS 透明解密与高性能架构设计](#4-llvm-vfs-透明解密与高性能架构设计)
5. [详细代码修改计划（分阶段文件清单）](#5-详细代码修改计划分阶段文件清单)
6. [VS 2022 / VS 2017 构建环境接入指南](#6-vs-2022--vs-2017-构建环境接入指南)
7. [测试、验证与性能验收计划](#7-测试验证与性能验收计划)

---

## 1. 设计目标与核心决策

### 1.1 核心要求
1. **明文不落盘**：云端磁盘仅保存密文源码，编译时由 LLVM VFS 在内存中实时解密后直接送入词法分析器，析构时安全擦除明文内存缓冲区。
2. **协议参考 `age` 但完全独立**：借鉴 `FiloSottile/age` 的 **STREAM 64 KiB 分块 + ChaCha20-Poly1305 AEAD + 末块防截断标志** 密码学构造，但在魔数、二进制帧结构、KDF、HeaderMAC 与域分离标签上彻底区隔，官方 `age` 无法识别或直接解密。
3. **严格遵循 LLVM 编码与构建规范**：
   - 遵守 `LLVMSupport` 的 `-Werror=global-constructors` 要求（无全局构造器，使用函数局部静态对象懒加载）；
   - 使用 `LLVM_ABI`、`ArrayRef` / `MutableArrayRef` / `StringRef`、`Expected<T>` / `ErrorOr<T>`、`RTTIExtends`；
   - 静态自包含（兼容 `/MT` 静态 MSVC CRT，零外部第三方 DLL 依赖）；
   - 上游现有代码仅修改 **2 个文件**，便于后续合并上游 LLVM / Arkari 更新。
4. **极致解密性能**：
   - 消除每文件非对称握手与 `scrypt` 拉伸；
   - 复用 LLVM 已内置的 AVX2 / AVX-512 / SSE4.1 / NEON 加速 `BLAKE3`；
   - 自包含运行时 CPUID 分派 AVX2 / SSE2 / NEON 加速的 `ChaCha20-Poly1305`；
   - 贴合 Clang `FileManager` 的 `openFileForRead → status → getBuffer` 复用路径，做到明文系统头文件**零拷贝直通**、密文文件**单次读盘零二次 I/O**。
5. **VS 2022 工具链无缝兼容**：加密打包目录保留 `.cpp`/`.h`/`.hpp` 原文件名，VS 2022 `.sln`/`.vcxproj` 零修改即可通过 `PlatformToolset=ClangCL` 编译。

### 1.2 最终决策总表

| 设计分支 | 决策结果 |
| :--- | :--- |
| **密钥体制** | 纯对称 32B 主密钥 + 每文件独立 32B `FileSalt` + 16B `StreamNonce` + LLVM 内置 SIMD `BLAKE3` 派生 |
| **载荷 AEAD 引擎** | 跨平台自包含 RFC 8439 `ChaCha20-Poly1305`（支持运行时分派 AVX2 / SSE2 / NEON / Portable） |
| **文件头封装** | 128 字节固定二进制头（双缓存行对齐）+ 64 KiB STREAM 分块密文 |
| **密钥注入通道** | 临时进程环境变量 `LLVM_VAULT_KEY`（支持 `,` / `;` 分隔多密钥，按 8B `KeyId` 匹配轮换） |
| **防泄密边界** | 聚焦源码透明解密（不做 `-E` / 诊断日志等间接泄密侵入式拦截），保留内存析构安全擦除 |
| **VFS 挂载范围** | 在 `llvm::vfs::getRealFileSystem()` 与 `createPhysicalFileSystem()` 按需包装（未设密钥零开销直通） |
| **本机加密工具** | 内置在 `llvm/tools/llvm-vault` 的原生 C++ CLI 工具（共享 `LLVMSupport` 底层加解密代码），输出目录保留原扩展名 |

---

## 2. 与官方 `age` 的对比与协议隔离

| 维度 | 官方 `FiloSottile/age` (`v1`) | `llvm-vault` (`LVLT v1`) | 隔离与优化效果 |
| :--- | :--- | :--- | :--- |
| **文件头形态** | 变长文本头 `age-encryption.org/v1\n` + Base64 Stanza | **128 字节定长二进制头**，魔数 `\x89LVLT\r\n\x1a` | 官方 `age` 立即拒绝；`status()` $O(1)$ 解析且能检测 CRLF 损坏 |
| **明文长度获取** | 需扫描变长文本头并按载荷长度反推 | **头部直接携带受 MAC 保护的 `PlaintextSize`** | $O(1)$ 满足 Clang `SourceManager` 尺寸断言，无扫描开销 |
| **密钥封装** | X25519 / ML-KEM-768+X25519 / scrypt（每文件握手或慢 KDF） | 32B 对称主密钥 + 32B `FileSalt` + `BLAKE3-Keyed` | 消除非对称/scrypt 耗时，海量小头文件解密亚微秒级初始化 |
| **KDF 与头部 MAC** | `HKDF-SHA-256` + `HMAC-SHA-256` | LLVM 内置 SIMD **`BLAKE3-Keyed`** + 自定义域分离标签 | 算法原语与域标签完全不同，复用现成汇编加速代码 |
| **头与载荷绑定** | 仅通过 `FileKey` 间接关联 | **`HeaderMAC` 直接参与 `StreamKey` 派生** | 彻底杜绝将文件 A 的头部嫁接到文件 B 载荷的拼接攻击 |
| **载荷分块 AEAD** | 64 KiB STREAM + `ChaCha20-Poly1305`（11B 序号 + 1B 末块标记） | 保留 STREAM 64 KiB + `ChaCha20-Poly1305` 成熟结构 | 继承防截断、防重排、防篡改、流式验证的密码学安全性 |

---

## 3. 加密协议与算法详细规格（`LVLT v1`）

### 3.1 128 字节固定二进制头格式

全部多字节整数字段均采用 **Little-Endian** 编码；头部总长固定 **128 字节（`0x80`）**，恰好对齐 2 条 64 字节 CPU 缓存行。

```text
Offset  Size  Field           Description
──────  ────  ──────────────  ─────────────────────────────────────────────────────────────
0x00    8     Magic           固定 8 字节: 89 4C 56 4C 54 0D 0A 1A ("\x89LVLT\r\n\x1a")
0x08    2     Version         uint16_t LE，当前固定 0x0001
0x0A    2     Flags           uint16_t LE，当前固定 0x0000
                              - 高 8 位 (0xFF00): 关键必选标志，未知非零必须拒绝解密
                              - 低 8 位 (0x00FF): 可选扩展提示标志
0x0C    1     CipherId        uint8_t，0x01 = BLAKE3-Keyed + ChaCha20-Poly1305 STREAM
0x0D    1     ChunkSizeLog2   uint8_t，分块大小指数，默认 16 (64 KiB)，合法范围 [12, 20]
0x0E    2     Reserved        uint16_t LE，必须为 0x0000
0x10    8     KeyId           uint8_t[8]，主密钥指纹，用于多密钥 O(1) 查表匹配
0x18    8     PlaintextSize   uint64_t LE，明文精确字节数
0x20    32    FileSalt        uint8_t[32]，每文件独立 CSPRNG 随机盐
0x40    16    StreamNonce     uint8_t[16]，每文件独立 CSPRNG 流随机数
0x50    16    HeaderReserved  uint8_t[16]，全零保留区（受 HeaderMAC 保护）
0x60    32    HeaderMAC       uint8_t[32]，认证 Header[0x00..0x60] 的 32 字节 BLAKE3 MAC
──────  ────  ──────────────  ─────────────────────────────────────────────────────────────
Total:  128 Bytes (0x80)
```

> **魔数设计说明**：`89 4C 56 4C 54 0D 0A 1A` 借鉴 PNG 头设计——首字节 `0x89` 高位置 1（非 ASCII / 非法 UTF-8 起始字节，永不与正常 C/C++ 源码冲突），`LVLT` 标识 `LLVM Vault`，`\r\n\x1a` 可在传输或 Git 误做文本 CRLF 转换时立即触发魔数失效并报错。

### 3.2 主密钥编码格式与环境变量

* **原始主密钥**：32 字节（256-bit）CSPRNG 随机密钥。
* **文本表示格式**：`LVLT-V1-<64位小写十六进制>`（共 72 字符，解析时忽略十六进制大小写与首尾空白，禁止携带特殊 Shell 转义字符）。
* **环境变量 `LLVM_VAULT_KEY`**：
  - 单密钥：`LVLT-V1-0123...cdef`
  - 多密钥轮换（支持逗号 `,` 或分号 `;` 分隔）：`LVLT-V1-<old_key>,LVLT-V1-<new_key>`
  - `VaultKeyRing` 在进程启动首次调用时一次性解析全部密钥，计算各自 `KeyId`，存入 `llvm::SmallDenseMap<uint64_t, VaultKey>`（若遇相同 `KeyId` 冲突则保留后者或告警）。

### 3.3 密钥派生与认证算法（基于 LLVM 内置 `BLAKE3` 1.8.2）

直接调用 `llvm/include/llvm-c/blake3.h` 导出的 `llvm_blake3_hasher_init_keyed` / `llvm_blake3_hasher_update` / `llvm_blake3_hasher_finalize`：

1. **主密钥指纹 `KeyId`（8 字节）**：
   ```text
   KeyId[0..8] = BLAKE3_keyed(
       key   = MasterKey[32],
       input = "llvm-vault/v1/key-id"   // 20 字节 ASCII，不含末尾 '\0'
   )[0..8]
   ```
2. **每文件头部 MAC 密钥 `HeaderMACKey`（32 字节）**：
   ```text
   HeaderMACKey[0..32] = BLAKE3_keyed(
       key   = MasterKey[32],
       input = "llvm-vault/v1/header-mac\x00" || FileSalt[0..32]
   )[0..32]
   ```
3. **头部认证标签 `HeaderMAC`（32 字节）**：
   ```text
   HeaderMAC[0..32] = BLAKE3_keyed(
       key   = HeaderMACKey[32],
       input = Header[0x00..0x60]       // 前 96 字节全部头部字段
   )[0..32]
   ```
   > 解密校验 `HeaderMAC` 必须使用**常量时间比较**（按字节异或累加 `diff |= a[i] ^ b[i]`）。
4. **流载荷加密密钥 `StreamKey`（32 字节）**：
   ```text
   StreamKey[0..32] = BLAKE3_keyed(
       key   = MasterKey[32],
       input = "llvm-vault/v1/stream-key\x00"
               || FileSalt[0..32]
               || StreamNonce[0..16]
               || HeaderMAC[0..32]
   )[0..32]
   ```
   > 将 `HeaderMAC` 混入 `StreamKey` 的派生输入，使得头部与载荷形成不可分割的密码学绑定：任何头部字段被修改或头部被拼接到另一个密文载荷上，都会导致全部载荷分块 AEAD 解密立即失败。

### 3.4 STREAM 分块载荷格式与精确长度公式

设：
- $\text{HeaderSize} = 128$
- $\text{ChunkSize} = 1\text{ULL} \ll \text{ChunkSizeLog2}$（默认 $65536 = 64\text{ KiB}$）
- $\text{TagSize} = 16$（Poly1305 标签长度）

对于任意明文长度 $L = \text{PlaintextSize}$：
- **分块数量**（与 `age/internal/stream/stream.go` 对齐，仅 $L = 0$ 时允许并要求 1 个空末块）：
  $$N = \begin{cases} 1, & L = 0 \\ \left\lfloor \dfrac{L - 1}{\text{ChunkSize}} \right\rfloor + 1, & L > 0 \end{cases}$$
- **期望密文总文件大小**（需做 `uint64_t` 溢出检查）：
  $$\text{ExpectedTotalSize}(L) = 128 + L + 16 \times N$$

边界验证示例（默认 `ChunkSize = 65536`）：

| `PlaintextSize` | `ChunkCount` ($N$) | 载荷总字节数 | 密文总文件字节数 |
| :---: | :---: | :---: | :---: |
| `0` | `1` | `16`（1 个 0B 末块 + 16B Tag） | `144` |
| `1` | `1` | `17` | `145` |
| `65535` | `1` | `65551` | `65679` |
| `65536` | `1` | `65552` | `65680` |
| `65537` | `2` | `65569`（65552 + 17） | `65697` |

**每块 12 字节 ChaCha20-Poly1305 Nonce 构造**（$i \in [0, N-1]$）：
```text
Nonce[0..10] = BigEndian_88bit(i)     // 字节 0..2 为 0x00，字节 3..10 为 BigEndian_64bit(i)
Nonce[11]    = (i == N - 1) ? 0x01 : 0x00
```
- **AAD**：为空（0 字节，因为全部头部信息已通过 `HeaderMAC` 承诺进 `StreamKey`）。
- **单块加密输出**：`CiphertextChunk[ChunkPlainLen] || Poly1305Tag[16]`。

### 3.5 解密校验顺序（防 OOM 与防篡改 7 步状态机）

1. 检查原始密文总长 `RawSize >= 144`（128B 头 + 至少 1 个 16B 空末块）。
2. 检查 `Magic == "\x89LVLT\r\n\x1a"`、`Version == 1`、`(Flags & 0xFF00) == 0`、`CipherId == 1`、`12 <= ChunkSizeLog2 <= 20`、`Reserved == 0`。
3. 计算 `ExpectedTotalSize(PlaintextSize)`（检查溢出），校验 `RawSize == ExpectedTotalSize`；**不相等立即报错，绝不按未验证的 `PlaintextSize` 分配内存**。
4. 通过 `KeyId` 在 `VaultKeyRing` 中 $O(1)$ 查找对应 `MasterKey`；未找到返回明确错误（携带 `KeyId` 十六进制便于排错）。
5. 派生 `HeaderMACKey`，计算并常量时间校验 `HeaderMAC`；失败立即报错。
6. 派生 `StreamKey`，一次性分配 `VaultMemoryBuffer`（大小 `PlaintextSize`，隐含末尾 `'\0'`）。
7. 循环 $i = 0 \dots N-1$ 构造 `Nonce(i, isLast)`，对每块先校验 Poly1305 Tag 再解密直写入 `OutBuf + i * ChunkSize`；任意块 Tag 失败立即安全擦除整个 `OutBuf` 并返回认证失败错误。

### 3.6 自包含 RFC 8439 `ChaCha20-Poly1305` 与 SIMD 加速架构

完全遵循 **RFC 8439**（IETF ChaCha20-Poly1305）：
- **ChaCha20**：
  - 常量 `"expand 32-byte k"`（`0x61707865, 0x3320646e, 0x79622d32, 0x6b206574`）、32B Key、32-bit Block Counter、12B Nonce；
  - 20 轮（10 次双轮：列轮 + 对角轮）Quarter-Round；
  - `Counter = 0` 生成的 64 字节密钥流前 32 字节作为该块一次性 Poly1305 密钥 `otk`（`r || s`）；
  - `Counter = 1` 起对载荷数据执行 XOR 流加解密（单块最大 1 MiB 仅消耗最多 16384 个 64B 块，永不触发 32-bit 计数器回绕）。
- **Poly1305**：
  - 按 RFC 8439 §2.5 对 `r` 进行 clamping；
  - 对 16 字节对齐填充后的 `AAD || pad16(AAD) || Ciphertext || pad16(Ciphertext) || LE64(AADLen) || LE64(CiphertextLen)` 计算模 $2^{130}-5$ 多项式累加；
  - 采用**常量时间 44-bit limbs（3 个 `uint64_t` + MSVC `_umul128` / GCC-Clang `__uint128_t`）**实现，无秘密相关分支与查表，单核吞吐 > 2 GB/s。
- **运行时 SIMD 分派**（参照 `llvm/lib/Support/BLAKE3/blake3_dispatch.c`）：
  - `x86_64`：启动时通过 `__cpuid` / `__cpuidex` + `_xgetbv(0)` 检测 OS AVX2 支持：
    - 支持 AVX2：使用 **8-block 并行 `ChaCha20_AVX2.cpp`**（单次处理 512 字节，吞吐 ~2–3 GB/s）；
    - 否则支持 SSE2（x86_64 必有）：使用 **4-block 并行 `ChaCha20_SSE2.cpp`**（单次处理 256 字节，吞吐 ~1 GB/s）；
  - `AArch64`：使用 4-block NEON 路径；
  - 其他平台：Portable C++17 回退。
  - 在 `llvm/lib/Support/Vault/CMakeLists.txt` 中仅对 `ChaCha20_AVX2.cpp` 单独添加 `/arch:AVX2`（MSVC）或 `-mavx2`（Clang/GCC），保证其余代码在不支持 AVX2 的老旧 CPU 上同样安全运行。

### 3.7 CSPRNG 与内存安全擦除
- **CSPRNG (`fillSecureRandom`)**：
  - Windows：`BCryptGenRandom(nullptr, Buf.data(), Buf.size(), BCRYPT_USE_SYSTEM_PREFERRED_RNG)`（需在 `LLVMSupport` 的 Win32 `system_libs` 中增加 `bcrypt`）；
  - Linux / BSD / macOS：`getrandom()` / `arc4random_buf()`，兜底读取 `/dev/urandom`。
- **安全擦除 (`secureZeroMemory`)**：
  - Windows：`::SecureZeroMemory(Ptr, Size)`；
  - Unix：`explicit_bzero(Ptr, Size)` 或 `memset_s` / `volatile unsigned char *` 逐字节清零 + 编译器内存屏障，防止编译器死存储消除（DSE）。

---

## 4. LLVM VFS 透明解密与高性能架构设计

### 4.1 总体架构图

```mermaid
flowchart TB
    subgraph Caller["LLVM / Clang 调用方"]
        Driver["clang-cl Driver (driver.cpp)"]
        CC1["cc1_main (cc1_main.cpp)"]
        FM["FileManager (FileManager.cpp)"]
        SM["SourceManager (SourceManager.cpp)"]
        Other["clang-scan-deps / libclang / llvm-rc"]
    end

    subgraph VFS["llvm::vfs (VirtualFileSystem.cpp + VaultFileSystem.cpp)"]
        GetReal["getRealFileSystem() / createPhysicalFileSystem()"]
        KeyCheck{"LLVM_VAULT_KEY 是否非空?"}
        RealFS["RealFileSystem (零开销直通)"]
        VaultFS["VaultFileSystem : ProxyFileSystem"]
        VaultFile["VaultFile : vfs::File (单次读取缓存)"]
        VaultBuf["VaultMemoryBuffer : WritableMemoryBuffer (析构擦除)"]
    end

    subgraph Crypto["LLVMSupportVault"]
        KeyRing["VaultKeyRing (函数局部静态单例, SmallDenseMap<KeyId, Key>)"]
        B3["LLVM 内置 BLAKE3 SIMD (KDF + HeaderMAC)"]
        CC["ChaCha20-Poly1305 (CPUID 分派 AVX2/SSE2/Portable)"]
    end

    Driver --> GetReal
    CC1 --> GetReal
    FM --> GetReal
    Other --> GetReal
    GetReal --> KeyCheck
    KeyCheck -- 否 --> RealFS
    KeyCheck -- 是 --> VaultFS
    VaultFS --> VaultFile
    VaultFile --> KeyRing
    VaultFile --> B3
    VaultFile --> CC
    VaultFile --> VaultBuf --> SM
```

### 4.2 基于源码审计的关键路径适配

通过对 `llvm-vault` 源码的逐行核查，发现以下 4 个决定性能与正确性的关键事实：

1. **`driver.cpp` 与 `cc1_main.cpp` 各自调用 `getRealFileSystem()`**
   - `clang/tools/driver/driver.cpp:263` 与 `clang/tools/driver/cc1_main.cpp:279` 都会独立获取 `llvm::vfs::getRealFileSystem()`。
   - 因此直接在 `llvm/lib/Support/VirtualFileSystem.cpp` 的 `vfs::getRealFileSystem()` 和 `vfs::createPhysicalFileSystem()` 内部按 `getProcessVaultKeyRing()` 懒包装一层 `VaultFileSystem`，即可用**最小改动自动覆盖全部 Clang / LLVM 工具**。
2. **`FileManager::getStatValue` 的 `open + fstat + getBuffer` 单句柄复用**
   - 在 `clang/lib/Basic/FileManager.cpp:604-617` 中，Clang 打开文件时会先调 `FS->openFileForRead(Path)`，接着在同一 `vfs::File` 上调 `File->status()`，最后在 `FileManager::getBufferForFile` 中调 `File->getBuffer(...)` 并关闭文件。
   - **零二次 I/O 优化设计**：
     - `VaultFileSystem::openFileForRead(Path)`（以及 `openFileForReadBinary(Path)`）先打开底层 `UnderlyingFile`，取其 `RawStatus`。
     - **快速路径 A（非普通文件或 `< 144` 字节）**：不可能为合法 `LVLT` 密文，**直接返回原始 `UnderlyingFile`**，连 `VaultFile` 包装对象都不分配！
     - **快速路径 B（`>= 144` 字节的明文头文件，占 Windows SDK/STL 90%+）**：`VaultFile::status()` 首次调用时通过 `UnderlyingFile->getBuffer(Name, RawSize, /*RequiresNullTerminator=*/true, /*IsVolatile=*/false)` 读入 `CachedRawBuf`，用一次 64-bit 整数比较判定前 8 字节**不等于** `LVLT` 魔数，直接返回 `RawStatus`；随后紧接而来的 `VaultFile::getBuffer()` 直接 `std::move(CachedRawBuf)` 返回——**零拷贝、零额外系统调用**！
     - **密文路径**：判定前 8 字节匹配 `LVLT` 魔数后，立刻校验 128B 头部、`ExpectedTotalSize` 与 `HeaderMAC`，并通过 `vfs::Status::copyWithNewSize(RawStatus, Header.PlaintextSize)` 返回精确明文大小；随后 `VaultFile::getBuffer()` 直接对内存中已就绪的 `CachedRawBuf` 做 STREAM 解密写入 `VaultMemoryBuffer`，并释放 `CachedRawBuf`。
3. **满足 `SourceManager.cpp:175` 的严格尺寸断言与 `FS::status()` 切片探测**
   - `clang/lib/Basic/SourceManager.cpp:175-181` 严格要求 `Buffer->getBufferSize() >= ContentsEntry->getSize()`，否则 Debug 断言崩溃、Release 报 `err_file_modified`。通过 `Status::copyWithNewSize(RawStatus, Header.PlaintextSize)` 可精确对齐到单字节。
   - 对于不经 `openFileForRead` 的独立 `VaultFileSystem::status(Path)` 调用：先查底层 `RawStatus`，仅当为常规文件且 `Size >= 144` 时，打开底层文件并调用 `Underlying->getBuffer(Path, /*FileSize=*/128, /*RequiresNullTerminator=*/false, /*IsVolatile=*/true)`（已核实 `MemoryBuffer.cpp:512-556` 会精确仅 `read` 128 字节切片，绝不 mmap 或读取整个大文件），仅匹配魔数且头合法时返回 `copyWithNewSize(RawStatus, PlaintextSize)`。
   - `VaultFileSystem::exists(Path)` 直接转发 `getUnderlyingFS().exists(Path)`，**零文件内容读取**。
4. **严格满足 `-Werror=global-constructors` 与沙箱兼容**
   - `getProcessVaultKeyRing()` 内部采用函数局部 `static` 延迟初始化（读取 `::getenv("LLVM_VAULT_KEY")`），不产生全局构造器；
   - `VaultFileSystem` 全部 I/O 通过 `ProxyFileSystem` 持有的 `UnderlyingFS` 完成，天然兼容 LLVM 23 的 `llvm::sys::sandbox`。

### 4.3 `VaultMemoryBuffer` 与错误处理细节
- **`VaultMemoryBuffer`**：
  - 使用 `llvm::WritableMemoryBuffer::getNewUninitMemBuffer(PlaintextSize, Name)` 一次性分配含隐式末尾 `'\0'` 的 16 字节对齐缓冲区（或封装为 `VaultMemoryBuffer` 子类在析构时调用 `secureZeroMemory(getBufferStart(), getBufferSize())`）。
  - 注意：`WritableMemoryBuffer::getNewUninitMemBuffer` 在 `MemoryBuffer.cpp` 中使用自定义 `operator new/delete`（`NamedBufferAlloc`），若子类化需小心保持同一分配器语义；更安全、更符合 LLVM 规范的做法是继承 `llvm::MemoryBuffer` 并内部独占一块 16 字节对齐、末尾补 `'\0'` 的堆内存（`init(Buf, Buf + PlaintextSize, /*RequiresNullTerminator=*/true)`），在 `~VaultMemoryBuffer()` 中 `secureZeroMemory` 后释放。
- **自定义错误码（`VaultErrorCategory`）**：
  - 定义 `enum class VaultErrc { InvalidHeader, UnsupportedVersion, UnsupportedCipher, UnsupportedFlags, SizeMismatch, KeyNotFound, AuthFailed, RandomFailed };`
  - 集成 `std::error_category` 以便在 `ErrorOr<Status>` / `ErrorOr<std::unique_ptr<MemoryBuffer>>` 失败时，Clang 报错能清晰打印诸如 `vault key not found (KeyID=...)` 或 `vault authentication failed`，而非模糊的 `invalid argument`。

---

## 5. 详细代码修改计划（分阶段文件清单）

### 阶段 1：新增 `LLVMSupportVault` 密码学核心库

| 操作 | 文件路径 | 核心内容 |
| :---: | :--- | :--- |
| **新增** | `llvm/include/llvm/Support/VaultCrypto.h` | 协议常量、`VaultHeader`、`VaultKey`、`VaultKeyRing`、`VaultErrc`、加解密/解析/CSPRNG/安全擦除声明 |
| **新增** | `llvm/lib/Support/Vault/CMakeLists.txt` | 构建 `LLVMSupportVault` `OBJECT` 库；独立为 `ChaCha20_AVX2.cpp` 配置 `/arch:AVX2` / `-mavx2` |
| **新增** | `llvm/lib/Support/Vault/ChaCha20Poly1305.h` | 内部 AEAD 接口与 CPU 特性分派声明 |
| **新增** | `llvm/lib/Support/Vault/ChaCha20Poly1305.cpp` | 运行时 CPUID 分派器、Portable ChaCha20、常量时间 64-bit limbs Poly1305、RFC 8439 AEAD 封装 |
| **新增** | `llvm/lib/Support/Vault/ChaCha20_SSE2.cpp` | x86_64 4-block SSE2 ChaCha20 加速内核 |
| **新增** | `llvm/lib/Support/Vault/ChaCha20_AVX2.cpp` | x86_64 8-block AVX2 ChaCha20 加速内核 |
| **新增** | `llvm/lib/Support/Vault/VaultCrypto.cpp` | 128B 头部编解码、BLAKE3 KDF/HeaderMAC、64 KiB STREAM 加解密、`VaultKeyRing` 解析、`fillSecureRandom`、`secureZeroMemory` |

### 阶段 2：新增 `VaultFileSystem` 并挂接至 `llvm::vfs`

| 操作 | 文件路径 | 核心内容 |
| :---: | :--- | :--- |
| **新增** | `llvm/include/llvm/Support/VaultFileSystem.h` | `VaultFileSystem`（继承 `ProxyFileSystem`）、`createVaultFileSystem()`、`getProcessVaultKeyRing()` |
| **新增** | `llvm/lib/Support/Vault/VaultFileSystem.cpp` | `VaultFileSystem`、`VaultFile`（单次读盘零拷贝直通）、`VaultMemoryBuffer`（析构安全擦除）、128B 切片 `status()` |
| **修改** | `llvm/lib/Support/CMakeLists.txt` | Win32 `system_libs` 添加 `bcrypt`；`add_subdirectory(Vault)`；将 `$<TARGET_OBJECTS:LLVMSupportVault>` 链接进 `LLVMSupport` |
| **修改** | `llvm/lib/Support/VirtualFileSystem.cpp` | 在 `getRealFileSystem()`（约 L422）和 `createPhysicalFileSystem()`（约 L430）中按需用 `VaultFileSystem` 包装 `RealFileSystem` |

### 阶段 3：新增本地配套加密命令行工具

| 操作 | 文件路径 | 核心内容 |
| :---: | :--- | :--- |
| **新增** | `llvm/tools/llvm-vault/CMakeLists.txt` | `add_llvm_tool(llvm-vault llvm-vault.cpp)`，依赖 `Support`（由 `llvm/tools/CMakeLists.txt` 自动发现） |
| **新增** | `llvm/tools/llvm-vault/llvm-vault.cpp` | 实现 `keygen`、`encrypt`（基于 `llvm::parallelForEach` 多线程目录打包，按扩展名加密并原样复制工程/资源文件）、`decrypt`、`inspect` 子命令 |

### 阶段 4：单元测试与集成测试

| 操作 | 文件路径 | 核心内容 |
| :---: | :--- | :--- |
| **新增** | `llvm/unittests/Support/VaultCryptoTest.cpp` | RFC 8439 向量、SIMD 一致性、边界长度、篡改/截断/拼接/KeyID 校验、与 `age` 格式不兼容校验 |
| **新增** | `llvm/unittests/Support/VaultFileSystemTest.cpp` | `status()` 尺寸、单次读盘直通、明/密文混合、多密钥轮换、128B 切片探测测试 |
| **修改** | `llvm/unittests/Support/CMakeLists.txt` | 注册上述两个 GoogleTest 单元测试源文件 |
| **新增** | `clang/test/VFS/vault-transparent-decrypt.cpp` | Clang `lit` 端到端测试：加密主源文件 + 多层加密头文件 + 系统明文头文件联合编译 |

---

## 6. VS 2022 / VS 2017 构建环境接入指南

### 6.1 本机加密打包（保留本机明文仓库不受破坏）

```powershell
# 1. 生成 256-bit 主密钥
llvm-vault.exe keygen
# 示例输出:
#   Key   : LVLT-V1-8f3a1c...
#   KeyID : a1b2c3d4e5f60708

# 2. 在当前终端临时设置会话密钥（不写注册表），多线程输出加密打包副本
$env:LLVM_VAULT_KEY = "LVLT-V1-8f3a1c..."
llvm-vault.exe encrypt `
  --src .\my_project `
  --dst .\my_project_vault `
  --ext .c,.cc,.cpp,.cxx,.h,.hpp,.hh,.hxx,.inl,.ixx
```

> 输出目录 `.\my_project_vault` 中：所有源码文件均已加密且**保留原扩展名**，`.sln`/`.vcxproj`/`.rc`/`.lib`/资源文件原样复制，直接压缩上传至云端即可。

### 6.2 云端 VS 2022 编译（临时内存级环境变量）

**严禁将 `LLVM_VAULT_KEY` 配置到 Windows 系统/用户持久化环境变量（注册表）中。** 仅在单次构建终端会话中临时注入：

```powershell
# 命令行 MSBuild 编译（支持 /m 多核并行）
$env:LLVM_VAULT_KEY = "LVLT-V1-8f3a1c..."
msbuild .\my_project_vault\MySolution.sln /m `
  /p:Configuration=Release `
  /p:Platform=x64 `
  /p:PlatformToolset=ClangCL `
  /p:LLVMInstallDir="C:\Program Files\LLVM-Vault-23" `
  /p:LLVMToolsVersion=23

# 如需在 VS 2022 IDE 图形界面中构建，从同一个终端启动即可继承临时内存变量：
devenv .\my_project_vault\MySolution.sln
```

**CMake + Ninja 构建方式**（可同时叠加 Arkari 混淆参数）：

```powershell
$env:LLVM_VAULT_KEY = "LVLT-V1-8f3a1c..."
cmake -S .\my_project_vault -B .\build -G Ninja `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_C_COMPILER=clang-cl.exe `
  -DCMAKE_CXX_COMPILER=clang-cl.exe `
  -DCMAKE_LINKER_TYPE=LLD
cmake --build .\build
```

### 6.3 VS 2017 环境兼容边界

| 使用场景 | 支持情况 | 说明 |
| :--- | :---: | :--- |
| 用 VS 2017 编译 `llvm-vault`（LLVM 23）本身 | **不支持** | `llvm/cmake/modules/CheckCompilerVersion.cmake` 要求宿主 MSVC $\ge 19.28$（VS 2019 16.8+ / VS 2022）。应在本机用 VS 2022 静态 `/MT` 编好后再部署 |
| 用编好的 `llvm-vault` 在 VS 2017 环境中编译项目（CMake+Ninja / CLI） | **支持** | `clang-cl` 原生支持 `VS2017OrNewer` 目录布局与 VS 2017 CRT/SDK（可传 `-fms-compatibility-version=19.16`） |
| 在 VS 2017 中直接用 MSBuild `/p:PlatformToolset=ClangCL` | **原生无此工具集** | 微软官方 `ClangCL` 工具集从 VS 2019 16.1 起提供；VS 2017 需安装第三方 LLVM VS 扩展或自定义 `V150` `.props/.targets`，更推荐改用 CMake+Ninja 或补装轻量 VS 2022 Build Tools |

---

## 7. 测试、验证与性能验收计划

### 7.1 正确性验证矩阵
1. **RFC 8439 合规性**：运行 RFC 8439 §2.3.2 / §2.5.2 / §2.8.2 官方标准向量测试，验证 ChaCha20、Poly1305 与 AEAD 逐字节一致。
2. **SIMD 后端一致性**：对随机长度（`0..256 KiB`）输入分别跑 Portable、SSE2、AVX2 内核，断言输出 100% 一致。
3. **STREAM 边界与篡改矩阵**：
   - 长度：`0`、`1`、`63`、`64`、`65535`、`65536`、`65537`、`131072`、`131073` 字节；
   - 负向用例：翻转 `Magic` / `Version` / `Flags` / `CipherId` / `ChunkSizeLog2` / `KeyId` / `PlaintextSize` / `FileSalt` / `StreamNonce` / `HeaderMAC` / 任意密文 bit、截断末块、追加尾字节、拼接 A 头 + B 体、缺失或错误 `LLVM_VAULT_KEY`，必须全部拒绝并返回明确错误码；
   - 协议隔离验证：将 `llvm-vault` 密文交给官方 `age` 解密必须失败；将官方 `age` 密文交给 `llvm-vault` 识别必须透传而非误解密。
4. **端到端编译验证**：
   - 运行 `SupportTests --gtest_filter="Vault*"` 与 `llvm-lit clang/test/VFS/vault-transparent-decrypt.cpp`；
   - 在临时目录将真实 C++ 工程（如 `fmai_panel_cpp`）用 `llvm-vault encrypt` 加密，配置 `LLVM_VAULT_KEY` 后分别用 `clang-cl`、CMake+Ninja 与 VS 2022 MSBuild `ClangCL` 完成全量编译，并对比产物的运行行为与明文编译版本一致。

### 7.2 性能验收基准
- **单核解密吞吐目标**：
  - x86_64 AVX2 环境：$\ge 1.2\text{ GB/s}$（含 BLAKE3 验签 + ChaCha20-Poly1305 解密）；
  - x86_64 SSE2 环境：$\ge 600\text{ MB/s}$。
- **未加密模式开销**：未设置 `LLVM_VAULT_KEY` 时与原版 LLVM 对比开销为 **0%**；
- **全量编译耗时对比**：同一 C++ 工程在 VS 2022 + `clang-cl` 下，密文全量编译总耗时相对明文编译的增幅控制在 **< 3%**。
