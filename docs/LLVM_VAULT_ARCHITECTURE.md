# `llvm-vault` 方案 A 完整系统架构与代码结构文档（LLVM 框架最小侵入收敛版）

> **配套设计文档**：[LLVM_VAULT_DESIGN.md](file:///e:/ToolChains/LLVM/llvm-vault/docs/LLVM_VAULT_DESIGN.md)
> **适用代码库**：`llvm-vault`（基于 Arkari LLVM 23.1.1，commit `a25eabd84927`）
> **架构目标**：遵循 LLVM 原生库分层 DAG，将私钥与解密能力物理隔离至独立私有静态库 `LLVMVaultDecrypt` 并仅链接给 `clang`，以最小上游改动实现零外部密钥透明编译、前置防泄密阻断与完整编译功能保留。

---

## 目录

1. [系统整体分层与物理隔离架构](#1-系统整体分层与物理隔离架构)
2. [仓库目录与模块职责拓扑](#2-仓库目录与模块职责拓扑)
3. [核心 C++ 类图与接口契约](#3-核心-c-类图与接口契约)
4. [运行时透明解密与前置拦截交互时序](#4-运行时透明解密与前置拦截交互时序)
5. [公私钥物理隔离与工具链可见性矩阵](#5-公私钥物理隔离与工具链可见性矩阵)
6. [精确文件增删改重构清单](#6-精确文件增删改重构清单)

---

## 1. 系统整体分层与物理隔离架构

与初版将私钥放入 `LLVMSupport` 的方案不同，收敛版把**公钥编码/污点注册/回调挂钩**与**私钥解包/VFS 解密**做彻底物理分离：

```mermaid
flowchart TB
  subgraph SupportLayer["LLVMSupport 公共基础层 (绝不含私钥 SK)"]
    PubInc["VaultEmbeddedPublicKey.inc (ToolchainId + PK)"]
    Common["VaultCommon / VaultEncrypt / X25519 / ChaCha20Poly1305"]
    Registry["VaultBufferRegistry (std::map 区间表 + ScopedDenyVaultDecryption)"]
    VfsHook["VirtualFileSystem.cpp (VaultFSFactoryFn 回调槽，默认 nullptr)"]
    PubInc --> Common
    Common --> Registry
    Registry --> VfsHook
  end

  subgraph DecryptLib["LLVMVaultDecrypt 私有解密库 (含混淆拆分 SK)"]
    SecInc["VaultEmbeddedSecretKey.inc (4 组掩码份额，PRIVATE)"]
    KeyStore["VaultKeyStore.cpp (NOINLINE + volatile 屏障 + Arkari 自混淆)"]
    Decrypt["VaultDecrypt.cpp + VaultFileSystem.cpp"]
    SecInc --> KeyStore
    KeyStore --> Decrypt
  end

  subgraph NonDecryptTools["非解密工具集 (物理不含 SK，默认零开销直通)"]
    VaultCli["llvm-vault.exe (encrypt / inspect，含 --exclude-file)"]
    OtherTools["lld-link / llvm-rc / libclang.dll / clang-check / LLVM-C.dll"]
  end

  subgraph ClangTool["clang / clang-cl / clang++ (唯一注册解密的编译核心)"]
    DriverMain["clang_main(): registerProcessVaultFileSystem()"]
    ActionGuard["ExecuteCompilerInvocation: ScopedDenyVaultDecryption (-E/-S/-emit-llvm/AST...)"]
    DriverGuard["Driver::generateCompilationDiagnostics: 跳过崩溃源码转储"]
    DiagDebug["TextDiagnostic (隐藏密文行) + CGDebugInfo (屏蔽 -gembed-source)"]
    CodeGenOut["EmitObj / EmitBC(LTO) / PCH / Modules + Arkari -mllvm 混淆"]
  end

  subgraph LocalOnly["本地可选恢复工具 (仅 LLVM_VAULT_ENABLE_DECRYPT=ON 编译，不分发)"]
    DecryptCli["llvm-vault-decrypt.exe"]
  end

  SupportLayer --> NonDecryptTools
  SupportLayer --> DecryptLib
  DecryptLib --> ClangTool
  DecryptLib -. "仅本地开启" .-> LocalOnly
  DriverMain --> VfsHook
  ActionGuard --> Registry
  DiagDebug --> Registry
  DriverGuard --> Registry
  ClangTool --> CodeGenOut
```

---

## 2. 仓库目录与模块职责拓扑

```text
llvm-vault/
├── docs/
│   ├── LLVM_VAULT_DESIGN.md                 # [更新] 方案 A 收敛版设计文档
│   └── LLVM_VAULT_ARCHITECTURE.md           # [更新] 方案 A 收敛版架构与结构文档
│
├── llvm/
│   ├── include/llvm/Support/
│   │   ├── VaultCrypto.h                    # [重写] LVLT v2 192B 头、仅公钥加密 API、区间污点表与前置拒绝守卫声明
│   │   └── VaultFileSystem.h                # [重构] 仅声明 registerProcessVaultFileSystem() 与工厂回调注册接口
│   │
│   ├── lib/Support/
│   │   ├── CMakeLists.txt                   # [保持] 链接 bcrypt 与 $<TARGET_OBJECTS:LLVMSupportVault>（仅公共/公钥部分）
│   │   ├── VirtualFileSystem.cpp            # [微调] 仅加 ~12 行 VaultFSFactoryFn 回调槽，默认 nullptr 透传
│   │   └── Vault/
│   │       ├── CMakeLists.txt               # [重构] 拆出 LLVMSupportVault (OBJECT, 仅PK) 与 LLVMVaultDecrypt (STATIC, 含SK)
│   │       ├── gen_vault_keys.py            # [新增] CMake 配置期由 LLVM_VAULT_KEY_SEED 派生并输出隔离的 PK/SK .inc
│   │       ├── X25519.h / X25519.cpp        # [新增] RFC 7748 零依赖常量时间 Curve25519 实现
│   │       ├── ChaCha20Poly1305.h           # [保持] RFC 8439 AEAD 与 SIMD 分派声明
│   │       ├── ChaCha20Poly1305.cpp         # [保持] Portable + Poly1305 + CPUID 分派器
│   │       ├── ChaCha20_SSE2.cpp            # [保持] x86_64 4-block SSE2 内核
│   │       ├── ChaCha20_AVX2.cpp            # [保持] x86_64 8-block AVX2 内核
│   │       ├── VaultCommon.cpp              # [新增] 错误类、192B 头编解码、CSPRNG、安全擦除、VaultBufferRegistry、拒绝守卫
│   │       ├── VaultEncrypt.cpp             # [新增] 仅含 PK，实现 encryptVaultDataWithEmbeddedKey() 与 inspect 检查
│   │       ├── VaultKeyStore.cpp            # [新增] 仅属 LLVMVaultDecrypt：NOINLINE + volatile 重组 SK，支持 Arkari 自混淆
│   │       ├── VaultDecrypt.cpp             # [新增] 仅属 LLVMVaultDecrypt：X25519 解包 FEK + STREAM 解密至 VaultMemoryBuffer
│   │       ├── VaultFileSystem.cpp          # [重构] 仅属 LLVMVaultDecrypt：实现无外部密钥透明解密 VFS 与注册函数
│   │       └── VaultCrypto.cpp              # [删除] 原 v1 混合实现，由上述职责清晰分离的单元彻底取代
│   │
│   ├── tools/
│   │   ├── llvm-vault/
│   │   │   ├── CMakeLists.txt               # [修改] 只编 llvm-vault (仅链 Support，绝不含 SK)
│   │   │   └── llvm-vault.cpp               # [重写] 删 keygen/decrypt/--key/envvar；提供 encrypt(--exclude-file) 与 inspect
│   │   └── llvm-vault-decrypt/
│   │       ├── CMakeLists.txt               # [新增] 受 LLVM_VAULT_ENABLE_DECRYPT=ON 门控，独立工具目录符合 LLVM 规范
│   │       └── llvm-vault-decrypt.cpp       # [新增] 仅在 ENABLE_DECRYPT=ON 时编译的独立本地恢复工具
│   │
│   ├── unittests/Support/
│   │   ├── CMakeLists.txt                   # [修改] 为 SupportTests 链接 LLVMVaultDecrypt
│   │   ├── VaultCryptoTest.cpp              # [重构] X25519 向量、LVLT v2 全字段篡改、区间表并发、前置拒绝守卫测试
│   │   └── VaultFileSystemTest.cpp          # [重构] 零外部密钥 VFS 解密、前置拒绝、明文直通与多次读取测试
│   │
│   └── test/tools/llvm-vault/
│       └── cli.test                         # [重写] 无密钥 encrypt / --exclude-file / inspect 及禁用 keygen/decrypt 校验
│
└── clang/
    ├── tools/driver/
    │   ├── CMakeLists.txt                   # [修改] +1 行：clang 链接 PRIVATE LLVMVaultDecrypt
    │   └── driver.cpp                       # [修改] +2 行：clang_main() 入口调用 registerProcessVaultFileSystem()
    ├── lib/FrontendTool/
    │   └── ExecuteCompilerInvocation.cpp    # [修改] +~25 行：shouldDenyVaultDecryption() + ScopedDenyVaultDecryption RAII
    ├── lib/Driver/
    │   └── Driver.cpp                       # [修改] +3 行：generateCompilationDiagnostics() 检测密文会话时跳过崩溃转储
    ├── lib/Frontend/
    │   └── TextDiagnostic.cpp               # [修改] +3 行：emitSnippetAndCaret() 遇到受保护缓冲区跳过源码行回显
    ├── lib/CodeGen/
    │   └── CGDebugInfo.cpp                  # [修改] +3 行：getSource() 遇到受保护缓冲区返回 std::nullopt
    └── test/VFS/
        ├── vault-transparent-decrypt.cpp    # [重构] 零密钥透明编译（含 -flto 正常使用验证）
        ├── vault-large-pch-embed.cpp        # [重构] 大文件、PCH 与 #embed 零密钥编译验证
        ├── vault-clang-cl-and-errors.cpp    # [重构] clang-cl、-fno-integrated-cc1、overlay 与错 ToolchainId 边界测试
        └── vault-leak-prevention.cpp        # [新增] 全面验证 -E/-S/-emit-llvm/-ast-dump/-save-temps/报错隐行/-gembed-source
```

---

## 3. 核心 C++ 类图与接口契约

所有类型、成员变量与参数命名遵循 `CamelCase`，函数/方法遵循 `camelBack`（严格对齐 [.clang-tidy](file:///e:/ToolChains/LLVM/llvm-vault/.clang-tidy)）：

```mermaid
classDiagram
  class VaultHeader {
    +uint16_t Version
    +uint16_t Flags
    +uint8_t CipherId
    +uint8_t ChunkSizeLog2
    +uint16_t Reserved
    +std::array~uint8_t, 8~ ToolchainId
    +uint64_t PlaintextSize
    +std::array~uint8_t, 32~ EphemeralPubKey
    +std::array~uint8_t, 16~ StreamNonce
    +std::array~uint8_t, 48~ SealedFileKey
    +std::array~uint8_t, 32~ HeaderReserved
    +std::array~uint8_t, 32~ HeaderMAC
    +hasVaultMagic(Data) bool$
    +isSealedCompileRequired() bool
    +getChunkSize() uint64_t
    +parse(Data) Expected~VaultHeader~$
    +serialize(Out192) void
  }

  class VaultBufferRegistry {
    -SmartRWMutex~true~ Mutex
    -std::map~uintptr_t, uintptr_t~ ActiveRanges
    -std::atomic~bool~ AnyDecrypted
    -std::atomic~unsigned~ DenyDecryptionDepth
    +get() VaultBufferRegistry&$
    +registerBuffer(Start, Size) void
    +unregisterBuffer(Start) void
    +isProtected(Buf) bool
    +hasAnyDecrypted() bool
    +pushDenyDecryption() void
    +popDenyDecryption() void
    +isDecryptionDenied() bool
  }

  class ScopedDenyVaultDecryption {
    -bool Active
    +ScopedDenyVaultDecryption(Enable)
    +~ScopedDenyVaultDecryption()
  }

  class VaultMemoryBuffer {
    -std::unique_ptr~uint8_t[]~ Storage
    -size_t ByteLength
    +~VaultMemoryBuffer()
    +getBufferKind() BufferKind
  }

  class VaultFileSystem {
    +char ID$
    +VaultFileSystem(BaseFS)
    +status(Path) ErrorOr~Status~
    +exists(Path) bool
    +openFileForRead(Path) ErrorOr~unique_ptr~File~~
    +openFileForReadBinary(Path) ErrorOr~unique_ptr~File~~
  }

  ScopedDenyVaultDecryption ..> VaultBufferRegistry : "RAII push/pop"
  VaultMemoryBuffer ..> VaultBufferRegistry : "register / wipe on ~dtor"
  VaultFileSystem ..> VaultHeader : "192B prefix probe"
  VaultFileSystem ..> VaultBufferRegistry : "check isDecryptionDenied()"
  VaultFileSystem ..> VaultMemoryBuffer : "decrypt into secure buffer"
```

### 头文件公共边界

1. **`llvm/include/llvm/Support/VaultCrypto.h`**（属 `LLVMSupport`，零私钥引用）：
   - `VaultVersionV2 = 2`、`VaultFlagSealedCompile = 0x0100`、`VaultCipherX25519ChaCha20Poly1305 = 2`、`VaultHeaderSize = 192`、`VaultMinFileSize = 208`；
   - `enum class VaultErrc { InvalidHeader = 1, UnsupportedVersion, UnsupportedCipher, UnsupportedFlags, SizeMismatch, ToolchainMismatch, AuthenticationFailed, ActionNotPermitted, RandomGenerationFailed };`
   - `encryptVaultDataWithEmbeddedKey(...)`、`computeChunkCount(...)`、`computeExpectedTotalSize(...)`、`getEmbeddedToolchainId()`、`getEmbeddedPublicKey()`、`formatVaultToolchainId(...)`、`fillSecureRandom(...)`、`secureZeroMemory(...)`；
   - `isVaultBufferProtected(StringRef Buf)`、`hasProcessDecryptedVaultFiles()`、`isProcessVaultDecryptionDenied()`、`class ScopedDenyVaultDecryption`；
   - 供 `LLVMVaultDecrypt` 调用的底层声明：`decryptVaultData(...)`、`decryptVaultBuffer(...)`、`verifyHeaderWithEmbeddedKey(...)`（其定义位于 `LLVMVaultDecrypt` 私有库，不被 `llvm-vault.exe` 引用）。
2. **`llvm/include/llvm/Support/VaultFileSystem.h`**：
   - `using VaultFSFactoryFn = IntrusiveRefCntPtr<FileSystem> (*)(IntrusiveRefCntPtr<FileSystem>);`
   - `LLVM_ABI void registerVaultFileSystemFactory(VaultFSFactoryFn Factory);`（定义于 `VirtualFileSystem.cpp`）
   - `void registerProcessVaultFileSystem();`（定义于 `LLVMVaultDecrypt/VaultFileSystem.cpp`，仅由 `clang_main()` 与单元测试调用）

---

## 4. 运行时透明解密与前置拦截交互时序

```mermaid
sequenceDiagram
  autonumber
  participant Main as clang_main()
  participant VFS as VaultFileSystem
  participant Exec as ExecuteCompilerInvocation
  participant Guard as VaultBufferRegistry
  participant Decrypt as LLVMVaultDecrypt (SK)

  Main->>VFS: "registerProcessVaultFileSystem() (仅 clang 链接调用)"
  Main->>Exec: "ExecuteCompilerInvocation(Clang)"

  alt "禁止导出类 Action (-E / -S / -emit-llvm / 非 LTO EmitBC / -ast-dump / -save-temps)"
    Exec->>Guard: "构造 ScopedDenyVaultDecryption(true) [执行前前置生效]"
    Exec->>VFS: "openFileForRead / status (任意明文或密文文件)"
    alt "命中明文文件 (无 LVLT 魔数)"
      VFS-->>Exec: "正常透传，明文 -E/-S/-emit-llvm 零影响"
    else "首次触碰 LVLT v2 密文文件 (主文件或任意 #include)"
      VFS->>Guard: "检查 isDecryptionDenied() == true"
      VFS-->>Exec: "立即返回 VaultErrc::ActionNotPermitted (零字节解密/零输出)"
    end
  else "正常编译类 Action (EmitObj / EmitBC+LTO / GeneratePCH / Modules / SyntaxOnly)"
    Exec->>VFS: "openFileForRead(secret.cpp)"
    VFS->>Decrypt: "探测 192B 头 + 校验 ToolchainId + 栈上重构 SK + X25519 解包 FEK"
    Decrypt->>Guard: "创建 VaultMemoryBuffer 并登记 [Start, End) + Set AnyDecrypted"
    Decrypt-->>VFS: "擦除 SK/FEK/StreamKey，返回内存明文缓冲"
    VFS-->>Exec: "送入词法/语法/代码生成/Arkari 混淆管线"
    Note over Exec,Guard: "若报错: TextDiagnostic 查 isProtected -> 隐藏源码行; 若 -gembed-source: CGDebugInfo 返回 nullopt; 若 ICE: Driver 跳过崩溃源码转储"
    Exec->>Guard: "析构 ~VaultMemoryBuffer(): 注销区间 + secureZeroMemory() 擦除"
  end
```

---

## 5. 公私钥物理隔离与工具链可见性矩阵

| 二进制产物 | 链接 `LLVMSupport` (含 `PK`) | 链接 `LLVMVaultDecrypt` (含混淆 `SK`) | 能否解密密文 | 发行归属 |
| :--- | :---: | :---: | :---: | :--- |
| **`clang.exe` / `clang-cl.exe` / `clang++.exe`** | 是 | **是** | 仅内存编译（带全套防泄密守卫） | 发布至编译机 |
| `lld-link.exe` / `ld.lld.exe` / `llvm-lib.exe` / `llvm-ar.exe` | 是 | **否** | 否（只处理目标文件与库） | 发布至编译机 |
| `llvm-rc.exe` / `llvm-windres.exe` | 是 | **否** | 否（资源 ID 头走 `--exclude-file` 明文） | 发布至编译机 |
| `libclang.dll` / `LLVM-C.dll` / `clang-check.exe` / `clang-refactor.exe` / `llvm-dis.exe` | 是 | **否** | **否（彻底封死非编译器旁路）** | 发布/按需保留 |
| **`llvm-vault.exe`**（默认 `ENABLE_DECRYPT=OFF`） | 是 | **否** | **否（仅 `encrypt` + `inspect`）** | 发布至打包机/编译机 |
| **`llvm-vault-decrypt.exe`**（仅 `ENABLE_DECRYPT=ON`） | 是 | **是** | 是（完整还原明文） | **仅作者本机留存** |

---

## 6. 精确文件增删改重构清单

### 上游 LLVM / Clang 源码改动（极小侵入面）

| 文件路径 | 改动量级 | 精准说明 |
| :--- | :---: | :--- |
| `llvm/lib/Support/VirtualFileSystem.cpp` | ~12 行 | 替换原 `getProcessVaultKeyRing()` 分支为 `VaultFSFactoryFn` 回调槽与注册函数 |
| `llvm/lib/Support/CMakeLists.txt` | 保持/微调 | `LLVMSupport` 仅链接公钥对象库 `$<TARGET_OBJECTS:LLVMSupportVault>`（不含 `SK`） |
| `clang/tools/driver/CMakeLists.txt` | +1 行 | `clang` 私有链接 `LLVMVaultDecrypt` |
| `clang/tools/driver/driver.cpp` | +2 行 | `clang_main()` 入口调用 `llvm::vfs::registerProcessVaultFileSystem()` |
| `clang/lib/FrontendTool/ExecuteCompilerInvocation.cpp` | ~25 行 | 新增 `shouldDenyVaultDecryption()` 与 `ScopedDenyVaultDecryption` 前置守卫 |
| `clang/lib/Driver/Driver.cpp` | +3 行 | `generateCompilationDiagnostics()` 检测到已解密密文时跳过崩溃转储 |
| `clang/lib/Frontend/TextDiagnostic.cpp` | +3 行 | `emitSnippetAndCaret()` 对受保护缓冲区直接返回，隐藏源码行片段 |
| `clang/lib/CodeGen/CGDebugInfo.cpp` | +3 行 | `getSource()` 对受保护缓冲区返回 `std::nullopt`，屏蔽 `-gembed-source` |

> **零修改清单**：`llvm-rc`、`lld`、`libclang`、`clang-check`、`llvm/lib/IR`、`llvm/lib/CodeGen`、`llvm/lib/Transforms/Obfuscation` 等上游核心组件 **0 行改动**。

### Vault 专属模块与测试清单

| 操作 | 文件路径 | 说明 |
| :---: | :--- | :--- |
| **删除** | `llvm/lib/Support/Vault/VaultCrypto.cpp` | 彻底移除旧 v1 外部密钥混合实现 |
| **新增** | `llvm/lib/Support/Vault/gen_vault_keys.py`<br>`llvm/lib/Support/Vault/X25519.{h,cpp}`<br>`llvm/lib/Support/Vault/VaultCommon.cpp`<br>`llvm/lib/Support/Vault/VaultEncrypt.cpp`<br>`llvm/lib/Support/Vault/VaultKeyStore.cpp`<br>`llvm/lib/Support/Vault/VaultDecrypt.cpp`<br>`llvm/tools/llvm-vault-decrypt/{CMakeLists.txt,llvm-vault-decrypt.cpp}`<br>`clang/test/VFS/vault-leak-prevention.cpp` | 职责清晰解耦为“公共/公钥加密”与“独立私有混淆解密”两大组件，补齐全部防泄密验证测试 |
| **重写/重构** | `llvm/include/llvm/Support/VaultCrypto.h`<br>`llvm/include/llvm/Support/VaultFileSystem.h`<br>`llvm/lib/Support/Vault/CMakeLists.txt`<br>`llvm/lib/Support/Vault/VaultFileSystem.cpp`<br>`llvm/tools/llvm-vault/{CMakeLists.txt,llvm-vault.cpp}`<br>`llvm/unittests/Support/{CMakeLists.txt,VaultCryptoTest.cpp,VaultFileSystemTest.cpp}`<br>`llvm/test/tools/llvm-vault/cli.test`<br>`clang/test/VFS/vault-*.cpp` | 全面移除外部密钥符号并升级至 `LVLT v2` + `--exclude-file` + 无环境变量全自动测试矩阵 |
