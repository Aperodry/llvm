# `llvm-vault` 方案 A 完整设计文档（LLVM 框架最小侵入收敛版）

> **适用代码库**：`llvm-vault`（基于 Arkari LLVM 23.1.1，commit `a25eabd84927`）
> **适用架构**：Windows x64 / Win32（VS 2022 `ClangCL`、CMake + Ninja、`lld-link`、Arkari `-mllvm`）
> **核心原则**：**最小侵入上游 LLVM/Clang 逻辑**（仅在框架原生扩展点落钩，零改动 `lld` / `llvm-rc` / IR / 后端）、**物理分离公私钥库**（仅 `clang` 持有混淆私钥 `SK`）、**不牺牲任何重要编译能力**（完整保留 `-flto`、PCH、C++20 Modules、PDB 调试、错误定位、Arkari 混淆与全部明文编译行为）、**彻底删除旧版 `LVLT v1` 外部密钥代码**。

---

## 目录

1. [设计原则、功能保留边界与安全权衡](#1-设计原则功能保留边界与安全权衡)
2. [`LVLT v2` 密码学协议与内置密钥设计](#2-lvlt-v2-密码学协议与内置密钥设计)
3. [LLVM / Clang 最小侵入集成与前置防泄密设计](#3-llvm--clang-最小侵入集成与前置防泄密设计)
4. [旧版外部密钥代码彻底删除清单](#4-旧版外部密钥代码彻底删除清单)
5. [LLVM 编码规范与命名规范约束](#5-llvm-编码规范与命名规范约束)
6. [本地多线程编译与自混淆双架构发布方案](#6-本地多线程编译与自混淆双架构发布方案)
7. [单元测试、集成测试与验收标准](#7-单元测试集成测试与验收标准)

---

## 1. 设计原则、功能保留边界与安全权衡

### 1.1 LLVM 框架级设计原则

1. **按职责物理拆库（Zero-Leak by Construction）**：
   - LLVM 编译体系中，真正需要读取 C/C++ 源码文件的工具只有 **`clang`（含 `clang-cl` / `clang++` / `clang-cpp` 驱动）**；
   - `lld-link`、`llvm-lib`、`llvm-ar`、`llvm-rc`、`libclang.dll`、`LLVM-C.dll`、`clang-check`、`clang-refactor`、`llvm-dis`、`opt`、`llc` 以及加密工具 `llvm-vault.exe` **均不参与密文 C/C++ 源码编译**；
   - 因此，**私钥 `SK` 及其解密实现绝不放进公共库 `LLVMSupport`**，而是放入独立的私有静态库 **`LLVMVaultDecrypt`**，**仅显式链接到 `clang`**（以及本地按需开启 `-DLLVM_VAULT_ENABLE_DECRYPT=ON` 构建的独立恢复工具）；
   - 通过这一架构切分，既不需要魔改或删除发行目录中的 100+ 其余 LLVM 工具，又能从链接器层面物理保证 `llvm-vault.exe`、`libclang.dll`、`clang-check.exe`、`LLVM-C.dll` 等工具既**不含私钥字节**也**不会解密任何密文**。
2. **最小改动上游逻辑（上游核心改动仅约 50 行）**：
   - LLVM 侧仅修改 `llvm/lib/Support/CMakeLists.txt` 与 `VirtualFileSystem.cpp`（约 12 行回调注册钩子），**不修改 `llvm-rc`、`lld`、Pass 管线或任何代码生成后端**；
   - Clang 侧仅在 4 个正交扩展点各插入几行守卫代码（驱动注册、前端 Action 前置门禁、诊断行回显过滤、调试源码嵌入过滤），后续合并上游 LLVM / Arkari 升级几乎零冲突。
3. **绝不牺牲重要编译功能**：
   - 所有限制**仅对实际触碰 `LVLT v2` 密文文件的编译动作生效**，常规明文编译与所有上游 LLVM/Clang 测试行为保持 100% 一致；
   - 下表明确列出“保留项”与“受保护禁用项”：

| 功能 / 选项 | 密文编译下的策略 | 理由与影响评估 |
| :--- | :---: | :--- |
| 常规目标编译（`-c` / `.obj` / `.exe` / `.dll` / `.lib`） | **完整保留** | 默认集成汇编器直接走 `EmitObj`，不受任何影响 |
| **`-flto` / `-flto=thin`**（链接期优化） | **完整保留** | 通过区分 `EmitBC && (PrepareForLTO \|\| PrepareForThinLTO)` 精准放行 |
| **Arkari `-mllvm -irobf-*` 混淆参数** | **完整保留** | 在 `EmitObj` 内部优化管线生效，与透明解密正交 |
| **PCH（`/Yc` `/Yu` / `-emit-pch`）、C++20 Modules、`#embed`、`-ivfsoverlay`、`@rsp`** | **完整保留** | 现代大型工程与 VS 2022 / CMake 必备能力 |
| **编译报错/告警定位与常规 PDB/DWARF 调试** | **完整保留** | 保留 `文件:行:列 + 诊断信息` 及调试行号/符号；仅隐藏加密源码行回显与 `-gembed-source` 全文嵌入 |
| **资源编译（VS `rc.exe` 与 `llvm-rc.exe`）** | **完整保留** | 不魔改 `llvm-rc`；通过 `llvm-vault encrypt --exclude-file` 保留纯数字资源 ID 头文件明文，同时兼容微软 `rc.exe` |
| **源码/词法/AST 文本转储**（`-E`、`/E`、`/P`、`/EP`、`-frewrite-includes`、`-dump-tokens`、`-ast-print`、`-ast-dump`、`-emit-html`、`-rewrite-*`、`-save-temps`） | **受保护禁用** | 正常编译绝不使用，禁用可阻断直接导出预处理明文与临时 `.i` 文件 |
| **汇编与非 LTO IR 导出**（`-S`、`/FA`、`-emit-llvm -S`、`-emit-llvm -c`、`-emit-cir`） | **受保护禁用** | 正常集成汇编编译不使用，禁用可阻断 `-O0 -S -emit-llvm` 导出高可读文本 IR 与汇编 |
| **ICE 崩溃源码转储**（`Driver::generateCompilationDiagnostics`） | **受保护禁用** | 防止编译器偶发崩溃时把完整明文预处理源码自动写入 `%TEMP%` |

### 1.2 安全边界与已知权衡声明

1. **方案 A 固有边界**：因上层无需输入外部密钥，解密私钥 `SK` 以白盒分片 + Arkari 混淆形态内置在 `clang.exe` / `clang-cl.exe` 中；其防护目标是杜绝源码裸露落盘、杜绝普通运维/非授权工具查看、堵死编译器内置吐源码通道并显著抬高逆向提取门槛，但不能对抗对编译器二进制本身实施专业逆向分析的高权限攻击者。
2. **`-flto` 保留权衡**：为不牺牲 `-flto` 链接期优化功能，允许 `-flto -c` 输出标准 LLVM Bitcode `.obj` 供 `lld-link` 消费。已知权衡是：在编译机上手动执行 `clang -flto -O0 -c` 仍会产生未加密 Bitcode，可被外部 `llvm-dis` 转成 `.ll`。若未来需要彻底封闭该路径，可独立迭代“LTO Bitcode 加密封装”选项，当前阶段以不破坏标准 `lld-link`/工具链生态为优先。
3. **`decrypt` 权限隔离**：通过 CMake 选项 `LLVM_VAULT_ENABLE_DECRYPT` 控制（默认 **`OFF`**）。云端/远端发行版中的 `llvm-vault.exe` **仅编译 `encrypt` 与 `inspect`（元数据校验）且不链接私钥 `SK`**；仅当您在本地显式传入 `-DLLVM_VAULT_ENABLE_DECRYPT=ON` 时，才会额外生成独立的本地恢复工具 `llvm-vault-decrypt.exe`（严禁打入云端发行目录）。

---

## 2. `LVLT v2` 密码学协议与内置密钥设计

### 2.1 X25519 公私钥封装 + 每文件随机 `FEK`

* **为什么用 X25519 而非对称内置 KEK**：`llvm-vault.exe encrypt` 只需要 32 字节**公钥 `PK`** 即可完成全部加密工作；即使加密打包机或 `llvm-vault.exe` 泄露，也无法逆推任何解密能力。
* **开销评估**：单次 X25519 标量乘在 x64 上约 `35–50 us`（单核 `> 20,000 次/秒`），1,000 个加密头文件的累计握手开销在多核并行编译下 `< 10 ms`，相对于 C++ 解析耗时可忽略不计；大文件主体解密继续由 LLVM 内置 SIMD `BLAKE3` + AVX2/SSE2 `ChaCha20-Poly1305` 高速完成。

### 2.2 192 字节固定二进制头布局（`LVLT v2`）

所有多字节整数字段使用 **Little-Endian** 编码；总长 **192 字节（`0xC0`）**，对齐 3 条 64 字节 CPU 缓存行，保证 `VFS::status()` 单次 $O(1)$ 读取即可获知精确明文长度 `PlaintextSize`：

```text
Offset  Size  Field            Description
──────  ────  ───────────────  ─────────────────────────────────────────────────────────────
0x00    8     Magic            固定 8 字节: 89 4C 56 4C 54 0D 0A 1A ("\x89LVLT\r\n\x1a")
0x08    2     Version          uint16_t LE，固定 0x0002（拒绝一切非 v2 文件）
0x0A    2     Flags            uint16_t LE，默认 0x0100:
                               - 高 8 位 (0xFF00): 关键标志掩码，未知非零 bit 必须拒绝
                                 - Bit 8 (0x0100): VaultFlagSealedCompile
                               - 低 8 位 (0x00FF): 可选提示标志（当前保留 0）
0x0C    1     CipherId         uint8_t，固定 0x02 (X25519 + BLAKE3 + ChaCha20-Poly1305 STREAM)
0x0D    1     ChunkSizeLog2    uint8_t，分块大小指数，默认 16 (64 KiB)，合法范围 [12, 20]
0x0E    2     Reserved         uint16_t LE，必须为 0x0000
0x10    8     ToolchainId      uint8_t[8]，内嵌公钥指纹，校验不匹配时立即报 ToolchainMismatch
0x18    8     PlaintextSize    uint64_t LE，明文精确字节数
0x20    32    EphemeralPubKey  uint8_t[32]，每文件独立 CSPRNG 生成的 X25519 临时公钥 ePK
0x40    16    StreamNonce      uint8_t[16]，每文件独立 CSPRNG 随机数
0x50    48    SealedFileKey    uint8_t[48]，RFC 8439 AEAD(FEK[32]) = Cipher[32] || Tag[16]
0x80    32    HeaderReserved   uint8_t[32]，全零保留区（受 HeaderMAC 保护）
0xA0    32    HeaderMAC        uint8_t[32]，认证 Header[0x00..0xA0] 的 32 字节 BLAKE3 MAC
──────  ────  ───────────────  ─────────────────────────────────────────────────────────────
Total:  192 Bytes (0xC0)
```

### 2.3 密钥派生与 STREAM 载荷认证流程

记内嵌构建密钥对为 `(PK[32], SK[32])`：

1. **工具链指纹**：
   `ToolchainId[0..8] = BLAKE3("llvm-vault/v2/toolchain-id\x00" || PK[0..32])[0..8]`
2. **X25519 共享密钥（RFC 7748）**：
   - 加密端随机生成 32B `eSK`，按 RFC 7748 规则钳位后计算 `ePK = X25519(eSK, BasePoint)`、`SharedSecret = X25519(eSK, PK)`；
   - 解密端在栈上重构 `SK` 计算 `SharedSecret = X25519(SK, ePK)`，计算完毕立即 `secureZeroMemory()` 擦除 `SK`；
   - **恒定时间全零校验**：若 `SharedSecret` 全为 `0x00`（小阶点攻击），立即返回 `VaultErrc::AuthenticationFailed`。
3. **包裹密钥与头部认证**：
   - `WrapKey[0..32] = BLAKE3_keyed(key=SharedSecret, input="llvm-vault/v2/wrap-key\x00" || ePK[0..32] || PK[0..32] || Header[0x00..0x20])`
   - `WrapNonce[0..12] = BLAKE3("llvm-vault/v2/wrap-nonce\x00" || ePK[0..32] || StreamNonce[0..16])[0..12]`
   - `SealedFileKey[0..48] = ChaCha20Poly1305_Encrypt(Key=WrapKey, Nonce=WrapNonce, AAD=Header[0x00..0x50], Plaintext=FEK[0..32])`
   - `HeaderMACKey[0..32] = BLAKE3_keyed(key=WrapKey, input="llvm-vault/v2/header-mac\x00" || StreamNonce[0..16])`
   - `HeaderMAC[0..32] = BLAKE3_keyed(key=HeaderMACKey, input=Header[0x00..0xA0])`
4. **STREAM 64 KiB 载荷加解密**：
   - `StreamKey[0..32] = BLAKE3_keyed(key=FEK, input="llvm-vault/v2/stream-key\x00" || StreamNonce[0..16] || HeaderMAC[0..32])`
   - 第 `i` 块 12 字节 `Nonce_i = 0x000000 || BE64(i) || (is_last ? 0x01 : 0x00)`，以 `HeaderMAC[0..32]` 为 AAD 做 `ChaCha20-Poly1305` 分块认证加密，防截断、防重排、防跨文件拼接。

### 2.4 编译期密钥拆分与防常量折叠机制

1. **构建期生成隔离头文件（`llvm/lib/Support/Vault/gen_vault_keys.py`）**：
   - 根据 CMake 参数 `-DLLVM_VAULT_KEY_SEED`（正式出包时由 x64 与 Win32 共享同一份种子；单机开发调试未指定时生成并缓存到 `${CMAKE_BINARY_DIR}/vault_key_seed.txt`，绝不写入源码树）确定性派生 `(PK, SK)` 及 `ToolchainId`，在配置日志打印 `ToolchainId` 供校验双架构一致；
   - 输出至构建目录两个独立 `.inc` 文件：
     - `VaultEmbeddedPublicKey.inc`（仅 `PK` 与 `ToolchainId`，供 `LLVMSupport` / `llvm-vault` 使用）；
     - `VaultEmbeddedSecretKey.inc`（仅 `LLVMVaultDecrypt` 内部 `VaultKeyStore.cpp` 私有包含）。
2. **白盒多段拆分（不使用 `optnone`）**：
   - 将 32B `SK` 拆分为 4 个 64-bit 槽位，每个槽位拆成 `ShareA`、`ShareB`、`ShareC` 与随机循环移位量，通过 `LLVM_ATTRIBUTE_NOINLINE` 辅助函数 + `volatile` 间接表索引读取阻止编译期常量折叠；
   - **禁止使用 `[[clang::optnone]]`**（避免跳过 LLVM 常规优化与削弱 Arkari 混淆效果，同时确保 MSVC 开发构建完全兼容）；
   - 正式发布构建时，使用带 Arkari Pass 的 `clang-cl.exe` 为 `VaultKeyStore.cpp` 及 `LLVMVaultDecrypt` 开启 `-mllvm -irobf-cse -mllvm -irobf-indbr -mllvm -irobf-cie -mllvm -irobf-fla` 自混淆保护。

---

## 3. LLVM / Clang 最小侵入集成与前置防泄密设计

### 3.1 `VirtualFileSystem` 轻量回调挂载（零全局构造器）

* 在 `llvm/lib/Support/VirtualFileSystem.cpp` 中仅增加一个静态函数指针槽与注册接口：
  ```cpp
  using VaultFSFactoryFn = IntrusiveRefCntPtr<FileSystem> (*)(IntrusiveRefCntPtr<FileSystem>);
  LLVM_ABI void registerVaultFileSystemFactory(VaultFSFactoryFn Factory);
  ```
* `vfs::getRealFileSystem()` 与 `vfs::createPhysicalFileSystem()` 仅判断该回调是否非空：
  - 未注册（除 `clang` 之外的所有 100+ LLVM 工具及 `llvm-vault.exe`）：**零开销原样返回 `RealFileSystem`**；
  - 已注册（仅 `clang` 进程在 `clang_main()` 入口首次调用 `getRealFileSystem()` 之前注册）：包装为 `VaultFileSystem`，非 LVLT 明文文件靠 8B 魔数 + 256 KiB 一次预读缓存零拷贝直通。

### 3.2 前置拦截 `ScopedDenyVaultDecryption`（彻底杜绝流式提前输出明文）

* **核心机制**：`PrintPreprocessedAction`（`-E`）、`EmitAssemblyAction`（`-S`）、`EmitLLVMAction`（`-emit-llvm`）等均采用边解析边流式写输出，因此不能在 Action 结束后才拦截。
* **实现方式**：在 `LLVMSupport` 提供一个极轻量的线程安全计数守卫 `ScopedDenyVaultDecryption`（底层为 `std::atomic<unsigned> DenyDecryptionDepth`，嵌套安全、RAII 自动恢复，完美兼容集成 `-cc1` 多次调用）：
  1. 在 `clang/lib/FrontendTool/ExecuteCompilerInvocation.cpp` 执行 `Clang->ExecuteAction(*Act)` 之前，通过单一辅助函数 `shouldDenyVaultDecryption(FrontendOpts, CodeGenOpts)` 判断是否属于禁止导出源码/文本 IR/汇编的 Action：
     - 源码/词法/AST 转储：`PrintPreprocessedInput`、`DumpTokens`、`DumpRawTokens`、`ASTDump`、`ASTPrint`、`ASTDeclList`、`ASTView`、`EmitHTML`、`RewriteMacros`、`RewriteTest`、`RewriteObjC`、`PrintPreamble`、`ExtractAPI`、`PrintDependencyDirectivesSourceMinimizerOutput`；
     - 汇编与非 LTO IR 导出：`EmitAssembly`、`EmitLLVM`、`EmitCIR`，以及 **`Act == EmitBC && !CodeGenOpts.PrepareForLTO && !CodeGenOpts.PrepareForThinLTO`**；
  2. 若命中上述任一 Action，在栈上构造 `ScopedDenyVaultDecryption Guard;`；
  3. 当 `VaultFileSystem` 探测到任意文件（无论是主源文件还是深层 `#include` / `#embed`）携带 8B `LVLT` 魔数时，**在解包私钥前先检查 `isProcessVaultDecryptionDenied()`**：若为 `true` 则立即拒绝并返回 `VaultErrc::ActionNotPermitted`，**明文不入内存、不吐一字节到 `stdout` 或磁盘**；
  4. 该机制同时免费自动拦截 `-save-temps`（其第一阶段为 `-cc1 -E`）与外部 `-fno-integrated-cc1` 崩溃重现器（同样调用 `-cc1 -E`）。

### 3.3 其余 3 处极简 Clang 防护点（每处仅 2–4 行）

1. **集成 cc1 崩溃转储抑制（`clang/lib/Driver/Driver.cpp`）**：
   - 在 `Driver::generateCompilationDiagnostics()` 入口处增加 `if (llvm::vault::hasProcessDecryptedVaultFiles()) return;`，避免 ICE 崩溃时生成临时文件。
2. **有序区间污点表 `VaultBufferRegistry`（`LLVMSupport`）**：
   - 底层采用 `std::atomic<bool> AnyDecrypted` 快路径 + `llvm::sys::SmartRWMutex<true>` 保护的 `std::map<uintptr_t, uintptr_t>`（`Start -> End`），用 `upper_bound` 在 $O(\log N)$ 内支持首指针与任意子切片 `StringRef` 查询；`~VaultMemoryBuffer()` 先注销再 `secureZeroMemory()` 擦除。
3. **诊断代码行隐匿（`clang/lib/Frontend/TextDiagnostic.cpp`）**：
   - 在 `TextDiagnostic::emitSnippetAndCaret()` 获取 `BufData` 后加 2 行：`if (llvm::vault::isVaultBufferProtected(BufData)) return;`——密文报错仅隐藏源码原文行，保留完整路径、行列号与诊断文案；明文头文件报错保持不变。
4. **屏蔽 `-gembed-source`（`clang/lib/CodeGen/CGDebugInfo.cpp`）**：
   - 在 `CGDebugInfo::getSource()` 获取 `Source` 后加 2 行：`if (llvm::vault::isVaultBufferProtected(Source)) return std::nullopt;`——不影响常规 PDB/DWARF 行号与变量调试，仅阻断全文源码写入调试节。

### 3.4 `llvm-vault` 工具资源排除扩展（兼容 `rc.exe` 与 `llvm-rc.exe`）

* 不修改 `llvm-rc.cpp`；在 `llvm/tools/llvm-vault/llvm-vault.cpp` 的 `encrypt` 子命令中增加 `--exclude-file=<逗号分隔文件名或通配符>`（如 `--exclude-file=resource.h,*_resources.hpp`），匹配文件直接按明文复制；
* 这样既不给 `clang -E` 开任何后门，又保证 VS 2022 原生 `rc.exe` 与 `llvm-rc.exe` 都能无缝编译带 `.rc` 的 Windows 项目（如 `fmai_panel_cpp` 的 `oneai_resources.rc` + `oneai_resources.hpp`）。

---

## 4. 旧版外部密钥代码彻底删除清单

重构时直接删除全部历史外部密钥代码，不留废弃分支或兼容包袱：

| 类别 | 需彻底删除的旧符号 / 参数 / 用例 |
| :--- | :--- |
| **环境变量与文本解析** | `VaultEnvVarName` (`"LLVM_VAULT_KEY"`)、`VaultKeyPrefix` (`"LVLT-V1-"`)、`parseFromEnvString()` |
| **旧版本常量与错误码** | `VaultVersionV1`、`VaultCipherChaCha20Poly1305` (替换为 `0x02`)、`VaultErrc::KeyNotFound`、`VaultErrc::InvalidKeyFormat` |
| **旧密钥管理类型** | `VaultKey`、`VaultKeyRing`、`VaultHeader::KeyId`、`computeKeyId`、`formatVaultKeyId`、`verifyHeaderAndFindKey`、`getProcessVaultKeyRing()` |
| **旧 VFS 构造函数参数** | `VaultFileSystem(BaseFS, Keys)` 与 `createVaultFileSystem*(BaseFS, Keys)` 的 `VaultKeyRing` 参数与成员 |
| **旧 CLI 命令与选项** | `KeygenCmd` (`keygen`)、`KeygenQuiet` (`-q`)、`runKeygen()`、所有 `--key` 参数（`EncKey`/`DecKey`/`InspectKey`）、`resolveKeyRing()` |
| **发布版 `decrypt` 隔离** | 从 `llvm-vault.exe` 移除 `decrypt` 子命令，仅在 `-DLLVM_VAULT_ENABLE_DECRYPT=ON` 时独立生成 `llvm-vault-decrypt.exe` |
| **失效旧测试** | 删 `VaultCryptoTest::KeyParsingAndRingRotation`、`VaultFileSystemTest::WrongKeyReportsError` 及旧 `LLVM_VAULT_KEY` / `keygen` 测试命令 |

---

## 5. LLVM 编码规范与命名规范约束

严格对齐仓库根目录 [.clang-format](file:///e:/ToolChains/LLVM/llvm-vault/.clang-format) 与 [.clang-tidy](file:///e:/ToolChains/LLVM/llvm-vault/.clang-tidy)：

* **文件格式**：`BasedOnStyle: LLVM`（80 列、2 空格缩进）、`LineEnding: LF`、UTF-8 无 BOM、源码与注释纯 ASCII 英文；
* **命名规范**：
  * Class / Struct / Enum / EnumConstant / Variable / Parameter / Member：**`CamelCase`**（无 `m_` 前缀或尾下划线）；
  * Function / Method：**`camelBack`**；
  * 头文件守卫：`LLVM_SUPPORT_..._H` / `LLVM_LIB_SUPPORT_VAULT_..._H`；
  * 默认成员初始化采用 `=` 赋值风格，严禁全局非平凡构造器（满足 `-Werror=global-constructors`）；
* **提交前校验门禁**：`clang-format --dry-run --Werror` 退出码 `0`、`git diff --check` 退出码 `0`、新增代码零编译警告。

---

## 6. 本地多线程编译与自混淆双架构发布方案

### 6.1 多线程构建与防 OOM 控制

* 统一采用 VS 2022 自带 **`Ninja`** 生成器多线程并发编译；
* 通过 `-DLLVM_PARALLEL_COMPILE_JOBS=0`（充分利用本机全核编译）与 `-DLLVM_PARALLEL_LINK_JOBS=2`（防止 Windows 下多个大型 LLVM Release 工具并行链接触发内存不足）平衡编译速度与稳定性；
* 保持与 `Arkari-23-bin` 一致的静态发布配置：`CMAKE_BUILD_TYPE=Release`、`CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`（`/MT`）、`/utf-8`、`LLVM_ENABLE_PROJECTS="clang;lld"`、`LLVM_TARGETS_TO_BUILD=X86`、`LLVM_ENABLE_ASSERTIONS=OFF`、`LLVM_ENABLE_DIA_SDK=OFF`、`LLVM_BUILD_LLVM_C_DYLIB=ON`、`LLVM_INSTALL_TOOLCHAIN_ONLY=OFF`。

### 6.2 x64 / Win32 共享种子与 Arkari 自混淆出包

1. **生成唯一版本种子**：出包前生成一次 64 位十六进制种子 `LLVM_VAULT_KEY_SEED`，**同时传入 x64 构建、Win32 构建及（本地按需）恢复工具构建**，并在 CMake 日志核对三者打印的 `ToolchainId` 100% 一致；
2. **二阶段自混淆**：使用已构建的 Arkari `clang-cl.exe`（x64 用 `Arkari-23-bin`，Win32 用 `Arkari-23-bin-win32`）作为宿主编译器，在 `LLVMVaultDecrypt` 目标上启用 `-mllvm -irobf-cse -mllvm -irobf-indbr -mllvm -irobf-cie -mllvm -irobf-fla` 混淆编译（开发调试目录 `build-vault` 可用普通 MSVC/Clang 快速增量编译）；
3. **发行验证**：出包后验证 `llvm-vault.exe`（x64 与 Win32）静态 `/MT` 依赖、不含 `decrypt`/`keygen` 命令、不含 `SK` 相关符号；且 x64 `llvm-vault.exe encrypt` 加密的工程可被 x64 与 Win32 `clang-cl.exe` 在零环境变量下直接编译通过。

---

## 7. 单元测试、集成测试与验收标准

1. **GoogleTest（`SupportTests --gtest_filter="Vault*:VirtualFileSystem*"`）**：
   - RFC 7748 X25519 标准向量测试 + 全零小阶点输入恒定时间拒绝测试；
   - RFC 8439 ChaCha20-Poly1305 与 Portable / SSE2 / AVX2 交叉一致性测试；
   - `LVLT v2` 边界长度（`0 / 1 / 63 / 64 / 65535 / 65536 / 65537 / 131072+`）、全字段篡改、错误 `ToolchainId`、旧 `v1` 头拒绝、官方 `age` 头直通测试；
   - `VaultBufferRegistry` 多线程并发注册/切片查询/析构擦除测试；
   - `ScopedDenyVaultDecryption` 嵌套守卫在密文/明文文件上的行为测试。
2. **LLVM / Clang Lit 测试**：
   - `llvm/test/tools/llvm-vault/cli.test`：零密钥 `encrypt`、`--exclude-file`、`inspect`、确认 `keygen`/`decrypt`/`--key` 不存在；
   - `clang/test/VFS/vault-transparent-decrypt.cpp`、`vault-large-pch-embed.cpp`、`vault-clang-cl-and-errors.cpp`：零环境变量下 `clang`/`clang-cl`/`-fno-integrated-cc1`/PCH/`#embed`/`-ivfsoverlay`/`-flto` 全面通过；
   - `clang/test/VFS/vault-leak-prevention.cpp`：验证 `-E`、`/E`、`/P`、`-frewrite-includes`、`-S`、`/FA`、`-emit-llvm -S`、`-emit-llvm -c`、`-ast-dump`、`-dump-tokens`、`-save-temps` 对密文及“明文 `#include` 密文”均零字节泄漏并报错，同时验证密文编译报错隐藏源码行、`-gembed-source` 不嵌入源码、明文使用 `-E`/`-S`/`-emit-llvm` 完全不受影响。
3. **真实工程双架构实测**：
   - 加密 `fmai_panel_cpp`（通过 `--exclude-file=oneai_resources.hpp` 保持资源 ID 头明文），在完全不设置任何环境变量的终端中验证 x64 编译运行及全部 5 项 CTest 通过，并验证 VS 2022 `ClangCL` x64 / Win32 叠加 `-mllvm -irobf-*` 混淆编译与运行通过。
