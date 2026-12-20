<h1 align="center">LLVM Vault (<code>llvm-vault</code>)</h1>

<p align="center">
  <a href="./README_en.md">English</a> ·
  <a href="./docs/LLVM_VAULT_DESIGN.md">设计规格文档 (LVLT v2)</a> ·
  <a href="./docs/LLVM_VAULT_ARCHITECTURE.md">架构与模块文档</a>
</p>

<h3 align="center">基于 Arkari (LLVM 23.1.1) 的嵌入式密钥源码透明加解密（LVLT v2）与代码混淆编译器</h3>

## 介绍

**LLVM Vault** 是在 [Arkari](https://github.com/KomiMoe/Arkari)（LLVM 23.1.1）基础上扩展的编译器工具链：保留全部 LLVM IR 混淆能力，同时在 `llvm::vfs` 虚拟文件系统层内建 **`LVLT v2` 嵌入式非对称密钥源码透明解密引擎** 与零密钥加密工具 `llvm-vault`，实现**上层零配置、云端编译源码明文不落盘**。

### 核心新增：`llvm-vault` 源码透明加解密（`LVLT v2` 方案 A）

详细密码学协议、边界约束与模块架构请参阅 [docs/LLVM_VAULT_DESIGN.md](./docs/LLVM_VAULT_DESIGN.md) 与 [docs/LLVM_VAULT_ARCHITECTURE.md](./docs/LLVM_VAULT_ARCHITECTURE.md)。

- **上层零密钥配置，源码明文不落盘**：彻底移除外部 `LLVM_VAULT_KEY` 环境变量；本机直接使用 `llvm-vault encrypt` 将源码目录加密为保留原扩展名（`.cpp` / `.h` 等）的密文工程包，云端 `clang` / `clang-cl` 通过显式注册的 `llvm::vfs::VaultFileSystem` 在内存中实时透明解密（`VaultMemoryBuffer`），缓冲区析构时自动安全擦除明文（Windows 下调用 `SecureZeroMemory`，Unix 下使用防死存储消除清零）。
- **独立 `LVLT v2` 混合加密协议（192B 固定二进制头）**：参考 [FiloSottile/age](https://github.com/FiloSottile/age) 的 **64 KiB STREAM 分块 + RFC 8439 ChaCha20-Poly1305 AEAD + 末块防截断标记** 结构，升级为逐文件随机 32B `FEK` + **X25519 (RFC 7748) 临时密钥协商** + LLVM 内置 SIMD **BLAKE3** KDF/头部认证，头部包含非 ASCII 魔数 `\x89LVLT\r\n\x1a`、`Version=2`、精确 `PlaintextSize`、8B `ToolchainId`、32B `EphemeralPK`、48B `WrappedFEK`、16B `StreamNonce` 与 32B `HeaderMAC`，与官方 `age` 协议完全隔离。
- **物理 PK/SK 隔离与闭环 Arkari 自混淆保护**：
  - `LLVMSupport`（`LLVMSupportVault`）仅内嵌 32B X25519 公钥 `PK` 与 `ToolchainId`，因此 `llvm-vault`、`lld`、`llvm-rc`、`libclang` 等工具完全不含解密逻辑与私钥材料；
  - 私钥解密模块 `LLVMVaultDecrypt` 仅作为内部 `INTERFACE` 对象库直接链接进 `clang` 驱动（不产出独立 `.lib` 也不安装发布），将 4 份 switch 立即数分片密钥重组与私有 `X25519` 标量乘整体合并在 `VaultDecrypt.cpp` 内部（零 `.rdata` 静态密钥数组，且不跨编译单元暴露未混淆私钥调用点），并支持通过 `LLVM_VAULT_SELF_OBFUSCATE=ON` 使用 Arkari `-irobf-cse/-irobf-indbr/-irobf-cie/-irobf-fla` 整体自混淆编译为 `VaultDecrypt.obf.obj`。
- **默认拒绝 VFS 与纵深防明文泄漏守卫**：
  - VFS 解密默认为**拒绝状态**（仅在合法的 Clang C/C++ 前端编译动作中通过 `ScopedAllowVaultDecryption` 授权），从根源阻断 `@rsp` 响应文件、`--config`、`-ivfsoverlay`、`-x ir`、`-mllvm @rsp`、`-arkari-cfg=密文` 等旁路读取；
  - 禁止加载外部动态插件（`-load` / `-fplugin` / `-fpass-plugin`）、禁用 `CCC_OVERRIDE_OPTIONS` 环境变量改写、阻断 `#embed` 读取加密文件（含先 `#include` 进缓存再 `#embed`）；
  - 拦截 `-E`、`/E`、`/P`、`/EP`、`-frewrite-includes`、`-save-temps`、`-S`、`/FA`、`-emit-llvm`、`EmitBC`（含密文 `-flto`）、`-fembed-bitcode`、`-emit-cir`、`-ast-dump`、`-ast-print`、`-dump-tokens`、`-emit-html`、`--analyze`、`-fixit`、`-emit-symbol-graph`、`/d1reportAllClassLayout`（`-fdump-record-layouts*`）、`-fdump-vtable-layouts`、`-fsave-optimization-record`、`-code-completion-at`、加密头生成 `.pch`/`.pcm` 及 `-mllvm` 调试打印项（`-print-*`/`-dot-*`/`-view-*`/`-dump-*`/`-debug*`）；
  - 对密文缓冲区自动屏蔽诊断源码片段（`TextDiagnostic`）、禁止 `-gembed-source` 与 `-g3`/`-fdebug-macro` 写入源码/宏定义（`CGDebugInfo`），并在解密过密文时跳过 Crash Reproducer 快照（`Driver`）；所有限制**仅对密文文件生效，明文源码保留全部 LLVM 原生能力**。
- **高性能直通与完整混淆兼容**：对 `< 208` 字节文件及 Windows SDK / STL 明文头文件单次读盘零拷贝直通；运行时 CPUID 自动分派 `ChaCha20-Poly1305` 加速内核（x86_64 AVX2 8-block / SSE2 4-block，AArch64 NEON，Portable C++17 回退）；完整兼容 **VS 2022 (`ClangCL`)、明文预编译头（PCH）及全部 Arkari `-mllvm -irobf-*` 混淆参数**。

### 代码混淆特性 (Arkari)

当前继承并支持的混淆特性：

- 混淆过程间相关
- 间接跳转,并加密跳转目标(`-mllvm -irobf-indbr`)
- 间接函数调用,并加密目标函数地址(`-mllvm -irobf-icall`)
- 间接全局变量引用,并加密变量地址(`-mllvm -irobf-indgv`)
- 字符串(c string)加密功能(`-mllvm -irobf-cse`)
- 过程相关控制流平坦混淆(`-mllvm -irobf-fla`)
- 整数常量加密(`-mllvm -irobf-cie`) (Win64-MT-19.1.3-obf1.6.0 or later)
- 浮点常量加密(`-mllvm -irobf-cfe`) (Win64-MT-19.1.3-obf1.6.0 or later)
- Microsoft CXXABI RTTI Name 擦除器 (实验性功能!) [需要指定配置文件路径 以及 配置文件`randomSeed`字段(32字节，不足会在后面补0，超过会截断)] (`-mllvm -irobf-rtti`) (Win64-MT-20.1.7-obf1.7.0 or later)
- 全部 (`-mllvm -irobf-indbr -mllvm -irobf-icall -mllvm -irobf-indgv -mllvm -irobf-cse -mllvm -irobf-fla -mllvm -irobf-cie -mllvm -irobf-cfe -mllvm -irobf-rtti`)
- 或直接通过配置文件管理(`-mllvm -arkari-cfg="配置文件路径|Your config path"`) (Win64-MT-20.1.7-obf1.7.0 or later)

## `llvm-vault` 使用指南

### 1. 本机零密钥加密源码工程

```powershell
# 使用工具链内置 X25519 公钥多线程加密源码目录（保留原文件名并原样复制 .sln/.vcxproj/资源文件）
# 对 Windows .rc 资源脚本引用的头文件（如 resource.h）或仅含系统头的预编译头（如 pch.h）可通过 --exclude-file 保持明文
llvm-vault.exe encrypt --src .\my_project --dst .\my_project_vault `
  --exclude ".git,.vs,build" `
  --exclude-file "resource.h,*_resources.hpp,pch.h"
```

* 默认加密扩展名（可通过 `--ext` 覆盖）：`.c,.cc,.cpp,.cxx,.h,.hpp,.hh,.hxx,.inl,.ixx`
* 支持参数：`--exclude`（跳过的目录名列表）、`--exclude-file`（逗号分隔的明文原样复制文件名通配符）、`--chunk-log2=<12..20>`（默认 `16`，即 64 KiB）、`--jobs=<N>`（`0` 为自动并发）、`--skip-encrypted`
* **预编译头（PCH）使用提示**：为防止借未加密 `.pch` 两步还原加密源码 AST，编译器已禁止从加密头文件直接生成 `.pch`；如工程需要使用 `pch.h`（或 `stdafx.h`），只需在加密时通过 `--exclude-file "pch.h"`（若 VS 工程同时通过 `/Yc` 编译 `pch.cpp`，则逗号分隔写入 `--exclude-file "pch.h,pch.cpp"`）将**仅包含系统/标准库头文件的 `pch.h`** 保持明文，即可继续正常使用 `/Yc` / `/Yu` 预编译头，业务源码仍保持完整加密保护。

### 2. 密文头部检查与本地按需恢复

```powershell
# 查看 LVLT v2 文件头信息（Version、ToolchainId、PlaintextSize、ChunkSize 等；仅依赖公钥，不含解密能力）
llvm-vault.exe inspect .\my_project_vault\src\main.cpp
```

> **关于本地解密恢复**：云端发行版默认开启 `-DLLVM_VAULT_ENABLE_DECRYPT=OFF`，发布目录中仅包含公钥侧 `llvm-vault.exe`（`encrypt` / `inspect`），不含任何离线解密命令。如需本地备份恢复，可在安全内网使用相同 `LLVM_VAULT_KEY_SEED` 并传入 `-DLLVM_VAULT_ENABLE_DECRYPT=ON` 单独构建 `llvm-vault-decrypt.exe`：
>
> ```powershell
> llvm-vault-decrypt.exe --src .\my_project_vault --dst .\my_project_plain
> ```

### 3. 云端 / VS 2022 (`ClangCL`) 零配置透明解密 + `-mllvm` 混淆编译

无需设置任何密钥环境变量，直接将 `LLVMInstallDir` 指向同一 `ToolchainId` 的发行版工具链即可编译加密工程：

**命令行 MSBuild（x64 / Win32 + 自定义混淆参数）**：

在 `.vcxproj` 的 `<ClCompile><AdditionalOptions>` 中加入混淆选项（如 `-mllvm -irobf-cse -mllvm -irobf-fla -mllvm -irobf-indbr -mllvm -irobf-cie %(AdditionalOptions)`），然后传入对应的工具链安装目录：

```bat
:: 编译 x64（使用 x64 工具链 llvm-vault-23-bin）
msbuild MyProject.vcxproj /p:Configuration=Release /p:Platform=x64 /p:PlatformToolset=ClangCL /p:LLVMInstallDir=E:\ToolChains\LLVM\llvm-vault-23-bin /p:LLVMToolsVersion=23

:: 编译 Win32（使用共享同一种子的 x86 工具链 llvm-vault-23-bin-win32）
msbuild MyProject.vcxproj /p:Configuration=Release /p:Platform=Win32 /p:PlatformToolset=ClangCL /p:LLVMInstallDir=E:\ToolChains\LLVM\llvm-vault-23-bin-win32 /p:LLVMToolsVersion=23
```

**CMake + Ninja (`clang-cl` + `lld-link` + `-mllvm` 混淆)**：

```powershell
cmake -S .\my_project_vault -B .\build -G Ninja `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_C_COMPILER=clang-cl.exe `
  -DCMAKE_CXX_COMPILER=clang-cl.exe `
  -DCMAKE_LINKER_TYPE=LLD `
  -DCMAKE_CXX_FLAGS="-mllvm -irobf-cse -mllvm -irobf-fla -mllvm -irobf-indbr -mllvm -irobf-cie"
cmake --build .\build
```

## 编译轻量级 Windows `/MT` 发行版 (x64 & Win32)

如需自行编译脱离 VS 运行库依赖的静态 `/MT` 发行目录（包含 `clang`、`clang-cl`、`lld`、`llvm-vault` 等工具，默认不构建 `llvm-vault-decrypt`）：

* 打开 **x64 Native Tools Command Prompt for VS 2022**（若需编译配套 Win32 工具链请使用 **x64_x86 Cross Tools Command Prompt**，即 `vcvarsamd64_x86.bat`，并传入**相同的 `LLVM_VAULT_KEY_SEED`** 以共享 `ToolchainId` 互通加解密）：

```bat
cmake -G Ninja -S llvm -B build-llvm-vault-23 ^
  -DCMAKE_BUILD_TYPE=Release ^
  -DCMAKE_INSTALL_PREFIX=E:\ToolChains\LLVM\llvm-vault-23-bin ^
  -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded ^
  -DCMAKE_C_FLAGS="/DWIN32 /D_WINDOWS /utf-8" ^
  -DCMAKE_CXX_FLAGS="/DWIN32 /D_WINDOWS /EHsc /utf-8" ^
  -DLLVM_ENABLE_PROJECTS="clang;lld" ^
  -DLLVM_TARGETS_TO_BUILD="X86" ^
  -DLLVM_BUILD_LLVM_C_DYLIB=ON ^
  -DLLVM_ENABLE_ASSERTIONS=OFF ^
  -DLLVM_ENABLE_DIA_SDK=OFF ^
  -DLLVM_INSTALL_TOOLCHAIN_ONLY=OFF ^
  -DLLVM_INCLUDE_TESTS=OFF ^
  -DLLVM_PARALLEL_LINK_JOBS=2 ^
  -DLLVM_VAULT_KEY_SEED="<your-private-64-hex-or-passphrase-seed>" ^
  -DLLVM_VAULT_ENABLE_DECRYPT=OFF ^
  -DLLVM_VAULT_SELF_OBFUSCATE=ON ^
  -DLLVM_VAULT_OBFUSCATE_CLANG_CL="E:/ToolChains/LLVM/Arkari-23-bin/bin/clang-cl.exe"

cmake --build build-llvm-vault-23
cmake --install build-llvm-vault-23
```

> * 若未显式传入 `LLVM_VAULT_KEY_SEED`，CMake 会在构建目录自动生成随机种子并持久化到 `vault_key_seed.txt`（切勿提交至版本库）。
> * 使用 MSVC 构建时配合 `-DLLVM_VAULT_SELF_OBFUSCATE=ON` 与 `-DLLVM_VAULT_OBFUSCATE_CLANG_CL` 可使用 Arkari `clang-cl` 对合并了密钥重组与私有 `X25519` 的 `VaultDecrypt.cpp` 整体施加 4 项混淆生成 `VaultDecrypt.obf.obj` 后链接进 `clang`；使用 Clang 作为宿主编译器时则直接自动启用自混淆。
> * 如需运行 Vault 单元测试与端到端回归测试，可将 `-DLLVM_INCLUDE_TESTS=ON` 后构建 `SupportTests`、`clang`、`lld`、`llvm-vault`、`FileCheck`、`not`、`count`，运行 `SupportTests.exe --gtest_filter="Vault*:VirtualFileSystem*"` 及 `llvm-lit.py clang/test/VFS llvm/test/tools/llvm-vault/cli.test`。

对比于goron的改进：

- 由于作者明确表示暂时(至少几万年吧)不会跟进llvm版本和不会继续更新. 所以有了这个版本(https://github.com/amimo/goron/issues/29)
- 更新了llvm版本
- 编译时输出文件名, 防止憋死强迫症
- 修复了亿点点已知的bug

```
- 修复了混淆后SEH爆炸的问题
- 修复了dll导入的全局变量会被混淆导致丢失__impl前缀的问题
- 修复了某些情况下配合llvm2019(2022)插件会导致参数重复添加无法编译的问题
- 修复了x86间接调用炸堆栈的问题
- ...
```

## 生成VS2026开发调试环境项目(X86+AArch64 Target)

- Windows + Visual Studio 18 2026 + vcpkg

```
install vcpkg and set VCPKG_ROOT PATH

vcpkg install zlib:x64-windows-static
vcpkg install libLZMA:x64-windows-static
vcpkg install libxml2:x64-windows-static

run x64 Native Tools Command Prompt for VS
run:

mkdir build_vsproj
cd build_vsproj

cmake -DCMAKE_CXX_FLAGS="-DLIBXML_STATIC /utf-8 /EHsc" ^
      -DCMAKE_C_FLAGS="-DLIBXML_STATIC /utf-8" ^
      -DCMAKE_INSTALL_PREFIX="./install" ^
      -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded ^
      -DCMAKE_BUILD_TYPE=Debug ^
      -DCMAKE_DISABLE_PRECOMPILE_HEADERS=ON ^
      -DLLVM_ENABLE_PROJECTS="clang;clang-tools-extra;lld;lldb" ^
      -DLLVM_TARGETS_TO_BUILD="X86;AArch64" ^
      -DLLVM_ENABLE_RUNTIMES="compiler-rt;openmp" ^
      -DCOMPILER_RT_BUILD_ORC=OFF ^
      -DLLVM_BUILD_LLVM_C_DYLIB=ON ^
      -DPython3_FIND_REGISTRY=NEVER ^
      -DLLDB_ENABLE_PYTHON=OFF ^
      -DLLVM_BUILD_TOOLS=ON ^
      -DLLVM_ENABLE_LIBXML2=FORCE_ON ^
      -DCLANG_ENABLE_LIBXML2=OFF ^
      -DLLVM_ENABLE_RPMALLOC=OFF ^
      -DLLVM_INCLUDE_TESTS=OFF ^
      -DLLVM_INCLUDE_EXAMPLES=OFF ^
      -DLLVM_INCLUDE_BENCHMARKS=OFF ^
      -DLLVM_ENABLE_ASSERTIONS=ON ^
      -DCMAKE_TOOLCHAIN_FILE="%VCPKG_ROOT%/scripts/buildsystems/vcpkg.cmake" ^
      -DVCPKG_TARGET_TRIPLET="x64-windows-static" ^
      -G "Visual Studio 18 2026" ^
      ../llvm
```

## 编译(Windows x64 runtime with X86+AArch64 Target)

- Windows + Visual Studio 18 2026 + ninja + vcpkg for libxml2, libLZMA, zlib

```
install ninja in your PATH
install vcpkg and set VCPKG_ROOT PATH

vcpkg install zlib:x64-windows-static
vcpkg install libLZMA:x64-windows-static
vcpkg install libxml2:x64-windows-static

run x64 Native Tools Command Prompt for VS
run:

mkdir build_ninja
cd build_ninja

cmake -C ../clang/cmake/caches/Release.cmake ^
      -DCMAKE_CXX_FLAGS="-DLIBXML_STATIC /utf-8 /EHsc" ^
      -DCMAKE_C_FLAGS="-DLIBXML_STATIC /utf-8" ^
      -DCMAKE_INSTALL_PREFIX="./install" ^
      -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded ^
      -DCMAKE_BUILD_TYPE=Release ^
      -DCMAKE_DISABLE_PRECOMPILE_HEADERS=ON ^
      -DLLVM_ENABLE_PROJECTS="clang;clang-tools-extra;lld;lldb" ^
      -DLLVM_TARGETS_TO_BUILD="X86;AArch64" ^
      -DLLVM_ENABLE_RUNTIMES="compiler-rt;openmp" ^
      -DCOMPILER_RT_BUILD_ORC=OFF ^
      -DLLVM_BUILD_LLVM_C_DYLIB=ON ^
      -DPython3_FIND_REGISTRY=NEVER ^
      -DLLDB_ENABLE_PYTHON=OFF ^
      -DLLVM_BUILD_TOOLS=ON ^
      -DLLVM_ENABLE_LIBXML2=FORCE_ON ^
      -DCLANG_ENABLE_LIBXML2=OFF ^
      -DLLVM_ENABLE_RPMALLOC=ON ^
      -DLLVM_INCLUDE_TESTS=OFF ^
      -DLLVM_INCLUDE_EXAMPLES=OFF ^
      -DLLVM_INCLUDE_BENCHMARKS=OFF ^
      -DLLVM_ENABLE_ASSERTIONS=OFF ^
      -DCMAKE_TOOLCHAIN_FILE="%VCPKG_ROOT%/scripts/buildsystems/vcpkg.cmake" ^
      -DVCPKG_TARGET_TRIPLET="x64-windows-static" ^
      -G "Ninja" ^
      ../llvm

ninja
ninja install

```

## 编译(macOS AArch64 runtime with AArch64+x86 Target)

- macOS + XCode Command Tools + brew + ninja

```
xcode-select --install
brew install ninja

cmake -C ../clang/cmake/caches/Release.cmake \
  -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="./install" \
  -DLLVM_ENABLE_PROJECTS="clang;clang-tools-extra;lld;lldb" \
  -DLLVM_TARGETS_TO_BUILD="AArch64;X86" \
  -DLLVM_BUILD_LLVM_C_DYLIB=ON \
  -DLLVM_BUILD_TOOLS=ON \
  -DLLVM_INCLUDE_TESTS=OFF \
  -DLLVM_INCLUDE_EXAMPLES=OFF \
  -DLLVM_INCLUDE_BENCHMARKS=OFF \
  ../llvm

ninja
ninja install
```

## 编译(Linux x86+AArch64 Target)

```
mkdir build
cd build
cmake -G Ninja \
    -C ../clang/cmake/caches/Release.cmake \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="./install" \
    -DLLVM_ENABLE_PROJECTS="clang;clang-tools-extra;lld;lldb" \
    -DLLVM_TARGETS_TO_BUILD="X86;AArch64" \
    -DLLVM_ENABLE_RUNTIMES="compiler-rt;openmp" \
    -DLLVM_BUILD_LLVM_C_DYLIB=OFF \
    -DLLVM_BUILD_TOOLS=ON \
    -DLLVM_INCLUDE_TESTS=OFF \
    -DLLVM_INCLUDE_EXAMPLES=OFF \
    -DLLVM_INCLUDE_BENCHMARKS=OFF \
    ../llvm

ninja -j8
ninja install
```

## 编译时失败怎么办

ninja 和 makefile 可以添加 -k 参数，部分文件失败不影响整个clang的使用。
make install的时候使用-i参数，跳过编译时部分错误的文件。

## 使用

可通过编译选项开启相应混淆，如启用间接跳转混淆：

```
$ path_to_the/build/bin/clang -mllvm -irobf -mllvm --irobf-indbr test.c
```

对于使用autotools的工程：

```
$ CC=path_to_the/build/bin/clang or CXX=path_to_the/build/bin/clang
$ CFLAGS+="-mllvm -irobf -mllvm --irobf-indbr" or CXXFLAGS+="-mllvm -irobf -mllvm --irobf-indbr" (or any other obfuscation-related flags)
$ ./configure
$ make
```

对于使用Visual Studio的项目，可以使用Visual Studio插件： https://github.com/KomiMoe/llvm2019

## 可以通过**annotate**对特定函数**开启/关闭**指定混淆选项：

(Win64-19.1.0-rc3-obf1.5.0-rc2 or later)

annotate的优先级**永远高于**命令行参数

`+flag` 表示在当前函数启用某功能, `-flag` 表示在当前函数禁用某功能

字符串加密基于LLVM Module，所以必须在编译选项中加入字符串加密选项，否则不会开启

可用的annotate flag:

- `fla`
- `icall`
- `indbr`
- `indgv`
- `cie`
- `cfe`

```cpp

[[clang::annotate("-fla -icall")]]
int foo(auto a, auto b) {
    return a + b;
}

[[clang::annotate("+indbr +icall")]]
int main(int argc, char** argv) {
    foo(1, 2);
    std::printf("hello clang\n");
    return 0;
}
// 当然如果你不嫌麻烦也可以用 __attribute((__annotate__(("+indbr"))))
```

如果你不希望对整个程序都启用Pass，那么你可以在编译命令行参数中只添加 `-mllvm -irobf` ，然后使用 **annotate** 控制需要混淆的函数，仅开启 **-irobf** 不使用 **annotate** 不会运行任何混淆Pass

当然，不添加任何混淆命令行参数的情况下，仅使用 **annotate** 也***不会***启用任何Pass

你**不能**同时开启和关闭某个混淆参数！
当然以下情况会报错：

```cpp
[[clang::annotate("-fla +fla")]]
int fool(auto a, auto b){
    return a + b;
}
```

## 可以使用下列几种方法之一单独控制某个混淆Pass的强度

(Win64-19.1.0-rc3-obf1.5.1-rc5 or later)

如果不指定强度则默认强度为0，annotate的优先级永远高于命令行参数

可用的Pass:

- `icall` (强度范围: 0-3)
- `indbr` (强度范围: 0-3)
- `indgv` (强度范围: 0-3)
- `cie` (强度范围: 0-3)
- `cfe` (强度范围: 0-3)

  1.通过**annotate**对特定函数指定混淆强度：

`^flag=1` 表示当前函数设置某功能强度等级(此处为1)

```cpp
//^icall=表示指定icall的强度
//+icall表示当前函数启用icall混淆, 如果你在命令行中启用了icall则无需添加+icall

[[clang::annotate("+icall ^icall=3")]]
int main() {
    std::cout << "HelloWorld" << std::endl;
    return 0;
}
```

2.通过命令行参数指定特定混淆Pass的强度

Eg.间接函数调用,并加密目标函数地址,强度设置为3(`-mllvm -irobf-icall -mllvm -level-icall=3`)

## 通过配置文件管理混淆参数

(Win64-MT-20.1.7-obf1.7.0 or later)

编译参数加上：`-mllvm -arkari-cfg="配置文件路径|Your config path"`

路径可以是绝对路径，或者相对于编译器工作目录的相对路径

配置文件格式为json

Eg :

```json
{
  "randomSeed": "zX0^bS5|vP0@xO4+sF3[pX8,fG2^rT9?",
  "indbr": {
    "enable": true,
    "level": 3
  },
  "icall": {
    "enable": true,
    "level": 3
  },
  "indgv": {
    "enable": true,
    "level": 3
  },
  "cie": {
    "enable": true,
    "level": 3
  },
  "cfe": {
    "enable": true,
    "level": 3
  },
  "fla": {
    "enable": true
  },
  "cse": {
    "enable": true
  },
  "rtti": {
    "enable": true
  }
}
```

## Acknowledgements

Thanks to [JetBrains](https://www.jetbrains.com/?from=KomiMoe) for providing free licenses such as [Resharper C++](https://www.jetbrains.com/resharper-cpp/?from=KomiMoe) for my open-source projects.

[<img src="https://resources.jetbrains.com/storage/products/company/brand/logos/ReSharperCPP_icon.png" alt="ReSharper C++ logo." width=200>](https://www.jetbrains.com/resharper-cpp/?from=KomiMoe)

## 参考资源

- [FiloSottile/age](https://github.com/FiloSottile/age)
- [Arkari](https://github.com/KomiMoe/Arkari)
- [Goron](https://github.com/amimo/goron)
- [Hikari](https://github.com/HikariObfuscator/Hikari)
- [ollvm](https://github.com/obfuscator-llvm/obfuscator)

## License

本项目采用 混合协议 开源，因此使用本项目时，你需要注意以下几点：

1. 第三方库代码或修改部分遵循其原始开源许可.
2. 本项目获取部分项目授权而不受部分约束
3. 项目其余逻辑代码采用[本仓库开源许可](./LICENSE).

**本仓库仅用于提升用户对自身代码的保护能力，实现代码逻辑混淆加密的功能，禁止任何项目未经仓库主作者授权基于 komimoe/Arkari 代码开发。使用请遵守当地法律法规，由此造成的问题由使用者和提供违规使用教程者负责。**
