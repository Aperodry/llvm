<h1 align="center">LLVM Vault (<code>llvm-vault</code>)</h1>

<p align="center">
  <a href="./README.md">中文</a> ·
  <a href="./docs/LLVM_VAULT_DESIGN.md">Design Spec (ZH)</a> ·
  <a href="./docs/LLVM_VAULT_ARCHITECTURE.md">Architecture (ZH)</a>
</p>

<h3 align="center">Transparent Embedded-Key Source Encryption (LVLT v2) &amp; Code Obfuscation Toolchain Based on Arkari (LLVM 23.1.1)</h3>

## Introduction

**LLVM Vault** extends [Arkari](https://github.com/KomiMoe/Arkari) (LLVM 23.1.1) with an in-memory transparent source decryption engine (**`LVLT v2`**) in `llvm::vfs` and a zero-key public-key encryption CLI (`llvm-vault`), keeping plaintext source code off remote build disks with **zero external key configuration** while preserving full LLVM IR obfuscation support.

### Core Addition: `llvm-vault` Transparent Source Encryption & Decryption (`LVLT v2`, Scheme A)

See [docs/LLVM_VAULT_DESIGN.md](./docs/LLVM_VAULT_DESIGN.md) and [docs/LLVM_VAULT_ARCHITECTURE.md](./docs/LLVM_VAULT_ARCHITECTURE.md) for full protocol specifications and architecture details.

- **Zero External Keys & Plaintext Never Touches Build Disks**: No `LLVM_VAULT_KEY` environment variable is needed. Encrypt source trees locally with `llvm-vault encrypt` (preserving `.cpp` / `.h` extensions so build files stay unchanged). During compilation, `clang` / `clang-cl` explicitly registers `llvm::vfs::VaultFileSystem` to decrypt ciphertext in memory (`VaultMemoryBuffer`) and securely wipes plaintext on destruction (`SecureZeroMemory` on Windows, anti-DSE erasure on Unix).
- **Standalone `LVLT v2` Hybrid Format (192-Byte Fixed Header)**: Inspired by [FiloSottile/age](https://github.com/FiloSottile/age) (**64 KiB STREAM chunking + RFC 8439 ChaCha20-Poly1305 AEAD + final-chunk flag**), upgraded to per-file random 32B FEK sealing via **ephemeral X25519 (RFC 7748)** + LLVM SIMD **BLAKE3** KDF/header MAC. The 192-byte binary header binds non-ASCII magic `\x89LVLT\r\n\x1a`, `Version=2`, exact `PlaintextSize`, 8B `ToolchainId`, 32B `EphemeralPK`, 48B `WrappedFEK`, 16B `StreamNonce`, and 32B `HeaderMAC`, remaining completely isolated from `age`.
- **Physical PK/SK Split & Closed-Loop Self-Obfuscation**:
  - `LLVMSupport` (`LLVMSupportVault`) embeds ONLY the 32B X25519 public key (`PK`) and `ToolchainId` — `llvm-vault`, `lld`, `llvm-rc`, and `libclang` contain zero decryption logic or secret key material.
  - `LLVMVaultDecrypt` is an internal-only `INTERFACE` target (never built into a standalone `.lib` or installed) linked solely into `clang` (plus `SupportTests` and the optional local-only `llvm-vault-decrypt`). Key reconstruction (4 switch-encoded immediate shares + per-build BLAKE3 mask, zero `.rdata` arrays) and private `X25519` scalar multiplication are merged inside `VaultDecrypt.cpp` and compiled together into a single Arkari-obfuscated `VaultDecrypt.obf.obj` when `-DLLVM_VAULT_SELF_OBFUSCATE=ON`.
- **Default-Deny VFS & Defense-in-Depth Leak Prevention**:
  - VFS decryption defaults to **denied** and is only authorized via RAII `ScopedAllowVaultDecryption` during validated C/C++ frontend compilations — closing `@rsp`, `--config`, `-ivfsoverlay`, `-x ir`, `-mllvm @rsp`, and `-arkari-cfg=<encrypted>` bypasses.
  - Rejects dynamic plugins (`-load` / `-fplugin` / `-fpass-plugin`), disables `CCC_OVERRIDE_OPTIONS`, blocks `#embed` on encrypted buffers (direct or cached after `#include`), and blocks source/IR/AST/layout exporters (`-E`, `/E`, `/P`, `/EP`, `-frewrite-includes`, `-save-temps`, `-S`, `/FA`, `-emit-llvm`, `EmitBC` / encrypted `-flto`, `-fembed-bitcode`, `-emit-cir`, `-ast-dump`, `-ast-print`, `-dump-tokens`, `-emit-html`, `--analyze`, `-fixit`, `-emit-symbol-graph`, `/d1reportAllClassLayout`, `-fdump-vtable-layouts`, `-fsave-optimization-record`, `-code-completion-at`, encrypted `.pch`/`.pcm` generation, and `-mllvm` IR/MIR/CFG print/dump flags).
  - Protected buffers suppress diagnostic source snippets (`TextDiagnostic`), block `-gembed-source` and `-g3`/`-fdebug-macro` (`CGDebugInfo`), and skip crash reproducer generation (`Driver`). Plaintext files keep 100% of native LLVM features.
- **High-Performance Passthrough & Full Obfuscation Compatibility**: Single-read zero-copy passthrough for `< 208`-byte files and plaintext Windows SDK / STL headers; runtime CPUID dispatch for ChaCha20-Poly1305 (AVX2 8-block / SSE2 4-block on x86_64, NEON on AArch64, portable C++17 fallback); full compatibility with **VS 2022 `ClangCL`, plaintext PCHs, and all Arkari `-mllvm -irobf-*` flags**.

### Obfuscation Features (Arkari)

Supported features:

- Inter-procedural obfuscation
- Indirect jumps with encrypted jump targets (`-mllvm -irobf-indbr`)
- Indirect function calls with encrypted target function addresses (`-mllvm -irobf-icall`)
- Indirect global variable references with encrypted variable addresses (`-mllvm -irobf-indgv`)
- C string encryption (`-mllvm -irobf-cse`)
- Inter-procedural control flow flattening obfuscation (`-mllvm -irobf-fla`)
- Integer constant encryption (`-mllvm -irobf-cie`) (Win64-MT-19.1.3-obf1.6.0 or later)
- Floating-point constant encryption (`-mllvm -irobf-cfe`) (Win64-MT-19.1.3-obf1.6.0 or later)
- Microsoft CXXABI RTTI Name Eraser (experimental) [requires a configuration file path and a `randomSeed` field in that file (32 bytes; pad with 0 if shorter, truncate if longer)] (`-mllvm -irobf-rtti`) (Win64-MT-20.1.7-obf1.7.0 or later)
- All features (`-mllvm -irobf-indbr -mllvm -irobf-icall -mllvm -irobf-indgv -mllvm -irobf-cse -mllvm -irobf-fla -mllvm -irobf-cie -mllvm -irobf-cfe -mllvm -irobf-rtti`)
- Or manage via a configuration file (`-mllvm -arkari-cfg="Configuration file path|Your config path"`) (Win64-MT-20.1.7-obf1.7.0 or later)

## `llvm-vault` Usage

### 1. Local Zero-Key Source Tree Encryption

```powershell
# Encrypt a source directory using the toolchain's embedded X25519 public key
# (preserves filenames, copies project/asset files, and keeps .rc headers or system-only pch.h plaintext via --exclude-file)
llvm-vault.exe encrypt --src .\my_project --dst .\my_project_vault `
  --exclude ".git,.vs,build" `
  --exclude-file "resource.h,*_resources.hpp,pch.h"
```

* Default encrypted extensions (override via `--ext`): `.c,.cc,.cpp,.cxx,.h,.hpp,.hh,.hxx,.inl,.ixx`
* Options: `--exclude`, `--exclude-file` (comma-separated filename globs copied verbatim), `--chunk-log2=<12..20>` (default `16`, i.e. 64 KiB), `--jobs=<N>` (`0`=auto), `--skip-encrypted`
* **Precompiled Header (PCH) note**: Generating `.pch`/`.pcm` directly from encrypted headers is blocked to prevent two-step AST reconstruction. If a project uses `pch.h` (or `stdafx.h`), pass `--exclude-file "pch.h"` (or `--exclude-file "pch.h,pch.cpp"` if VS `/Yc` also compiles a `pch.cpp` stub) so a **system/STL-header-only `pch.h`** stays plaintext and continues working normally with `/Yc` / `/Yu` while encrypted business sources remain protected.

### 2. Header Inspection & Optional Local Recovery

```powershell
# Inspect LVLT v2 header metadata (Version, ToolchainId, PlaintextSize, ChunkSize; public-key-only binary)
llvm-vault.exe inspect .\my_project_vault\src\main.cpp
```

> **Local decryption note**: Cloud release packages default to `-DLLVM_VAULT_ENABLE_DECRYPT=OFF` and ship only `llvm-vault.exe` (`encrypt` / `inspect`) with no secret key. For trusted local backup recovery, build `llvm-vault-decrypt.exe` separately using the same `LLVM_VAULT_KEY_SEED` and `-DLLVM_VAULT_ENABLE_DECRYPT=ON`:
>
> ```powershell
> llvm-vault-decrypt.exe --src .\my_project_vault --dst .\my_project_plain
> ```

### 3. Zero-Config VS 2022 (`ClangCL`) & Obfuscated Builds

No external key environment variables are required — point `LLVMInstallDir` to a toolchain built with the matching `ToolchainId`:

```bat
:: x64 build
msbuild MyProject.vcxproj /p:Configuration=Release /p:Platform=x64 /p:PlatformToolset=ClangCL /p:LLVMInstallDir=E:\ToolChains\LLVM\llvm-vault-23-bin /p:LLVMToolsVersion=23

:: Win32 (x86) build (built with the same LLVM_VAULT_KEY_SEED)
msbuild MyProject.vcxproj /p:Configuration=Release /p:Platform=Win32 /p:PlatformToolset=ClangCL /p:LLVMInstallDir=E:\ToolChains\LLVM\llvm-vault-23-bin-win32 /p:LLVMToolsVersion=23
```

**CMake + Ninja (`clang-cl` + `lld-link` + `-mllvm` Obfuscation)**:

```powershell
cmake -S .\my_project_vault -B .\build -G Ninja `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_C_COMPILER=clang-cl.exe `
  -DCMAKE_CXX_COMPILER=clang-cl.exe `
  -DCMAKE_LINKER_TYPE=LLD `
  -DCMAKE_CXX_FLAGS="-mllvm -irobf-cse -mllvm -irobf-fla -mllvm -irobf-indbr -mllvm -irobf-cie"
cmake --build .\build
```

## Building Standalone Windows `/MT` Toolchains (x64 & Win32)

From an **x64 Native Tools Command Prompt for VS 2022** (or **x64_x86 Cross Tools Command Prompt** / `vcvarsamd64_x86.bat` for Win32 — pass the **same `LLVM_VAULT_KEY_SEED`** so x64 and Win32 share an identical `ToolchainId`):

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

> * If `LLVM_VAULT_KEY_SEED` is omitted, CMake generates a random seed once and persists it to `vault_key_seed.txt` in the build directory (never commit it).
> * To run unit and lit tests, set `-DLLVM_INCLUDE_TESTS=ON`, build `SupportTests`, `clang`, `lld`, `llvm-vault`, `FileCheck`, `not`, `count`, and run `SupportTests.exe --gtest_filter="Vault*:VirtualFileSystem*"` and `llvm-lit.py clang/test/VFS llvm/test/tools/llvm-vault/cli.test`.

Improvements over Goron:

- Created because the original author stated they would not update LLVM or continue development for the foreseeable future ("tens of thousands of years") (https://github.com/amimo/goron/issues/29)
- Updated LLVM version
- Print output file names during compilation to make builds easier to track
- Fixed numerous known bugs

```
- Fixed SEH explosion issues after obfuscation
- Fixed issue where global variables imported by DLLs were obfuscated, losing the `__impl` prefix
- Fixed issue where certain scenarios with LLVM2019 (2022) plugins caused duplicate parameter additions, preventing compilation
- Fixed stack overflow issue with x86 indirect calls
- ...
```

## Generate VS2026 debug project (x86+AArch64 Targets)

- Windows + Visual Studio 18 2026 + vcpkg

```
install vcpkg and set VCPKG_ROOT

vcpkg install zlib:x64-windows-static
vcpkg install libLZMA:x64-windows-static
vcpkg install libxml2:x64-windows-static

open x64 Native Tools Command Prompt for VS
then run:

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

## Compilation (Windows x64 runtime with x86+AArch64 Targets)

- Windows + Visual Studio 18 2026 + ninja + vcpkg for libxml2, libLZMA, zlib

```
install ninja and add it to PATH
install vcpkg and set VCPKG_ROOT

vcpkg install zlib:x64-windows-static
vcpkg install libLZMA:x64-windows-static
vcpkg install libxml2:x64-windows-static

open x64 Native Tools Command Prompt for VS
then run:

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

## Compilation (macOS AArch64 runtime with AArch64+x86 Targets)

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

## Compilation (Linux x86+AArch64 Target)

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

## What if compilation fails?

Use `-k` with Ninja/Make to continue when some files fail.
When running `make install`, use `-i` to skip files that failed to build.

## Usage

Enable specific obfuscation features via compiler options. For example, to enable indirect jump obfuscation:

```
$ path_to_the/build/bin/clang -mllvm -irobf -mllvm --irobf-indbr test.c
```

For Autotools projects:

```
$ CC=path_to_the/build/bin/clang or CXX=path_to_the/build/bin/clang
$ CFLAGS+="-mllvm -irobf -mllvm --irobf-indbr" or CXXFLAGS+="-mllvm -irobf -mllvm --irobf-indbr" (or any other obfuscation-related flags)
$ ./configure
$ make
```

For Visual Studio projects, you can use the Visual Studio plugin: https://github.com/KomiMoe/llvm2019

## Enable or Disable Obfuscation Options per Function with **Annotate**:

(Win64-19.1.0-rc3-obf1.5.0-rc2 or later)

Annotations **always override** command-line parameters.

`+flag` indicates enabling a feature for the current function, `-flag` indicates disabling a feature for the current function.

String encryption is module-scoped in LLVM, so the string encryption option must be included in the compilation options; otherwise, it will not be enabled.

Available annotation flags:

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
// Alternatively, you may use __attribute((__annotate__(("+indbr"))))
```

If you do not wish to enable passes for the entire program, you can add only `-mllvm -irobf` to the compilation command-line parameters and use **annotate** to control which functions to obfuscate. Enabling only **-irobf** without **annotate** will not run any obfuscation passes.

Using only **annotate** without any obfuscation command-line parameters will **_not_** enable any passes.

You **cannot** enable and disable the same obfuscation parameter at the same time!
The following scenario will result in an error:

```cpp
[[clang::annotate("-fla +fla")]]
int fool(auto a, auto b){
    return a + b;
}
```

## Control the Intensity of Specific Obfuscation Passes Using One of the Following Methods

(Win64-19.1.0-rc3-obf1.5.1-rc5 or later)

If no intensity is specified, the default intensity is 0. The priority of annotations always overrides command-line parameters.

Available passes:

- `icall` (Intensity range: 0-3)
- `indbr` (Intensity range: 0-3)
- `indgv` (Intensity range: 0-3)
- `cie` (Intensity range: 0-3)
- `cfe` (Intensity range: 0-3)

1. Set per-function intensity with **annotate**:

`^flag=1` sets the intensity level for the current function (here, 1)

```cpp
// ^icall= specifies the intensity of icall
// +icall indicates enabling icall obfuscation for the current function; if you have enabled icall in the command line, you do not need to add +icall

[[clang::annotate("+icall ^icall=3")]]
int main() {
    std::cout << "HelloWorld" << std::endl;
    return 0;
}
```

2. Set pass intensity via command-line parameters

E.g., indirect function calls with encrypted target function addresses, intensity set to 3 (`-mllvm -irobf-icall -mllvm -level-icall=3`)

## Manage Obfuscation Parameters via a Configuration File

(Win64-MT-20.1.7-obf1.7.0 or later)

Add to compilation parameters: `-mllvm -arkari-cfg="Configuration file path|Your config path"`

The path can be absolute or relative to the compiler's working directory.

The configuration file format is JSON.

E.g.:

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

Thanks to [JetBrains](https://www.jetbrains.com/?from=KomiMoe) for providing free licenses (e.g., [ReSharper C++](https://www.jetbrains.com/resharper-cpp/?from=KomiMoe)) for my open-source projects.

[<img src="https://resources.jetbrains.com/storage/products/company/brand/logos/ReSharperCPP_icon.png" alt="ReSharper C++ logo." width=200>](https://www.jetbrains.com/resharper-cpp/?from=KomiMoe)

## References

- [FiloSottile/age](https://github.com/FiloSottile/age)
- [Arkari](https://github.com/KomiMoe/Arkari)
- [Goron](https://github.com/amimo/goron)
- [Hikari](https://github.com/HikariObfuscator/Hikari)
- [ollvm](https://github.com/obfuscator-llvm/obfuscator)

## License

This project is released under a mixed license. Please note:

1. Third-party library code or modified parts adhere to their original open-source licenses.
2. This project has obtained partial project authorization and is not subject to certain constraints.
3. The remaining logic code of the project adopts the [license of this repository](./LICENSE).

**This repository exists to enhance users' ability to protect their own code via logic obfuscation and encryption. Any development based on KomiMoe/Arkari without the repository owner's permission is prohibited. Please comply with local laws and regulations. Any issues arising from usage are the responsibility of the user and those providing improper-use tutorials.**
