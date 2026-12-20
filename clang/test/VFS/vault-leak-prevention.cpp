// Verify LVLT v2 leak-prevention guards:
//   - Default-deny VFS blocking driver/non-compile entry points (@rsp, -cc1 @rsp,
//     --config, -cc1as, -ivfsoverlay, -mllvm @rsp, -arkari-cfg=enc, -x ir).
//   - Pre-decryption denial on -E, /E, /P, -frewrite-includes, -S, /FA,
//     -emit-llvm, non-LTO -emit-llvm-bc, -ast-dump, -dump-tokens, -save-temps,
//     --analyze, -fixit, --emit-symbol-graph, -fembed-bitcode,
//     -fmodules-embed-all-files, and -mllvm IR/MIR/CFG print/dump flags.
//   - Dynamic plugin rejection (-load / -fpass-plugin).
//   - #embed rejection on encrypted LVLT files (both direct and cached after #include).
//   - Diagnostic source snippet suppression, -gembed-source, and -g3/-fdebug-macro
//     suppression on encrypted buffers.
//   - Preserves plaintext -E/-S/-emit-llvm/-ast-dump/-mllvm -print-before-all,
//     and preserves encrypted Arkari -mllvm -irobf-* + -flto=thin compilation.
//
// RUN: rm -rf %t && split-file %s %t
// RUN: llvm-vault encrypt --src %t/secret_src --dst %t/enc
//
// 1) Restricted cc1/driver actions on encrypted TU must fail with zero secret leak:
// RUN: not %clang_cc1 -std=c++17 -E %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -std=c++17 -E -frewrite-includes %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -S %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -emit-llvm %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -emit-llvm-bc -o %t/bad.bc %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang --target=x86_64-pc-windows-msvc -O2 -c -flto=thin -o %t/bad_lto.obj %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -std=c++20 -x c++-header -emit-pch -o %t/bad.pch %t/enc/secret.hpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cl --target=x86_64-pc-windows-msvc /c /d1reportAllClassLayout /Fo%t/lay.obj %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -fdump-vtable-layouts -emit-obj -o %t/vt.obj %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang --target=x86_64-pc-windows-msvc -O2 -fsave-optimization-record -foptimization-record-file=%t/opt.yaml -c -o %t/opt.obj %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -std=c++17 -code-completion-at=%t/enc/secret.cpp:2:1 -fsyntax-only %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -std=c++17 -ast-dump %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -std=c++17 -dump-tokens %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cl --target=x86_64-pc-windows-msvc /E %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cl --target=x86_64-pc-windows-msvc /FA /c /Fo%t/fa.obj /Fa%t/fa.asm %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang --target=x86_64-pc-windows-msvc -save-temps=obj -c -o %t/st.obj %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang --target=x86_64-pc-windows-msvc --analyze -Xanalyzer -analyzer-output=html -o %t/sa_out %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -std=c++17 -fixit=%t/leaked_fix.cpp %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -emit-symbol-graph --symbol-graph-dir=%t/sg -emit-obj -o %t/sg.obj %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -fembed-bitcode=all -emit-obj -o %t/eb.obj %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -std=c++17 -fmodules-embed-all-files -fsyntax-only %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
//
// 2) Default-deny non-compile entry points (@rsp, --config, -cc1as, -ivfsoverlay, -x ir, -mllvm, -arkari-cfg):
// RUN: not %clang -### @%t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang -cc1 @%t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang --config %t/enc/secret.cpp -c %t/plain_src/plain_dbg.cpp -o %t/cfg.obj 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang -cc1as -triple x86_64-pc-windows-msvc %t/enc/secret.cpp -o %t/as.obj 2>&1 | FileCheck %s --check-prefix=CC1AS_RAW
// RUN: not %clang --target=x86_64-pc-windows-msvc -ivfsoverlay %t/enc/secret.cpp -fsyntax-only %t/plain_src/plain_dbg.cpp 2>&1 | FileCheck %s --check-prefix=OVERLAY_DENIED
// RUN: not %clang --target=x86_64-pc-windows-msvc -x ir -c %t/enc/secret.cpp -o %t/ir.obj 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang --target=x86_64-pc-windows-msvc -c -mllvm -print-before-all %t/enc/secret.cpp -o %t/pr1.obj 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang --target=x86_64-pc-windows-msvc -c -mllvm -print-after-all %t/enc/secret.cpp -o %t/pr2.obj 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang --target=x86_64-pc-windows-msvc -c -mllvm -print-changed=dot-cfg %t/enc/secret.cpp -o %t/pr3.obj 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang --target=x86_64-pc-windows-msvc -c -mllvm -print-after-isel %t/enc/secret.cpp -o %t/pr3b.obj 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang --target=x86_64-pc-windows-msvc -c -mllvm @%t/enc/secret.cpp %t/plain_src/plain_dbg.cpp -o %t/pr4.obj 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang --target=x86_64-pc-windows-msvc -c -mllvm -arkari-cfg=%t/enc/secret.cpp %t/plain_src/plain_dbg.cpp -o %t/pr5.obj 2>&1 | FileCheck %s --check-prefix=NOSECRET
//
// 3) Dynamic plugin loading must be refused before LoadLibrary:
// RUN: not %clang_cc1 -load %t/fake_plugin.dll -fsyntax-only %t/plain_src/plain_dbg.cpp 2>&1 | FileCheck %s --check-prefix=PLUGIN_DENIED
// RUN: not %clang_cc1 -fpass-plugin=%t/fake_plugin.dll -fsyntax-only %t/plain_src/plain_dbg.cpp 2>&1 | FileCheck %s --check-prefix=PLUGIN_DENIED
//
// 4) #embed on encrypted LVLT file must be blocked (both direct and cached after #include):
// RUN: not %clang_cc1 -std=c++23 -I %t/enc -fsyntax-only %t/plain_src/embed_direct.cpp 2>&1 | FileCheck %s --check-prefix=EMBED_DENIED
// RUN: not %clang_cc1 -std=c++23 -I %t/enc -fsyntax-only %t/plain_src/embed_cached.cpp 2>&1 | FileCheck %s --check-prefix=EMBED_CACHED_DENIED
//
// 5) Plaintext TU including an encrypted header must also be blocked on -E and -S:
// RUN: not %clang_cc1 -std=c++17 -I %t/enc -E %t/plain_src/wrap.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -I %t/enc -S %t/plain_src/wrap.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
//
// 6) Diagnostic snippet hiding for encrypted buffer vs visible snippet for plaintext:
// RUN: not %clang_cc1 -std=c++17 -fsyntax-only %t/enc/diag_enc.cpp 2>&1 | FileCheck %s --check-prefix=DIAGENC
// RUN: not %clang_cc1 -std=c++17 -fsyntax-only %t/plain_src/diag_plain.cpp 2>&1 | FileCheck %s --check-prefix=DIAGPLAIN
//
// 7) -gembed-source and -debug-info-macro (-g3) must not embed decrypted source or macros:
// RUN: %clang_cc1 -triple x86_64-unknown-linux-gnu -std=c++17 -debug-info-kind=limited -dwarf-version=5 -gembed-source -debug-info-macro -emit-obj -o %t/enc_dbg.o %t/enc/secret.cpp
// RUN: %clang_cc1 -triple x86_64-unknown-linux-gnu -std=c++17 -debug-info-kind=limited -dwarf-version=5 -gembed-source -debug-info-macro -emit-obj -o %t/plain_dbg.o %t/plain_src/plain_dbg.cpp
// RUN: %python %t/check_bytes.py %t/enc_dbg.o VAULT_SECRET_TOKEN_9991 absent
// RUN: %python %t/check_bytes.py %t/enc_dbg.o VAULT_MACRO_SECRET_8844 absent
// RUN: %python %t/check_bytes.py %t/plain_dbg.o PLAIN_EMBED_MARKER_666 present
// RUN: %python %t/check_bytes.py %t/plain_dbg.o PLAIN_MACRO_MARKER_5522 present
//
// 8) Plaintext files retain normal -E, -S, -emit-llvm, -ast-dump, -flto=thin, and -mllvm -print-before-all:
// RUN: %clang_cc1 -std=c++17 -E %t/plain_src/plain_dbg.cpp | FileCheck %s --check-prefix=PLAINOK
// RUN: %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -emit-llvm -o - %t/plain_src/plain_dbg.cpp | FileCheck %s --check-prefix=PLAINIR
// RUN: %clang_cc1 -std=c++17 -ast-dump %t/plain_src/plain_dbg.cpp | FileCheck %s --check-prefix=PLAINAST
// RUN: %clang --target=x86_64-pc-windows-msvc -O2 -c -flto=thin %t/plain_src/plain_dbg.cpp -o %t/plain_lto.obj
// RUN: %clang --target=x86_64-pc-windows-msvc -c -mllvm -print-before-all %t/plain_src/plain_dbg.cpp -o %t/plain_pr.obj 2>&1 | FileCheck %s --check-prefix=PLAINIR
//
// 9) Encrypted files preserve Arkari -mllvm obfuscation flags and ignore CCC_OVERRIDE_OPTIONS:
// RUN: %clang --target=x86_64-pc-windows-msvc -O2 -c -mllvm -irobf-cse -mllvm -irobf-cie -mllvm -irobf-indbr -mllvm -arkari-cfg=%t/plain_src/arkari_ok.json %t/enc/secret.cpp -o %t/enc_obf.obj
// RUN: env CCC_OVERRIDE_OPTIONS=+-E %clang --target=x86_64-pc-windows-msvc -O2 -c -mllvm -irobf-cse %t/enc/secret.cpp -o %t/enc_ccc.obj

// DENIED-NOT: VAULT_SECRET_TOKEN_9991
// DENIED: LVLT vault decryption is disabled for this compiler action
// DENIED-NOT: VAULT_SECRET_TOKEN_9991

// CC1AS_RAW-NOT: VAULT_SECRET_TOKEN_9991
// CC1AS_RAW: error: invalid character in input
// CC1AS_RAW-NOT: VAULT_SECRET_TOKEN_9991

// OVERLAY_DENIED-NOT: VAULT_SECRET_TOKEN_9991
// OVERLAY_DENIED: virtual filesystem overlay file
// OVERLAY_DENIED-NOT: VAULT_SECRET_TOKEN_9991

// NOSECRET-NOT: VAULT_SECRET_TOKEN_9991
// NOSECRET: LVLT vault decryption is disabled for this compiler action
// NOSECRET-NOT: VAULT_SECRET_TOKEN_9991

// PLUGIN_DENIED: plugins are disabled in llvm-vault builds

// EMBED_DENIED-NOT: VAULT_SECRET_TOKEN_9991
// EMBED_DENIED: error: cannot open file

// EMBED_CACHED_DENIED-NOT: VAULT_SECRET_TOKEN_9991
// EMBED_CACHED_DENIED: encrypted LVLT vault file cannot be embedded

// DIAGENC-NOT: VAULT_HIDDEN_CODE_LINE_777
// DIAGENC: diag_enc.cpp:2:{{.*}}error: use of undeclared identifier 'missing_sym'
// DIAGENC-NOT: VAULT_HIDDEN_CODE_LINE_777

// DIAGPLAIN: diag_plain.cpp:2:{{.*}}error: use of undeclared identifier 'missing_plain'
// DIAGPLAIN: PLAIN_VISIBLE_LINE_888

// PLAINOK: int plainOk() { return 7; }
// PLAINIR: define dso_local noundef i32
// PLAINAST: FunctionDecl {{.*}} plainOk

//--- secret_src/secret.hpp
#pragma once
// VAULT_SECRET_TOKEN_9991
inline constexpr int SecretHeaderVal = 99;

//--- secret_src/secret.cpp
// VAULT_SECRET_TOKEN_9991
#define VAULT_MACRO_SECRET_8844 "DO_NOT_EMIT_MACRO"
int secretEntry() { return 123; }

//--- secret_src/diag_enc.cpp
int brokenEnc() {
  return missing_sym; // VAULT_HIDDEN_CODE_LINE_777
}

//--- plain_src/wrap.cpp
#include "secret.hpp"
int wrapped() { return SecretHeaderVal; }

//--- plain_src/embed_direct.cpp
const unsigned char StolenDirect[] = {
#embed "../enc/secret.cpp"
};

//--- plain_src/embed_cached.cpp
#include "../enc/secret.hpp"
const unsigned char StolenCached[] = {
#embed "../enc/secret.hpp"
};

//--- plain_src/diag_plain.cpp
int brokenPlain() {
  return missing_plain; // PLAIN_VISIBLE_LINE_888
}

//--- plain_src/plain_dbg.cpp
// PLAIN_EMBED_MARKER_666
#define PLAIN_MACRO_MARKER_5522 "PLAIN_OK"
int plainOk() { return 7; }

//--- plain_src/arkari_ok.json
{
  "randomSeed": "0123456789abcdef0123456789abcdef",
  "cse": { "enable": true }
}

//--- check_bytes.py
import sys
path, needle, expect = sys.argv[1], sys.argv[2].encode("ascii"), sys.argv[3]
data = open(path, "rb").read()
found = needle in data
if expect == "absent" and found:
    sys.exit(f"Unexpected secret marker {needle!r} found in {path}")
if expect == "present" and not found:
    sys.exit(f"Expected marker {needle!r} missing from {path}")
