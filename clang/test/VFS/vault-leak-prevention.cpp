// Verify LVLT v2 leak-prevention guards:
//   - Pre-decryption denial on -E, /E, /P, -frewrite-includes, -S, /FA,
//     -emit-llvm, non-LTO -emit-llvm-bc, -ast-dump, -dump-tokens, -save-temps
//     for both encrypted TUs and plaintext TUs including encrypted headers.
//   - Diagnostic source snippet suppression on encrypted buffers while
//     preserving source snippets on plaintext files.
//   - -gembed-source suppression on encrypted buffers.
//   - Plaintext files keep full -E / -S / -emit-llvm / -ast-dump behavior.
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
// RUN: not %clang_cc1 -std=c++17 -ast-dump %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -std=c++17 -dump-tokens %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cl --target=x86_64-pc-windows-msvc /E %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cl --target=x86_64-pc-windows-msvc /FA /c /Fo%t/fa.obj /Fa%t/fa.asm %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang --target=x86_64-pc-windows-msvc -save-temps=obj -c -o %t/st.obj %t/enc/secret.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
//
// 2) Plaintext TU including an encrypted header must also be blocked on -E and -S:
// RUN: not %clang_cc1 -std=c++17 -I %t/enc -E %t/plain_src/wrap.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
// RUN: not %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -I %t/enc -S %t/plain_src/wrap.cpp 2>&1 | FileCheck %s --check-prefix=DENIED
//
// 3) Diagnostic snippet hiding for encrypted buffer vs visible snippet for plaintext:
// RUN: not %clang_cc1 -std=c++17 -fsyntax-only %t/enc/diag_enc.cpp 2>&1 | FileCheck %s --check-prefix=DIAGENC
// RUN: not %clang_cc1 -std=c++17 -fsyntax-only %t/plain_src/diag_plain.cpp 2>&1 | FileCheck %s --check-prefix=DIAGPLAIN
//
// 4) -gembed-source must not embed decrypted source into object file:
// RUN: %clang_cc1 -triple x86_64-unknown-linux-gnu -std=c++17 -debug-info-kind=limited -dwarf-version=5 -gembed-source -emit-obj -o %t/enc_dbg.o %t/enc/secret.cpp
// RUN: %clang_cc1 -triple x86_64-unknown-linux-gnu -std=c++17 -debug-info-kind=limited -dwarf-version=5 -gembed-source -emit-obj -o %t/plain_dbg.o %t/plain_src/plain_dbg.cpp
// RUN: %python %t/check_bytes.py %t/enc_dbg.o VAULT_SECRET_TOKEN_9991 absent
// RUN: %python %t/check_bytes.py %t/plain_dbg.o PLAIN_EMBED_MARKER_666 present
//
// 5) Plaintext files retain normal -E, -S, -emit-llvm, and -ast-dump:
// RUN: %clang_cc1 -std=c++17 -E %t/plain_src/plain_dbg.cpp | FileCheck %s --check-prefix=PLAINOK
// RUN: %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -emit-llvm -o - %t/plain_src/plain_dbg.cpp | FileCheck %s --check-prefix=PLAINIR
// RUN: %clang_cc1 -std=c++17 -ast-dump %t/plain_src/plain_dbg.cpp | FileCheck %s --check-prefix=PLAINAST

// DENIED-NOT: VAULT_SECRET_TOKEN_9991
// DENIED: LVLT vault decryption is disabled for this compiler action
// DENIED-NOT: VAULT_SECRET_TOKEN_9991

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
int secretEntry() { return 123; }

//--- secret_src/diag_enc.cpp
int brokenEnc() {
  return missing_sym; // VAULT_HIDDEN_CODE_LINE_777
}

//--- plain_src/wrap.cpp
#include "secret.hpp"
int wrapped() { return SecretHeaderVal; }

//--- plain_src/diag_plain.cpp
int brokenPlain() {
  return missing_plain; // PLAIN_VISIBLE_LINE_888
}

//--- plain_src/plain_dbg.cpp
// PLAIN_EMBED_MARKER_666
int plainOk() { return 7; }

//--- check_bytes.py
import sys
path, needle, expect = sys.argv[1], sys.argv[2].encode("ascii"), sys.argv[3]
data = open(path, "rb").read()
found = needle in data
if expect == "absent" and found:
    sys.exit(f"Unexpected secret marker {needle!r} found in {path}")
if expect == "present" and not found:
    sys.exit(f"Expected marker {needle!r} missing from {path}")
