// Test large multi-chunk (>64KiB) and >256KiB peek-path encrypted files,
// precompiled headers (-emit-pch / -include-pch), C23 #embed + limit(),
// and UTF-8 BOM + CRLF encrypted C++ sources.
//
// RUN: rm -rf %t && split-file %s %t
// RUN: %python %t/gen.py %t/plain
// RUN: env LLVM_VAULT_KEY=LVLT-V1-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff llvm-vault encrypt --src %t/plain --dst %t/enc --ext .c,.cpp,.h,.hpp,.bin
//
// 1) Precompile encrypted header (>64KiB multi-chunk) into unencrypted binary .pch,
//    then consume it from an encrypted >256KiB TU (exercises VaultEagerReadThreshold peek path).
// RUN: env LLVM_VAULT_KEY=LVLT-V1-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff %clang_cc1 -std=c++20 -x c++-header -emit-pch -o %t/large.pch %t/enc/large_hdr.hpp
// RUN: env LLVM_VAULT_KEY=LVLT-V1-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff %clang_cc1 -std=c++20 -include-pch %t/large.pch -fsyntax-only -ast-dump %t/enc/huge_tu.cpp | FileCheck %s
//
// 2) Encrypted C23 #embed (full + limit(4)) + UTF-8 BOM + CRLF encrypted file:
// RUN: env LLVM_VAULT_KEY=LVLT-V1-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff %clang_cc1 -std=c23 -I %t/enc -fsyntax-only %t/enc/embed_test.c
// RUN: env LLVM_VAULT_KEY=LVLT-V1-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff %clang_cc1 -std=c++20 -fsyntax-only %t/enc/bom_crlf.cpp

// CHECK: FunctionDecl {{.*}} verifyHugeTU 'int ()'

//--- gen.py
import os, sys

out = sys.argv[1]
os.makedirs(out, exist_ok=True)

# 1) Multi-chunk header (> 64 KiB, ~85 KiB)
with open(os.path.join(out, "large_hdr.hpp"), "w", encoding="utf-8", newline="\n") as f:
    f.write("#pragma once\n")
    for i in range(2500):
        f.write(f"inline constexpr int kHdrVal_{i} = {i};\n")

# 2) Huge TU (> 256 KiB threshold, ~310 KiB)
with open(os.path.join(out, "huge_tu.cpp"), "w", encoding="utf-8", newline="\n") as f:
    for i in range(9500):
        f.write(f"static constexpr int kTuVal_{i} = {i};\n")
    f.write("int verifyHugeTU() { return kHdrVal_2499 + kTuVal_9499; }\n")
    f.write("static_assert(kHdrVal_2499 + kTuVal_9499 == 11998);\n")

# 3) Encrypted binary resource for #embed + limit(4)
with open(os.path.join(out, "payload.bin"), "wb") as f:
    f.write(bytes([0x10, 0x20, 0x30, 0x40, 0x50, 0x60]))

with open(os.path.join(out, "embed_test.c"), "w", encoding="utf-8", newline="\n") as f:
    f.write(
        'static const unsigned char FullData[] = {\n'
        '#embed "payload.bin"\n'
        '};\n'
        'static const unsigned char LimitedData[] = {\n'
        '#embed "payload.bin" limit(4)\n'
        '};\n'
        '_Static_assert(sizeof(FullData) == 6, "full embed size");\n'
        '_Static_assert(sizeof(LimitedData) == 4, "limit embed size");\n'
        '_Static_assert(FullData[0] == 0x10 && FullData[5] == 0x60, "full data");\n'
        '_Static_assert(LimitedData[3] == 0x40, "limited data");\n'
    )

# 4) UTF-8 BOM + CRLF + Unicode literal
bom_crlf = (
    b"\xef\xbb\xbf"
    + b'#include <stddef.h>\r\n'
    + 'static const char8_t Msg[] = u8"\u4e2d\u6587UTF8";\r\n'.encode("utf-8")
    + b'static_assert(sizeof(Msg) == 11, "utf8 size");\r\n'
)
with open(os.path.join(out, "bom_crlf.cpp"), "wb") as f:
    f.write(bom_crlf)
