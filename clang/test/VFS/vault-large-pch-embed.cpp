// Test large multi-chunk (>64KiB) encrypted headers, >256KiB peek-path
// encrypted TUs, plaintext PCH (--exclude-file "std_pch.hpp") consumed by
// encrypted TUs, C23 #embed of plaintext binary assets from encrypted source,
// and UTF-8 BOM + CRLF encrypted C++ sources without any external key.
//
// RUN: rm -rf %t && split-file %s %t
// RUN: %python %t/gen.py %t/plain
// RUN: llvm-vault encrypt --src %t/plain --dst %t/enc --ext .c,.cpp,.h,.hpp --exclude-file "std_pch.hpp"
//
// 1) Precompile plaintext system/common header (std_pch.hpp) into .pch, then
//    consume it from an encrypted >256KiB TU that also #includes an encrypted
//    >64KiB multi-chunk header (exercises VaultEagerReadThreshold peek path).
// RUN: %clang_cc1 -std=c++20 -x c++-header -emit-pch -o %t/std.pch %t/enc/std_pch.hpp
// RUN: %clang_cc1 -std=c++20 -I %t/enc -include-pch %t/std.pch -fsyntax-only %t/enc/huge_tu.cpp
//
// 2) Encrypted C23 source embedding plaintext binary asset + UTF-8 BOM + CRLF encrypted file:
// RUN: %clang_cc1 -std=c23 -I %t/enc -fsyntax-only %t/enc/embed_test.c
// RUN: %clang_cc1 -std=c++20 -fsyntax-only %t/enc/bom_crlf.cpp

//--- gen.py
import os, sys

out = sys.argv[1]
os.makedirs(out, exist_ok=True)

# 0) Plaintext common/system PCH header (excluded via --exclude-file)
with open(os.path.join(out, "std_pch.hpp"), "w", encoding="utf-8", newline="\n") as f:
    f.write("#pragma once\n")
    f.write("inline constexpr int kStdPchBase = 100;\n")

# 1) Multi-chunk encrypted header (> 64 KiB, ~85 KiB)
with open(os.path.join(out, "large_hdr.hpp"), "w", encoding="utf-8", newline="\n") as f:
    f.write("#pragma once\n")
    for i in range(2500):
        f.write(f"inline constexpr int kHdrVal_{i} = {i};\n")

# 2) Huge encrypted TU (> 256 KiB threshold, ~310 KiB)
with open(os.path.join(out, "huge_tu.cpp"), "w", encoding="utf-8", newline="\n") as f:
    f.write('#include "large_hdr.hpp"\n')
    for i in range(9500):
        f.write(f"static constexpr int kTuVal_{i} = {i};\n")
    f.write("int verifyHugeTU() { return kStdPchBase + kHdrVal_2499 + kTuVal_9499; }\n")
    f.write("static_assert(kStdPchBase + kHdrVal_2499 + kTuVal_9499 == 12098);\n")

# 3) Plaintext binary resource for #embed + limit(4)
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
