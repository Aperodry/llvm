// Test clang-cl driver integration (integrated-cc1 & -fno-integrated-cc1,
// /Yc /Yu PCH, /showIncludes, @response.rsp), -ivfsoverlay over VaultFileSystem,
// and negative compiler boundaries (wrong key, tampered file, truncated file,
// and official age header pass-through).
//
// RUN: rm -rf %t && split-file %s %t
// RUN: env LLVM_VAULT_KEY=LVLT-V1-11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff llvm-vault encrypt --src %t/plain --dst %t/enc
// RUN: sed -e "s@SRC_DIR@%{/t:regex_replacement}/enc@g" -e "s@VRT_DIR@%{/t:regex_replacement}/virt@g" %t/overlay.yaml.in > %t/overlay.yaml
//
// 1) clang-cl default integrated-cc1 + /showIncludes + @args.rsp:
// RUN: echo "--target=x86_64-pc-windows-msvc /std:c++17 /I %/t/enc /showIncludes /c /Fo%/t/main.obj %/t/enc/main.cpp" > %t/args.rsp
// RUN: env LLVM_VAULT_KEY=LVLT-V1-11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff %clang_cl @%t/args.rsp 2>&1 | FileCheck %s --check-prefix=SHOWINC
//
// 2) clang-cl -fno-integrated-cc1 (out-of-process -cc1) + MSVC /Yc /Yu PCH:
// RUN: env LLVM_VAULT_KEY=LVLT-V1-11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff %clang_cl --target=x86_64-pc-windows-msvc -fno-integrated-cc1 /std:c++17 /I %t/enc /Ycpch.hpp /FIpch.hpp /Fp%t/cl.pch /c /Fo%t/pch.obj %t/enc/pch_build.cpp
// RUN: env LLVM_VAULT_KEY=LVLT-V1-11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff %clang_cl --target=x86_64-pc-windows-msvc -fno-integrated-cc1 /std:c++17 /I %t/enc /Yupch.hpp /FIpch.hpp /Fp%t/cl.pch /c /Fo%t/use_pch.obj %t/enc/use_pch.cpp
//
// 3) -ivfsoverlay stacked on top of VaultFileSystem:
// RUN: env LLVM_VAULT_KEY=LVLT-V1-11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff %clang_cc1 -std=c++17 -ivfsoverlay %t/overlay.yaml -I %t/virt -fsyntax-only %t/enc/use_overlay.cpp
//
// 4) Negative boundaries: wrong key, tampered TU/header, truncated file, official age header:
// RUN: env LLVM_VAULT_KEY=LVLT-V1-ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff not %clang_cc1 -std=c++17 -I %t/enc -fsyntax-only %t/enc/main.cpp 2>&1 | FileCheck %s --check-prefix=WRONGKEY
// RUN: %python %t/corrupt.py %t/enc/main.cpp %t/enc/tampered.cpp flip_body
// RUN: %python %t/corrupt.py %t/enc/main.cpp %t/enc/truncated.cpp truncate
// RUN: %python %t/corrupt.py %t/enc/pch.hpp %t/enc/bad_hdr.hpp flip_body
// RUN: echo '#include "bad_hdr.hpp"' > %t/enc/inc_bad_hdr.cpp
// RUN: env LLVM_VAULT_KEY=LVLT-V1-11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff not %clang_cc1 -std=c++17 -I %t/enc -fsyntax-only %t/enc/tampered.cpp 2>&1 | FileCheck %s --check-prefix=BADAUTH
// RUN: env LLVM_VAULT_KEY=LVLT-V1-11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff not %clang_cc1 -std=c++17 -I %t/enc -fsyntax-only %t/enc/inc_bad_hdr.cpp 2>&1 | FileCheck %s --check-prefix=BADAUTH
// RUN: env LLVM_VAULT_KEY=LVLT-V1-11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff not %clang_cc1 -std=c++17 -I %t/enc -fsyntax-only %t/enc/truncated.cpp 2>&1 | FileCheck %s --check-prefix=BADSIZE
// RUN: env LLVM_VAULT_KEY=LVLT-V1-11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff not %clang_cc1 -std=c++17 -fsyntax-only %t/plain/official_age.cpp 2>&1 | FileCheck %s --check-prefix=OFFICIALAGE

// SHOWINC: Note: including file:{{.*}}pch.hpp
// WRONGKEY: matching LVLT vault master key not found
// BADAUTH: LVLT vault authentication failed
// BADSIZE: LVLT vault file size mismatch
// OFFICIALAGE: error:{{.*}}unknown type name 'age'

//--- plain/pch.hpp
#pragma once
constexpr int PchSecret = 77;

//--- plain/pch_build.cpp
// Precompiled header compilation unit.

//--- plain/use_pch.cpp
int readPch() { return PchSecret; }
static_assert(PchSecret == 77, "pch value");

//--- plain/main.cpp
#include "pch.hpp"
int mainFn() { return PchSecret; }

//--- plain/use_overlay.cpp
#include "virtual_alias.hpp"
static_assert(PchSecret == 77, "overlay decrypted value");

//--- plain/official_age.cpp
age-encryption.org/v1
-> X25519 abcdef
--- invalidmac

//--- overlay.yaml.in
{
  "version": 0,
  "roots": [
    {
      "name": "VRT_DIR",
      "type": "directory",
      "contents": [
        {
          "name": "virtual_alias.hpp",
          "type": "file",
          "external-contents": "SRC_DIR/pch.hpp"
        }
      ]
    }
  ]
}

//--- corrupt.py
import sys
src, dst, mode = sys.argv[1], sys.argv[2], sys.argv[3]
data = bytearray(open(src, "rb").read())
if mode == "flip_body":
    data[-10] ^= 0x01
elif mode == "truncate":
    data = data[:-1]
open(dst, "wb").write(data)
