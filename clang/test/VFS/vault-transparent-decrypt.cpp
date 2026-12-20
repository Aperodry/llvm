// Zero-key LVLT v2 transparent decryption: mixed plaintext/encrypted headers,
// empty 0B encrypted header/TU, line-number preservation, -verify diagnostics,
// object code emission, and plaintext-only -flto bitcode generation.
//
// RUN: rm -rf %t && split-file %s %t
// RUN: llvm-vault encrypt --src %t/enc_src --dst %t/enc
// RUN: cp %t/plain_src/plain.hpp %t/enc/plain.hpp
// RUN: cp %t/plain_src/plain_tu.cpp %t/enc/plain_tu.cpp
//
// 1) Mixed plaintext/encrypted compilation without any environment variables:
// RUN: %clang_cc1 -std=c++17 -I %t/enc -fsyntax-only %t/enc/main.cpp
// RUN: %clang_cc1 -std=c++17 -I %t/enc -fsyntax-only -verify %t/enc/diag.cpp
// RUN: %clang_cc1 -std=c++17 -fsyntax-only %t/enc/empty_tu.cpp
// RUN: %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -I %t/enc -emit-obj -o %t/main.obj %t/enc/main.cpp
// RUN: test -s %t/main.obj
//
// 2) Full/Thin LTO bitcode emission is blocked on encrypted files (prevents
//    IR dump via llvm-dis / lld-link /mllvm) while still working on plaintext:
// RUN: not %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -I %t/enc -flto=thin -emit-llvm-bc -o %t/main_thin.bc %t/enc/main.cpp 2>&1 | FileCheck %s --check-prefix=LTODENIED
// RUN: not %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -I %t/enc -flto=full -emit-llvm-bc -o %t/main_full.bc %t/enc/main.cpp 2>&1 | FileCheck %s --check-prefix=LTODENIED
// RUN: %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -I %t/enc -flto=thin -emit-llvm-bc -o %t/plain_thin.bc %t/enc/plain_tu.cpp
// RUN: %clang_cc1 -triple x86_64-pc-windows-msvc -std=c++17 -I %t/enc -flto=full -emit-llvm-bc -o %t/plain_full.bc %t/enc/plain_tu.cpp
// RUN: test -s %t/plain_thin.bc
// RUN: test -s %t/plain_full.bc
//
// LTODENIED: LVLT vault decryption is disabled for this compiler action

//--- enc_src/inc/part1.hpp
#pragma once
constexpr int Part1Val = 42;

//--- enc_src/inc/part2.hpp
#pragma once
constexpr int Part2Val = 90;

//--- enc_src/inc/empty.hpp
//--- enc_src/empty_tu.cpp
//--- enc_src/diag.cpp
#include "inc/part1.hpp"
static_assert(__LINE__ == 2, "line numbering preserved");
int badFunc() {
  return unknown_symbol_here; // expected-error {{use of undeclared identifier 'unknown_symbol_here'}}
}

//--- plain_src/plain.hpp
#pragma once
constexpr int PlainVal = 10;

//--- plain_src/plain_tu.cpp
#include "plain.hpp"
int plainLtoEntry() { return PlainVal * 2; }

//--- enc_src/main.cpp
#include "inc/empty.hpp"
#include "inc/part1.hpp"
#include "inc/part2.hpp"
#include "plain.hpp"
int entry() { return Part1Val + Part2Val + PlainVal; }
static_assert(Part1Val + Part2Val + PlainVal == 142, "sum mismatch");
