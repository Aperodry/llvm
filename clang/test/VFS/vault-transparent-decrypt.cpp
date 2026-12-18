// RUN: rm -rf %t && split-file %s %t
// RUN: env LLVM_VAULT_KEY=LVLT-V1-000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f llvm-vault encrypt --src %t/k1_src --dst %t/enc
// RUN: env LLVM_VAULT_KEY=LVLT-V1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa llvm-vault encrypt --src %t/k2_src --dst %t/enc
// RUN: cp %t/plain_src/plain.hpp %t/enc/plain.hpp
//
// Multi-key rotation + mixed plaintext/encrypted headers + empty 0B encrypted header + line/diagnostic accuracy:
// RUN: env LLVM_VAULT_KEY="LVLT-V1-000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;LVLT-V1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" %clang_cc1 -std=c++17 -I %t/enc -fsyntax-only -ast-dump %t/enc/main.cpp | FileCheck %s
// RUN: env LLVM_VAULT_KEY="LVLT-V1-000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;LVLT-V1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" %clang_cc1 -std=c++17 -I %t/enc -fsyntax-only -verify %t/enc/diag.cpp
// RUN: env LLVM_VAULT_KEY=LVLT-V1-000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f %clang_cc1 -std=c++17 -fsyntax-only %t/enc/empty_tu.cpp
// RUN: not %clang_cc1 -std=c++17 -I %t/enc -fsyntax-only %t/enc/main.cpp 2>&1 | FileCheck %s --check-prefix=NOKEY

// CHECK: FunctionDecl {{.*}} entry 'int ()'
// CHECK: IntegerLiteral {{.*}} 142
// NOKEY: error:

//--- k1_src/inc/part1.hpp
#pragma once
constexpr int Part1Val = 42;

//--- k1_src/inc/empty.hpp
//--- k1_src/empty_tu.cpp
//--- k1_src/diag.cpp
#include "inc/part1.hpp"
static_assert(__LINE__ == 2, "line numbering preserved");
int badFunc() {
  return unknown_symbol_here; // expected-error {{use of undeclared identifier 'unknown_symbol_here'}}
}

//--- k2_src/inc/part2.hpp
#pragma once
constexpr int Part2Val = 90;

//--- plain_src/plain.hpp
#pragma once
constexpr int PlainVal = 10;

//--- k2_src/main.cpp
#include "inc/empty.hpp"
#include "inc/part1.hpp"
#include "inc/part2.hpp"
#include "plain.hpp"
int entry() { return Part1Val + Part2Val + PlainVal; }
static_assert(Part1Val + Part2Val + PlainVal == 142, "sum mismatch");
