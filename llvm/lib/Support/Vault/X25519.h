//===- X25519.h - RFC 7748 Curve25519 Key Agreement -------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_LIB_SUPPORT_VAULT_X25519_H
#define LLVM_LIB_SUPPORT_VAULT_X25519_H

#include "llvm/Support/Compiler.h"
#include <cstdint>

namespace llvm::vault::detail {

/// Compute RFC 7748 X25519 scalar multiplication: Out = Scalar * Point.
/// Applies standard clamping to a local copy of \p Scalar and clears bit 255
/// of \p Point. Returns true if \p Out is non-zero (passes RFC 7748 section 6.1
/// contributory check), or false if \p Out is all zeros (small-order input).
LLVM_ABI bool x25519ScalarMult(uint8_t Out[32], const uint8_t Scalar[32],
                               const uint8_t Point[32]);

/// Compute RFC 7748 X25519 public key from a 32-byte secret scalar:
/// OutPublic = Scalar * BasePoint(9).
LLVM_ABI void x25519ScalarMultBase(uint8_t OutPublic[32],
                                   const uint8_t Scalar[32]);

} // namespace llvm::vault::detail

#endif // LLVM_LIB_SUPPORT_VAULT_X25519_H
