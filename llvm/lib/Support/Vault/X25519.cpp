//===- X25519.cpp - Constant-Time RFC 7748 X25519 ---------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "X25519.h"
#include "X25519Impl.h"

namespace llvm::vault::detail {

bool x25519ScalarMult(uint8_t Out[32], const uint8_t Scalar[32],
                      const uint8_t Point[32]) {
  return x25519ScalarMultImpl(Out, Scalar, Point);
}

void x25519ScalarMultBase(uint8_t OutPublic[32], const uint8_t Scalar[32]) {
  static constexpr uint8_t BasePoint[32] = {9};
  (void)x25519ScalarMultImpl(OutPublic, Scalar, BasePoint);
}

} // namespace llvm::vault::detail
