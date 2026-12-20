//===- X25519Impl.h - Internal Constant-Time RFC 7748 X25519 ----*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// Shared internal X25519 scalar multiplication implementation included by both
// X25519.cpp (LLVMSupport public-key side) and VaultDecrypt.cpp (self-
// obfuscated private decryption TU) so VaultDecrypt.obf.obj never hands the
// raw 32-byte secret key across an unobfuscated cross-TU call boundary.
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_LIB_SUPPORT_VAULT_X25519IMPL_H
#define LLVM_LIB_SUPPORT_VAULT_X25519IMPL_H

#include "llvm/Support/VaultCrypto.h"
#include <cstdint>
#include <cstring>

namespace llvm::vault::detail {

namespace {

using X25519FieldElem = int64_t[16];

// Constant (A - 2) / 4 = 121665 in radix-2^16 limbs.
constexpr X25519FieldElem X25519ConstA24 = {0xDB41, 1, 0, 0, 0, 0, 0, 0,
                                            0,      0, 0, 0, 0, 0, 0, 0};

// Branchless arithmetic right shift by 16 without signed-shift UB.
inline int64_t x25519Arshift16(int64_t V) {
  uint64_t U = static_cast<uint64_t>(V);
  uint64_t SignMask = 0ULL - (U >> 63);
  return static_cast<int64_t>((U >> 16) | (SignMask << 48));
}

inline void x25519Carry(X25519FieldElem Elem) {
  for (int I = 0; I < 16; ++I) {
    int64_t Carry = x25519Arshift16(Elem[I]);
    Elem[I] -= Carry * (int64_t(1) << 16);
    if (I < 15)
      Elem[I + 1] += Carry;
    else
      Elem[0] += 38 * Carry;
  }
}

inline void x25519CSwap(X25519FieldElem P, X25519FieldElem Q, uint8_t SwapBit) {
  uint64_t Mask = 0ULL - static_cast<uint64_t>(SwapBit & 1U);
  for (int I = 0; I < 16; ++I) {
    uint64_t Diff =
        (static_cast<uint64_t>(P[I]) ^ static_cast<uint64_t>(Q[I])) & Mask;
    P[I] = static_cast<int64_t>(static_cast<uint64_t>(P[I]) ^ Diff);
    Q[I] = static_cast<int64_t>(static_cast<uint64_t>(Q[I]) ^ Diff);
  }
}

inline void x25519Unpack(X25519FieldElem Out, const uint8_t In[32]) {
  for (int I = 0; I < 16; ++I) {
    Out[I] = static_cast<int64_t>(In[2 * I]) +
             (static_cast<int64_t>(In[2 * I + 1]) << 8);
  }
  // RFC 7748 Section 5: clear the most significant bit of u-coordinate.
  Out[15] &= 0x7FFF;
}

inline void x25519Pack(uint8_t Out[32], const X25519FieldElem In) {
  X25519FieldElem T;
  X25519FieldElem M;
  for (int I = 0; I < 16; ++I)
    T[I] = In[I];

  x25519Carry(T);
  x25519Carry(T);
  x25519Carry(T);

  for (int J = 0; J < 2; ++J) {
    M[0] = T[0] - 0xFFED;
    for (int I = 1; I < 15; ++I) {
      M[I] = T[I] - 0xFFFF - ((M[I - 1] >> 16) & 1);
      M[I - 1] &= 0xFFFF;
    }
    M[15] = T[15] - 0x7FFF - ((M[14] >> 16) & 1);
    uint8_t Borrow = static_cast<uint8_t>((M[15] >> 16) & 1);
    M[14] &= 0xFFFF;
    x25519CSwap(T, M, 1U - Borrow);
  }

  for (int I = 0; I < 16; ++I) {
    Out[2 * I] = static_cast<uint8_t>(T[I] & 0xFF);
    Out[2 * I + 1] = static_cast<uint8_t>((T[I] >> 8) & 0xFF);
  }
}

inline void x25519FeAdd(X25519FieldElem Out, const X25519FieldElem A,
                        const X25519FieldElem B) {
  for (int I = 0; I < 16; ++I)
    Out[I] = A[I] + B[I];
}

inline void x25519FeSub(X25519FieldElem Out, const X25519FieldElem A,
                        const X25519FieldElem B) {
  for (int I = 0; I < 16; ++I)
    Out[I] = A[I] - B[I];
}

inline void x25519FeMul(X25519FieldElem Out, const X25519FieldElem A,
                        const X25519FieldElem B) {
  int64_t Prod[31] = {};
  for (int I = 0; I < 16; ++I) {
    for (int J = 0; J < 16; ++J)
      Prod[I + J] += A[I] * B[J];
  }
  for (int I = 0; I < 15; ++I)
    Prod[I] += 38 * Prod[I + 16];
  for (int I = 0; I < 16; ++I)
    Out[I] = Prod[I];
  x25519Carry(Out);
  x25519Carry(Out);
}

inline void x25519FeSq(X25519FieldElem Out, const X25519FieldElem A) {
  x25519FeMul(Out, A, A);
}

inline void x25519FeInv(X25519FieldElem Out, const X25519FieldElem In) {
  X25519FieldElem C;
  for (int I = 0; I < 16; ++I)
    C[I] = In[I];
  for (int I = 253; I >= 0; --I) {
    x25519FeSq(C, C);
    if (I != 2 && I != 4)
      x25519FeMul(C, C, In);
  }
  for (int I = 0; I < 16; ++I)
    Out[I] = C[I];
}

inline bool x25519ScalarMultImpl(uint8_t Out[32], const uint8_t Scalar[32],
                                 const uint8_t Point[32]) {
  uint8_t Clamped[32];
  std::memcpy(Clamped, Scalar, 32);
  Clamped[0] &= 248;
  Clamped[31] &= 127;
  Clamped[31] |= 64;

  X25519FieldElem X1 = {};
  X25519FieldElem X2 = {};
  X25519FieldElem Z2 = {};
  X25519FieldElem X3 = {};
  X25519FieldElem Z3 = {};
  X25519FieldElem A = {};
  X25519FieldElem B = {};
  X25519FieldElem C = {};
  X25519FieldElem D = {};
  X25519FieldElem E = {};
  X25519FieldElem F = {};

  x25519Unpack(X1, Point);
  for (int I = 0; I < 16; ++I)
    X3[I] = X1[I];
  X2[0] = 1;
  Z3[0] = 1;

  uint8_t Swap = 0;
  for (int Pos = 254; Pos >= 0; --Pos) {
    uint8_t Bit = static_cast<uint8_t>((Clamped[Pos >> 3] >> (Pos & 7)) & 1U);
    Swap ^= Bit;
    x25519CSwap(X2, X3, Swap);
    x25519CSwap(Z2, Z3, Swap);
    Swap = Bit;

    x25519FeAdd(A, X2, Z2);
    x25519FeSq(E, A);
    x25519FeSub(B, X2, Z2);
    x25519FeSq(F, B);
    x25519FeSub(C, E, F);
    x25519FeAdd(D, X3, Z3);
    x25519FeSub(Z3, X3, Z3);
    x25519FeMul(D, D, B);
    x25519FeMul(Z3, Z3, A);
    x25519FeAdd(X3, D, Z3);
    x25519FeSub(Z3, D, Z3);
    x25519FeSq(X3, X3);
    x25519FeSq(Z3, Z3);
    x25519FeMul(Z3, Z3, X1);
    x25519FeMul(X2, E, F);
    x25519FeMul(A, C, X25519ConstA24);
    x25519FeAdd(A, A, E);
    x25519FeMul(Z2, C, A);
  }

  x25519CSwap(X2, X3, Swap);
  x25519CSwap(Z2, Z3, Swap);

  x25519FeInv(Z2, Z2);
  x25519FeMul(X2, X2, Z2);
  x25519Pack(Out, X2);

  secureZeroMemory(Clamped, sizeof(Clamped));
  secureZeroMemory(X2, sizeof(X2));
  secureZeroMemory(Z2, sizeof(Z2));
  secureZeroMemory(X3, sizeof(X3));
  secureZeroMemory(Z3, sizeof(Z3));

  uint8_t NonZero = 0;
  for (int I = 0; I < 32; ++I)
    NonZero |= Out[I];
  return NonZero != 0;
}

} // namespace

} // namespace llvm::vault::detail

#endif // LLVM_LIB_SUPPORT_VAULT_X25519IMPL_H
