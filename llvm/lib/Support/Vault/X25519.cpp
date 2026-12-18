//===- X25519.cpp - Constant-Time RFC 7748 X25519 ---------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "X25519.h"
#include "llvm/Support/VaultCrypto.h"
#include <cstring>

namespace llvm::vault::detail {

namespace {

using FieldElem = int64_t[16];

// Constant (A - 2) / 4 = 121665 in radix-2^16 limbs.
constexpr FieldElem ConstA24 = {0xDB41, 1, 0, 0, 0, 0, 0, 0,
                                0,      0, 0, 0, 0, 0, 0, 0};

// Branchless arithmetic right shift by 16 without signed-shift UB.
inline int64_t arshift16(int64_t V) {
  uint64_t U = static_cast<uint64_t>(V);
  uint64_t SignMask = 0ULL - (U >> 63);
  return static_cast<int64_t>((U >> 16) | (SignMask << 48));
}

void carry25519(FieldElem Elem) {
  for (int I = 0; I < 16; ++I) {
    int64_t Carry = arshift16(Elem[I]);
    Elem[I] -= Carry * (int64_t(1) << 16);
    if (I < 15)
      Elem[I + 1] += Carry;
    else
      Elem[0] += 38 * Carry;
  }
}

void cswap(FieldElem P, FieldElem Q, uint8_t SwapBit) {
  uint64_t Mask = 0ULL - static_cast<uint64_t>(SwapBit & 1U);
  for (int I = 0; I < 16; ++I) {
    uint64_t Diff =
        (static_cast<uint64_t>(P[I]) ^ static_cast<uint64_t>(Q[I])) & Mask;
    P[I] = static_cast<int64_t>(static_cast<uint64_t>(P[I]) ^ Diff);
    Q[I] = static_cast<int64_t>(static_cast<uint64_t>(Q[I]) ^ Diff);
  }
}

void unpack25519(FieldElem Out, const uint8_t In[32]) {
  for (int I = 0; I < 16; ++I) {
    Out[I] = static_cast<int64_t>(In[2 * I]) +
             (static_cast<int64_t>(In[2 * I + 1]) << 8);
  }
  // RFC 7748 Section 5: clear the most significant bit of u-coordinate.
  Out[15] &= 0x7FFF;
}

void pack25519(uint8_t Out[32], const FieldElem In) {
  FieldElem T;
  FieldElem M;
  for (int I = 0; I < 16; ++I)
    T[I] = In[I];

  carry25519(T);
  carry25519(T);
  carry25519(T);

  for (int J = 0; J < 2; ++J) {
    M[0] = T[0] - 0xFFED;
    for (int I = 1; I < 15; ++I) {
      M[I] = T[I] - 0xFFFF - ((M[I - 1] >> 16) & 1);
      M[I - 1] &= 0xFFFF;
    }
    M[15] = T[15] - 0x7FFF - ((M[14] >> 16) & 1);
    uint8_t Borrow = static_cast<uint8_t>((M[15] >> 16) & 1);
    M[14] &= 0xFFFF;
    cswap(T, M, 1U - Borrow);
  }

  for (int I = 0; I < 16; ++I) {
    Out[2 * I] = static_cast<uint8_t>(T[I] & 0xFF);
    Out[2 * I + 1] = static_cast<uint8_t>((T[I] >> 8) & 0xFF);
  }
}

void feAdd(FieldElem Out, const FieldElem A, const FieldElem B) {
  for (int I = 0; I < 16; ++I)
    Out[I] = A[I] + B[I];
}

void feSub(FieldElem Out, const FieldElem A, const FieldElem B) {
  for (int I = 0; I < 16; ++I)
    Out[I] = A[I] - B[I];
}

void feMul(FieldElem Out, const FieldElem A, const FieldElem B) {
  int64_t Prod[31] = {};
  for (int I = 0; I < 16; ++I) {
    for (int J = 0; J < 16; ++J)
      Prod[I + J] += A[I] * B[J];
  }
  for (int I = 0; I < 15; ++I)
    Prod[I] += 38 * Prod[I + 16];
  for (int I = 0; I < 16; ++I)
    Out[I] = Prod[I];
  carry25519(Out);
  carry25519(Out);
}

void feSq(FieldElem Out, const FieldElem A) { feMul(Out, A, A); }

void feInv(FieldElem Out, const FieldElem In) {
  FieldElem C;
  for (int I = 0; I < 16; ++I)
    C[I] = In[I];
  for (int I = 253; I >= 0; --I) {
    feSq(C, C);
    if (I != 2 && I != 4)
      feMul(C, C, In);
  }
  for (int I = 0; I < 16; ++I)
    Out[I] = C[I];
}

} // namespace

bool x25519ScalarMult(uint8_t Out[32], const uint8_t Scalar[32],
                      const uint8_t Point[32]) {
  uint8_t Clamped[32];
  std::memcpy(Clamped, Scalar, 32);
  Clamped[0] &= 248;
  Clamped[31] &= 127;
  Clamped[31] |= 64;

  FieldElem X1 = {};
  FieldElem X2 = {};
  FieldElem Z2 = {};
  FieldElem X3 = {};
  FieldElem Z3 = {};
  FieldElem A = {};
  FieldElem B = {};
  FieldElem C = {};
  FieldElem D = {};
  FieldElem E = {};
  FieldElem F = {};

  unpack25519(X1, Point);
  for (int I = 0; I < 16; ++I)
    X3[I] = X1[I];
  X2[0] = 1;
  Z3[0] = 1;

  uint8_t Swap = 0;
  for (int Pos = 254; Pos >= 0; --Pos) {
    uint8_t Bit = static_cast<uint8_t>((Clamped[Pos >> 3] >> (Pos & 7)) & 1U);
    Swap ^= Bit;
    cswap(X2, X3, Swap);
    cswap(Z2, Z3, Swap);
    Swap = Bit;

    feAdd(A, X2, Z2);
    feSq(E, A);
    feSub(B, X2, Z2);
    feSq(F, B);
    feSub(C, E, F);
    feAdd(D, X3, Z3);
    feSub(Z3, X3, Z3);
    feMul(D, D, B);
    feMul(Z3, Z3, A);
    feAdd(X3, D, Z3);
    feSub(Z3, D, Z3);
    feSq(X3, X3);
    feSq(Z3, Z3);
    feMul(Z3, Z3, X1);
    feMul(X2, E, F);
    feMul(A, C, ConstA24);
    feAdd(A, A, E);
    feMul(Z2, C, A);
  }

  cswap(X2, X3, Swap);
  cswap(Z2, Z3, Swap);

  feInv(Z2, Z2);
  feMul(X2, X2, Z2);
  pack25519(Out, X2);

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

void x25519ScalarMultBase(uint8_t OutPublic[32], const uint8_t Scalar[32]) {
  static constexpr uint8_t BasePoint[32] = {9};
  (void)x25519ScalarMult(OutPublic, Scalar, BasePoint);
}

} // namespace llvm::vault::detail
