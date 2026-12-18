//===- VaultKeyStore.cpp - Split Embedded Secret Key Store ------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// Compiled ONLY into private decryption target LLVMVaultDecrypt (never linked
// into LLVMSupport, llvm-vault.exe, or non-compiler tools). Reconstructs the
// 32-byte X25519 secret key onto a caller-owned stack buffer from immediate
// switch-encoded masked shares so no contiguous share arrays reside in .rdata
// and Arkari -irobf-cie/-irobf-indbr/-irobf-fla passes can encrypt every share.
//
//===----------------------------------------------------------------------===//

#include "llvm/Support/Compiler.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/VaultCrypto.h"

namespace llvm::vault::detail {

namespace {

#include "VaultEmbeddedSecretKey.inc"

inline uint64_t rotl64(uint64_t V, unsigned R) {
  return (V << R) | (V >> (64U - R));
}

LLVM_ATTRIBUTE_NOINLINE uint64_t loadShareA(unsigned Index) {
  volatile unsigned Idx = Index;
  switch (Idx & 3U) {
  case 0:
    return SecretShareA[0];
  case 1:
    return SecretShareA[1];
  case 2:
    return SecretShareA[2];
  default:
    return SecretShareA[3];
  }
}

LLVM_ATTRIBUTE_NOINLINE uint64_t loadMaskA(unsigned Index) {
  volatile unsigned Idx = Index;
  switch (Idx & 3U) {
  case 0:
    return SecretMaskA[0];
  case 1:
    return SecretMaskA[1];
  case 2:
    return SecretMaskA[2];
  default:
    return SecretMaskA[3];
  }
}

LLVM_ATTRIBUTE_NOINLINE uint64_t loadShareB(unsigned Index) {
  volatile unsigned Idx = Index;
  switch (Idx & 3U) {
  case 0:
    return SecretShareB[0];
  case 1:
    return SecretShareB[1];
  case 2:
    return SecretShareB[2];
  default:
    return SecretShareB[3];
  }
}

LLVM_ATTRIBUTE_NOINLINE uint64_t loadShareC(unsigned Index) {
  volatile unsigned Idx = Index;
  switch (Idx & 3U) {
  case 0:
    return SecretShareC[0];
  case 1:
    return SecretShareC[1];
  case 2:
    return SecretShareC[2];
  default:
    return SecretShareC[3];
  }
}

LLVM_ATTRIBUTE_NOINLINE unsigned loadRot(unsigned Index) {
  volatile unsigned Idx = Index;
  switch (Idx & 3U) {
  case 0:
    return SecretRot[0];
  case 1:
    return SecretRot[1];
  case 2:
    return SecretRot[2];
  default:
    return SecretRot[3];
  }
}

LLVM_ATTRIBUTE_NOINLINE uint64_t reconstructWord(unsigned Index) {
  uint64_t A = loadShareA(Index);
  uint64_t M = loadMaskA(Index);
  uint64_t B = loadShareB(Index);
  uint64_t C = loadShareC(Index);
  unsigned R = loadRot(Index);
  uint64_t Word = ((A ^ M) - rotl64(B, R)) ^ C;
  secureZeroMemory(&A, sizeof(A));
  secureZeroMemory(&M, sizeof(M));
  secureZeroMemory(&B, sizeof(B));
  secureZeroMemory(&C, sizeof(C));
  return Word;
}

} // namespace

void reconstructEmbeddedSecretKey(uint8_t OutSK[VaultKeySize]) {
  for (unsigned I = 0; I < 4; ++I) {
    uint64_t Word = reconstructWord(I);
    support::endian::write64le(OutSK + I * 8, Word);
    secureZeroMemory(&Word, sizeof(Word));
  }
}

} // namespace llvm::vault::detail
