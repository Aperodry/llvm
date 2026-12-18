//===- ChaCha20Poly1305.h - Internal RFC 8439 AEAD Interface ----*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_LIB_SUPPORT_VAULT_CHACHA20POLY1305_H
#define LLVM_LIB_SUPPORT_VAULT_CHACHA20POLY1305_H

#include "llvm/Support/Compiler.h"
#include <cstddef>
#include <cstdint>

namespace llvm::vault::detail {

enum class ChaCha20ImplKind {
  Portable,
  SSE2,
  AVX2,
};

/// Select the fastest ChaCha20 implementation supported by host CPU & OS.
LLVM_ABI ChaCha20ImplKind getActiveChaCha20Impl();

/// XOR \p Len bytes using RFC 8439 ChaCha20 starting at block \p Counter.
LLVM_ABI void chacha20Xor(const uint8_t Key[32], const uint8_t Nonce[12],
                          uint32_t Counter, const uint8_t *In, uint8_t *Out,
                          size_t Len, ChaCha20ImplKind Impl);

/// Portable single-block ChaCha20 XOR used directly in tests and as tail
/// handler.
LLVM_ABI void chacha20XorPortable(const uint32_t Key[8],
                                  const uint32_t Nonce[3], uint32_t Counter,
                                  const uint8_t *In, uint8_t *Out, size_t Len);

#if defined(_M_X64) || defined(__x86_64__)
/// Process multiples of 4 blocks (256 bytes) using SSE2. Returns bytes handled.
LLVM_ABI size_t chacha20XorBlocksSSE2(const uint32_t Key[8],
                                      const uint32_t Nonce[3], uint32_t Counter,
                                      const uint8_t *In, uint8_t *Out,
                                      size_t Len);

/// Process multiples of 8 blocks (512 bytes) using AVX2. Returns bytes handled.
LLVM_ABI size_t chacha20XorBlocksAVX2(const uint32_t Key[8],
                                      const uint32_t Nonce[3], uint32_t Counter,
                                      const uint8_t *In, uint8_t *Out,
                                      size_t Len);
#endif

/// Compute raw RFC 8439 Section 2.5 Poly1305 MAC over \p Data.
LLVM_ABI void poly1305RawMac(const uint8_t Otk[32], const uint8_t *Data,
                             size_t Len, uint8_t OutTag[16]);

/// Compute RFC 8439 AEAD Poly1305 MAC over AAD and Ciphertext using 32-byte
/// OTK.
LLVM_ABI void poly1305Mac(const uint8_t Otk[32], const uint8_t *AAD,
                          size_t AADLen, const uint8_t *Ciphertext,
                          size_t CipherLen, uint8_t OutTag[16]);

/// RFC 8439 AEAD ChaCha20-Poly1305 encrypt (Plaintext == Ciphertext alias OK).
LLVM_ABI void chacha20Poly1305Encrypt(const uint8_t Key[32],
                                      const uint8_t Nonce[12],
                                      const uint8_t *AAD, size_t AADLen,
                                      const uint8_t *Plaintext, size_t Len,
                                      uint8_t *OutCiphertext,
                                      uint8_t OutTag[16]);

/// RFC 8439 AEAD ChaCha20-Poly1305 decrypt & authenticate.
/// Returns true on tag match, false on authentication failure (clears Out).
LLVM_ABI bool chacha20Poly1305Decrypt(const uint8_t Key[32],
                                      const uint8_t Nonce[12],
                                      const uint8_t *AAD, size_t AADLen,
                                      const uint8_t *Ciphertext, size_t Len,
                                      const uint8_t Tag[16],
                                      uint8_t *OutPlaintext);

} // namespace llvm::vault::detail

#endif // LLVM_LIB_SUPPORT_VAULT_CHACHA20POLY1305_H
