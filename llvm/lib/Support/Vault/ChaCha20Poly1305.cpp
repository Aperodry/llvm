//===- ChaCha20Poly1305.cpp - RFC 8439 AEAD & Runtime Dispatch --*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "ChaCha20Poly1305.h"
#include "llvm/Support/VaultCrypto.h"
#include <algorithm>
#include <cstring>

#if defined(_M_X64) || defined(__x86_64__)
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#endif

namespace llvm::vault::detail {

namespace {

inline uint32_t read32LE(const uint8_t *P) {
  return uint32_t(P[0]) | (uint32_t(P[1]) << 8) | (uint32_t(P[2]) << 16) |
         (uint32_t(P[3]) << 24);
}

inline uint64_t read64LE(const uint8_t *P) {
  return uint64_t(P[0]) | (uint64_t(P[1]) << 8) | (uint64_t(P[2]) << 16) |
         (uint64_t(P[3]) << 24) | (uint64_t(P[4]) << 32) |
         (uint64_t(P[5]) << 40) | (uint64_t(P[6]) << 48) |
         (uint64_t(P[7]) << 56);
}

inline void write32LE(uint8_t *P, uint32_t V) {
  P[0] = uint8_t(V);
  P[1] = uint8_t(V >> 8);
  P[2] = uint8_t(V >> 16);
  P[3] = uint8_t(V >> 24);
}

inline void write64LE(uint8_t *P, uint64_t V) {
  P[0] = uint8_t(V);
  P[1] = uint8_t(V >> 8);
  P[2] = uint8_t(V >> 16);
  P[3] = uint8_t(V >> 24);
  P[4] = uint8_t(V >> 32);
  P[5] = uint8_t(V >> 40);
  P[6] = uint8_t(V >> 48);
  P[7] = uint8_t(V >> 56);
}

inline uint32_t rotl32(uint32_t X, int N) { return (X << N) | (X >> (32 - N)); }

inline void quarterRound(uint32_t &A, uint32_t &B, uint32_t &C, uint32_t &D) {
  A += B;
  D ^= A;
  D = rotl32(D, 16);
  C += D;
  B ^= C;
  B = rotl32(B, 12);
  A += B;
  D ^= A;
  D = rotl32(D, 8);
  C += D;
  B ^= C;
  B = rotl32(B, 7);
}

void chacha20Block(const uint32_t Key[8], const uint32_t Nonce[3],
                   uint32_t Counter, uint8_t Out[64]) {
  uint32_t State[16] = {
      0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U, Key[0], Key[1],
      Key[2],      Key[3],      Key[4],      Key[5],      Key[6], Key[7],
      Counter,     Nonce[0],    Nonce[1],    Nonce[2],
  };

  uint32_t X[16];
  std::memcpy(X, State, sizeof(X));

  for (int Round = 0; Round < 10; ++Round) {
    quarterRound(X[0], X[4], X[8], X[12]);
    quarterRound(X[1], X[5], X[9], X[13]);
    quarterRound(X[2], X[6], X[10], X[14]);
    quarterRound(X[3], X[7], X[11], X[15]);

    quarterRound(X[0], X[5], X[10], X[15]);
    quarterRound(X[1], X[6], X[11], X[12]);
    quarterRound(X[2], X[7], X[8], X[13]);
    quarterRound(X[3], X[4], X[9], X[14]);
  }

  for (int I = 0; I < 16; ++I)
    write32LE(Out + I * 4, X[I] + State[I]);

  secureZeroMemory(X, sizeof(X));
}

// 128-bit unsigned multiplication/addition helpers without compiler extensions
// when building on MSVC.
struct U128 {
  uint64_t Lo = 0;
  uint64_t Hi = 0;
};

inline U128 mul64(uint64_t A, uint64_t B) {
#if defined(_MSC_VER) && defined(_M_X64)
  U128 R;
  R.Lo = _umul128(A, B, &R.Hi);
  return R;
#elif defined(__SIZEOF_INT128__)
  unsigned __int128 P =
      static_cast<unsigned __int128>(A) * static_cast<unsigned __int128>(B);
  return {static_cast<uint64_t>(P), static_cast<uint64_t>(P >> 64)};
#else
  uint64_t ALo = uint32_t(A);
  uint64_t AHi = A >> 32;
  uint64_t BLo = uint32_t(B);
  uint64_t BHi = B >> 32;

  uint64_t P0 = ALo * BLo;
  uint64_t P1 = ALo * BHi;
  uint64_t P2 = AHi * BLo;
  uint64_t P3 = AHi * BHi;

  uint64_t Mid = (P0 >> 32) + uint32_t(P1) + uint32_t(P2);
  U128 R;
  R.Lo = (P0 & 0xffffffffULL) | (Mid << 32);
  R.Hi = P3 + (P1 >> 32) + (P2 >> 32) + (Mid >> 32);
  return R;
#endif
}

inline U128 add128(U128 A, U128 B) {
  U128 R;
  R.Lo = A.Lo + B.Lo;
  R.Hi = A.Hi + B.Hi + (R.Lo < A.Lo ? 1ULL : 0ULL);
  return R;
}

inline U128 add128U64(U128 A, uint64_t B) {
  U128 R;
  R.Lo = A.Lo + B;
  R.Hi = A.Hi + (R.Lo < A.Lo ? 1ULL : 0ULL);
  return R;
}

inline uint64_t shr128(U128 A, unsigned Shift) {
  return (A.Lo >> Shift) | (A.Hi << (64 - Shift));
}

class Poly1305State {
public:
  explicit Poly1305State(const uint8_t Otk[32]) {
    uint64_t T0 = read64LE(Otk + 0);
    uint64_t T1 = read64LE(Otk + 8);

    // Clamp r per RFC 8439 section 2.5 and split into 44/44/42-bit limbs.
    T0 &= 0x0ffffffc0fffffffULL;
    T1 &= 0x0ffffffc0ffffffcULL;

    R0 = T0 & 0xfffffffffffULL;
    R1 = ((T0 >> 44) | (T1 << 20)) & 0xfffffffffffULL;
    R2 = (T1 >> 24) & 0x3ffffffffffULL;

    Pad0 = read64LE(Otk + 16);
    Pad1 = read64LE(Otk + 24);
  }

  ~Poly1305State() {
    secureZeroMemory(&R0, sizeof(R0));
    secureZeroMemory(&R1, sizeof(R1));
    secureZeroMemory(&R2, sizeof(R2));
    secureZeroMemory(&H0, sizeof(H0));
    secureZeroMemory(&H1, sizeof(H1));
    secureZeroMemory(&H2, sizeof(H2));
    secureZeroMemory(&Pad0, sizeof(Pad0));
    secureZeroMemory(&Pad1, sizeof(Pad1));
  }

  void update(const uint8_t *Data, size_t Len) {
    if (Len == 0)
      return;

    if (Leftover > 0) {
      size_t Want = std::min(Len, size_t(16) - Leftover);
      std::memcpy(Buffer + Leftover, Data, Want);
      Data += Want;
      Len -= Want;
      Leftover += Want;
      if (Leftover < 16)
        return;
      processBlocks(Buffer, 16, /*IsFinal=*/false);
      Leftover = 0;
    }

    if (Len >= 16) {
      size_t FullBytes = Len & ~size_t(15);
      processBlocks(Data, FullBytes, /*IsFinal=*/false);
      Data += FullBytes;
      Len -= FullBytes;
    }

    if (Len > 0) {
      std::memcpy(Buffer, Data, Len);
      Leftover = Len;
    }
  }

  void updatePad16(size_t Len) {
    static constexpr uint8_t Zeroes[16] = {};
    size_t Rem = Len & 15;
    if (Rem != 0)
      update(Zeroes, 16 - Rem);
  }

  void finish(uint8_t OutTag[16]) {
    if (Leftover > 0) {
      Buffer[Leftover] = 1;
      for (size_t I = Leftover + 1; I < 16; ++I)
        Buffer[I] = 0;
      processBlocks(Buffer, 16, /*IsFinal=*/true);
      Leftover = 0;
    }

    constexpr uint64_t Mask44 = 0xfffffffffffULL;
    constexpr uint64_t Mask42 = 0x3ffffffffffULL;

    uint64_t C = H1 >> 44;
    H1 &= Mask44;
    H2 += C;
    C = H2 >> 42;
    H2 &= Mask42;
    H0 += C * 5;
    C = H0 >> 44;
    H0 &= Mask44;
    H1 += C;
    C = H1 >> 44;
    H1 &= Mask44;
    H2 += C;
    C = H2 >> 42;
    H2 &= Mask42;
    H0 += C * 5;
    C = H0 >> 44;
    H0 &= Mask44;
    H1 += C;

    // Constant-time conditional subtraction of (2^130 - 5).
    uint64_t G0 = H0 + 5;
    C = G0 >> 44;
    G0 &= Mask44;
    uint64_t G1 = H1 + C;
    C = G1 >> 44;
    G1 &= Mask44;
    uint64_t G2 = H2 + C - (uint64_t(1) << 42);

    uint64_t Mask = (G2 >> 63) - 1;
    H0 = (H0 & ~Mask) | (G0 & Mask);
    H1 = (H1 & ~Mask) | (G1 & Mask);
    H2 = (H2 & ~Mask) | (G2 & Mask);

    uint64_t Lo = H0 | (H1 << 44);
    uint64_t Hi = (H1 >> 20) | (H2 << 24);

    U128 F0 = add128U64(U128{Lo, 0}, Pad0);
    U128 F1 = add128U64(U128{Hi, 0}, Pad1);
    F1 = add128U64(F1, F0.Hi);

    write64LE(OutTag + 0, F0.Lo);
    write64LE(OutTag + 8, F1.Lo);
  }

private:
  void processBlocks(const uint8_t *Data, size_t Bytes, bool IsFinal) {
    constexpr uint64_t Mask44 = 0xfffffffffffULL;
    constexpr uint64_t Mask42 = 0x3ffffffffffULL;
    const uint64_t HiBit = IsFinal ? 0ULL : (uint64_t(1) << 40);
    const uint64_t S1 = R1 * 20;
    const uint64_t S2 = R2 * 20;

    for (size_t Off = 0; Off < Bytes; Off += 16) {
      uint64_t T0 = read64LE(Data + Off + 0);
      uint64_t T1 = read64LE(Data + Off + 8);

      H0 += T0 & Mask44;
      H1 += ((T0 >> 44) | (T1 << 20)) & Mask44;
      H2 += ((T1 >> 24) & Mask42) | HiBit;

      U128 D0 = add128(add128(mul64(H0, R0), mul64(H1, S2)), mul64(H2, S1));
      U128 D1 = add128(add128(mul64(H0, R1), mul64(H1, R0)), mul64(H2, S2));
      U128 D2 = add128(add128(mul64(H0, R2), mul64(H1, R1)), mul64(H2, R0));

      uint64_t C = shr128(D0, 44);
      H0 = D0.Lo & Mask44;
      D1 = add128U64(D1, C);

      C = shr128(D1, 44);
      H1 = D1.Lo & Mask44;
      D2 = add128U64(D2, C);

      C = shr128(D2, 42);
      H2 = D2.Lo & Mask42;
      H0 += C * 5;
      C = H0 >> 44;
      H0 &= Mask44;
      H1 += C;
    }
  }

  uint64_t R0 = 0, R1 = 0, R2 = 0;
  uint64_t H0 = 0, H1 = 0, H2 = 0;
  uint64_t Pad0 = 0, Pad1 = 0;
  uint8_t Buffer[16] = {};
  size_t Leftover = 0;
};

#if defined(_M_X64) || defined(__x86_64__)
bool detectAVX2Support() {
#if defined(_MSC_VER)
  int Info[4] = {};
  __cpuid(Info, 0);
  if (Info[0] < 7)
    return false;
  __cpuid(Info, 1);
  // Check OSXSAVE (ECX bit 27) and AVX (ECX bit 28).
  if ((Info[2] & ((1 << 27) | (1 << 28))) != ((1 << 27) | (1 << 28)))
    return false;
  if ((_xgetbv(0) & 0x6ULL) != 0x6ULL)
    return false;
  __cpuidex(Info, 7, 0);
  return (Info[1] & (1 << 5)) != 0;
#else
  unsigned MaxLeaf = __get_cpuid_max(0, nullptr);
  if (MaxLeaf < 7)
    return false;
  unsigned EAX = 0, EBX = 0, ECX = 0, EDX = 0;
  if (!__get_cpuid(1, &EAX, &EBX, &ECX, &EDX))
    return false;
  if ((ECX & ((1U << 27) | (1U << 28))) != ((1U << 27) | (1U << 28)))
    return false;
  unsigned XcrLo = 0, XcrHi = 0;
  __asm__ volatile("xgetbv" : "=a"(XcrLo), "=d"(XcrHi) : "c"(0));
  if ((XcrLo & 0x6U) != 0x6U)
    return false;
  if (!__get_cpuid_count(7, 0, &EAX, &EBX, &ECX, &EDX))
    return false;
  return (EBX & (1U << 5)) != 0;
#endif
}
#endif

} // namespace

ChaCha20ImplKind getActiveChaCha20Impl() {
#if defined(_M_X64) || defined(__x86_64__)
  static const ChaCha20ImplKind Cached =
      detectAVX2Support() ? ChaCha20ImplKind::AVX2 : ChaCha20ImplKind::SSE2;
  return Cached;
#else
  return ChaCha20ImplKind::Portable;
#endif
}

void chacha20XorPortable(const uint32_t Key[8], const uint32_t Nonce[3],
                         uint32_t Counter, const uint8_t *In, uint8_t *Out,
                         size_t Len) {
  uint8_t Keystream[64];
  size_t Offset = 0;
  while (Offset < Len) {
    chacha20Block(Key, Nonce, Counter++, Keystream);
    size_t Todo = std::min(size_t(64), Len - Offset);
    for (size_t I = 0; I < Todo; ++I)
      Out[Offset + I] = In[Offset + I] ^ Keystream[I];
    Offset += Todo;
  }
  secureZeroMemory(Keystream, sizeof(Keystream));
}

void chacha20Xor(const uint8_t Key[32], const uint8_t Nonce[12],
                 uint32_t Counter, const uint8_t *In, uint8_t *Out, size_t Len,
                 ChaCha20ImplKind Impl) {
  if (Len == 0)
    return;

  uint32_t K[8];
  uint32_t N[3];
  for (int I = 0; I < 8; ++I)
    K[I] = read32LE(Key + I * 4);
  for (int I = 0; I < 3; ++I)
    N[I] = read32LE(Nonce + I * 4);

  size_t Done = 0;
#if defined(_M_X64) || defined(__x86_64__)
  if (Impl == ChaCha20ImplKind::AVX2 && Len >= 512) {
    Done = chacha20XorBlocksAVX2(K, N, Counter, In, Out, Len);
    Counter += static_cast<uint32_t>(Done / 64);
  }
  if ((Impl == ChaCha20ImplKind::AVX2 || Impl == ChaCha20ImplKind::SSE2) &&
      (Len - Done) >= 256) {
    size_t SSE2Done =
        chacha20XorBlocksSSE2(K, N, Counter, In + Done, Out + Done, Len - Done);
    Done += SSE2Done;
    Counter += static_cast<uint32_t>(SSE2Done / 64);
  }
#else
  (void)Impl;
#endif

  if (Done < Len)
    chacha20XorPortable(K, N, Counter, In + Done, Out + Done, Len - Done);

  secureZeroMemory(K, sizeof(K));
  secureZeroMemory(N, sizeof(N));
}

void poly1305RawMac(const uint8_t Otk[32], const uint8_t *Data, size_t Len,
                    uint8_t OutTag[16]) {
  Poly1305State State(Otk);
  if (Len > 0)
    State.update(Data, Len);
  State.finish(OutTag);
}

void poly1305Mac(const uint8_t Otk[32], const uint8_t *AAD, size_t AADLen,
                 const uint8_t *Ciphertext, size_t CipherLen,
                 uint8_t OutTag[16]) {
  Poly1305State State(Otk);
  if (AADLen > 0) {
    State.update(AAD, AADLen);
    State.updatePad16(AADLen);
  }
  if (CipherLen > 0) {
    State.update(Ciphertext, CipherLen);
    State.updatePad16(CipherLen);
  }
  uint8_t Lengths[16];
  write64LE(Lengths + 0, static_cast<uint64_t>(AADLen));
  write64LE(Lengths + 8, static_cast<uint64_t>(CipherLen));
  State.update(Lengths, sizeof(Lengths));
  State.finish(OutTag);
}

void chacha20Poly1305Encrypt(const uint8_t Key[32], const uint8_t Nonce[12],
                             const uint8_t *AAD, size_t AADLen,
                             const uint8_t *Plaintext, size_t Len,
                             uint8_t *OutCiphertext, uint8_t OutTag[16]) {
  uint8_t Otk[64] = {};
  uint32_t K[8];
  uint32_t N[3];
  for (int I = 0; I < 8; ++I)
    K[I] = read32LE(Key + I * 4);
  for (int I = 0; I < 3; ++I)
    N[I] = read32LE(Nonce + I * 4);

  chacha20Block(K, N, 0, Otk);
  secureZeroMemory(K, sizeof(K));
  secureZeroMemory(N, sizeof(N));

  chacha20Xor(Key, Nonce, 1, Plaintext, OutCiphertext, Len,
              getActiveChaCha20Impl());
  poly1305Mac(Otk, AAD, AADLen, OutCiphertext, Len, OutTag);
  secureZeroMemory(Otk, sizeof(Otk));
}

bool chacha20Poly1305Decrypt(const uint8_t Key[32], const uint8_t Nonce[12],
                             const uint8_t *AAD, size_t AADLen,
                             const uint8_t *Ciphertext, size_t Len,
                             const uint8_t Tag[16], uint8_t *OutPlaintext) {
  uint8_t Otk[64] = {};
  uint32_t K[8];
  uint32_t N[3];
  for (int I = 0; I < 8; ++I)
    K[I] = read32LE(Key + I * 4);
  for (int I = 0; I < 3; ++I)
    N[I] = read32LE(Nonce + I * 4);

  chacha20Block(K, N, 0, Otk);
  secureZeroMemory(K, sizeof(K));
  secureZeroMemory(N, sizeof(N));

  uint8_t ComputedTag[16];
  poly1305Mac(Otk, AAD, AADLen, Ciphertext, Len, ComputedTag);
  secureZeroMemory(Otk, sizeof(Otk));

  uint8_t Diff = 0;
  for (size_t I = 0; I < 16; ++I)
    Diff |= ComputedTag[I] ^ Tag[I];
  secureZeroMemory(ComputedTag, sizeof(ComputedTag));

  if (Diff != 0) {
    if (Len > 0 && OutPlaintext)
      secureZeroMemory(OutPlaintext, Len);
    return false;
  }

  chacha20Xor(Key, Nonce, 1, Ciphertext, OutPlaintext, Len,
              getActiveChaCha20Impl());
  return true;
}

} // namespace llvm::vault::detail
