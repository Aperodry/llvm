//===- ChaCha20_SSE2.cpp - 4-block SSE2 ChaCha20 Kernel ---------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "ChaCha20Poly1305.h"

#if defined(_M_X64) || defined(__x86_64__)

#include <emmintrin.h>

namespace llvm::vault::detail {

namespace {

inline __m128i rotl32SSE2(__m128i X, int N) {
  return _mm_or_si128(_mm_slli_epi32(X, N), _mm_srli_epi32(X, 32 - N));
}

inline __m128i rotl16SSE2(__m128i X) {
  return _mm_shufflelo_epi16(_mm_shufflehi_epi16(X, 0xB1), 0xB1);
}

inline void quarterRoundSSE2(__m128i &A, __m128i &B, __m128i &C, __m128i &D) {
  A = _mm_add_epi32(A, B);
  D = _mm_xor_si128(D, A);
  D = rotl16SSE2(D);

  C = _mm_add_epi32(C, D);
  B = _mm_xor_si128(B, C);
  B = rotl32SSE2(B, 12);

  A = _mm_add_epi32(A, B);
  D = _mm_xor_si128(D, A);
  D = rotl32SSE2(D, 8);

  C = _mm_add_epi32(C, D);
  B = _mm_xor_si128(B, C);
  B = rotl32SSE2(B, 7);
}

inline void transposeAndXor4(__m128i R0, __m128i R1, __m128i R2, __m128i R3,
                             const uint8_t *In, uint8_t *Out, size_t Offset) {
  __m128i T0 = _mm_unpacklo_epi32(R0, R1);
  __m128i T1 = _mm_unpackhi_epi32(R0, R1);
  __m128i T2 = _mm_unpacklo_epi32(R2, R3);
  __m128i T3 = _mm_unpackhi_epi32(R2, R3);

  __m128i B0 = _mm_unpacklo_epi64(T0, T2);
  __m128i B1 = _mm_unpackhi_epi64(T0, T2);
  __m128i B2 = _mm_unpacklo_epi64(T1, T3);
  __m128i B3 = _mm_unpackhi_epi64(T1, T3);

  auto XorStore = [&](size_t BlockIdx, __m128i KS) {
    size_t Pos = BlockIdx * 64 + Offset;
    __m128i Src = _mm_loadu_si128(reinterpret_cast<const __m128i *>(In + Pos));
    _mm_storeu_si128(reinterpret_cast<__m128i *>(Out + Pos),
                     _mm_xor_si128(Src, KS));
  };

  XorStore(0, B0);
  XorStore(1, B1);
  XorStore(2, B2);
  XorStore(3, B3);
}

} // namespace

size_t chacha20XorBlocksSSE2(const uint32_t Key[8], const uint32_t Nonce[3],
                             uint32_t Counter, const uint8_t *In, uint8_t *Out,
                             size_t Len) {
  const size_t BatchBytes = 256; // 4 * 64 bytes
  size_t Processed = 0;

  const __m128i C0 = _mm_set1_epi32(static_cast<int>(0x61707865));
  const __m128i C1 = _mm_set1_epi32(static_cast<int>(0x3320646e));
  const __m128i C2 = _mm_set1_epi32(static_cast<int>(0x79622d32));
  const __m128i C3 = _mm_set1_epi32(static_cast<int>(0x6b206574));

  const __m128i K0 = _mm_set1_epi32(static_cast<int>(Key[0]));
  const __m128i K1 = _mm_set1_epi32(static_cast<int>(Key[1]));
  const __m128i K2 = _mm_set1_epi32(static_cast<int>(Key[2]));
  const __m128i K3 = _mm_set1_epi32(static_cast<int>(Key[3]));
  const __m128i K4 = _mm_set1_epi32(static_cast<int>(Key[4]));
  const __m128i K5 = _mm_set1_epi32(static_cast<int>(Key[5]));
  const __m128i K6 = _mm_set1_epi32(static_cast<int>(Key[6]));
  const __m128i K7 = _mm_set1_epi32(static_cast<int>(Key[7]));

  const __m128i N0 = _mm_set1_epi32(static_cast<int>(Nonce[0]));
  const __m128i N1 = _mm_set1_epi32(static_cast<int>(Nonce[1]));
  const __m128i N2 = _mm_set1_epi32(static_cast<int>(Nonce[2]));

  while (Len - Processed >= BatchBytes) {
    __m128i CtrVec = _mm_set_epi32(
        static_cast<int>(Counter + 3), static_cast<int>(Counter + 2),
        static_cast<int>(Counter + 1), static_cast<int>(Counter));

    __m128i X0 = C0, X1 = C1, X2 = C2, X3 = C3;
    __m128i X4 = K0, X5 = K1, X6 = K2, X7 = K3;
    __m128i X8 = K4, X9 = K5, X10 = K6, X11 = K7;
    __m128i X12 = CtrVec, X13 = N0, X14 = N1, X15 = N2;

    for (int Round = 0; Round < 10; ++Round) {
      quarterRoundSSE2(X0, X4, X8, X12);
      quarterRoundSSE2(X1, X5, X9, X13);
      quarterRoundSSE2(X2, X6, X10, X14);
      quarterRoundSSE2(X3, X7, X11, X15);

      quarterRoundSSE2(X0, X5, X10, X15);
      quarterRoundSSE2(X1, X6, X11, X12);
      quarterRoundSSE2(X2, X7, X8, X13);
      quarterRoundSSE2(X3, X4, X9, X14);
    }

    X0 = _mm_add_epi32(X0, C0);
    X1 = _mm_add_epi32(X1, C1);
    X2 = _mm_add_epi32(X2, C2);
    X3 = _mm_add_epi32(X3, C3);
    X4 = _mm_add_epi32(X4, K0);
    X5 = _mm_add_epi32(X5, K1);
    X6 = _mm_add_epi32(X6, K2);
    X7 = _mm_add_epi32(X7, K3);
    X8 = _mm_add_epi32(X8, K4);
    X9 = _mm_add_epi32(X9, K5);
    X10 = _mm_add_epi32(X10, K6);
    X11 = _mm_add_epi32(X11, K7);
    X12 = _mm_add_epi32(X12, CtrVec);
    X13 = _mm_add_epi32(X13, N0);
    X14 = _mm_add_epi32(X14, N1);
    X15 = _mm_add_epi32(X15, N2);

    const uint8_t *CurIn = In + Processed;
    uint8_t *CurOut = Out + Processed;

    transposeAndXor4(X0, X1, X2, X3, CurIn, CurOut, 0);
    transposeAndXor4(X4, X5, X6, X7, CurIn, CurOut, 16);
    transposeAndXor4(X8, X9, X10, X11, CurIn, CurOut, 32);
    transposeAndXor4(X12, X13, X14, X15, CurIn, CurOut, 48);

    Counter += 4;
    Processed += BatchBytes;
  }

  return Processed;
}

} // namespace llvm::vault::detail

#endif
