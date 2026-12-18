//===- ChaCha20_AVX2.cpp - 8-block AVX2 ChaCha20 Kernel ---------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "ChaCha20Poly1305.h"

#if defined(_M_X64) || defined(__x86_64__)

#include <immintrin.h>

namespace llvm::vault::detail {

namespace {

inline __m256i rotl32AVX2(__m256i X, int N) {
  return _mm256_or_si256(_mm256_slli_epi32(X, N), _mm256_srli_epi32(X, 32 - N));
}

inline void quarterRoundAVX2(__m256i &A, __m256i &B, __m256i &C, __m256i &D,
                             __m256i Rot16Mask, __m256i Rot8Mask) {
  A = _mm256_add_epi32(A, B);
  D = _mm256_xor_si256(D, A);
  D = _mm256_shuffle_epi8(D, Rot16Mask);

  C = _mm256_add_epi32(C, D);
  B = _mm256_xor_si256(B, C);
  B = rotl32AVX2(B, 12);

  A = _mm256_add_epi32(A, B);
  D = _mm256_xor_si256(D, A);
  D = _mm256_shuffle_epi8(D, Rot8Mask);

  C = _mm256_add_epi32(C, D);
  B = _mm256_xor_si256(B, C);
  B = rotl32AVX2(B, 7);
}

inline void transposeHalfPair(__m256i R0, __m256i R1, __m256i R2, __m256i R3,
                              __m256i R4, __m256i R5, __m256i R6, __m256i R7,
                              const uint8_t *In, uint8_t *Out, size_t HalfOff) {
  // Transpose first 4 words within each 128-bit lane -> blocks {0,4}, {1,5},
  // {2,6}, {3,7}.
  __m256i T0 = _mm256_unpacklo_epi32(R0, R1);
  __m256i T1 = _mm256_unpackhi_epi32(R0, R1);
  __m256i T2 = _mm256_unpacklo_epi32(R2, R3);
  __m256i T3 = _mm256_unpackhi_epi32(R2, R3);

  __m256i G0_04 = _mm256_unpacklo_epi64(T0, T2);
  __m256i G0_15 = _mm256_unpackhi_epi64(T0, T2);
  __m256i G0_26 = _mm256_unpacklo_epi64(T1, T3);
  __m256i G0_37 = _mm256_unpackhi_epi64(T1, T3);

  // Transpose second 4 words within each 128-bit lane.
  __m256i U0 = _mm256_unpacklo_epi32(R4, R5);
  __m256i U1 = _mm256_unpackhi_epi32(R4, R5);
  __m256i U2 = _mm256_unpacklo_epi32(R6, R7);
  __m256i U3 = _mm256_unpackhi_epi32(R6, R7);

  __m256i G1_04 = _mm256_unpacklo_epi64(U0, U2);
  __m256i G1_15 = _mm256_unpackhi_epi64(U0, U2);
  __m256i G1_26 = _mm256_unpacklo_epi64(U1, U3);
  __m256i G1_37 = _mm256_unpackhi_epi64(U1, U3);

  auto CombineXorStore = [&](size_t BlkLo, size_t BlkHi, __m256i A, __m256i B) {
    __m256i KS0 = _mm256_permute2x128_si256(A, B, 0x20);
    __m256i KS1 = _mm256_permute2x128_si256(A, B, 0x31);

    size_t Pos0 = BlkLo * 64 + HalfOff;
    size_t Pos1 = BlkHi * 64 + HalfOff;

    __m256i Src0 =
        _mm256_loadu_si256(reinterpret_cast<const __m256i *>(In + Pos0));
    __m256i Src1 =
        _mm256_loadu_si256(reinterpret_cast<const __m256i *>(In + Pos1));

    _mm256_storeu_si256(reinterpret_cast<__m256i *>(Out + Pos0),
                        _mm256_xor_si256(Src0, KS0));
    _mm256_storeu_si256(reinterpret_cast<__m256i *>(Out + Pos1),
                        _mm256_xor_si256(Src1, KS1));
  };

  CombineXorStore(0, 4, G0_04, G1_04);
  CombineXorStore(1, 5, G0_15, G1_15);
  CombineXorStore(2, 6, G0_26, G1_26);
  CombineXorStore(3, 7, G0_37, G1_37);
}

} // namespace

size_t chacha20XorBlocksAVX2(const uint32_t Key[8], const uint32_t Nonce[3],
                             uint32_t Counter, const uint8_t *In, uint8_t *Out,
                             size_t Len) {
  const size_t BatchBytes = 512; // 8 * 64 bytes
  size_t Processed = 0;

  const __m256i Rot16Mask =
      _mm256_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2,
                       3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
  const __m256i Rot8Mask =
      _mm256_setr_epi8(3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14, 3,
                       0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14);

  const __m256i C0 = _mm256_set1_epi32(static_cast<int>(0x61707865));
  const __m256i C1 = _mm256_set1_epi32(static_cast<int>(0x3320646e));
  const __m256i C2 = _mm256_set1_epi32(static_cast<int>(0x79622d32));
  const __m256i C3 = _mm256_set1_epi32(static_cast<int>(0x6b206574));

  const __m256i K0 = _mm256_set1_epi32(static_cast<int>(Key[0]));
  const __m256i K1 = _mm256_set1_epi32(static_cast<int>(Key[1]));
  const __m256i K2 = _mm256_set1_epi32(static_cast<int>(Key[2]));
  const __m256i K3 = _mm256_set1_epi32(static_cast<int>(Key[3]));
  const __m256i K4 = _mm256_set1_epi32(static_cast<int>(Key[4]));
  const __m256i K5 = _mm256_set1_epi32(static_cast<int>(Key[5]));
  const __m256i K6 = _mm256_set1_epi32(static_cast<int>(Key[6]));
  const __m256i K7 = _mm256_set1_epi32(static_cast<int>(Key[7]));

  const __m256i N0 = _mm256_set1_epi32(static_cast<int>(Nonce[0]));
  const __m256i N1 = _mm256_set1_epi32(static_cast<int>(Nonce[1]));
  const __m256i N2 = _mm256_set1_epi32(static_cast<int>(Nonce[2]));

  while (Len - Processed >= BatchBytes) {
    __m256i CtrVec = _mm256_set_epi32(
        static_cast<int>(Counter + 7), static_cast<int>(Counter + 6),
        static_cast<int>(Counter + 5), static_cast<int>(Counter + 4),
        static_cast<int>(Counter + 3), static_cast<int>(Counter + 2),
        static_cast<int>(Counter + 1), static_cast<int>(Counter));

    __m256i X0 = C0, X1 = C1, X2 = C2, X3 = C3;
    __m256i X4 = K0, X5 = K1, X6 = K2, X7 = K3;
    __m256i X8 = K4, X9 = K5, X10 = K6, X11 = K7;
    __m256i X12 = CtrVec, X13 = N0, X14 = N1, X15 = N2;

    for (int Round = 0; Round < 10; ++Round) {
      quarterRoundAVX2(X0, X4, X8, X12, Rot16Mask, Rot8Mask);
      quarterRoundAVX2(X1, X5, X9, X13, Rot16Mask, Rot8Mask);
      quarterRoundAVX2(X2, X6, X10, X14, Rot16Mask, Rot8Mask);
      quarterRoundAVX2(X3, X7, X11, X15, Rot16Mask, Rot8Mask);

      quarterRoundAVX2(X0, X5, X10, X15, Rot16Mask, Rot8Mask);
      quarterRoundAVX2(X1, X6, X11, X12, Rot16Mask, Rot8Mask);
      quarterRoundAVX2(X2, X7, X8, X13, Rot16Mask, Rot8Mask);
      quarterRoundAVX2(X3, X4, X9, X14, Rot16Mask, Rot8Mask);
    }

    X0 = _mm256_add_epi32(X0, C0);
    X1 = _mm256_add_epi32(X1, C1);
    X2 = _mm256_add_epi32(X2, C2);
    X3 = _mm256_add_epi32(X3, C3);
    X4 = _mm256_add_epi32(X4, K0);
    X5 = _mm256_add_epi32(X5, K1);
    X6 = _mm256_add_epi32(X6, K2);
    X7 = _mm256_add_epi32(X7, K3);
    X8 = _mm256_add_epi32(X8, K4);
    X9 = _mm256_add_epi32(X9, K5);
    X10 = _mm256_add_epi32(X10, K6);
    X11 = _mm256_add_epi32(X11, K7);
    X12 = _mm256_add_epi32(X12, CtrVec);
    X13 = _mm256_add_epi32(X13, N0);
    X14 = _mm256_add_epi32(X14, N1);
    X15 = _mm256_add_epi32(X15, N2);

    const uint8_t *CurIn = In + Processed;
    uint8_t *CurOut = Out + Processed;

    transposeHalfPair(X0, X1, X2, X3, X4, X5, X6, X7, CurIn, CurOut, 0);
    transposeHalfPair(X8, X9, X10, X11, X12, X13, X14, X15, CurIn, CurOut, 32);

    Counter += 8;
    Processed += BatchBytes;
  }

  return Processed;
}

} // namespace llvm::vault::detail

#endif
