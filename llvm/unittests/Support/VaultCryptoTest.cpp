//===- VaultCryptoTest.cpp - Unit tests for LVLT v1 crypto & format -------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "llvm/Support/VaultCrypto.h"
#include "../../lib/Support/Vault/ChaCha20Poly1305.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Testing/Support/Error.h"
#include "gtest/gtest.h"
#include <array>
#include <cstring>
#include <vector>

using namespace llvm;
using namespace llvm::vault;

namespace {

std::vector<uint8_t> fromHexBytes(StringRef Hex) {
  std::string Clean;
  Clean.reserve(Hex.size());
  for (char C : Hex) {
    if (C != ' ' && C != '\n' && C != '\r')
      Clean.push_back(C);
  }
  std::string Raw = fromHex(Clean);
  return std::vector<uint8_t>(Raw.begin(), Raw.end());
}

TEST(VaultCryptoTest, RFC8439Poly1305Vector) {
  // RFC 8439 Section 2.5.2.
  auto Key = fromHexBytes(
      "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
  StringRef Msg = "Cryptographic Forum Research Group";
  auto ExpectedTag = fromHexBytes("a8061dc1305136c6c22b8baf0c0127a9");

  uint8_t Tag[16] = {};
  vault::detail::poly1305RawMac(Key.data(),
                                reinterpret_cast<const uint8_t *>(Msg.data()),
                                Msg.size(), Tag);
  EXPECT_EQ(ArrayRef<uint8_t>(Tag, 16), ArrayRef<uint8_t>(ExpectedTag));
}

TEST(VaultCryptoTest, RFC8439AEADVector) {
  // RFC 8439 Section 2.8.2.
  auto Key = fromHexBytes(
      "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  auto Nonce = fromHexBytes("070000004041424344454647");
  auto AAD = fromHexBytes("50515253c0c1c2c3c4c5c6c7");
  StringRef Plain =
      "Ladies and Gentlemen of the class of '99: If I could offer you only one "
      "tip for the future, sunscreen would be it.";
  auto ExpectedCT = fromHexBytes(
      "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
      "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
      "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
      "3ff4def08e4b7a9de576d26586cec64b6116");
  auto ExpectedTag = fromHexBytes("1ae10b594f09e26a7e902ecbd0600691");

  std::vector<uint8_t> CT(Plain.size());
  uint8_t Tag[16] = {};
  vault::detail::chacha20Poly1305Encrypt(
      Key.data(), Nonce.data(), AAD.data(), AAD.size(),
      reinterpret_cast<const uint8_t *>(Plain.data()), Plain.size(), CT.data(),
      Tag);

  EXPECT_EQ(CT, ExpectedCT);
  EXPECT_EQ(ArrayRef<uint8_t>(Tag, 16), ArrayRef<uint8_t>(ExpectedTag));

  std::vector<uint8_t> Decrypted(Plain.size());
  EXPECT_TRUE(vault::detail::chacha20Poly1305Decrypt(
      Key.data(), Nonce.data(), AAD.data(), AAD.size(), CT.data(), CT.size(),
      Tag, Decrypted.data()));
  EXPECT_EQ(StringRef(reinterpret_cast<const char *>(Decrypted.data()),
                      Decrypted.size()),
            Plain);

  // Tampered tag must fail and wipe output.
  Tag[0] ^= 0x01;
  EXPECT_FALSE(vault::detail::chacha20Poly1305Decrypt(
      Key.data(), Nonce.data(), AAD.data(), AAD.size(), CT.data(), CT.size(),
      Tag, Decrypted.data()));
  for (uint8_t B : Decrypted)
    EXPECT_EQ(B, 0);
}

TEST(VaultCryptoTest, SIMDParityWithPortable) {
  const uint8_t Key[32] = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11,
                           12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                           23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
  const uint8_t Nonce[12] = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120};

  for (size_t Len : {size_t(0), size_t(1), size_t(64), size_t(256), size_t(512),
                     size_t(1024), size_t(70000)}) {
    std::vector<uint8_t> Input(Len);
    for (size_t I = 0; I < Len; ++I)
      Input[I] = static_cast<uint8_t>((I * 131 + 7) & 0xFF);

    std::vector<uint8_t> OutPortable(Len), OutSSE2(Len), OutAVX2(Len);
    vault::detail::chacha20Xor(Key, Nonce, 5, Input.data(), OutPortable.data(),
                               Len, vault::detail::ChaCha20ImplKind::Portable);
    vault::detail::chacha20Xor(Key, Nonce, 5, Input.data(), OutSSE2.data(), Len,
                               vault::detail::ChaCha20ImplKind::SSE2);
    EXPECT_EQ(OutSSE2, OutPortable) << "SSE2 mismatch at Len=" << Len;

    if (vault::detail::getActiveChaCha20Impl() ==
        vault::detail::ChaCha20ImplKind::AVX2) {
      vault::detail::chacha20Xor(Key, Nonce, 5, Input.data(), OutAVX2.data(),
                                 Len, vault::detail::ChaCha20ImplKind::AVX2);
      EXPECT_EQ(OutAVX2, OutPortable) << "AVX2 mismatch at Len=" << Len;
    }
  }
}

TEST(VaultCryptoTest, KeyParsingAndRingRotation) {
  Expected<VaultKey> K1 = VaultKey::generateRandom();
  ASSERT_THAT_EXPECTED(K1, Succeeded());
  Expected<VaultKey> K2 = VaultKey::generateRandom();
  ASSERT_THAT_EXPECTED(K2, Succeeded());
  EXPECT_NE(K1->getKeyIdU64(), K2->getKeyIdU64());

  std::string K1Upper = StringRef(K1->toString()).upper();
  Expected<VaultKey> K1Parsed = VaultKey::parse(K1Upper);
  ASSERT_THAT_EXPECTED(K1Parsed, Succeeded());
  EXPECT_EQ(K1Parsed->getBytes(), K1->getBytes());
  EXPECT_EQ(K1Parsed->getKeyId(), K1->getKeyId());

  std::string Env = K1->toString() + " ; " + K2->toString();
  Expected<VaultKeyRing> Ring = VaultKeyRing::parseFromEnvString(Env);
  ASSERT_THAT_EXPECTED(Ring, Succeeded());
  EXPECT_EQ(Ring->size(), 2u);
  EXPECT_NE(Ring->findByKeyId(K1->getKeyId()), nullptr);
  EXPECT_NE(Ring->findByKeyId(K2->getKeyId()), nullptr);

  EXPECT_THAT_EXPECTED(VaultKey::parse("bad-key"), Failed());
  EXPECT_THAT_EXPECTED(VaultKey::parse("LVLT-V1-zzzz"), Failed());
}

TEST(VaultCryptoTest, RoundTripBoundaryLengthsAndTamperRejection) {
  Expected<VaultKey> KeyOrErr = VaultKey::generateRandom();
  ASSERT_THAT_EXPECTED(KeyOrErr, Succeeded());
  Expected<VaultKey> WrongKeyOrErr = VaultKey::generateRandom();
  ASSERT_THAT_EXPECTED(WrongKeyOrErr, Succeeded());

  VaultKeyRing Ring;
  Ring.addKey(*KeyOrErr);
  VaultKeyRing WrongRing;
  WrongRing.addKey(*WrongKeyOrErr);

  for (size_t Len :
       {size_t(0), size_t(1), size_t(63), size_t(64), size_t(65535),
        size_t(65536), size_t(65537), size_t(131072), size_t(131073)}) {
    std::vector<uint8_t> Plain(Len);
    for (size_t I = 0; I < Len; ++I)
      Plain[I] = static_cast<uint8_t>('A' + (I % 26));

    SmallVector<uint8_t, 0> Cipher;
    ASSERT_THAT_ERROR(encryptVaultData(Plain, *KeyOrErr, Cipher), Succeeded());

    Expected<uint64_t> ExpectedSz =
        computeExpectedTotalSize(Len, VaultDefaultChunkSizeLog2);
    ASSERT_THAT_EXPECTED(ExpectedSz, Succeeded());
    EXPECT_EQ(Cipher.size(), *ExpectedSz);

    auto DecBufOrErr = decryptVaultBuffer(Cipher, Ring, "test.cpp");
    ASSERT_TRUE(static_cast<bool>(DecBufOrErr)) << "Len=" << Len;
    EXPECT_EQ((*DecBufOrErr)->getBufferSize(), Len);
    EXPECT_EQ(*(*DecBufOrErr)->getBufferEnd(), '\0');
    EXPECT_EQ(ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(
                                    (*DecBufOrErr)->getBufferStart()),
                                (*DecBufOrErr)->getBufferSize()),
              ArrayRef<uint8_t>(Plain));

    // Wrong key fails with KeyNotFound.
    auto WrongDec = decryptVaultBuffer(Cipher, WrongRing, "test.cpp");
    EXPECT_FALSE(static_cast<bool>(WrongDec));
    EXPECT_EQ(WrongDec.getError(), make_error_code(VaultErrc::KeyNotFound));
  }

  // Tamper checks on a multi-chunk file (70000 bytes).
  std::vector<uint8_t> MultiPlain(70000, 'X');
  SmallVector<uint8_t, 0> BaseCipher;
  ASSERT_THAT_ERROR(encryptVaultData(MultiPlain, *KeyOrErr, BaseCipher),
                    Succeeded());

  // 1) Flip magic byte -> InvalidHeader.
  {
    auto Tampered = BaseCipher;
    Tampered[0] ^= 0x01;
    auto Res = decryptVaultBuffer(Tampered, Ring, "bad.cpp");
    EXPECT_FALSE(static_cast<bool>(Res));
    EXPECT_EQ(Res.getError(), make_error_code(VaultErrc::InvalidHeader));
  }
  // 2) Flip Version -> UnsupportedVersion.
  {
    auto Tampered = BaseCipher;
    Tampered[8] = 2;
    auto Res = decryptVaultBuffer(Tampered, Ring, "bad.cpp");
    EXPECT_FALSE(static_cast<bool>(Res));
    EXPECT_EQ(Res.getError(), make_error_code(VaultErrc::UnsupportedVersion));
  }
  // 3) Critical flag set -> UnsupportedFlags.
  {
    auto Tampered = BaseCipher;
    Tampered[11] = 0x01; // Flags high byte
    auto Res = decryptVaultBuffer(Tampered, Ring, "bad.cpp");
    EXPECT_FALSE(static_cast<bool>(Res));
    EXPECT_EQ(Res.getError(), make_error_code(VaultErrc::UnsupportedFlags));
  }
  // 4) Truncate last byte -> SizeMismatch.
  {
    auto Tampered = BaseCipher;
    Tampered.pop_back();
    auto Res = decryptVaultBuffer(Tampered, Ring, "bad.cpp");
    EXPECT_FALSE(static_cast<bool>(Res));
    EXPECT_EQ(Res.getError(), make_error_code(VaultErrc::SizeMismatch));
  }
  // 5) Append extra trailing byte -> SizeMismatch.
  {
    auto Tampered = BaseCipher;
    Tampered.push_back(0);
    auto Res = decryptVaultBuffer(Tampered, Ring, "bad.cpp");
    EXPECT_FALSE(static_cast<bool>(Res));
    EXPECT_EQ(Res.getError(), make_error_code(VaultErrc::SizeMismatch));
  }
  // 6) Flip HeaderMAC -> AuthenticationFailed.
  {
    auto Tampered = BaseCipher;
    Tampered[0x60] ^= 0x80;
    auto Res = decryptVaultBuffer(Tampered, Ring, "bad.cpp");
    EXPECT_FALSE(static_cast<bool>(Res));
    EXPECT_EQ(Res.getError(), make_error_code(VaultErrc::AuthenticationFailed));
  }
  // 7) Flip payload byte -> AuthenticationFailed.
  {
    auto Tampered = BaseCipher;
    Tampered[VaultHeaderSize + 10] ^= 0x01;
    auto Res = decryptVaultBuffer(Tampered, Ring, "bad.cpp");
    EXPECT_FALSE(static_cast<bool>(Res));
    EXPECT_EQ(Res.getError(), make_error_code(VaultErrc::AuthenticationFailed));
  }
  // 8) Splice header of file A with payload of file B -> AuthenticationFailed.
  {
    SmallVector<uint8_t, 0> OtherCipher;
    ASSERT_THAT_ERROR(encryptVaultData(MultiPlain, *KeyOrErr, OtherCipher),
                      Succeeded());
    auto Spliced = BaseCipher;
    std::memcpy(Spliced.data() + VaultHeaderSize,
                OtherCipher.data() + VaultHeaderSize,
                OtherCipher.size() - VaultHeaderSize);
    auto Res = decryptVaultBuffer(Spliced, Ring, "splice.cpp");
    EXPECT_FALSE(static_cast<bool>(Res));
    EXPECT_EQ(Res.getError(), make_error_code(VaultErrc::AuthenticationFailed));
  }
}

TEST(VaultCryptoTest, IncompatibleWithOfficialAgeHeader) {
  std::string FakeAge =
      "age-encryption.org/v1\n-> X25519 abcdef\n--- mac\npayload";
  FakeAge.resize(200, 'x');
  ArrayRef<uint8_t> Bytes(reinterpret_cast<const uint8_t *>(FakeAge.data()),
                          FakeAge.size());
  EXPECT_FALSE(VaultHeader::hasVaultMagic(Bytes));
  EXPECT_THAT_EXPECTED(VaultHeader::parse(Bytes), Failed());
}

TEST(VaultCryptoTest, ChunkSizeAndHeaderFieldValidation) {
  Expected<VaultKey> KeyOrErr = VaultKey::generateRandom();
  ASSERT_THAT_EXPECTED(KeyOrErr, Succeeded());

  VaultKeyRing Ring;
  Ring.addKey(*KeyOrErr);

  // Smallest supported chunk size (2^12 = 4096 bytes) across multiple chunks.
  std::vector<uint8_t> Plain(10000);
  for (size_t I = 0; I < Plain.size(); ++I)
    Plain[I] = static_cast<uint8_t>(I & 0xFF);

  SmallVector<uint8_t, 0> Cipher4K;
  ASSERT_THAT_ERROR(
      encryptVaultData(Plain, *KeyOrErr, Cipher4K, VaultMinChunkSizeLog2),
      Succeeded());
  // 10000 bytes / 4096 = 3 chunks -> 128 + 10000 + 3 * 16 = 10176 bytes.
  EXPECT_EQ(Cipher4K.size(), 10176u);

  auto DecOrErr = decryptVaultBuffer(Cipher4K, Ring, "chunk4k.cpp");
  ASSERT_TRUE(static_cast<bool>(DecOrErr));
  EXPECT_EQ(ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(
                                  (*DecOrErr)->getBufferStart()),
                              (*DecOrErr)->getBufferSize()),
            ArrayRef<uint8_t>(Plain));

  // Invalid chunk sizes (11 and 21) and unsupported CipherId / Reserved.
  EXPECT_THAT_EXPECTED(computeChunkCount(100, 11), Failed());
  EXPECT_THAT_EXPECTED(computeChunkCount(100, 21), Failed());
  EXPECT_THAT_ERROR(encryptVaultData(Plain, *KeyOrErr, Cipher4K, 11), Failed());

  auto BadCipher = Cipher4K;
  BadCipher[0x0C] = 2; // CipherId != 1
  EXPECT_EQ(decryptVaultBuffer(BadCipher, Ring, "bad.cpp").getError(),
            make_error_code(VaultErrc::UnsupportedCipher));

  auto BadChunk = Cipher4K;
  BadChunk[0x0D] = 21; // ChunkSizeLog2 > 20
  EXPECT_EQ(decryptVaultBuffer(BadChunk, Ring, "bad.cpp").getError(),
            make_error_code(VaultErrc::InvalidHeader));

  auto BadReserved = Cipher4K;
  BadReserved[0x0E] = 1; // Reserved != 0
  EXPECT_EQ(decryptVaultBuffer(BadReserved, Ring, "bad.cpp").getError(),
            make_error_code(VaultErrc::InvalidHeader));

  // Secure copy helper preserves data and null terminator.
  auto CopyBuf = createSecureVaultBufferCopy(Plain, "copy.cpp");
  ASSERT_TRUE(CopyBuf != nullptr);
  EXPECT_EQ(CopyBuf->getBufferSize(), Plain.size());
  EXPECT_EQ(*CopyBuf->getBufferEnd(), '\0');
}

} // namespace
