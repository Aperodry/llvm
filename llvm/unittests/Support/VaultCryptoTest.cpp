//===- VaultCryptoTest.cpp - Unit tests for LVLT v2 crypto ----------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "llvm/Support/VaultCrypto.h"
#include "../lib/Support/Vault/ChaCha20Poly1305.h"
#include "../lib/Support/Vault/X25519.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Testing/Support/Error.h"
#include "gtest/gtest.h"
#include <array>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace llvm;
using namespace llvm::vault;

namespace {

std::vector<uint8_t> fromHex(StringRef Hex) {
  std::vector<uint8_t> Out;
  auto Nib = [](char C) -> uint8_t {
    if (C >= '0' && C <= '9')
      return static_cast<uint8_t>(C - '0');
    if (C >= 'a' && C <= 'f')
      return static_cast<uint8_t>(C - 'a' + 10);
    if (C >= 'A' && C <= 'F')
      return static_cast<uint8_t>(C - 'A' + 10);
    return 0;
  };
  for (size_t I = 0; I < Hex.size();) {
    if (Hex[I] == ' ' || Hex[I] == ':' || Hex[I] == '\n') {
      ++I;
      continue;
    }
    uint8_t Hi = Nib(Hex[I]);
    uint8_t Lo = Nib(Hex[I + 1]);
    Out.push_back(static_cast<uint8_t>((Hi << 4) | Lo));
    I += 2;
  }
  return Out;
}

TEST(VaultCryptoTest, RFC7748X25519VectorsAndSmallOrderCheck) {
  // RFC 7748 Section 5.2 vector 1.
  auto Scalar1 = fromHex(
      "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
  auto Point1 = fromHex(
      "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
  auto Expected1 = fromHex(
      "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
  uint8_t Out1[32] = {};
  EXPECT_TRUE(
      vault::detail::x25519ScalarMult(Out1, Scalar1.data(), Point1.data()));
  EXPECT_EQ(std::memcmp(Out1, Expected1.data(), 32), 0);

  // RFC 7748 Section 5.2 vector 2.
  auto Scalar2 = fromHex(
      "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
  auto Point2 = fromHex(
      "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
  auto Expected2 = fromHex(
      "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
  uint8_t Out2[32] = {};
  EXPECT_TRUE(
      vault::detail::x25519ScalarMult(Out2, Scalar2.data(), Point2.data()));
  EXPECT_EQ(std::memcmp(Out2, Expected2.data(), 32), 0);

  // RFC 7748 Section 6.1 Diffie-Hellman Alice & Bob exchange.
  auto AlicePriv = fromHex(
      "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  auto AlicePubExp = fromHex(
      "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  auto BobPriv = fromHex(
      "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
  auto BobPubExp = fromHex(
      "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  auto SharedExp = fromHex(
      "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

  uint8_t AlicePub[32] = {};
  uint8_t BobPub[32] = {};
  vault::detail::x25519ScalarMultBase(AlicePub, AlicePriv.data());
  vault::detail::x25519ScalarMultBase(BobPub, BobPriv.data());
  EXPECT_EQ(std::memcmp(AlicePub, AlicePubExp.data(), 32), 0);
  EXPECT_EQ(std::memcmp(BobPub, BobPubExp.data(), 32), 0);

  uint8_t SharedAB[32] = {};
  uint8_t SharedBA[32] = {};
  EXPECT_TRUE(
      vault::detail::x25519ScalarMult(SharedAB, AlicePriv.data(), BobPub));
  EXPECT_TRUE(
      vault::detail::x25519ScalarMult(SharedBA, BobPriv.data(), AlicePub));
  EXPECT_EQ(std::memcmp(SharedAB, SharedExp.data(), 32), 0);
  EXPECT_EQ(std::memcmp(SharedBA, SharedExp.data(), 32), 0);

  // Small-order all-zero point must return false (contributory check).
  uint8_t ZeroPoint[32] = {};
  uint8_t ZeroOut[32] = {};
  EXPECT_FALSE(
      vault::detail::x25519ScalarMult(ZeroOut, AlicePriv.data(), ZeroPoint));
}

TEST(VaultCryptoTest, EmbeddedKeyAndToolchainIdConsistency) {
  // Cross-verify Python gen_vault_keys.py outputs against C++ X25519 & BLAKE3.
  ArrayRef<uint8_t> EmbeddedPK = getEmbeddedPublicKey();
  ASSERT_EQ(EmbeddedPK.size(), VaultPublicKeySize);

  std::array<uint8_t, VaultToolchainIdSize> DerivedId = {};
  vault::detail::computeToolchainId(EmbeddedPK, DerivedId);
  ArrayRef<uint8_t> EmbeddedId = getEmbeddedToolchainId();
  ASSERT_EQ(EmbeddedId.size(), VaultToolchainIdSize);
  EXPECT_EQ(
      std::memcmp(DerivedId.data(), EmbeddedId.data(), VaultToolchainIdSize),
      0);

  // Encrypt with embedded public key and decrypt with embedded obfuscated SK.
  const std::string Probe = "embedded-keypair-consistency-probe";
  SmallVector<uint8_t, 0> Cipher;
  ASSERT_THAT_ERROR(
      encryptVaultDataWithEmbeddedKey(
          ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(Probe.data()),
                            Probe.size()),
          Cipher),
      Succeeded());

  Expected<VaultHeader> HdrOrErr = VaultHeader::parse(Cipher);
  ASSERT_THAT_EXPECTED(HdrOrErr, Succeeded());
  ASSERT_THAT_ERROR(verifyHeaderWithEmbeddedKey(*HdrOrErr, Cipher.size()),
                    Succeeded());

  std::vector<uint8_t> PlainOut(Probe.size());
  ASSERT_THAT_ERROR(decryptVaultData(Cipher, PlainOut, &*HdrOrErr),
                    Succeeded());
  EXPECT_EQ(std::string(reinterpret_cast<const char *>(PlainOut.data()),
                        PlainOut.size()),
            Probe);
}

TEST(VaultCryptoTest, RFC8439Poly1305Vector) {
  auto Key = fromHex(
      "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
  StringRef Msg = "Cryptographic Forum Research Group";
  auto ExpectedTag = fromHex("a8061dc1305136c6c22b8baf0c0127a9");

  uint8_t Tag[16] = {};
  vault::detail::poly1305RawMac(Key.data(),
                                reinterpret_cast<const uint8_t *>(Msg.data()),
                                Msg.size(), Tag);
  EXPECT_EQ(std::memcmp(Tag, ExpectedTag.data(), 16), 0);
}

TEST(VaultCryptoTest, RFC8439AEADVector) {
  auto Key = fromHex(
      "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  auto Nonce = fromHex("070000004041424344454647");
  auto AAD = fromHex("50515253c0c1c2c3c4c5c6c7");
  StringRef Plain =
      "Ladies and Gentlemen of the class of '99: If I could offer you only one "
      "tip for the future, sunscreen would be it.";
  auto ExpectedCipher =
      fromHex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
              "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
              "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
              "3ff4def08e4b7a9de576d26586cec64b6116");
  auto ExpectedTag = fromHex("1ae10b594f09e26a7e902ecbd0600691");

  std::vector<uint8_t> Cipher(Plain.size());
  uint8_t Tag[16] = {};
  vault::detail::chacha20Poly1305Encrypt(
      Key.data(), Nonce.data(), AAD.data(), AAD.size(),
      reinterpret_cast<const uint8_t *>(Plain.data()), Plain.size(),
      Cipher.data(), Tag);
  EXPECT_EQ(Cipher, ExpectedCipher);
  EXPECT_EQ(std::memcmp(Tag, ExpectedTag.data(), 16), 0);

  std::vector<uint8_t> Decrypted(Plain.size());
  EXPECT_TRUE(vault::detail::chacha20Poly1305Decrypt(
      Key.data(), Nonce.data(), AAD.data(), AAD.size(), Cipher.data(),
      Cipher.size(), Tag, Decrypted.data()));
  EXPECT_EQ(std::memcmp(Decrypted.data(), Plain.data(), Plain.size()), 0);

  Tag[0] ^= 0x01;
  EXPECT_FALSE(vault::detail::chacha20Poly1305Decrypt(
      Key.data(), Nonce.data(), AAD.data(), AAD.size(), Cipher.data(),
      Cipher.size(), Tag, Decrypted.data()));
}

TEST(VaultCryptoTest, SIMDParityWithPortable) {
  uint8_t Key[32];
  uint8_t Nonce[12];
  for (size_t I = 0; I < 32; ++I)
    Key[I] = static_cast<uint8_t>(I * 7 + 3);
  for (size_t I = 0; I < 12; ++I)
    Nonce[I] = static_cast<uint8_t>(I * 11 + 5);

  const size_t Lengths[] = {0,   1,   63,  64,   65,   255,  256,  257,
                            511, 512, 513, 1023, 1024, 4097, 65536};
  vault::detail::ChaCha20ImplKind Active =
      vault::detail::getActiveChaCha20Impl();

  for (size_t Len : Lengths) {
    std::vector<uint8_t> Input(Len);
    for (size_t I = 0; I < Len; ++I)
      Input[I] = static_cast<uint8_t>((I * 31 + 17) & 0xFF);

    std::vector<uint8_t> OutPortable(Len);
    std::vector<uint8_t> OutActive(Len);
    vault::detail::chacha20Xor(Key, Nonce, 1, Input.data(), OutPortable.data(),
                               Len, vault::detail::ChaCha20ImplKind::Portable);
    vault::detail::chacha20Xor(Key, Nonce, 1, Input.data(), OutActive.data(),
                               Len, Active);
    EXPECT_EQ(OutPortable, OutActive) << "Mismatch at Len=" << Len;

#if defined(_M_X64) || defined(__x86_64__)
    std::vector<uint8_t> OutSSE2(Len);
    vault::detail::chacha20Xor(Key, Nonce, 1, Input.data(), OutSSE2.data(), Len,
                               vault::detail::ChaCha20ImplKind::SSE2);
    EXPECT_EQ(OutPortable, OutSSE2) << "SSE2 mismatch at Len=" << Len;
#endif
  }
}

TEST(VaultCryptoTest, RoundTripBoundaryLengthsAndTamperRejection) {
  const size_t Lengths[] = {0,    1,     63,    64,    4095,   4096,
                            4097, 65535, 65536, 65537, 131072, 131073};
  for (size_t Len : Lengths) {
    std::vector<uint8_t> Plain(Len);
    for (size_t I = 0; I < Len; ++I)
      Plain[I] = static_cast<uint8_t>((I * 131 + 7) & 0xFF);

    SmallVector<uint8_t, 0> Cipher;
    ASSERT_THAT_ERROR(encryptVaultDataWithEmbeddedKey(Plain, Cipher),
                      Succeeded());

    Expected<VaultHeader> Parsed = VaultHeader::parse(Cipher);
    ASSERT_THAT_EXPECTED(Parsed, Succeeded());
    EXPECT_EQ(Parsed->Version, VaultVersionV2);
    EXPECT_EQ(Parsed->Flags, VaultFlagSealedCompile);
    EXPECT_EQ(Parsed->PlaintextSize, Len);

    std::vector<uint8_t> Out(Len);
    ASSERT_THAT_ERROR(decryptVaultData(Cipher, Out), Succeeded());
    EXPECT_EQ(Out, Plain);
  }

  // Tamper matrix across header fields, body, tag, truncation, append, splice.
  std::vector<uint8_t> PlainA(70000, 0x41);
  std::vector<uint8_t> PlainB(70000, 0x42);
  SmallVector<uint8_t, 0> CipherA, CipherB;
  ASSERT_THAT_ERROR(encryptVaultDataWithEmbeddedKey(PlainA, CipherA),
                    Succeeded());
  ASSERT_THAT_ERROR(encryptVaultDataWithEmbeddedKey(PlainB, CipherB),
                    Succeeded());

  std::vector<uint8_t> Out(PlainA.size());

  const size_t FlipOffsets[] = {
      0x00, // Magic
      0x08, // Version
      0x0B, // Critical Flags high byte
      0x0C, // CipherId
      0x0D, // ChunkSizeLog2
      0x0E, // Reserved
      0x10, // ToolchainId
      0x18, // PlaintextSize
      0x20, // EphemeralPubKey
      0x40, // StreamNonce
      0x50, // SealedFileKey ciphertext
      0x70, // SealedFileKey Poly1305 tag
      0x80, // HeaderReserved
      0xA0, // HeaderMAC
      VaultHeaderSize + 10,
      VaultHeaderSize + 65536 + 5,
      CipherA.size() - 1,
  };
  for (size_t Off : FlipOffsets) {
    SmallVector<uint8_t, 0> Mut = CipherA;
    Mut[Off] ^= 0x02;
    EXPECT_THAT_ERROR(decryptVaultData(Mut, Out), Failed())
        << "Expected failure when flipping offset 0x" << std::hex << Off;
  }

  // Truncation & trailing byte rejection.
  SmallVector<uint8_t, 0> Truncated(CipherA.begin(), CipherA.end() - 1);
  EXPECT_THAT_ERROR(decryptVaultData(Truncated, Out), Failed());

  SmallVector<uint8_t, 0> Appended = CipherA;
  Appended.push_back(0x00);
  EXPECT_THAT_ERROR(decryptVaultData(Appended, Out), Failed());

  // Cross-file splice: Header A + Body B must fail chunk AEAD verification.
  SmallVector<uint8_t, 0> Spliced = CipherA;
  std::memcpy(Spliced.data() + VaultHeaderSize,
              CipherB.data() + VaultHeaderSize,
              CipherB.size() - VaultHeaderSize);
  EXPECT_THAT_ERROR(decryptVaultData(Spliced, Out), Failed());

  // Old LVLT v1 version header must be rejected as UnsupportedVersion.
  SmallVector<uint8_t, 0> V1Hdr = CipherA;
  support::endian::write16le(V1Hdr.data() + 0x08, 1);
  Expected<VaultHeader> V1Res = VaultHeader::parse(V1Hdr);
  ASSERT_FALSE(static_cast<bool>(V1Res));
  EXPECT_EQ(errorToErrorCode(V1Res.takeError()),
            make_error_code(VaultErrc::UnsupportedVersion));

  // File encrypted for a different toolchain public key fails
  // ToolchainMismatch.
  std::array<uint8_t, VaultKeySize> OtherSK = {};
  OtherSK.fill(0x5A);
  std::array<uint8_t, VaultPublicKeySize> OtherPK = {};
  vault::detail::x25519ScalarMultBase(OtherPK.data(), OtherSK.data());
  std::array<uint8_t, VaultToolchainIdSize> OtherId = {};
  vault::detail::computeToolchainId(OtherPK, OtherId);

  SmallVector<uint8_t, 0> OtherCipher;
  ASSERT_THAT_ERROR(
      encryptVaultDataWithPublicKey(PlainA, OtherPK, OtherId, OtherCipher),
      Succeeded());
  Error WrongToolchainErr = decryptVaultData(OtherCipher, Out);
  ASSERT_TRUE(static_cast<bool>(WrongToolchainErr));
  EXPECT_EQ(errorToErrorCode(std::move(WrongToolchainErr)),
            make_error_code(VaultErrc::ToolchainMismatch));
  // Decrypting with matching explicit SK still succeeds.
  ASSERT_THAT_ERROR(vault::detail::decryptVaultDataWithSecretKey(
                        OtherCipher, OtherSK, OtherPK, OtherId, Out),
                    Succeeded());
  EXPECT_EQ(Out, PlainA);
}

TEST(VaultCryptoTest, IncompatibleWithOfficialAgeHeader) {
  SmallVector<uint8_t, 0> Cipher;
  ASSERT_THAT_ERROR(encryptVaultDataWithEmbeddedKey(
                        ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(
                                              "int main() { return 0; }\n"),
                                          25),
                        Cipher),
                    Succeeded());
  StringRef AsText(reinterpret_cast<const char *>(Cipher.data()),
                   Cipher.size());
  EXPECT_FALSE(AsText.starts_with("age-encryption.org/v1"));
  EXPECT_TRUE(VaultHeader::hasVaultMagic(Cipher));

  std::string FakeAge = "age-encryption.org/v1\n-> X25519 abcdef\n--- mac\n";
  FakeAge.resize(256, 'x');
  ArrayRef<uint8_t> AgeBytes(reinterpret_cast<const uint8_t *>(FakeAge.data()),
                             FakeAge.size());
  EXPECT_FALSE(VaultHeader::hasVaultMagic(AgeBytes));
  EXPECT_THAT_EXPECTED(VaultHeader::parse(AgeBytes), Failed());
}

TEST(VaultCryptoTest, BufferRegistrySlicesAndConcurrency) {
  std::string Plain = "const char *Secret = \"super-secret-payload-12345\";\n";
  ArrayRef<uint8_t> PlainBytes(reinterpret_cast<const uint8_t *>(Plain.data()),
                               Plain.size());
  SmallVector<uint8_t, 0> Cipher;
  ASSERT_THAT_ERROR(encryptVaultDataWithEmbeddedKey(PlainBytes, Cipher),
                    Succeeded());

  // Process defaults to deny until ScopedAllowVaultDecryption is entered.
  EXPECT_FALSE(isProcessVaultDecryptionAllowed());
  EXPECT_TRUE(isProcessVaultDecryptionDenied());
  {
    auto DefaultDenied = decryptVaultBuffer(Cipher, "default_denied.cpp");
    EXPECT_FALSE(static_cast<bool>(DefaultDenied));
    EXPECT_EQ(DefaultDenied.getError(),
              make_error_code(VaultErrc::ActionNotPermitted));
  }

  ScopedAllowVaultDecryption Allow(true);
  EXPECT_TRUE(isProcessVaultDecryptionAllowed());
  EXPECT_FALSE(isProcessVaultDecryptionDenied());

  const char *FreedStart = nullptr;
  size_t FreedSize = 0;
  {
    auto BufOrErr = decryptVaultBuffer(Cipher, "secret.cpp");
    ASSERT_TRUE(static_cast<bool>(BufOrErr));
    StringRef Full = (*BufOrErr)->getBuffer();
    EXPECT_EQ(Full, Plain);
    EXPECT_TRUE(hasProcessDecryptedVaultFiles());
    EXPECT_TRUE(isVaultBufferProtected(Full));
    // Interior slice must also report protected.
    EXPECT_TRUE(isVaultBufferProtected(Full.substr(12, 16)));
    // Unrelated stack string must not be marked protected.
    StringRef Unrelated = "plain stack text";
    EXPECT_FALSE(isVaultBufferProtected(Unrelated));
    FreedStart = Full.data();
    FreedSize = Full.size();
  }
  // After destruction, buffer must be unregistered.
  EXPECT_FALSE(isVaultBufferProtected(StringRef(FreedStart, FreedSize)));

  // Nested ScopedDenyVaultDecryption overrides ScopedAllowVaultDecryption.
  EXPECT_TRUE(isProcessVaultDecryptionAllowed());
  EXPECT_FALSE(isProcessVaultDecryptionDenied());
  {
    ScopedDenyVaultDecryption Outer(true);
    EXPECT_FALSE(isProcessVaultDecryptionAllowed());
    EXPECT_TRUE(isProcessVaultDecryptionDenied());
    auto DeniedOrErr = decryptVaultBuffer(Cipher, "denied.cpp");
    EXPECT_FALSE(static_cast<bool>(DeniedOrErr));
    EXPECT_EQ(DeniedOrErr.getError(),
              make_error_code(VaultErrc::ActionNotPermitted));
    {
      ScopedDenyVaultDecryption Inner(true);
      EXPECT_TRUE(isProcessVaultDecryptionDenied());
    }
    EXPECT_TRUE(isProcessVaultDecryptionDenied());
  }
  EXPECT_TRUE(isProcessVaultDecryptionAllowed());
  EXPECT_FALSE(isProcessVaultDecryptionDenied());

  // Multi-threaded concurrent decrypt/register/query/destroy stress test.
  std::vector<std::thread> Workers;
  for (int T = 0; T < 4; ++T) {
    Workers.emplace_back([&]() {
      for (int Iter = 0; Iter < 25; ++Iter) {
        auto BufOrErr = decryptVaultBuffer(Cipher, "mt.cpp");
        ASSERT_TRUE(static_cast<bool>(BufOrErr));
        StringRef S = (*BufOrErr)->getBuffer();
        EXPECT_TRUE(isVaultBufferProtected(S));
        EXPECT_TRUE(isVaultBufferProtected(S.substr(5, 10)));
      }
    });
  }
  for (std::thread &W : Workers)
    W.join();
}

} // namespace
