//===- VaultFileSystemTest.cpp - Unit tests for LVLT v2 VaultFileSystem ---===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "llvm/Support/VaultFileSystem.h"
#include "../lib/Support/Vault/X25519.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/VaultCrypto.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Testing/Support/Error.h"
#include "llvm/Testing/Support/SupportHelpers.h"
#include "gtest/gtest.h"
#include <array>
#include <string>

using namespace llvm;
using namespace llvm::vault;

namespace {

std::string writeFileBytes(StringRef Dir, StringRef Name,
                           ArrayRef<uint8_t> Data) {
  SmallString<256> Path(Dir);
  sys::path::append(Path, Name);
  std::error_code EC;
  raw_fd_ostream OS(Path, EC, sys::fs::OF_None);
  EXPECT_FALSE(EC);
  if (!Data.empty())
    OS.write(reinterpret_cast<const char *>(Data.data()), Data.size());
  OS.close();
  return std::string(Path);
}

std::string writeTextFile(StringRef Dir, StringRef Name, StringRef Text) {
  return writeFileBytes(
      Dir, Name,
      ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(Text.data()),
                        Text.size()));
}

TEST(VaultFileSystemTest, TransparentDecryptPlainAndEncryptedMixed) {
  llvm::unittest::TempDir Tmp("vault_vfs_v2", /*Unique=*/true);

  // 1) Tiny plaintext (< 208B)
  std::string TinyPlain = "int tiny = 1;\n";
  std::string TinyPath = writeTextFile(Tmp.path(), "tiny.h", TinyPlain);

  // 2) Normal plaintext (>= 208B, <= 256KB)
  std::string NormalPlain(512, 'P');
  std::string NormalPath = writeTextFile(Tmp.path(), "normal.h", NormalPlain);

  // 3) Official age-like text file (>= 208B) must pass through untouched
  std::string AgePlain = "age-encryption.org/v1\n";
  AgePlain.resize(260, 'a');
  std::string AgePath = writeTextFile(Tmp.path(), "official.age", AgePlain);

  // 4) Empty encrypted file (0B plaintext -> 208B ciphertext)
  SmallVector<uint8_t, 0> EmptyCipher;
  ASSERT_THAT_ERROR(encryptVaultDataWithEmbeddedKey({}, EmptyCipher),
                    Succeeded());
  std::string EmptyEncPath =
      writeFileBytes(Tmp.path(), "empty_enc.h", EmptyCipher);

  // 5) Multi-chunk encrypted file (> 64KB)
  std::string BigPlain(70000, 'Z');
  SmallVector<uint8_t, 0> BigCipher;
  ASSERT_THAT_ERROR(
      encryptVaultDataWithEmbeddedKey(
          ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(BigPlain.data()),
                            BigPlain.size()),
          BigCipher),
      Succeeded());
  std::string BigEncPath = writeFileBytes(Tmp.path(), "big_enc.cpp", BigCipher);

  // 6) Large binary > 256KB encrypted file (exercises 192B slice peek path)
  std::string HugePlain(300000, 'H');
  SmallVector<uint8_t, 0> HugeCipher;
  ASSERT_THAT_ERROR(
      encryptVaultDataWithEmbeddedKey(
          ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(HugePlain.data()),
                            HugePlain.size()),
          HugeCipher),
      Succeeded());
  std::string HugeEncPath =
      writeFileBytes(Tmp.path(), "huge_enc.cpp", HugeCipher);

  auto BaseFS = llvm::vfs::createPhysicalFileSystem();
  auto VaultFS = llvm::vfs::createVaultFileSystem(
      IntrusiveRefCntPtr<llvm::vfs::FileSystem>(BaseFS.release()));

  ScopedAllowVaultDecryption Allow(true);

  // Verify status() reports exact plaintext sizes.
  auto StTiny = VaultFS->status(TinyPath);
  ASSERT_TRUE(static_cast<bool>(StTiny));
  EXPECT_EQ(StTiny->getSize(), TinyPlain.size());

  auto StNormal = VaultFS->status(NormalPath);
  ASSERT_TRUE(static_cast<bool>(StNormal));
  EXPECT_EQ(StNormal->getSize(), NormalPlain.size());

  auto StAge = VaultFS->status(AgePath);
  ASSERT_TRUE(static_cast<bool>(StAge));
  EXPECT_EQ(StAge->getSize(), AgePlain.size());

  auto StEmpty = VaultFS->status(EmptyEncPath);
  ASSERT_TRUE(static_cast<bool>(StEmpty));
  EXPECT_EQ(StEmpty->getSize(), 0U);

  auto StBig = VaultFS->status(BigEncPath);
  ASSERT_TRUE(static_cast<bool>(StBig));
  EXPECT_EQ(StBig->getSize(), BigPlain.size());

  auto StHuge = VaultFS->status(HugeEncPath);
  ASSERT_TRUE(static_cast<bool>(StHuge));
  EXPECT_EQ(StHuge->getSize(), HugePlain.size());

  // Verify openFileForRead + getBuffer returns exact plaintext and tracks
  // protection only for decrypted files.
  auto BufNormal = VaultFS->getBufferForFile(NormalPath);
  ASSERT_TRUE(static_cast<bool>(BufNormal));
  EXPECT_EQ((*BufNormal)->getBuffer(), NormalPlain);
  EXPECT_FALSE(isVaultBufferProtected((*BufNormal)->getBuffer()));

  auto BufAge = VaultFS->getBufferForFile(AgePath);
  ASSERT_TRUE(static_cast<bool>(BufAge));
  EXPECT_EQ((*BufAge)->getBuffer(), AgePlain);
  EXPECT_FALSE(isVaultBufferProtected((*BufAge)->getBuffer()));

  auto BufEmpty = VaultFS->getBufferForFile(EmptyEncPath);
  ASSERT_TRUE(static_cast<bool>(BufEmpty));
  EXPECT_EQ((*BufEmpty)->getBufferSize(), 0U);

  auto BufBig = VaultFS->getBufferForFile(BigEncPath);
  ASSERT_TRUE(static_cast<bool>(BufBig));
  EXPECT_EQ((*BufBig)->getBuffer(), BigPlain);
  EXPECT_TRUE(isVaultBufferProtected((*BufBig)->getBuffer()));

  auto BufHuge = VaultFS->getBufferForFile(HugeEncPath);
  ASSERT_TRUE(static_cast<bool>(BufHuge));
  EXPECT_EQ((*BufHuge)->getBuffer(), HugePlain);
  EXPECT_TRUE(isVaultBufferProtected((*BufHuge)->getBuffer()));
}

TEST(VaultFileSystemTest, DenyGuardAndToolchainMismatch) {
  llvm::unittest::TempDir Tmp("vault_vfs_deny", /*Unique=*/true);

  std::string Plain = "int secretValue() { return 42; }\n";
  SmallVector<uint8_t, 0> Cipher;
  ASSERT_THAT_ERROR(
      encryptVaultDataWithEmbeddedKey(
          ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(Plain.data()),
                            Plain.size()),
          Cipher),
      Succeeded());
  std::string EncPath = writeFileBytes(Tmp.path(), "secret.cpp", Cipher);
  std::string PlainPath = writeTextFile(Tmp.path(), "plain.cpp", Plain);

  // File encrypted for another toolchain build.
  std::array<uint8_t, VaultKeySize> ForeignSK = {};
  ForeignSK.fill(0x33);
  std::array<uint8_t, VaultPublicKeySize> ForeignPK = {};
  vault::detail::x25519ScalarMultBase(ForeignPK.data(), ForeignSK.data());
  std::array<uint8_t, VaultToolchainIdSize> ForeignId = {};
  vault::detail::computeToolchainId(ForeignPK, ForeignId);
  SmallVector<uint8_t, 0> ForeignCipher;
  ASSERT_THAT_ERROR(
      encryptVaultDataWithPublicKey(
          ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(Plain.data()),
                            Plain.size()),
          ForeignPK, ForeignId, ForeignCipher),
      Succeeded());
  std::string ForeignPath =
      writeFileBytes(Tmp.path(), "foreign.cpp", ForeignCipher);

  auto BaseFS = llvm::vfs::createPhysicalFileSystem();
  auto VaultFS = llvm::vfs::createVaultFileSystem(
      IntrusiveRefCntPtr<llvm::vfs::FileSystem>(BaseFS.release()));

  // Default-deny before ScopedAllowVaultDecryption: status() passes raw stat
  // without touching keys, getBuffer() rejects encrypted files, plaintext ok.
  {
    auto RawSt = VaultFS->status(EncPath);
    ASSERT_TRUE(static_cast<bool>(RawSt));
    EXPECT_EQ(RawSt->getSize(), Cipher.size());

    auto DefaultDeniedBuf = VaultFS->getBufferForFile(EncPath);
    EXPECT_FALSE(static_cast<bool>(DefaultDeniedBuf));
    EXPECT_EQ(DefaultDeniedBuf.getError(),
              make_error_code(VaultErrc::ActionNotPermitted));

    auto PlainBuf = VaultFS->getBufferForFile(PlainPath);
    ASSERT_TRUE(static_cast<bool>(PlainBuf));
    EXPECT_EQ((*PlainBuf)->getBuffer(), Plain);
  }

  ScopedAllowVaultDecryption Allow(true);

  // Wrong toolchain must fail with ToolchainMismatch once authorized.
  auto ForeignSt = VaultFS->status(ForeignPath);
  EXPECT_FALSE(static_cast<bool>(ForeignSt));
  EXPECT_EQ(ForeignSt.getError(),
            make_error_code(VaultErrc::ToolchainMismatch));

  // Nested ScopedDenyVaultDecryption overrides Allow for encrypted reads while
  // plaintext continues working transparently.
  {
    ScopedDenyVaultDecryption Deny(true);
    auto RawSt = VaultFS->status(EncPath);
    ASSERT_TRUE(static_cast<bool>(RawSt));
    EXPECT_EQ(RawSt->getSize(), Cipher.size());

    auto DeniedBuf = VaultFS->getBufferForFile(EncPath);
    EXPECT_FALSE(static_cast<bool>(DeniedBuf));
    EXPECT_EQ(DeniedBuf.getError(),
              make_error_code(VaultErrc::ActionNotPermitted));

    auto PlainBuf = VaultFS->getBufferForFile(PlainPath);
    ASSERT_TRUE(static_cast<bool>(PlainBuf));
    EXPECT_EQ((*PlainBuf)->getBuffer(), Plain);
  }

  // Once nested deny leaves scope, encrypted file reads cleanly again.
  auto RestoredBuf = VaultFS->getBufferForFile(EncPath);
  ASSERT_TRUE(static_cast<bool>(RestoredBuf));
  EXPECT_EQ((*RestoredBuf)->getBuffer(), Plain);
}

TEST(VaultFileSystemTest, RepeatedReadsVolatileAndDirectoryIteration) {
  llvm::unittest::TempDir Tmp("vault_vfs_iter", /*Unique=*/true);

  std::string Plain = "0123456789abcdefghijklmnopqrstuvwxyz\n";
  SmallVector<uint8_t, 0> Cipher;
  ASSERT_THAT_ERROR(
      encryptVaultDataWithEmbeddedKey(
          ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(Plain.data()),
                            Plain.size()),
          Cipher),
      Succeeded());
  std::string EncPath = writeFileBytes(Tmp.path(), "data.cpp", Cipher);
  std::string PlainPath = writeTextFile(Tmp.path(), "plain.h", "int x;\n");

  auto BaseFS = llvm::vfs::createPhysicalFileSystem();
  auto VaultFS = llvm::vfs::createVaultFileSystem(
      IntrusiveRefCntPtr<llvm::vfs::FileSystem>(BaseFS.release()));

  ScopedAllowVaultDecryption Allow(true);

  // Partial slice read (simulating #embed limit(N)).
  auto F = VaultFS->openFileForReadBinary(EncPath);
  ASSERT_TRUE(static_cast<bool>(F));
  auto Partial = (*F)->getBuffer(EncPath, /*FileSize=*/10,
                                 /*RequiresNullTerminator=*/false,
                                 /*IsVolatile=*/false);
  ASSERT_TRUE(static_cast<bool>(Partial));
  EXPECT_EQ((*Partial)->getBuffer(), "0123456789");
  EXPECT_TRUE(isVaultBufferProtected((*Partial)->getBuffer()));

  // Volatile repeated read on same file handle.
  auto VolatileFull = (*F)->getBuffer(EncPath, /*FileSize=*/-1,
                                      /*RequiresNullTerminator=*/true,
                                      /*IsVolatile=*/true);
  ASSERT_TRUE(static_cast<bool>(VolatileFull));
  EXPECT_EQ((*VolatileFull)->getBuffer(), Plain);

  // Directory iteration sees both files.
  std::error_code EC;
  unsigned Count = 0;
  for (llvm::vfs::directory_iterator It = VaultFS->dir_begin(Tmp.path(), EC),
                                     End;
       It != End && !EC; It.increment(EC)) {
    ++Count;
  }
  EXPECT_FALSE(EC);
  EXPECT_EQ(Count, 2U);
  EXPECT_TRUE(VaultFS->exists(PlainPath));
}

} // namespace
