//===- VaultFileSystemTest.cpp - Unit tests for VaultFileSystem -----------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "llvm/Support/VaultFileSystem.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Testing/Support/Error.h"
#include "llvm/Testing/Support/SupportHelpers.h"
#include "gtest/gtest.h"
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
  llvm::unittest::TempDir Tmp("vault_vfs", /*Unique=*/true);

  Expected<VaultKey> K1 = VaultKey::generateRandom();
  ASSERT_THAT_EXPECTED(K1, Succeeded());
  Expected<VaultKey> K2 = VaultKey::generateRandom();
  ASSERT_THAT_EXPECTED(K2, Succeeded());

  VaultKeyRing Ring;
  Ring.addKey(*K1);
  Ring.addKey(*K2);

  // 1) Tiny plaintext (< 144B)
  std::string TinyPlain = "int tiny = 1;\n";
  std::string TinyPath = writeTextFile(Tmp.path(), "tiny.h", TinyPlain);

  // 2) Normal plaintext (>= 144B, <= 256KB)
  std::string NormalPlain(512, 'P');
  std::string NormalPath = writeTextFile(Tmp.path(), "normal.h", NormalPlain);

  // 3) Official age-like text file (>= 144B) must pass through untouched
  std::string AgePlain = "age-encryption.org/v1\n";
  AgePlain.resize(220, 'a');
  std::string AgePath = writeTextFile(Tmp.path(), "official.age", AgePlain);

  // 4) Empty encrypted file (0B plaintext -> 144B ciphertext)
  SmallVector<uint8_t, 0> EmptyCipher;
  ASSERT_THAT_ERROR(encryptVaultData({}, *K1, EmptyCipher), Succeeded());
  std::string EmptyEncPath =
      writeFileBytes(Tmp.path(), "empty_enc.h", EmptyCipher);

  // 5) Multi-chunk encrypted file (> 64KB, encrypted with K1)
  std::string BigPlain(70000, 'Z');
  SmallVector<uint8_t, 0> BigCipher;
  ASSERT_THAT_ERROR(
      encryptVaultData(
          ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(BigPlain.data()),
                            BigPlain.size()),
          *K1, BigCipher),
      Succeeded());
  std::string BigEncPath = writeFileBytes(Tmp.path(), "big_enc.cpp", BigCipher);

  // 6) Huge encrypted file (> 256KB threshold, encrypted with K2 for rotation)
  std::string HugePlain(300000, 'H');
  SmallVector<uint8_t, 0> HugeCipher;
  ASSERT_THAT_ERROR(
      encryptVaultData(
          ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(HugePlain.data()),
                            HugePlain.size()),
          *K2, HugeCipher),
      Succeeded());
  std::string HugeEncPath =
      writeFileBytes(Tmp.path(), "huge_enc.cpp", HugeCipher);

  // 7) Huge plaintext (> 256KB threshold)
  std::string HugePlainRaw(300000, 'R');
  std::string HugePlainPath =
      writeTextFile(Tmp.path(), "huge_plain.h", HugePlainRaw);

  std::unique_ptr<vfs::FileSystem> BaseUnique = vfs::createPhysicalFileSystem();
  IntrusiveRefCntPtr<vfs::FileSystem> Base(BaseUnique.release());
  IntrusiveRefCntPtr<vfs::FileSystem> VFS =
      vfs::createVaultFileSystem(Base, Ring);

  EXPECT_TRUE(isa<vfs::VaultFileSystem>(*VFS));

  auto VerifyFile = [&](StringRef Path, StringRef ExpectedContent) {
    EXPECT_TRUE(VFS->exists(Path));

    auto StatOrErr = VFS->status(Path);
    ASSERT_TRUE(static_cast<bool>(StatOrErr)) << Path;
    EXPECT_EQ(StatOrErr->getSize(), ExpectedContent.size()) << Path;

    auto FileOrErr = VFS->openFileForRead(Path);
    ASSERT_TRUE(static_cast<bool>(FileOrErr)) << Path;

    auto FileStatOrErr = (*FileOrErr)->status();
    ASSERT_TRUE(static_cast<bool>(FileStatOrErr)) << Path;
    EXPECT_EQ(FileStatOrErr->getSize(), ExpectedContent.size()) << Path;

    auto BufOrErr =
        (*FileOrErr)
            ->getBuffer(Path, static_cast<int64_t>(FileStatOrErr->getSize()),
                        /*RequiresNullTerminator=*/true, /*IsVolatile=*/false);
    ASSERT_TRUE(static_cast<bool>(BufOrErr)) << Path;
    EXPECT_EQ((*BufOrErr)->getBuffer(), ExpectedContent) << Path;
    EXPECT_EQ(*(*BufOrErr)->getBufferEnd(), '\0') << Path;
    EXPECT_FALSE((*FileOrErr)->close());
  };

  VerifyFile(TinyPath, TinyPlain);
  VerifyFile(NormalPath, NormalPlain);
  VerifyFile(AgePath, AgePlain);
  VerifyFile(EmptyEncPath, "");
  VerifyFile(BigEncPath, BigPlain);
  VerifyFile(HugeEncPath, HugePlain);
  VerifyFile(HugePlainPath, HugePlainRaw);

  // Also check openFileForReadBinary on encrypted file and partial size limit.
  auto BinFileOrErr = VFS->openFileForReadBinary(BigEncPath);
  ASSERT_TRUE(static_cast<bool>(BinFileOrErr));
  auto PartialBuf = (*BinFileOrErr)->getBuffer(BigEncPath, 16, true, false);
  ASSERT_TRUE(static_cast<bool>(PartialBuf));
  EXPECT_EQ((*PartialBuf)->getBuffer(), StringRef(BigPlain).take_front(16));
  EXPECT_FALSE((*BinFileOrErr)->close());
}

TEST(VaultFileSystemTest, WrongKeyReportsError) {
  llvm::unittest::TempDir Tmp("vault_vfs_err", /*Unique=*/true);

  Expected<VaultKey> K1 = VaultKey::generateRandom();
  ASSERT_THAT_EXPECTED(K1, Succeeded());
  Expected<VaultKey> KWrong = VaultKey::generateRandom();
  ASSERT_THAT_EXPECTED(KWrong, Succeeded());

  std::string Plain = "int secret = 42;\n";
  SmallVector<uint8_t, 0> Cipher;
  ASSERT_THAT_ERROR(
      encryptVaultData(
          ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(Plain.data()),
                            Plain.size()),
          *K1, Cipher),
      Succeeded());
  std::string Path = writeFileBytes(Tmp.path(), "secret.cpp", Cipher);

  VaultKeyRing WrongRing;
  WrongRing.addKey(*KWrong);

  std::unique_ptr<vfs::FileSystem> BaseUnique = vfs::createPhysicalFileSystem();
  IntrusiveRefCntPtr<vfs::FileSystem> Base(BaseUnique.release());
  IntrusiveRefCntPtr<vfs::FileSystem> VFS =
      vfs::createVaultFileSystem(Base, WrongRing);

  EXPECT_TRUE(VFS->exists(Path));

  auto StatOrErr = VFS->status(Path);
  EXPECT_FALSE(static_cast<bool>(StatOrErr));
  EXPECT_EQ(StatOrErr.getError(), make_error_code(VaultErrc::KeyNotFound));

  auto FileOrErr = VFS->openFileForRead(Path);
  ASSERT_TRUE(static_cast<bool>(FileOrErr));
  auto FileStatOrErr = (*FileOrErr)->status();
  EXPECT_FALSE(static_cast<bool>(FileStatOrErr));
  EXPECT_EQ(FileStatOrErr.getError(), make_error_code(VaultErrc::KeyNotFound));
}

TEST(VaultFileSystemTest, RepeatedReadsVolatileAndDirectoryIteration) {
  llvm::unittest::TempDir Tmp("vault_vfs_repeat", /*Unique=*/true);

  Expected<VaultKey> K1 = VaultKey::generateRandom();
  ASSERT_THAT_EXPECTED(K1, Succeeded());
  VaultKeyRing Ring;
  Ring.addKey(*K1);

  std::string PlainA(1024, 'A');
  std::string PlainB = "int plain_b = 7;\n";
  SmallVector<uint8_t, 0> CipherA;
  ASSERT_THAT_ERROR(
      encryptVaultData(
          ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(PlainA.data()),
                            PlainA.size()),
          *K1, CipherA),
      Succeeded());

  std::string EncPath = writeFileBytes(Tmp.path(), "a.cpp", CipherA);
  std::string PlainPath = writeTextFile(Tmp.path(), "b.h", PlainB);

  std::unique_ptr<vfs::FileSystem> BaseUnique = vfs::createPhysicalFileSystem();
  IntrusiveRefCntPtr<vfs::FileSystem> Base(BaseUnique.release());
  IntrusiveRefCntPtr<vfs::FileSystem> VFS =
      vfs::createVaultFileSystem(Base, Ring);

  // Repeated getBuffer calls on the same open file (including IsVolatile=true).
  {
    auto FOrErr = VFS->openFileForRead(EncPath);
    ASSERT_TRUE(static_cast<bool>(FOrErr));
    auto B1 = (*FOrErr)->getBuffer(EncPath, -1, true, false);
    ASSERT_TRUE(static_cast<bool>(B1));
    EXPECT_EQ((*B1)->getBuffer(), PlainA);

    auto B2 = (*FOrErr)->getBuffer(EncPath, -1, true, true);
    ASSERT_TRUE(static_cast<bool>(B2));
    EXPECT_EQ((*B2)->getBuffer(), PlainA);
    EXPECT_FALSE((*FOrErr)->close());
  }

  // Repeated getBuffer on plaintext file with name mismatch fallback.
  {
    auto FOrErr = VFS->openFileForRead(PlainPath);
    ASSERT_TRUE(static_cast<bool>(FOrErr));
    auto B1 = (*FOrErr)->getBuffer("alias.h", -1, true, false);
    ASSERT_TRUE(static_cast<bool>(B1));
    EXPECT_EQ((*B1)->getBuffer(), PlainB);
    EXPECT_EQ((*B1)->getBufferIdentifier(), "alias.h");
    EXPECT_FALSE((*FOrErr)->close());
  }

  // dir_begin lists both encrypted and plaintext entries.
  std::error_code EC;
  SmallVector<std::string, 4> Entries;
  for (vfs::directory_iterator It = VFS->dir_begin(Tmp.path(), EC), End;
       It != End && !EC; It.increment(EC)) {
    Entries.push_back(std::string(sys::path::filename(It->path())));
  }
  EXPECT_FALSE(EC);
  llvm::sort(Entries);
  ASSERT_EQ(Entries.size(), 2u);
  EXPECT_EQ(Entries[0], "a.cpp");
  EXPECT_EQ(Entries[1], "b.h");
}

} // namespace
