//===- VaultFileSystem.h - Transparent Decrypting LLVM VFS ------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
///
/// \file
/// Defines llvm::vfs::VaultFileSystem, a ProxyFileSystem that transparently
/// decrypts LVLT v1 encrypted source files in memory while passing plaintext
/// files through with minimal overhead.
///
//===----------------------------------------------------------------------===//

#ifndef LLVM_SUPPORT_VAULTFILESYSTEM_H
#define LLVM_SUPPORT_VAULTFILESYSTEM_H

#include "llvm/ADT/IntrusiveRefCntPtr.h"
#include "llvm/Support/Compiler.h"
#include "llvm/Support/VaultCrypto.h"
#include "llvm/Support/VirtualFileSystem.h"
#include <memory>

namespace llvm::vfs {

/// A ProxyFileSystem wrapper that detects LVLT v1 files by their 8-byte magic
/// header and transparently decrypts them in memory using a VaultKeyRing.
class LLVM_ABI VaultFileSystem final
    : public RTTIExtends<VaultFileSystem, ProxyFileSystem> {
public:
  static const char ID;

  VaultFileSystem(IntrusiveRefCntPtr<FileSystem> BaseFS,
                  vault::VaultKeyRing Keys);

  llvm::ErrorOr<Status> status(const Twine &Path) override;
  bool exists(const Twine &Path) override;
  llvm::ErrorOr<std::unique_ptr<File>>
  openFileForRead(const Twine &Path) override;
  llvm::ErrorOr<std::unique_ptr<File>>
  openFileForReadBinary(const Twine &Path) override;

protected:
  void printImpl(raw_ostream &OS, PrintType Type,
                 unsigned IndentLevel) const override;

private:
  llvm::ErrorOr<std::unique_ptr<File>> openFileForReadImpl(const Twine &Path,
                                                           bool IsBinary);

  vault::VaultKeyRing Keys;
};

/// Wrap \p BaseFS with a VaultFileSystem using \p Keys.
LLVM_ABI IntrusiveRefCntPtr<FileSystem>
createVaultFileSystem(IntrusiveRefCntPtr<FileSystem> BaseFS,
                      vault::VaultKeyRing Keys);

/// Unique-ptr factory overload for createPhysicalFileSystem().
LLVM_ABI std::unique_ptr<FileSystem>
createVaultFileSystemUnique(IntrusiveRefCntPtr<FileSystem> BaseFS,
                            vault::VaultKeyRing Keys);

/// Return the process-wide VaultKeyRing parsed lazily from LLVM_VAULT_KEY,
/// or nullptr if LLVM_VAULT_KEY is unset or empty.
LLVM_ABI const vault::VaultKeyRing *getProcessVaultKeyRing();

} // namespace llvm::vfs

#endif // LLVM_SUPPORT_VAULTFILESYSTEM_H
