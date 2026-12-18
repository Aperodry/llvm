//===- VaultFileSystem.h - Transparent Decrypting LLVM VFS ------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
///
/// \file
/// Defines the lightweight VFS callback registration hook in LLVMSupport and
/// the transparent LVLT v2 VaultFileSystem wrapper in LLVMVaultDecrypt.
///
//===----------------------------------------------------------------------===//

#ifndef LLVM_SUPPORT_VAULTFILESYSTEM_H
#define LLVM_SUPPORT_VAULTFILESYSTEM_H

#include "llvm/ADT/IntrusiveRefCntPtr.h"
#include "llvm/Support/Compiler.h"
#include "llvm/Support/VirtualFileSystem.h"
#include <memory>

namespace llvm::vfs {

/// Factory callback type installed by trusted compiler drivers (clang) to wrap
/// physical file systems with transparent LVLT v2 decryption.
using VaultFSFactoryFn =
    IntrusiveRefCntPtr<FileSystem> (*)(IntrusiveRefCntPtr<FileSystem>);
using VaultUniqueFSFactoryFn =
    std::unique_ptr<FileSystem> (*)(IntrusiveRefCntPtr<FileSystem>);

/// Register process-wide VaultFileSystem factory hooks inside LLVMSupport.
/// Must be called before the first vfs::getRealFileSystem() call.
LLVM_ABI void
registerVaultFileSystemFactories(VaultFSFactoryFn SharedFactory,
                                 VaultUniqueFSFactoryFn UniqueFactory);

//===----------------------------------------------------------------------===//
// Defined ONLY in private static library LLVMVaultDecrypt.
//===----------------------------------------------------------------------===//

/// A ProxyFileSystem wrapper that detects LVLT v2 files by their 8-byte magic
/// header and transparently decrypts them in memory using the embedded key.
class VaultFileSystem final
    : public RTTIExtends<VaultFileSystem, ProxyFileSystem> {
public:
  static const char ID;

  explicit VaultFileSystem(IntrusiveRefCntPtr<FileSystem> BaseFS);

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
};

/// Wrap \p BaseFS with a VaultFileSystem using the embedded toolchain key.
IntrusiveRefCntPtr<FileSystem>
createVaultFileSystem(IntrusiveRefCntPtr<FileSystem> BaseFS);

/// Unique-ptr factory overload for createPhysicalFileSystem().
std::unique_ptr<FileSystem>
createVaultFileSystemUnique(IntrusiveRefCntPtr<FileSystem> BaseFS);

/// Register VaultFileSystem as the process-wide real filesystem wrapper.
/// Linked and invoked ONLY by trusted compiler drivers (clang) and unit tests.
void registerProcessVaultFileSystem();

} // namespace llvm::vfs

#endif // LLVM_SUPPORT_VAULTFILESYSTEM_H
