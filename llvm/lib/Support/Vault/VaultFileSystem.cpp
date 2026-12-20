//===- VaultFileSystem.cpp - Transparent Decrypting VFS ---------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "llvm/Support/VaultFileSystem.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/VaultCrypto.h"
#include "llvm/Support/raw_ostream.h"
#include <optional>

namespace llvm::vfs {

const char VaultFileSystem::ID = 0;

namespace {

// Files up to 256 KiB are read once on status() and cached for getBuffer()
// so plaintext headers incur only a single read syscall and zero extra copies.
constexpr uint64_t VaultEagerReadThreshold = 256 * 1024;

ArrayRef<uint8_t> asBytes(const MemoryBuffer &Buf) {
  return ArrayRef<uint8_t>(
      reinterpret_cast<const uint8_t *>(Buf.getBufferStart()),
      Buf.getBufferSize());
}

/// Inspect \p PeekBytes against \p RawStatus. Returns an error code only when
/// \p PeekBytes carries LVLT magic yet fails policy or validation.
std::error_code probeVaultStatus(ArrayRef<uint8_t> PeekBytes,
                                 const Status &RawStatus, bool &OutIsEncrypted,
                                 vault::VaultHeader &OutHeader,
                                 Status &OutAdjustedStatus) {
  if (!vault::VaultHeader::hasVaultMagic(PeekBytes)) {
    OutIsEncrypted = false;
    OutAdjustedStatus = RawStatus;
    return std::error_code();
  }

  if (vault::isProcessVaultDecryptionDenied())
    return make_error_code(vault::VaultErrc::ActionNotPermitted);

  Expected<vault::VaultHeader> HeaderOrErr =
      vault::VaultHeader::parse(PeekBytes);
  if (!HeaderOrErr)
    return errorToErrorCode(HeaderOrErr.takeError());

  if (Error Err =
          vault::verifyHeaderWithEmbeddedKey(*HeaderOrErr, RawStatus.getSize()))
    return errorToErrorCode(std::move(Err));

  OutIsEncrypted = true;
  OutHeader = *HeaderOrErr;
  OutAdjustedStatus =
      Status::copyWithNewSize(RawStatus, OutHeader.PlaintextSize);
  return std::error_code();
}

class VaultFile final : public File {
public:
  VaultFile(std::unique_ptr<File> Underlying, Status RawStatus, bool IsBinary)
      : Underlying(std::move(Underlying)), RawStatus(std::move(RawStatus)),
        IsBinary(IsBinary) {}

  llvm::ErrorOr<Status> status() override {
    if (!vault::isProcessVaultDecryptionAllowed())
      return RawStatus;
    if (std::error_code EC = ensureProbed())
      return EC;
    return IsEncrypted ? AdjustedStatus : RawStatus;
  }

  llvm::ErrorOr<std::string> getName() override {
    if (OverriddenPath)
      return *OverriddenPath;
    return Underlying->getName();
  }

  llvm::ErrorOr<std::unique_ptr<MemoryBuffer>>
  getBuffer(const Twine &Name, int64_t FileSize, bool RequiresNullTerminator,
            bool IsVolatile) override {
    SmallString<256> NameBuf;
    StringRef NameStr = Name.toStringRef(NameBuf);

    if (!vault::isProcessVaultDecryptionAllowed()) {
      CachedRawBuf.reset();
      // Reject any LVLT encrypted file without touching the secret key, while
      // letting plaintext files (e.g., response files, configs, plaintext -E)
      // pass through untouched.
      auto BufOrErr = Underlying->getBuffer(NameStr, FileSize,
                                            RequiresNullTerminator, IsVolatile);
      if (!BufOrErr)
        return BufOrErr;
      if (vault::VaultHeader::hasVaultMagic(asBytes(**BufOrErr)))
        return make_error_code(vault::VaultErrc::ActionNotPermitted);
      if ((*BufOrErr)->getBufferSize() < vault::VaultMagic.size()) {
        auto PeekOrErr = Underlying->getBuffer(
            NameStr, static_cast<int64_t>(vault::VaultMagic.size()),
            /*RequiresNullTerminator=*/false, /*IsVolatile=*/true);
        if (PeekOrErr &&
            vault::VaultHeader::hasVaultMagic(asBytes(**PeekOrErr)))
          return make_error_code(vault::VaultErrc::ActionNotPermitted);
      }
      return BufOrErr;
    }

    if (std::error_code EC = ensureProbed())
      return EC;

    if (!IsEncrypted) {
      if (CachedRawBuf && !IsVolatile &&
          CachedRawBuf->getBufferIdentifier() == NameStr &&
          (FileSize == -1 ||
           static_cast<uint64_t>(FileSize) == RawStatus.getSize())) {
        return std::move(CachedRawBuf);
      }
      CachedRawBuf.reset();
      return Underlying->getBuffer(NameStr, FileSize, RequiresNullTerminator,
                                   IsVolatile);
    }

    if (vault::isProcessVaultDecryptionDenied())
      return make_error_code(vault::VaultErrc::ActionNotPermitted);

    std::unique_ptr<MemoryBuffer> CipherBuf;
    if (CachedRawBuf && !IsVolatile) {
      CipherBuf = std::move(CachedRawBuf);
    } else {
      CachedRawBuf.reset();
      auto BufOrErr = Underlying->getBuffer(
          NameStr, static_cast<int64_t>(RawStatus.getSize()),
          /*RequiresNullTerminator=*/false, IsVolatile);
      if (!BufOrErr)
        return BufOrErr.getError();
      CipherBuf = std::move(*BufOrErr);
    }

    auto PlainBufOrErr =
        vault::decryptVaultBuffer(asBytes(*CipherBuf), NameStr, &ParsedHeader);
    CipherBuf.reset();
    if (!PlainBufOrErr)
      return PlainBufOrErr.getError();

    if (FileSize != -1 &&
        static_cast<uint64_t>(FileSize) < ParsedHeader.PlaintextSize) {
      ArrayRef<uint8_t> Slice =
          asBytes(**PlainBufOrErr).take_front(static_cast<size_t>(FileSize));
      return vault::createSecureVaultBufferCopy(Slice, NameStr);
    }

    return PlainBufOrErr;
  }

  std::error_code close() override {
    CachedRawBuf.reset();
    return Underlying->close();
  }

  void setPath(const Twine &Path) override {
    OverriddenPath = Path.str();
    RawStatus = Status::copyWithNewName(RawStatus, *OverriddenPath);
    if (Probed && IsEncrypted)
      AdjustedStatus = Status::copyWithNewName(AdjustedStatus, *OverriddenPath);
  }

  llvm::ErrorOr<std::string> getNameForDebug() const {
    return Underlying->getName();
  }

private:
  std::error_code ensureProbed() {
    if (Probed)
      return ProbeError;
    Probed = true;

    const uint64_t RawSize = RawStatus.getSize();
    if (!RawStatus.isRegularFile() || RawSize < vault::VaultMinFileSize) {
      IsEncrypted = false;
      return std::error_code();
    }

    const bool ReadFullNow = !IsBinary && RawSize <= VaultEagerReadThreshold;
    const int64_t ReadLen = ReadFullNow
                                ? static_cast<int64_t>(RawSize)
                                : static_cast<int64_t>(vault::VaultHeaderSize);

    auto BufOrErr = Underlying->getBuffer(
        RawStatus.getName(), ReadLen,
        /*RequiresNullTerminator=*/ReadFullNow, /*IsVolatile=*/!ReadFullNow);
    if (!BufOrErr) {
      ProbeError = BufOrErr.getError();
      return ProbeError;
    }

    std::unique_ptr<MemoryBuffer> PeekBuf = std::move(*BufOrErr);
    ProbeError = probeVaultStatus(asBytes(*PeekBuf), RawStatus, IsEncrypted,
                                  ParsedHeader, AdjustedStatus);
    if (!ProbeError && ReadFullNow)
      CachedRawBuf = std::move(PeekBuf);
    return ProbeError;
  }

  std::unique_ptr<File> Underlying;
  Status RawStatus;
  Status AdjustedStatus;
  bool IsBinary = false;
  bool Probed = false;
  bool IsEncrypted = false;
  std::error_code ProbeError;
  vault::VaultHeader ParsedHeader;
  std::unique_ptr<MemoryBuffer> CachedRawBuf;
  std::optional<std::string> OverriddenPath;
};

} // namespace

VaultFileSystem::VaultFileSystem(IntrusiveRefCntPtr<FileSystem> BaseFS)
    : RTTIExtends<VaultFileSystem, ProxyFileSystem>(std::move(BaseFS)) {}

llvm::ErrorOr<Status> VaultFileSystem::status(const Twine &Path) {
  llvm::ErrorOr<Status> RawStatusOrErr = getUnderlyingFS().status(Path);
  if (!RawStatusOrErr)
    return RawStatusOrErr;

  if (!vault::isProcessVaultDecryptionAllowed())
    return RawStatusOrErr;

  if (!RawStatusOrErr->isRegularFile() ||
      RawStatusOrErr->getSize() < vault::VaultMinFileSize)
    return RawStatusOrErr;

  auto FileOrErr = getUnderlyingFS().openFileForReadBinary(Path);
  if (!FileOrErr)
    return RawStatusOrErr;

  // Read only the fixed 192-byte header slice so stat() on large binaries
  // never maps or loads the whole file.
  auto HeaderBufOrErr =
      (*FileOrErr)
          ->getBuffer(Path, static_cast<int64_t>(vault::VaultHeaderSize),
                      /*RequiresNullTerminator=*/false, /*IsVolatile=*/true);
  (*FileOrErr)->close();
  if (!HeaderBufOrErr)
    return HeaderBufOrErr.getError();

  bool IsEncrypted = false;
  vault::VaultHeader Header;
  Status AdjustedStatus;
  if (std::error_code EC =
          probeVaultStatus(asBytes(**HeaderBufOrErr), *RawStatusOrErr,
                           IsEncrypted, Header, AdjustedStatus))
    return EC;

  return IsEncrypted ? AdjustedStatus : *RawStatusOrErr;
}

bool VaultFileSystem::exists(const Twine &Path) {
  return getUnderlyingFS().exists(Path);
}

llvm::ErrorOr<std::unique_ptr<File>>
VaultFileSystem::openFileForRead(const Twine &Path) {
  return openFileForReadImpl(Path, /*IsBinary=*/false);
}

llvm::ErrorOr<std::unique_ptr<File>>
VaultFileSystem::openFileForReadBinary(const Twine &Path) {
  return openFileForReadImpl(Path, /*IsBinary=*/true);
}

llvm::ErrorOr<std::unique_ptr<File>>
VaultFileSystem::openFileForReadImpl(const Twine &Path, bool IsBinary) {
  auto FileOrErr = IsBinary ? getUnderlyingFS().openFileForReadBinary(Path)
                            : getUnderlyingFS().openFileForRead(Path);
  if (!FileOrErr)
    return FileOrErr;

  auto RawStatusOrErr = (*FileOrErr)->status();
  if (!RawStatusOrErr || !RawStatusOrErr->isRegularFile() ||
      RawStatusOrErr->getSize() < vault::VaultMinFileSize)
    return FileOrErr;

  return std::unique_ptr<File>(new VaultFile(
      std::move(*FileOrErr), std::move(*RawStatusOrErr), IsBinary));
}

void VaultFileSystem::printImpl(raw_ostream &OS, PrintType Type,
                                unsigned IndentLevel) const {
  printIndent(OS, IndentLevel);
  OS << "VaultFileSystem (LVLT v2 embedded key)\n";
  getUnderlyingFS().print(OS, Type, IndentLevel + 1);
}

IntrusiveRefCntPtr<FileSystem>
createVaultFileSystem(IntrusiveRefCntPtr<FileSystem> BaseFS) {
  return makeIntrusiveRefCnt<VaultFileSystem>(std::move(BaseFS));
}

std::unique_ptr<FileSystem>
createVaultFileSystemUnique(IntrusiveRefCntPtr<FileSystem> BaseFS) {
  return std::make_unique<VaultFileSystem>(std::move(BaseFS));
}

void registerProcessVaultFileSystem() {
  registerVaultFileSystemFactories(&createVaultFileSystem,
                                   &createVaultFileSystemUnique);
}

} // namespace llvm::vfs
