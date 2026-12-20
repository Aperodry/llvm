//===- VaultDecrypt.cpp - LVLT v2 Private Decryption Engine -----*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "ChaCha20Poly1305.h"
#include "X25519Impl.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/Support/Compiler.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/MemAlloc.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/VaultCrypto.h"
#include <algorithm>
#include <cstring>
#include <limits>

namespace llvm::vault {

namespace {

#include "VaultEmbeddedSecretKey.inc"

inline uint64_t rotl64(uint64_t V, unsigned R) {
  return (V << R) | (V >> (64U - R));
}

LLVM_ATTRIBUTE_NOINLINE uint64_t loadShareA(unsigned Index) {
  volatile unsigned Idx = Index;
  switch (Idx & 3U) {
  case 0:
    return SecretShareA[0];
  case 1:
    return SecretShareA[1];
  case 2:
    return SecretShareA[2];
  default:
    return SecretShareA[3];
  }
}

LLVM_ATTRIBUTE_NOINLINE uint64_t loadMaskA(unsigned Index) {
  volatile unsigned Idx = Index;
  switch (Idx & 3U) {
  case 0:
    return SecretMaskA[0];
  case 1:
    return SecretMaskA[1];
  case 2:
    return SecretMaskA[2];
  default:
    return SecretMaskA[3];
  }
}

LLVM_ATTRIBUTE_NOINLINE uint64_t loadShareB(unsigned Index) {
  volatile unsigned Idx = Index;
  switch (Idx & 3U) {
  case 0:
    return SecretShareB[0];
  case 1:
    return SecretShareB[1];
  case 2:
    return SecretShareB[2];
  default:
    return SecretShareB[3];
  }
}

LLVM_ATTRIBUTE_NOINLINE uint64_t loadShareC(unsigned Index) {
  volatile unsigned Idx = Index;
  switch (Idx & 3U) {
  case 0:
    return SecretShareC[0];
  case 1:
    return SecretShareC[1];
  case 2:
    return SecretShareC[2];
  default:
    return SecretShareC[3];
  }
}

LLVM_ATTRIBUTE_NOINLINE unsigned loadRot(unsigned Index) {
  volatile unsigned Idx = Index;
  switch (Idx & 3U) {
  case 0:
    return SecretRot[0];
  case 1:
    return SecretRot[1];
  case 2:
    return SecretRot[2];
  default:
    return SecretRot[3];
  }
}

LLVM_ATTRIBUTE_ALWAYS_INLINE void
reconstructEmbeddedSecretKeyImpl(uint8_t OutSK[VaultKeySize]) {
  for (unsigned I = 0; I < 4; ++I) {
    uint64_t A = loadShareA(I);
    uint64_t M = loadMaskA(I);
    uint64_t B = loadShareB(I);
    uint64_t C = loadShareC(I);
    unsigned R = loadRot(I);
    uint64_t Word = ((A ^ M) - rotl64(B, R)) ^ C;
    support::endian::write64le(OutSK + I * 8, Word);
    secureZeroMemory(&A, sizeof(A));
    secureZeroMemory(&M, sizeof(M));
    secureZeroMemory(&B, sizeof(B));
    secureZeroMemory(&C, sizeof(C));
    secureZeroMemory(&Word, sizeof(Word));
  }
}

/// MemoryBuffer subclass owning decrypted plaintext, registering its address
/// range in VaultBufferRegistry, and wiping memory upon destruction.
class VaultMemoryBuffer final : public MemoryBuffer {
public:
  VaultMemoryBuffer(uint8_t *OwnedData, size_t Size, StringRef Name)
      : OwnedData(OwnedData), OwnedSize(Size), BufferName(Name.str()) {
    assert(OwnedData != nullptr);
    OwnedData[Size] = 0;
    const char *Start = reinterpret_cast<const char *>(OwnedData);
    init(Start, Start + Size, /*RequiresNullTerminator=*/true);
    detail::registerVaultBuffer(Start, Size);
  }

  ~VaultMemoryBuffer() override {
    if (OwnedData) {
      const char *Start = reinterpret_cast<const char *>(OwnedData);
      detail::unregisterVaultBuffer(Start);
      secureZeroMemory(OwnedData, OwnedSize + 1);
      llvm::deallocate_buffer(OwnedData, OwnedSize + 1, 16);
      OwnedData = nullptr;
    }
  }

  StringRef getBufferIdentifier() const override { return BufferName; }
  BufferKind getBufferKind() const override { return MemoryBuffer_Malloc; }

private:
  uint8_t *OwnedData = nullptr;
  size_t OwnedSize = 0;
  std::string BufferName;
};

Error unwrapFileKey(const VaultHeader &Header, uint64_t RawFileSize,
                    ArrayRef<uint8_t> RecipientSecretKey,
                    ArrayRef<uint8_t> RecipientPublicKey,
                    ArrayRef<uint8_t> ExpectedToolchainId,
                    std::array<uint8_t, VaultKeySize> &OutFileKey) {
  Expected<uint64_t> ExpectedSizeOrErr =
      computeExpectedTotalSize(Header.PlaintextSize, Header.ChunkSizeLog2);
  if (!ExpectedSizeOrErr)
    return ExpectedSizeOrErr.takeError();
  if (*ExpectedSizeOrErr != RawFileSize)
    return errorCodeToError(make_error_code(VaultErrc::SizeMismatch));

  if (!detail::constantTimeEquals(Header.ToolchainId, ExpectedToolchainId))
    return errorCodeToError(make_error_code(VaultErrc::ToolchainMismatch));

  std::array<uint8_t, VaultKeySize> SharedSecret = {};
  std::array<uint8_t, VaultKeySize> WrapKey = {};
  std::array<uint8_t, VaultKeySize> HeaderMACKey = {};
  std::array<uint8_t, VaultHeaderMACSize> ExpectedMAC = {};
  std::array<uint8_t, VaultHeaderSize> HeaderBytes = {};

  auto WipeLocal = [&]() {
    secureZeroMemory(SharedSecret.data(), SharedSecret.size());
    secureZeroMemory(WrapKey.data(), WrapKey.size());
    secureZeroMemory(HeaderMACKey.data(), HeaderMACKey.size());
    secureZeroMemory(ExpectedMAC.data(), ExpectedMAC.size());
    secureZeroMemory(HeaderBytes.data(), HeaderBytes.size());
  };

  if (!detail::x25519ScalarMultImpl(SharedSecret.data(),
                                    RecipientSecretKey.data(),
                                    Header.EphemeralPubKey.data())) {
    WipeLocal();
    return errorCodeToError(make_error_code(VaultErrc::AuthenticationFailed));
  }

  Header.serialize(HeaderBytes);
  detail::deriveWrapKey(
      SharedSecret, Header.EphemeralPubKey, RecipientPublicKey,
      ArrayRef<uint8_t>(HeaderBytes.data(), VaultHeaderWrapPrefixSize),
      WrapKey);

  detail::deriveHeaderMACKey(WrapKey, Header.StreamNonce, HeaderMACKey);
  detail::computeHeaderMAC(
      HeaderMACKey,
      ArrayRef<uint8_t>(HeaderBytes.data(), VaultHeaderAuthPrefixSize),
      ExpectedMAC);

  if (!detail::constantTimeEquals(ExpectedMAC, Header.HeaderMAC)) {
    WipeLocal();
    return errorCodeToError(make_error_code(VaultErrc::AuthenticationFailed));
  }

  uint8_t WrapNonce[VaultAEADNonceSize];
  detail::deriveWrapNonce(Header.EphemeralPubKey, Header.StreamNonce,
                          WrapNonce);

  bool UnwrapOk = detail::chacha20Poly1305Decrypt(
      WrapKey.data(), WrapNonce, HeaderBytes.data(), VaultHeaderAADPrefixSize,
      Header.SealedFileKey.data(), VaultKeySize,
      Header.SealedFileKey.data() + VaultKeySize, OutFileKey.data());

  WipeLocal();
  if (!UnwrapOk) {
    secureZeroMemory(OutFileKey.data(), OutFileKey.size());
    return errorCodeToError(make_error_code(VaultErrc::AuthenticationFailed));
  }
  return Error::success();
}

} // namespace

namespace detail {

Error decryptVaultDataWithSecretKey(ArrayRef<uint8_t> Ciphertext,
                                    ArrayRef<uint8_t> RecipientSecretKey,
                                    ArrayRef<uint8_t> RecipientPublicKey,
                                    ArrayRef<uint8_t> ExpectedToolchainId,
                                    MutableArrayRef<uint8_t> OutPlaintext,
                                    const VaultHeader *PreParsedHeader) {
  VaultHeader LocalHeader;
  if (PreParsedHeader) {
    LocalHeader = *PreParsedHeader;
  } else {
    Expected<VaultHeader> HeaderOrErr = VaultHeader::parse(Ciphertext);
    if (!HeaderOrErr)
      return HeaderOrErr.takeError();
    LocalHeader = *HeaderOrErr;
  }

  if (OutPlaintext.size() != LocalHeader.PlaintextSize)
    return errorCodeToError(make_error_code(VaultErrc::SizeMismatch));

  std::array<uint8_t, VaultKeySize> FileKey = {};
  if (Error Err =
          unwrapFileKey(LocalHeader, Ciphertext.size(), RecipientSecretKey,
                        RecipientPublicKey, ExpectedToolchainId, FileKey)) {
    secureZeroMemory(FileKey.data(), FileKey.size());
    return Err;
  }

  std::array<uint8_t, VaultKeySize> StreamKey = {};
  deriveStreamKey(FileKey, LocalHeader.StreamNonce, LocalHeader.HeaderMAC,
                  StreamKey);
  secureZeroMemory(FileKey.data(), FileKey.size());

  const uint64_t ChunkSize = LocalHeader.getChunkSize();
  Expected<uint64_t> ChunksOrErr =
      computeChunkCount(LocalHeader.PlaintextSize, LocalHeader.ChunkSizeLog2);
  if (!ChunksOrErr) {
    secureZeroMemory(StreamKey.data(), StreamKey.size());
    return ChunksOrErr.takeError();
  }
  const uint64_t NumChunks = *ChunksOrErr;

  size_t InOff = VaultHeaderSize;
  size_t OutOff = 0;
  for (uint64_t ChunkIdx = 0; ChunkIdx < NumChunks; ++ChunkIdx) {
    bool IsLast = (ChunkIdx + 1 == NumChunks);
    size_t ChunkPlainLen =
        std::min(static_cast<size_t>(ChunkSize), OutPlaintext.size() - OutOff);

    uint8_t Nonce[VaultAEADNonceSize];
    makeChunkNonce(ChunkIdx, IsLast, Nonce);

    bool Ok = chacha20Poly1305Decrypt(
        StreamKey.data(), Nonce, LocalHeader.HeaderMAC.data(),
        VaultHeaderMACSize,
        ChunkPlainLen > 0 ? (Ciphertext.data() + InOff) : nullptr,
        ChunkPlainLen, Ciphertext.data() + InOff + ChunkPlainLen,
        ChunkPlainLen > 0 ? (OutPlaintext.data() + OutOff) : nullptr);
    if (!Ok) {
      secureZeroMemory(StreamKey.data(), StreamKey.size());
      if (!OutPlaintext.empty())
        secureZeroMemory(OutPlaintext.data(), OutPlaintext.size());
      return errorCodeToError(make_error_code(VaultErrc::AuthenticationFailed));
    }

    InOff += ChunkPlainLen + VaultTagSize;
    OutOff += ChunkPlainLen;
  }

  secureZeroMemory(StreamKey.data(), StreamKey.size());
  return Error::success();
}

} // namespace detail

Error verifyHeaderWithEmbeddedKey(const VaultHeader &Header,
                                  uint64_t RawFileSize) {
  std::array<uint8_t, VaultKeySize> SecretKey = {};
  std::array<uint8_t, VaultKeySize> FileKey = {};
  reconstructEmbeddedSecretKeyImpl(SecretKey.data());
  Error Err =
      unwrapFileKey(Header, RawFileSize, SecretKey, getEmbeddedPublicKey(),
                    getEmbeddedToolchainId(), FileKey);
  secureZeroMemory(SecretKey.data(), SecretKey.size());
  secureZeroMemory(FileKey.data(), FileKey.size());
  return Err;
}

Error decryptVaultData(ArrayRef<uint8_t> Ciphertext,
                       MutableArrayRef<uint8_t> OutPlaintext,
                       const VaultHeader *PreParsedHeader) {
  std::array<uint8_t, VaultKeySize> SecretKey = {};
  reconstructEmbeddedSecretKeyImpl(SecretKey.data());
  Error Err = detail::decryptVaultDataWithSecretKey(
      Ciphertext, SecretKey, getEmbeddedPublicKey(), getEmbeddedToolchainId(),
      OutPlaintext, PreParsedHeader);
  secureZeroMemory(SecretKey.data(), SecretKey.size());
  return Err;
}

ErrorOr<std::unique_ptr<MemoryBuffer>>
decryptVaultBuffer(ArrayRef<uint8_t> Ciphertext, const Twine &BufferName,
                   const VaultHeader *PreParsedHeader) {
  if (isProcessVaultDecryptionDenied())
    return make_error_code(VaultErrc::ActionNotPermitted);

  VaultHeader LocalHeader;
  if (PreParsedHeader) {
    LocalHeader = *PreParsedHeader;
  } else {
    Expected<VaultHeader> HeaderOrErr = VaultHeader::parse(Ciphertext);
    if (!HeaderOrErr)
      return errorToErrorCode(HeaderOrErr.takeError());
    LocalHeader = *HeaderOrErr;
  }

  if (LocalHeader.PlaintextSize > std::numeric_limits<size_t>::max() - 1)
    return make_error_code(VaultErrc::SizeMismatch);

  const size_t PlainSize = static_cast<size_t>(LocalHeader.PlaintextSize);
  uint8_t *RawMem =
      static_cast<uint8_t *>(llvm::allocate_buffer(PlainSize + 1, 16));

  if (Error Err = decryptVaultData(Ciphertext,
                                   MutableArrayRef<uint8_t>(RawMem, PlainSize),
                                   &LocalHeader)) {
    secureZeroMemory(RawMem, PlainSize + 1);
    llvm::deallocate_buffer(RawMem, PlainSize + 1, 16);
    return errorToErrorCode(std::move(Err));
  }

  SmallString<256> NameStorage;
  return std::unique_ptr<MemoryBuffer>(std::make_unique<VaultMemoryBuffer>(
      RawMem, PlainSize, BufferName.toStringRef(NameStorage)));
}

std::unique_ptr<MemoryBuffer>
createSecureVaultBufferCopy(ArrayRef<uint8_t> Data, const Twine &BufferName) {
  uint8_t *RawMem =
      static_cast<uint8_t *>(llvm::allocate_buffer(Data.size() + 1, 16));
  if (!Data.empty())
    std::memcpy(RawMem, Data.data(), Data.size());
  SmallString<256> NameStorage;
  return std::make_unique<VaultMemoryBuffer>(
      RawMem, Data.size(), BufferName.toStringRef(NameStorage));
}

} // namespace llvm::vault
