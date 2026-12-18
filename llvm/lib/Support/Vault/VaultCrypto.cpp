//===- VaultCrypto.cpp - LVLT v1 Format, KDF, and STREAM --------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "llvm/Support/VaultCrypto.h"
#include "ChaCha20Poly1305.h"
#include "llvm-c/blake3.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/MemAlloc.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/RandomNumberGenerator.h"
#include <algorithm>
#include <cinttypes>
#include <cstdlib>
#include <cstring>
#include <limits>

#ifdef _WIN32
#include "llvm/Support/Windows/WindowsSupport.h"
#include <bcrypt.h>
#endif

namespace llvm::vault {

namespace {

class VaultErrorCategoryImpl final : public std::error_category {
public:
  const char *name() const noexcept override { return "llvm.vault"; }

  std::string message(int EV) const override {
    switch (static_cast<VaultErrc>(EV)) {
    case VaultErrc::InvalidHeader:
      return "invalid LVLT vault header";
    case VaultErrc::UnsupportedVersion:
      return "unsupported LVLT vault format version";
    case VaultErrc::UnsupportedCipher:
      return "unsupported LVLT vault cipher suite";
    case VaultErrc::UnsupportedFlags:
      return "unsupported critical LVLT vault flags";
    case VaultErrc::SizeMismatch:
      return "LVLT vault file size mismatch";
    case VaultErrc::KeyNotFound:
      return "matching LVLT vault master key not found";
    case VaultErrc::AuthenticationFailed:
      return "LVLT vault authentication failed (corrupted or wrong key)";
    case VaultErrc::InvalidKeyFormat:
      return "invalid LLVM_VAULT_KEY format";
    case VaultErrc::RandomGenerationFailed:
      return "cryptographic random generation failed";
    }
    return "unknown LVLT vault error";
  }
};

void computeKeyId(ArrayRef<uint8_t> MasterKey,
                  std::array<uint8_t, VaultKeyIdSize> &OutKeyId) {
  static constexpr char Label[] = "llvm-vault/v1/key-id";
  llvm_blake3_hasher Hasher;
  llvm_blake3_hasher_init_keyed(&Hasher, MasterKey.data());
  llvm_blake3_hasher_update(&Hasher, Label, sizeof(Label) - 1);
  llvm_blake3_hasher_finalize(&Hasher, OutKeyId.data(), OutKeyId.size());
  secureZeroMemory(&Hasher, sizeof(Hasher));
}

void deriveHeaderMACKey(ArrayRef<uint8_t> MasterKey, ArrayRef<uint8_t> FileSalt,
                        std::array<uint8_t, 32> &OutMACKey) {
  static constexpr char Label[] = "llvm-vault/v1/header-mac";
  llvm_blake3_hasher Hasher;
  llvm_blake3_hasher_init_keyed(&Hasher, MasterKey.data());
  llvm_blake3_hasher_update(&Hasher, Label, sizeof(Label)); // includes '\0'
  llvm_blake3_hasher_update(&Hasher, FileSalt.data(), FileSalt.size());
  llvm_blake3_hasher_finalize(&Hasher, OutMACKey.data(), OutMACKey.size());
  secureZeroMemory(&Hasher, sizeof(Hasher));
}

void computeHeaderMAC(ArrayRef<uint8_t> HeaderMACKey,
                      ArrayRef<uint8_t> HeaderPrefix96,
                      std::array<uint8_t, 32> &OutMAC) {
  llvm_blake3_hasher Hasher;
  llvm_blake3_hasher_init_keyed(&Hasher, HeaderMACKey.data());
  llvm_blake3_hasher_update(&Hasher, HeaderPrefix96.data(),
                            HeaderPrefix96.size());
  llvm_blake3_hasher_finalize(&Hasher, OutMAC.data(), OutMAC.size());
  secureZeroMemory(&Hasher, sizeof(Hasher));
}

void deriveStreamKey(ArrayRef<uint8_t> MasterKey, ArrayRef<uint8_t> FileSalt,
                     ArrayRef<uint8_t> StreamNonce, ArrayRef<uint8_t> HeaderMAC,
                     std::array<uint8_t, 32> &OutStreamKey) {
  static constexpr char Label[] = "llvm-vault/v1/stream-key";
  llvm_blake3_hasher Hasher;
  llvm_blake3_hasher_init_keyed(&Hasher, MasterKey.data());
  llvm_blake3_hasher_update(&Hasher, Label, sizeof(Label)); // includes '\0'
  llvm_blake3_hasher_update(&Hasher, FileSalt.data(), FileSalt.size());
  llvm_blake3_hasher_update(&Hasher, StreamNonce.data(), StreamNonce.size());
  llvm_blake3_hasher_update(&Hasher, HeaderMAC.data(), HeaderMAC.size());
  llvm_blake3_hasher_finalize(&Hasher, OutStreamKey.data(),
                              OutStreamKey.size());
  secureZeroMemory(&Hasher, sizeof(Hasher));
}

void makeChunkNonce(uint64_t ChunkIndex, bool IsLast,
                    uint8_t OutNonce[VaultAEADNonceSize]) {
  OutNonce[0] = 0;
  OutNonce[1] = 0;
  OutNonce[2] = 0;
  support::endian::write64be(OutNonce + 3, ChunkIndex);
  OutNonce[11] = IsLast ? 0x01 : 0x00;
}

bool constantTimeEquals(ArrayRef<uint8_t> A, ArrayRef<uint8_t> B) {
  if (A.size() != B.size())
    return false;
  uint8_t Diff = 0;
  for (size_t I = 0; I < A.size(); ++I)
    Diff |= A[I] ^ B[I];
  return Diff == 0;
}

int hexNibble(char C) {
  if (C >= '0' && C <= '9')
    return C - '0';
  if (C >= 'a' && C <= 'f')
    return C - 'a' + 10;
  if (C >= 'A' && C <= 'F')
    return C - 'A' + 10;
  return -1;
}

/// MemoryBuffer subclass owning decrypted plaintext and zeroing it on
/// destruction.
class VaultMemoryBuffer final : public MemoryBuffer {
public:
  VaultMemoryBuffer(uint8_t *OwnedData, size_t Size, StringRef Name)
      : OwnedData(OwnedData), OwnedSize(Size), BufferName(Name.str()) {
    assert(OwnedData != nullptr);
    OwnedData[Size] = 0;
    const char *Start = reinterpret_cast<const char *>(OwnedData);
    init(Start, Start + Size, /*RequiresNullTerminator=*/true);
  }

  ~VaultMemoryBuffer() override {
    if (OwnedData) {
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

} // namespace

const std::error_category &vaultErrorCategory() {
  static const VaultErrorCategoryImpl Instance;
  return Instance;
}

Expected<VaultHeader> VaultHeader::parse(ArrayRef<uint8_t> Data) {
  if (Data.size() < VaultHeaderSize)
    return errorCodeToError(make_error_code(VaultErrc::InvalidHeader));
  if (!hasVaultMagic(Data))
    return errorCodeToError(make_error_code(VaultErrc::InvalidHeader));

  VaultHeader H;
  H.Version = support::endian::read16le(Data.data() + 0x08);
  if (H.Version != VaultVersionV1)
    return errorCodeToError(make_error_code(VaultErrc::UnsupportedVersion));

  H.Flags = support::endian::read16le(Data.data() + 0x0A);
  if ((H.Flags & VaultCriticalFlagsMask) != 0)
    return errorCodeToError(make_error_code(VaultErrc::UnsupportedFlags));

  H.CipherId = Data[0x0C];
  if (H.CipherId != VaultCipherChaCha20Poly1305)
    return errorCodeToError(make_error_code(VaultErrc::UnsupportedCipher));

  H.ChunkSizeLog2 = Data[0x0D];
  if (H.ChunkSizeLog2 < VaultMinChunkSizeLog2 ||
      H.ChunkSizeLog2 > VaultMaxChunkSizeLog2)
    return errorCodeToError(make_error_code(VaultErrc::InvalidHeader));

  H.Reserved = support::endian::read16le(Data.data() + 0x0E);
  if (H.Reserved != 0)
    return errorCodeToError(make_error_code(VaultErrc::InvalidHeader));

  std::memcpy(H.KeyId.data(), Data.data() + 0x10, H.KeyId.size());
  H.PlaintextSize = support::endian::read64le(Data.data() + 0x18);
  std::memcpy(H.FileSalt.data(), Data.data() + 0x20, H.FileSalt.size());
  std::memcpy(H.StreamNonce.data(), Data.data() + 0x40, H.StreamNonce.size());
  std::memcpy(H.HeaderReserved.data(), Data.data() + 0x50,
              H.HeaderReserved.size());
  std::memcpy(H.HeaderMAC.data(), Data.data() + 0x60, H.HeaderMAC.size());
  return H;
}

void VaultHeader::serialize(MutableArrayRef<uint8_t> Out128) const {
  assert(Out128.size() >= VaultHeaderSize);
  std::memcpy(Out128.data() + 0x00, VaultMagic.data(), VaultMagic.size());
  support::endian::write16le(Out128.data() + 0x08, Version);
  support::endian::write16le(Out128.data() + 0x0A, Flags);
  Out128[0x0C] = CipherId;
  Out128[0x0D] = ChunkSizeLog2;
  support::endian::write16le(Out128.data() + 0x0E, Reserved);
  std::memcpy(Out128.data() + 0x10, KeyId.data(), KeyId.size());
  support::endian::write64le(Out128.data() + 0x18, PlaintextSize);
  std::memcpy(Out128.data() + 0x20, FileSalt.data(), FileSalt.size());
  std::memcpy(Out128.data() + 0x40, StreamNonce.data(), StreamNonce.size());
  std::memcpy(Out128.data() + 0x50, HeaderReserved.data(),
              HeaderReserved.size());
  std::memcpy(Out128.data() + 0x60, HeaderMAC.data(), HeaderMAC.size());
}

VaultKey::~VaultKey() {
  secureZeroMemory(Bytes.data(), Bytes.size());
  secureZeroMemory(KeyId.data(), KeyId.size());
  KeyIdU64 = 0;
}

VaultKey::VaultKey(const VaultKey &Other) = default;

VaultKey &VaultKey::operator=(const VaultKey &Other) {
  if (this == &Other)
    return *this;
  Bytes = Other.Bytes;
  KeyId = Other.KeyId;
  KeyIdU64 = Other.KeyIdU64;
  return *this;
}

VaultKey::VaultKey(VaultKey &&Other) noexcept
    : Bytes(Other.Bytes), KeyId(Other.KeyId), KeyIdU64(Other.KeyIdU64) {
  secureZeroMemory(Other.Bytes.data(), Other.Bytes.size());
  secureZeroMemory(Other.KeyId.data(), Other.KeyId.size());
  Other.KeyIdU64 = 0;
}

VaultKey &VaultKey::operator=(VaultKey &&Other) noexcept {
  if (this == &Other)
    return *this;
  Bytes = Other.Bytes;
  KeyId = Other.KeyId;
  KeyIdU64 = Other.KeyIdU64;
  secureZeroMemory(Other.Bytes.data(), Other.Bytes.size());
  secureZeroMemory(Other.KeyId.data(), Other.KeyId.size());
  Other.KeyIdU64 = 0;
  return *this;
}

Expected<VaultKey> VaultKey::fromBytes(ArrayRef<uint8_t> RawKey) {
  if (RawKey.size() != VaultKeySize)
    return errorCodeToError(make_error_code(VaultErrc::InvalidKeyFormat));
  VaultKey K;
  std::memcpy(K.Bytes.data(), RawKey.data(), VaultKeySize);
  computeKeyId(K.Bytes, K.KeyId);
  K.KeyIdU64 = support::endian::read64le(K.KeyId.data());
  return K;
}

Expected<VaultKey> VaultKey::parse(StringRef Text) {
  Text = Text.trim();
  if (!Text.consume_front_insensitive(VaultKeyPrefix))
    return createStringError(make_error_code(VaultErrc::InvalidKeyFormat),
                             "expected LVLT-V1-<64-hex> key");
  if (Text.size() != VaultKeySize * 2)
    return createStringError(make_error_code(VaultErrc::InvalidKeyFormat),
                             "LVLT key must contain exactly 64 hex characters");

  std::array<uint8_t, VaultKeySize> Raw = {};
  for (size_t I = 0; I < VaultKeySize; ++I) {
    int Hi = hexNibble(Text[I * 2]);
    int Lo = hexNibble(Text[I * 2 + 1]);
    if (Hi < 0 || Lo < 0) {
      secureZeroMemory(Raw.data(), Raw.size());
      return createStringError(make_error_code(VaultErrc::InvalidKeyFormat),
                               "invalid hex character in LVLT key");
    }
    Raw[I] = static_cast<uint8_t>((Hi << 4) | Lo);
  }
  Expected<VaultKey> Result = fromBytes(Raw);
  secureZeroMemory(Raw.data(), Raw.size());
  return Result;
}

Expected<VaultKey> VaultKey::generateRandom() {
  std::array<uint8_t, VaultKeySize> Raw = {};
  if (std::error_code EC = fillSecureRandom(Raw)) {
    secureZeroMemory(Raw.data(), Raw.size());
    return errorCodeToError(EC);
  }
  Expected<VaultKey> Result = fromBytes(Raw);
  secureZeroMemory(Raw.data(), Raw.size());
  return Result;
}

std::string VaultKey::toString() const {
  std::string Out;
  Out.reserve(std::strlen(VaultKeyPrefix) + VaultKeySize * 2);
  Out.append(VaultKeyPrefix);
  Out.append(toHex(Bytes, /*LowerCase=*/true));
  return Out;
}

std::string VaultKey::formatKeyId() const { return formatVaultKeyId(KeyId); }

Expected<VaultKeyRing> VaultKeyRing::parseFromEnvString(StringRef EnvValue) {
  VaultKeyRing Ring;
  SmallVector<StringRef, 4> Parts;
  EnvValue.split(Parts, ',', /*MaxSplit=*/-1, /*KeepEmpty=*/false);
  for (StringRef Part : Parts) {
    SmallVector<StringRef, 4> SubParts;
    Part.split(SubParts, ';', /*MaxSplit=*/-1, /*KeepEmpty=*/false);
    for (StringRef Token : SubParts) {
      Token = Token.trim();
      if (Token.empty())
        continue;
      Expected<VaultKey> KeyOrErr = VaultKey::parse(Token);
      if (!KeyOrErr)
        return KeyOrErr.takeError();
      Ring.addKey(std::move(*KeyOrErr));
    }
  }
  return Ring;
}

void VaultKeyRing::addKey(VaultKey Key) {
  for (VaultKey &Existing : Keys) {
    if (Existing.getKeyIdU64() == Key.getKeyIdU64()) {
      Existing = std::move(Key);
      return;
    }
  }
  Keys.push_back(std::move(Key));
}

const VaultKey *VaultKeyRing::findByKeyId(ArrayRef<uint8_t> KeyId) const {
  if (KeyId.size() != VaultKeyIdSize)
    return nullptr;
  uint64_t Target = support::endian::read64le(KeyId.data());
  for (const VaultKey &K : Keys) {
    if (K.getKeyIdU64() == Target && constantTimeEquals(K.getKeyId(), KeyId))
      return &K;
  }
  return nullptr;
}

Expected<uint64_t> computeChunkCount(uint64_t PlaintextSize,
                                     uint8_t ChunkSizeLog2) {
  if (ChunkSizeLog2 < VaultMinChunkSizeLog2 ||
      ChunkSizeLog2 > VaultMaxChunkSizeLog2)
    return errorCodeToError(make_error_code(VaultErrc::InvalidHeader));
  if (PlaintextSize == 0)
    return uint64_t(1);
  const uint64_t ChunkSize = uint64_t(1) << ChunkSizeLog2;
  return ((PlaintextSize - 1) / ChunkSize) + 1;
}

Expected<uint64_t> computeExpectedTotalSize(uint64_t PlaintextSize,
                                            uint8_t ChunkSizeLog2) {
  Expected<uint64_t> ChunksOrErr =
      computeChunkCount(PlaintextSize, ChunkSizeLog2);
  if (!ChunksOrErr)
    return ChunksOrErr.takeError();

  uint64_t Chunks = *ChunksOrErr;
  if (Chunks > (std::numeric_limits<uint64_t>::max() / VaultTagSize))
    return errorCodeToError(make_error_code(VaultErrc::SizeMismatch));
  uint64_t TagsBytes = Chunks * VaultTagSize;

  if (PlaintextSize >
      std::numeric_limits<uint64_t>::max() - VaultHeaderSize - TagsBytes)
    return errorCodeToError(make_error_code(VaultErrc::SizeMismatch));

  return VaultHeaderSize + PlaintextSize + TagsBytes;
}

Expected<const VaultKey *> verifyHeaderAndFindKey(const VaultHeader &Header,
                                                  uint64_t RawFileSize,
                                                  const VaultKeyRing &Keys) {
  Expected<uint64_t> ExpectedSizeOrErr =
      computeExpectedTotalSize(Header.PlaintextSize, Header.ChunkSizeLog2);
  if (!ExpectedSizeOrErr)
    return ExpectedSizeOrErr.takeError();
  if (*ExpectedSizeOrErr != RawFileSize)
    return createStringError(make_error_code(VaultErrc::SizeMismatch),
                             "expected %" PRIu64 " bytes, got %" PRIu64,
                             *ExpectedSizeOrErr, RawFileSize);

  const VaultKey *Key = Keys.findByKeyId(Header.KeyId);
  if (!Key)
    return createStringError(make_error_code(VaultErrc::KeyNotFound),
                             "no LVLT key matching KeyID=%s",
                             formatVaultKeyId(Header.KeyId).c_str());

  uint8_t Serialized[VaultHeaderSize];
  Header.serialize(Serialized);

  std::array<uint8_t, 32> MACKey = {};
  std::array<uint8_t, 32> ExpectedMAC = {};
  deriveHeaderMACKey(Key->getBytes(), Header.FileSalt, MACKey);
  computeHeaderMAC(MACKey,
                   ArrayRef<uint8_t>(Serialized, VaultHeaderAuthPrefixSize),
                   ExpectedMAC);
  secureZeroMemory(MACKey.data(), MACKey.size());
  secureZeroMemory(Serialized, sizeof(Serialized));

  bool Ok = constantTimeEquals(ExpectedMAC, Header.HeaderMAC);
  secureZeroMemory(ExpectedMAC.data(), ExpectedMAC.size());
  if (!Ok)
    return errorCodeToError(make_error_code(VaultErrc::AuthenticationFailed));

  return Key;
}

Error encryptVaultData(ArrayRef<uint8_t> Plaintext, const VaultKey &Key,
                       SmallVectorImpl<uint8_t> &OutCiphertext,
                       uint8_t ChunkSizeLog2) {
  Expected<uint64_t> TotalSizeOrErr =
      computeExpectedTotalSize(Plaintext.size(), ChunkSizeLog2);
  if (!TotalSizeOrErr)
    return TotalSizeOrErr.takeError();

  if (*TotalSizeOrErr > std::numeric_limits<size_t>::max())
    return errorCodeToError(make_error_code(VaultErrc::SizeMismatch));

  VaultHeader H;
  H.Version = VaultVersionV1;
  H.Flags = 0;
  H.CipherId = VaultCipherChaCha20Poly1305;
  H.ChunkSizeLog2 = ChunkSizeLog2;
  H.Reserved = 0;
  std::memcpy(H.KeyId.data(), Key.getKeyId().data(), VaultKeyIdSize);
  H.PlaintextSize = Plaintext.size();

  if (std::error_code EC = fillSecureRandom(H.FileSalt))
    return errorCodeToError(EC);
  if (std::error_code EC = fillSecureRandom(H.StreamNonce))
    return errorCodeToError(EC);

  OutCiphertext.resize(static_cast<size_t>(*TotalSizeOrErr));

  // Serialize prefix [0x00..0x60) to compute HeaderMAC.
  H.serialize(MutableArrayRef<uint8_t>(OutCiphertext.data(), VaultHeaderSize));

  std::array<uint8_t, 32> MACKey = {};
  deriveHeaderMACKey(Key.getBytes(), H.FileSalt, MACKey);
  computeHeaderMAC(
      MACKey,
      ArrayRef<uint8_t>(OutCiphertext.data(), VaultHeaderAuthPrefixSize),
      H.HeaderMAC);
  secureZeroMemory(MACKey.data(), MACKey.size());
  std::memcpy(OutCiphertext.data() + 0x60, H.HeaderMAC.data(),
              H.HeaderMAC.size());

  std::array<uint8_t, 32> StreamKey = {};
  deriveStreamKey(Key.getBytes(), H.FileSalt, H.StreamNonce, H.HeaderMAC,
                  StreamKey);

  const uint64_t ChunkSize = H.getChunkSize();
  Expected<uint64_t> ChunksOrErr =
      computeChunkCount(Plaintext.size(), ChunkSizeLog2);
  if (!ChunksOrErr) {
    secureZeroMemory(StreamKey.data(), StreamKey.size());
    return ChunksOrErr.takeError();
  }
  const uint64_t NumChunks = *ChunksOrErr;

  size_t InOff = 0;
  size_t OutOff = VaultHeaderSize;
  for (uint64_t ChunkIdx = 0; ChunkIdx < NumChunks; ++ChunkIdx) {
    bool IsLast = (ChunkIdx + 1 == NumChunks);
    size_t ChunkPlainLen =
        std::min(static_cast<size_t>(ChunkSize), Plaintext.size() - InOff);
    uint8_t Nonce[VaultAEADNonceSize];
    makeChunkNonce(ChunkIdx, IsLast, Nonce);

    detail::chacha20Poly1305Encrypt(
        StreamKey.data(), Nonce, /*AAD=*/nullptr, /*AADLen=*/0,
        ChunkPlainLen > 0 ? (Plaintext.data() + InOff) : nullptr, ChunkPlainLen,
        ChunkPlainLen > 0 ? (OutCiphertext.data() + OutOff) : nullptr,
        OutCiphertext.data() + OutOff + ChunkPlainLen);

    InOff += ChunkPlainLen;
    OutOff += ChunkPlainLen + VaultTagSize;
  }

  secureZeroMemory(StreamKey.data(), StreamKey.size());
  return Error::success();
}

Error decryptVaultData(ArrayRef<uint8_t> Ciphertext, const VaultKeyRing &Keys,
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

  Expected<const VaultKey *> KeyOrErr =
      verifyHeaderAndFindKey(LocalHeader, Ciphertext.size(), Keys);
  if (!KeyOrErr)
    return KeyOrErr.takeError();
  const VaultKey *Key = *KeyOrErr;

  std::array<uint8_t, 32> StreamKey = {};
  deriveStreamKey(Key->getBytes(), LocalHeader.FileSalt,
                  LocalHeader.StreamNonce, LocalHeader.HeaderMAC, StreamKey);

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

    bool Ok = detail::chacha20Poly1305Decrypt(
        StreamKey.data(), Nonce, /*AAD=*/nullptr, /*AADLen=*/0,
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

ErrorOr<std::unique_ptr<MemoryBuffer>>
decryptVaultBuffer(ArrayRef<uint8_t> Ciphertext, const VaultKeyRing &Keys,
                   const Twine &BufferName,
                   const VaultHeader *PreParsedHeader) {
  VaultHeader LocalHeader;
  if (PreParsedHeader) {
    LocalHeader = *PreParsedHeader;
  } else {
    Expected<VaultHeader> HeaderOrErr = VaultHeader::parse(Ciphertext);
    if (!HeaderOrErr)
      return errorToErrorCode(HeaderOrErr.takeError());
    LocalHeader = *HeaderOrErr;
  }

  Expected<const VaultKey *> KeyOrErr =
      verifyHeaderAndFindKey(LocalHeader, Ciphertext.size(), Keys);
  if (!KeyOrErr)
    return errorToErrorCode(KeyOrErr.takeError());

  if (LocalHeader.PlaintextSize > std::numeric_limits<size_t>::max() - 1)
    return make_error_code(VaultErrc::SizeMismatch);

  const size_t PlainSize = static_cast<size_t>(LocalHeader.PlaintextSize);
  uint8_t *RawMem =
      static_cast<uint8_t *>(llvm::allocate_buffer(PlainSize + 1, 16));

  SmallString<256> NameStorage;
  auto ResultBuf = std::make_unique<VaultMemoryBuffer>(
      RawMem, PlainSize, BufferName.toStringRef(NameStorage));

  if (Error Err = decryptVaultData(Ciphertext, Keys,
                                   MutableArrayRef<uint8_t>(RawMem, PlainSize),
                                   &LocalHeader)) {
    return errorToErrorCode(std::move(Err));
  }

  return std::unique_ptr<MemoryBuffer>(std::move(ResultBuf));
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

std::error_code fillSecureRandom(MutableArrayRef<uint8_t> Out) {
  if (Out.empty())
    return std::error_code();
#ifdef _WIN32
  size_t Off = 0;
  while (Off < Out.size()) {
    ULONG Chunk = static_cast<ULONG>(
        std::min(Out.size() - Off, size_t(std::numeric_limits<ULONG>::max())));
    NTSTATUS Status = ::BCryptGenRandom(nullptr, Out.data() + Off, Chunk,
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (Status != 0)
      return make_error_code(VaultErrc::RandomGenerationFailed);
    Off += Chunk;
  }
  return std::error_code();
#else
  return llvm::getRandomBytes(Out.data(), Out.size());
#endif
}

void secureZeroMemory(void *Ptr, size_t Size) {
  if (!Ptr || Size == 0)
    return;
#ifdef _WIN32
  ::SecureZeroMemory(Ptr, Size);
#else
  volatile unsigned char *P = static_cast<volatile unsigned char *>(Ptr);
  while (Size--)
    *P++ = 0;
#endif
}

std::string formatVaultKeyId(ArrayRef<uint8_t> KeyId) {
  return toHex(KeyId, /*LowerCase=*/true);
}

} // namespace llvm::vault
