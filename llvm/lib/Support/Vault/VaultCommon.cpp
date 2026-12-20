//===- VaultCommon.cpp - LVLT v2 Format, KDF, and Buffer Guard --*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "llvm-c/blake3.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/RWMutex.h"
#include "llvm/Support/RandomNumberGenerator.h"
#include "llvm/Support/VaultCrypto.h"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <limits>
#include <map>
#include <mutex>
#include <shared_mutex>

#ifdef _WIN32
#include "llvm/Support/Windows/WindowsSupport.h"
#include <bcrypt.h>
#endif

namespace llvm::vault {

namespace {

#include "VaultEmbeddedPublicKey.inc"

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
    case VaultErrc::ToolchainMismatch:
      return "LVLT vault file was encrypted for a different toolchain build";
    case VaultErrc::AuthenticationFailed:
      return "LVLT vault authentication failed (corrupted file)";
    case VaultErrc::ActionNotPermitted:
      return "LVLT vault decryption is disabled for this compiler action";
    case VaultErrc::RandomGenerationFailed:
      return "cryptographic random generation failed";
    }
    return "unknown LVLT vault error";
  }
};

class VaultBufferRegistry final {
public:
  static VaultBufferRegistry &get() {
    // Intentionally leaked to avoid static destruction order issues while
    // MemoryBuffers may still live during process teardown.
    static VaultBufferRegistry *Instance = new VaultBufferRegistry();
    return *Instance;
  }

  void registerBuffer(const char *Start, size_t Size) {
    if (!Start)
      return;
    const uintptr_t Begin = reinterpret_cast<uintptr_t>(Start);
    const uintptr_t End = Begin + (Size > 0 ? Size : 1);
    {
      std::unique_lock<llvm::sys::SmartRWMutex<true>> Lock(Mutex);
      ActiveRanges[Begin] = End;
    }
    AnyDecrypted.store(true, std::memory_order_release);
  }

  void unregisterBuffer(const char *Start) {
    if (!Start)
      return;
    const uintptr_t Begin = reinterpret_cast<uintptr_t>(Start);
    std::unique_lock<llvm::sys::SmartRWMutex<true>> Lock(Mutex);
    ActiveRanges.erase(Begin);
  }

  bool isProtected(StringRef Buf) const {
    if (!AnyDecrypted.load(std::memory_order_acquire) || Buf.empty())
      return false;
    const uintptr_t Ptr = reinterpret_cast<uintptr_t>(Buf.data());
    const uintptr_t End = Ptr + Buf.size();
    if (End < Ptr)
      return false;
    std::shared_lock<llvm::sys::SmartRWMutex<true>> Lock(Mutex);
    auto It = ActiveRanges.upper_bound(Ptr);
    if (It == ActiveRanges.begin())
      return false;
    --It;
    return Ptr >= It->first && End <= It->second;
  }

  bool hasAnyDecrypted() const {
    return AnyDecrypted.load(std::memory_order_acquire);
  }

  void pushAllowDecryption() {
    AllowDecryptionDepth.fetch_add(1, std::memory_order_acq_rel);
  }

  void popAllowDecryption() {
    unsigned Prev =
        AllowDecryptionDepth.fetch_sub(1, std::memory_order_acq_rel);
    assert(Prev > 0 && "Unbalanced ScopedAllowVaultDecryption");
    (void)Prev;
  }

  void pushDenyDecryption() {
    DenyDecryptionDepth.fetch_add(1, std::memory_order_acq_rel);
  }

  void popDenyDecryption() {
    unsigned Prev = DenyDecryptionDepth.fetch_sub(1, std::memory_order_acq_rel);
    assert(Prev > 0 && "Unbalanced ScopedDenyVaultDecryption");
    (void)Prev;
  }

  bool isDecryptionAllowed() const {
    return AllowDecryptionDepth.load(std::memory_order_acquire) > 0 &&
           DenyDecryptionDepth.load(std::memory_order_acquire) == 0;
  }

private:
  mutable llvm::sys::SmartRWMutex<true> Mutex;
  std::map<uintptr_t, uintptr_t> ActiveRanges;
  std::atomic<bool> AnyDecrypted{false};
  std::atomic<unsigned> AllowDecryptionDepth{0};
  std::atomic<unsigned> DenyDecryptionDepth{0};
};

} // namespace

const std::error_category &vaultErrorCategory() {
  static const VaultErrorCategoryImpl Instance;
  return Instance;
}

ArrayRef<uint8_t> getEmbeddedToolchainId() {
  return ArrayRef<uint8_t>(EmbeddedToolchainId, VaultToolchainIdSize);
}

ArrayRef<uint8_t> getEmbeddedPublicKey() {
  return ArrayRef<uint8_t>(EmbeddedPublicKey, VaultPublicKeySize);
}

Expected<VaultHeader> VaultHeader::parse(ArrayRef<uint8_t> Data) {
  if (Data.size() < VaultHeaderSize)
    return errorCodeToError(make_error_code(VaultErrc::InvalidHeader));
  if (!hasVaultMagic(Data))
    return errorCodeToError(make_error_code(VaultErrc::InvalidHeader));

  VaultHeader H;
  H.Version = support::endian::read16le(Data.data() + 0x08);
  if (H.Version != VaultVersionV2)
    return errorCodeToError(make_error_code(VaultErrc::UnsupportedVersion));

  H.Flags = support::endian::read16le(Data.data() + 0x0A);
  if ((H.Flags & VaultCriticalFlagsMask & ~VaultKnownCriticalFlags) != 0)
    return errorCodeToError(make_error_code(VaultErrc::UnsupportedFlags));

  H.CipherId = Data[0x0C];
  if (H.CipherId != VaultCipherX25519ChaCha20Poly1305)
    return errorCodeToError(make_error_code(VaultErrc::UnsupportedCipher));

  H.ChunkSizeLog2 = Data[0x0D];
  if (H.ChunkSizeLog2 < VaultMinChunkSizeLog2 ||
      H.ChunkSizeLog2 > VaultMaxChunkSizeLog2)
    return errorCodeToError(make_error_code(VaultErrc::InvalidHeader));

  H.Reserved = support::endian::read16le(Data.data() + 0x0E);
  if (H.Reserved != 0)
    return errorCodeToError(make_error_code(VaultErrc::InvalidHeader));

  std::memcpy(H.ToolchainId.data(), Data.data() + 0x10, H.ToolchainId.size());
  H.PlaintextSize = support::endian::read64le(Data.data() + 0x18);
  std::memcpy(H.EphemeralPubKey.data(), Data.data() + 0x20,
              H.EphemeralPubKey.size());
  std::memcpy(H.StreamNonce.data(), Data.data() + 0x40, H.StreamNonce.size());
  std::memcpy(H.SealedFileKey.data(), Data.data() + 0x50,
              H.SealedFileKey.size());
  std::memcpy(H.HeaderReserved.data(), Data.data() + 0x80,
              H.HeaderReserved.size());
  std::memcpy(H.HeaderMAC.data(), Data.data() + 0xA0, H.HeaderMAC.size());
  return H;
}

void VaultHeader::serialize(MutableArrayRef<uint8_t> Out192) const {
  assert(Out192.size() >= VaultHeaderSize);
  std::memcpy(Out192.data() + 0x00, VaultMagic.data(), VaultMagic.size());
  support::endian::write16le(Out192.data() + 0x08, Version);
  support::endian::write16le(Out192.data() + 0x0A, Flags);
  Out192[0x0C] = CipherId;
  Out192[0x0D] = ChunkSizeLog2;
  support::endian::write16le(Out192.data() + 0x0E, Reserved);
  std::memcpy(Out192.data() + 0x10, ToolchainId.data(), ToolchainId.size());
  support::endian::write64le(Out192.data() + 0x18, PlaintextSize);
  std::memcpy(Out192.data() + 0x20, EphemeralPubKey.data(),
              EphemeralPubKey.size());
  std::memcpy(Out192.data() + 0x40, StreamNonce.data(), StreamNonce.size());
  std::memcpy(Out192.data() + 0x50, SealedFileKey.data(), SealedFileKey.size());
  std::memcpy(Out192.data() + 0x80, HeaderReserved.data(),
              HeaderReserved.size());
  std::memcpy(Out192.data() + 0xA0, HeaderMAC.data(), HeaderMAC.size());
}

Expected<uint64_t> computeChunkCount(uint64_t PlaintextSize,
                                     uint8_t ChunkSizeLog2) {
  if (ChunkSizeLog2 < VaultMinChunkSizeLog2 ||
      ChunkSizeLog2 > VaultMaxChunkSizeLog2)
    return errorCodeToError(make_error_code(VaultErrc::InvalidHeader));
  if (PlaintextSize == 0)
    return uint64_t(1);
  uint64_t ChunkSize = uint64_t(1) << ChunkSizeLog2;
  if (PlaintextSize > std::numeric_limits<uint64_t>::max() - (ChunkSize - 1))
    return errorCodeToError(make_error_code(VaultErrc::SizeMismatch));
  return (PlaintextSize + ChunkSize - 1) >> ChunkSizeLog2;
}

Expected<uint64_t> computeExpectedTotalSize(uint64_t PlaintextSize,
                                            uint8_t ChunkSizeLog2) {
  Expected<uint64_t> ChunksOrErr =
      computeChunkCount(PlaintextSize, ChunkSizeLog2);
  if (!ChunksOrErr)
    return ChunksOrErr.takeError();
  uint64_t NumChunks = *ChunksOrErr;
  if (NumChunks > std::numeric_limits<uint64_t>::max() / VaultTagSize)
    return errorCodeToError(make_error_code(VaultErrc::SizeMismatch));
  uint64_t TagBytes = NumChunks * VaultTagSize;
  if (PlaintextSize > std::numeric_limits<uint64_t>::max() - VaultHeaderSize)
    return errorCodeToError(make_error_code(VaultErrc::SizeMismatch));
  uint64_t Base = VaultHeaderSize + PlaintextSize;
  if (Base > std::numeric_limits<uint64_t>::max() - TagBytes)
    return errorCodeToError(make_error_code(VaultErrc::SizeMismatch));
  return Base + TagBytes;
}

bool isVaultBufferProtected(StringRef Buf) {
  return VaultBufferRegistry::get().isProtected(Buf);
}

bool hasProcessDecryptedVaultFiles() {
  return VaultBufferRegistry::get().hasAnyDecrypted();
}

bool isProcessVaultDecryptionAllowed() {
  return VaultBufferRegistry::get().isDecryptionAllowed();
}

bool isProcessVaultDecryptionDenied() {
  return !VaultBufferRegistry::get().isDecryptionAllowed();
}

ScopedAllowVaultDecryption::ScopedAllowVaultDecryption(bool Enable)
    : Active(Enable) {
  if (Active)
    VaultBufferRegistry::get().pushAllowDecryption();
}

ScopedAllowVaultDecryption::~ScopedAllowVaultDecryption() {
  if (Active)
    VaultBufferRegistry::get().popAllowDecryption();
}

ScopedDenyVaultDecryption::ScopedDenyVaultDecryption(bool Enable)
    : Active(Enable) {
  if (Active)
    VaultBufferRegistry::get().pushDenyDecryption();
}

ScopedDenyVaultDecryption::~ScopedDenyVaultDecryption() {
  if (Active)
    VaultBufferRegistry::get().popDenyDecryption();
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

std::string formatVaultToolchainId(ArrayRef<uint8_t> ToolchainId) {
  return toHex(ToolchainId, /*LowerCase=*/true);
}

namespace detail {

void registerVaultBuffer(const char *Start, size_t Size) {
  VaultBufferRegistry::get().registerBuffer(Start, Size);
}

void unregisterVaultBuffer(const char *Start) {
  VaultBufferRegistry::get().unregisterBuffer(Start);
}

void computeToolchainId(ArrayRef<uint8_t> PublicKey,
                        std::array<uint8_t, VaultToolchainIdSize> &Out) {
  static constexpr char Label[] = "llvm-vault/v2/toolchain-id";
  llvm_blake3_hasher Hasher;
  llvm_blake3_hasher_init(&Hasher);
  llvm_blake3_hasher_update(&Hasher, Label, sizeof(Label)); // includes '\0'
  llvm_blake3_hasher_update(&Hasher, PublicKey.data(), PublicKey.size());
  llvm_blake3_hasher_finalize(&Hasher, Out.data(), Out.size());
}

void deriveWrapKey(ArrayRef<uint8_t> SharedSecret,
                   ArrayRef<uint8_t> EphemeralPubKey,
                   ArrayRef<uint8_t> RecipientPubKey,
                   ArrayRef<uint8_t> HeaderPrefix32,
                   std::array<uint8_t, 32> &OutWrapKey) {
  static constexpr char Label[] = "llvm-vault/v2/wrap-key";
  llvm_blake3_hasher Hasher;
  llvm_blake3_hasher_init_keyed(&Hasher, SharedSecret.data());
  llvm_blake3_hasher_update(&Hasher, Label, sizeof(Label)); // includes '\0'
  llvm_blake3_hasher_update(&Hasher, EphemeralPubKey.data(),
                            EphemeralPubKey.size());
  llvm_blake3_hasher_update(&Hasher, RecipientPubKey.data(),
                            RecipientPubKey.size());
  llvm_blake3_hasher_update(&Hasher, HeaderPrefix32.data(),
                            HeaderPrefix32.size());
  llvm_blake3_hasher_finalize(&Hasher, OutWrapKey.data(), OutWrapKey.size());
  secureZeroMemory(&Hasher, sizeof(Hasher));
}

void deriveWrapNonce(ArrayRef<uint8_t> EphemeralPubKey,
                     ArrayRef<uint8_t> StreamNonce,
                     uint8_t OutNonce[VaultAEADNonceSize]) {
  static constexpr char Label[] = "llvm-vault/v2/wrap-nonce";
  llvm_blake3_hasher Hasher;
  llvm_blake3_hasher_init(&Hasher);
  llvm_blake3_hasher_update(&Hasher, Label, sizeof(Label)); // includes '\0'
  llvm_blake3_hasher_update(&Hasher, EphemeralPubKey.data(),
                            EphemeralPubKey.size());
  llvm_blake3_hasher_update(&Hasher, StreamNonce.data(), StreamNonce.size());
  llvm_blake3_hasher_finalize(&Hasher, OutNonce, VaultAEADNonceSize);
}

void deriveHeaderMACKey(ArrayRef<uint8_t> WrapKey,
                        ArrayRef<uint8_t> StreamNonce,
                        std::array<uint8_t, 32> &OutMACKey) {
  static constexpr char Label[] = "llvm-vault/v2/header-mac";
  llvm_blake3_hasher Hasher;
  llvm_blake3_hasher_init_keyed(&Hasher, WrapKey.data());
  llvm_blake3_hasher_update(&Hasher, Label, sizeof(Label)); // includes '\0'
  llvm_blake3_hasher_update(&Hasher, StreamNonce.data(), StreamNonce.size());
  llvm_blake3_hasher_finalize(&Hasher, OutMACKey.data(), OutMACKey.size());
  secureZeroMemory(&Hasher, sizeof(Hasher));
}

void computeHeaderMAC(ArrayRef<uint8_t> HeaderMACKey,
                      ArrayRef<uint8_t> HeaderPrefix160,
                      std::array<uint8_t, 32> &OutMAC) {
  llvm_blake3_hasher Hasher;
  llvm_blake3_hasher_init_keyed(&Hasher, HeaderMACKey.data());
  llvm_blake3_hasher_update(&Hasher, HeaderPrefix160.data(),
                            HeaderPrefix160.size());
  llvm_blake3_hasher_finalize(&Hasher, OutMAC.data(), OutMAC.size());
  secureZeroMemory(&Hasher, sizeof(Hasher));
}

void deriveStreamKey(ArrayRef<uint8_t> FileKey, ArrayRef<uint8_t> StreamNonce,
                     ArrayRef<uint8_t> HeaderMAC,
                     std::array<uint8_t, 32> &OutStreamKey) {
  static constexpr char Label[] = "llvm-vault/v2/stream-key";
  llvm_blake3_hasher Hasher;
  llvm_blake3_hasher_init_keyed(&Hasher, FileKey.data());
  llvm_blake3_hasher_update(&Hasher, Label, sizeof(Label)); // includes '\0'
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

} // namespace detail
} // namespace llvm::vault
