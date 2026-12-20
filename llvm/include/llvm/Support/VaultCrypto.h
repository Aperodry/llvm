//===- VaultCrypto.h - LLVM Vault v2 Cryptographic Primitives ---*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
///
/// \file
/// Declares the LVLT v2 binary encryption format (X25519 sealed per-file key +
/// BLAKE3 KDF/MAC + ChaCha20-Poly1305 STREAM), process-wide decrypted buffer
/// protection registry, pre-decryption denial guard, and secure memory
/// utilities for llvm-vault.
///
//===----------------------------------------------------------------------===//

#ifndef LLVM_SUPPORT_VAULTCRYPTO_H
#define LLVM_SUPPORT_VAULTCRYPTO_H

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/Compiler.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/ErrorOr.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <system_error>
#include <type_traits>

namespace llvm {

class MemoryBuffer;
class Twine;

namespace vault {

/// 8-byte PNG-style non-ASCII magic header: "\x89LVLT\r\n\x1a".
inline constexpr std::array<uint8_t, 8> VaultMagic = {0x89, 0x4C, 0x56, 0x4C,
                                                      0x54, 0x0D, 0x0A, 0x1A};

inline constexpr uint16_t VaultVersionV2 = 2;
inline constexpr uint16_t VaultCriticalFlagsMask = 0xFF00;
inline constexpr uint16_t VaultFlagSealedCompile = 0x0100;
inline constexpr uint16_t VaultKnownCriticalFlags = VaultFlagSealedCompile;
inline constexpr uint8_t VaultCipherX25519ChaCha20Poly1305 = 2;
inline constexpr uint8_t VaultMinChunkSizeLog2 = 12;     // 4 KiB
inline constexpr uint8_t VaultMaxChunkSizeLog2 = 20;     // 1 MiB
inline constexpr uint8_t VaultDefaultChunkSizeLog2 = 16; // 64 KiB

inline constexpr size_t VaultHeaderSize = 192;
inline constexpr size_t VaultHeaderWrapPrefixSize = 32;  // [0x00..0x20)
inline constexpr size_t VaultHeaderAADPrefixSize = 80;   // [0x00..0x50)
inline constexpr size_t VaultHeaderAuthPrefixSize = 160; // [0x00..0xA0)
inline constexpr size_t VaultKeySize = 32;
inline constexpr size_t VaultToolchainIdSize = 8;
inline constexpr size_t VaultPublicKeySize = 32;
inline constexpr size_t VaultStreamNonceSize = 16;
inline constexpr size_t VaultSealedKeySize = 48; // 32B FEK + 16B Poly1305 tag
inline constexpr size_t VaultHeaderReservedSize = 32;
inline constexpr size_t VaultHeaderMACSize = 32;
inline constexpr size_t VaultAEADNonceSize = 12;
inline constexpr size_t VaultTagSize = 16;
inline constexpr size_t VaultMinFileSize = VaultHeaderSize + VaultTagSize;

/// Error codes produced by llvm-vault cryptographic and VFS operations.
enum class VaultErrc {
  InvalidHeader = 1,
  UnsupportedVersion,
  UnsupportedCipher,
  UnsupportedFlags,
  SizeMismatch,
  ToolchainMismatch,
  AuthenticationFailed,
  ActionNotPermitted,
  RandomGenerationFailed,
};

LLVM_ABI const std::error_category &vaultErrorCategory();

inline std::error_code make_error_code(VaultErrc E) {
  return std::error_code(static_cast<int>(E), vaultErrorCategory());
}

/// Decoded representation of the 192-byte LVLT v2 fixed binary header.
struct VaultHeader {
  uint16_t Version = VaultVersionV2;
  uint16_t Flags = VaultFlagSealedCompile;
  uint8_t CipherId = VaultCipherX25519ChaCha20Poly1305;
  uint8_t ChunkSizeLog2 = VaultDefaultChunkSizeLog2;
  uint16_t Reserved = 0;
  std::array<uint8_t, VaultToolchainIdSize> ToolchainId = {};
  uint64_t PlaintextSize = 0;
  std::array<uint8_t, VaultPublicKeySize> EphemeralPubKey = {};
  std::array<uint8_t, VaultStreamNonceSize> StreamNonce = {};
  std::array<uint8_t, VaultSealedKeySize> SealedFileKey = {};
  std::array<uint8_t, VaultHeaderReservedSize> HeaderReserved = {};
  std::array<uint8_t, VaultHeaderMACSize> HeaderMAC = {};

  /// Fast prefix check using the 8-byte LVLT magic signature.
  static bool hasVaultMagic(ArrayRef<uint8_t> Data) {
    if (Data.size() < VaultMagic.size())
      return false;
    for (size_t I = 0; I < VaultMagic.size(); ++I) {
      if (Data[I] != VaultMagic[I])
        return false;
    }
    return true;
  }

  bool isSealedCompileRequired() const {
    return (Flags & VaultFlagSealedCompile) != 0;
  }

  uint64_t getChunkSize() const { return uint64_t(1) << ChunkSizeLog2; }

  /// Parse and validate structural header fields from >= 192 bytes.
  LLVM_ABI static Expected<VaultHeader> parse(ArrayRef<uint8_t> Data);

  /// Serialize all 192 bytes (including HeaderMAC) in little-endian layout.
  LLVM_ABI void serialize(MutableArrayRef<uint8_t> Out192) const;
};

/// Return the 8-byte ToolchainId derived from the embedded X25519 public key.
LLVM_ABI ArrayRef<uint8_t> getEmbeddedToolchainId();

/// Return the 32-byte embedded X25519 public key.
LLVM_ABI ArrayRef<uint8_t> getEmbeddedPublicKey();

/// Compute STREAM chunk count for \p PlaintextSize and \p ChunkSizeLog2.
LLVM_ABI Expected<uint64_t> computeChunkCount(uint64_t PlaintextSize,
                                              uint8_t ChunkSizeLog2);

/// Compute expected total LVLT v2 file size (192 + PlaintextSize + 16 * N).
LLVM_ABI Expected<uint64_t> computeExpectedTotalSize(uint64_t PlaintextSize,
                                                     uint8_t ChunkSizeLog2);

/// Encrypt \p Plaintext into LVLT v2 binary format using the embedded X25519
/// public key (does not require or link the secret key).
LLVM_ABI Error encryptVaultDataWithEmbeddedKey(
    ArrayRef<uint8_t> Plaintext, SmallVectorImpl<uint8_t> &OutCiphertext,
    uint8_t ChunkSizeLog2 = VaultDefaultChunkSizeLog2,
    uint16_t Flags = VaultFlagSealedCompile);

/// Encrypt \p Plaintext into LVLT v2 binary format for an explicit X25519
/// recipient public key and 8-byte ToolchainId (primarily for unit tests).
LLVM_ABI Error encryptVaultDataWithPublicKey(
    ArrayRef<uint8_t> Plaintext, ArrayRef<uint8_t> RecipientPublicKey,
    ArrayRef<uint8_t> ToolchainId, SmallVectorImpl<uint8_t> &OutCiphertext,
    uint8_t ChunkSizeLog2 = VaultDefaultChunkSizeLog2,
    uint16_t Flags = VaultFlagSealedCompile);

/// Return true if \p Buf lies within any live decrypted VaultMemoryBuffer.
/// Lock-free fast path returns false immediately if no vault file was loaded.
LLVM_ABI bool isVaultBufferProtected(StringRef Buf);

/// Return true if this process has decrypted at least one LVLT v2 file.
LLVM_ABI bool hasProcessDecryptedVaultFiles();

/// Return true if LVLT decryption is currently authorized for this process
/// (AllowDepth > 0 && DenyDepth == 0). Process starts in default-deny state.
LLVM_ABI bool isProcessVaultDecryptionAllowed();

/// Return true if LVLT decryption is currently denied for this process.
LLVM_ABI bool isProcessVaultDecryptionDenied();

/// RAII guard that authorizes LVLT decryption within a validated compiler
/// action or trusted local recovery tool.
class LLVM_ABI ScopedAllowVaultDecryption {
public:
  explicit ScopedAllowVaultDecryption(bool Enable = true);
  ~ScopedAllowVaultDecryption();

  ScopedAllowVaultDecryption(const ScopedAllowVaultDecryption &) = delete;
  ScopedAllowVaultDecryption &
  operator=(const ScopedAllowVaultDecryption &) = delete;

private:
  bool Active = false;
};

/// RAII guard that explicitly denies LVLT decryption even while nested inside
/// a ScopedAllowVaultDecryption scope (e.g., #embed or config file readers).
class LLVM_ABI ScopedDenyVaultDecryption {
public:
  explicit ScopedDenyVaultDecryption(bool Enable = true);
  ~ScopedDenyVaultDecryption();

  ScopedDenyVaultDecryption(const ScopedDenyVaultDecryption &) = delete;
  ScopedDenyVaultDecryption &
  operator=(const ScopedDenyVaultDecryption &) = delete;

private:
  bool Active = false;
};

/// Fill \p Out with cryptographically secure random bytes.
LLVM_ABI std::error_code fillSecureRandom(MutableArrayRef<uint8_t> Out);

/// Securely wipe sensitive memory preventing dead-store elimination.
LLVM_ABI void secureZeroMemory(void *Ptr, size_t Size);

/// Format an 8-byte ToolchainId as 16 lowercase hexadecimal characters.
LLVM_ABI std::string formatVaultToolchainId(ArrayRef<uint8_t> ToolchainId);

//===----------------------------------------------------------------------===//
// Private decryption API (defined ONLY in static library LLVMVaultDecrypt).
// Tools that do not link LLVMVaultDecrypt physically cannot call these.
//===----------------------------------------------------------------------===//

/// Verify structural size match, ToolchainId, HeaderMAC, and SealedFileKey.
Error verifyHeaderWithEmbeddedKey(const VaultHeader &Header,
                                  uint64_t RawFileSize);

/// Decrypt LVLT v2 \p Ciphertext directly into \p OutPlaintext using the
/// embedded obfuscated secret key.
Error decryptVaultData(ArrayRef<uint8_t> Ciphertext,
                       MutableArrayRef<uint8_t> OutPlaintext,
                       const VaultHeader *PreParsedHeader = nullptr);

/// Decrypt LVLT v2 \p Ciphertext into a null-terminated MemoryBuffer that
/// registers itself in VaultBufferRegistry and zeroes memory on destruction.
ErrorOr<std::unique_ptr<MemoryBuffer>>
decryptVaultBuffer(ArrayRef<uint8_t> Ciphertext, const Twine &BufferName,
                   const VaultHeader *PreParsedHeader = nullptr);

/// Copy \p Data into a null-terminated VaultMemoryBuffer that registers itself
/// in VaultBufferRegistry and zeroes memory on destruction.
std::unique_ptr<MemoryBuffer>
createSecureVaultBufferCopy(ArrayRef<uint8_t> Data, const Twine &BufferName);

namespace detail {

LLVM_ABI void registerVaultBuffer(const char *Start, size_t Size);
LLVM_ABI void unregisterVaultBuffer(const char *Start);
LLVM_ABI void
computeToolchainId(ArrayRef<uint8_t> PublicKey,
                   std::array<uint8_t, VaultToolchainIdSize> &Out);
LLVM_ABI void deriveWrapKey(ArrayRef<uint8_t> SharedSecret,
                            ArrayRef<uint8_t> EphemeralPubKey,
                            ArrayRef<uint8_t> RecipientPubKey,
                            ArrayRef<uint8_t> HeaderPrefix32,
                            std::array<uint8_t, 32> &OutWrapKey);
LLVM_ABI void deriveWrapNonce(ArrayRef<uint8_t> EphemeralPubKey,
                              ArrayRef<uint8_t> StreamNonce,
                              uint8_t OutNonce[VaultAEADNonceSize]);
LLVM_ABI void deriveHeaderMACKey(ArrayRef<uint8_t> WrapKey,
                                 ArrayRef<uint8_t> StreamNonce,
                                 std::array<uint8_t, 32> &OutMACKey);
LLVM_ABI void computeHeaderMAC(ArrayRef<uint8_t> HeaderMACKey,
                               ArrayRef<uint8_t> HeaderPrefix160,
                               std::array<uint8_t, 32> &OutMAC);
LLVM_ABI void deriveStreamKey(ArrayRef<uint8_t> FileKey,
                              ArrayRef<uint8_t> StreamNonce,
                              ArrayRef<uint8_t> HeaderMAC,
                              std::array<uint8_t, 32> &OutStreamKey);
LLVM_ABI void makeChunkNonce(uint64_t ChunkIndex, bool IsLast,
                             uint8_t OutNonce[VaultAEADNonceSize]);
LLVM_ABI bool constantTimeEquals(ArrayRef<uint8_t> A, ArrayRef<uint8_t> B);

// Defined ONLY in LLVMVaultDecrypt/VaultDecrypt.cpp.
Error decryptVaultDataWithSecretKey(
    ArrayRef<uint8_t> Ciphertext, ArrayRef<uint8_t> RecipientSecretKey,
    ArrayRef<uint8_t> RecipientPublicKey, ArrayRef<uint8_t> ExpectedToolchainId,
    MutableArrayRef<uint8_t> OutPlaintext,
    const VaultHeader *PreParsedHeader = nullptr);

} // namespace detail

} // namespace vault
} // namespace llvm

namespace std {
template <>
struct is_error_code_enum<llvm::vault::VaultErrc> : std::true_type {};
} // namespace std

#endif // LLVM_SUPPORT_VAULTCRYPTO_H
