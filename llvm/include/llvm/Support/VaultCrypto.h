//===- VaultCrypto.h - LLVM Vault Cryptographic Primitives ------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
///
/// \file
/// Declares the LVLT v1 binary encryption format, BLAKE3 key derivation and
/// header authentication, ChaCha20-Poly1305 STREAM payload encryption, key ring
/// parsing, and secure memory utilities for llvm-vault.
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

inline constexpr uint16_t VaultVersionV1 = 1;
inline constexpr uint16_t VaultCriticalFlagsMask = 0xFF00;
inline constexpr uint8_t VaultCipherChaCha20Poly1305 = 1;
inline constexpr uint8_t VaultMinChunkSizeLog2 = 12;     // 4 KiB
inline constexpr uint8_t VaultMaxChunkSizeLog2 = 20;     // 1 MiB
inline constexpr uint8_t VaultDefaultChunkSizeLog2 = 16; // 64 KiB

inline constexpr size_t VaultHeaderSize = 128;
inline constexpr size_t VaultHeaderAuthPrefixSize = 96; // [0x00..0x60)
inline constexpr size_t VaultKeySize = 32;
inline constexpr size_t VaultKeyIdSize = 8;
inline constexpr size_t VaultSaltSize = 32;
inline constexpr size_t VaultStreamNonceSize = 16;
inline constexpr size_t VaultAEADNonceSize = 12;
inline constexpr size_t VaultTagSize = 16;
inline constexpr size_t VaultMinFileSize = VaultHeaderSize + VaultTagSize;

inline constexpr const char *VaultEnvVarName = "LLVM_VAULT_KEY";
inline constexpr const char *VaultKeyPrefix = "LVLT-V1-";

/// Error codes produced by llvm-vault cryptographic and VFS operations.
enum class VaultErrc {
  InvalidHeader = 1,
  UnsupportedVersion,
  UnsupportedCipher,
  UnsupportedFlags,
  SizeMismatch,
  KeyNotFound,
  AuthenticationFailed,
  InvalidKeyFormat,
  RandomGenerationFailed,
};

LLVM_ABI const std::error_category &vaultErrorCategory();

inline std::error_code make_error_code(VaultErrc E) {
  return std::error_code(static_cast<int>(E), vaultErrorCategory());
}

/// Decoded representation of the 128-byte LVLT v1 fixed binary header.
struct VaultHeader {
  uint16_t Version = VaultVersionV1;
  uint16_t Flags = 0;
  uint8_t CipherId = VaultCipherChaCha20Poly1305;
  uint8_t ChunkSizeLog2 = VaultDefaultChunkSizeLog2;
  uint16_t Reserved = 0;
  std::array<uint8_t, VaultKeyIdSize> KeyId = {};
  uint64_t PlaintextSize = 0;
  std::array<uint8_t, VaultSaltSize> FileSalt = {};
  std::array<uint8_t, VaultStreamNonceSize> StreamNonce = {};
  std::array<uint8_t, 16> HeaderReserved = {};
  std::array<uint8_t, 32> HeaderMAC = {};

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

  uint64_t getChunkSize() const { return uint64_t(1) << ChunkSizeLog2; }

  /// Parse and validate structural header fields from >= 128 bytes.
  LLVM_ABI static Expected<VaultHeader> parse(ArrayRef<uint8_t> Data);

  /// Serialize all 128 bytes (including HeaderMAC) in little-endian layout.
  LLVM_ABI void serialize(MutableArrayRef<uint8_t> Out128) const;
};

/// A 256-bit symmetric master key together with its 8-byte BLAKE3 KeyId.
class VaultKey {
public:
  VaultKey() = default;
  LLVM_ABI ~VaultKey();

  LLVM_ABI VaultKey(const VaultKey &Other);
  LLVM_ABI VaultKey &operator=(const VaultKey &Other);
  LLVM_ABI VaultKey(VaultKey &&Other) noexcept;
  LLVM_ABI VaultKey &operator=(VaultKey &&Other) noexcept;

  LLVM_ABI static Expected<VaultKey> fromBytes(ArrayRef<uint8_t> RawKey);
  LLVM_ABI static Expected<VaultKey> parse(StringRef Text);
  LLVM_ABI static Expected<VaultKey> generateRandom();

  ArrayRef<uint8_t> getBytes() const { return Bytes; }
  ArrayRef<uint8_t> getKeyId() const { return KeyId; }
  uint64_t getKeyIdU64() const { return KeyIdU64; }

  LLVM_ABI std::string toString() const;
  LLVM_ABI std::string formatKeyId() const;

private:
  std::array<uint8_t, VaultKeySize> Bytes = {};
  std::array<uint8_t, VaultKeyIdSize> KeyId = {};
  uint64_t KeyIdU64 = 0;
};

/// Collection of master keys indexed by 8-byte KeyId for key rotation.
class VaultKeyRing {
public:
  VaultKeyRing() = default;

  LLVM_ABI static Expected<VaultKeyRing> parseFromEnvString(StringRef EnvValue);

  LLVM_ABI void addKey(VaultKey Key);
  LLVM_ABI const VaultKey *findByKeyId(ArrayRef<uint8_t> KeyId) const;

  bool empty() const { return Keys.empty(); }
  size_t size() const { return Keys.size(); }
  ArrayRef<VaultKey> getKeys() const { return Keys; }

private:
  SmallVector<VaultKey, 4> Keys;
};

/// Compute STREAM chunk count for \p PlaintextSize and \p ChunkSizeLog2.
LLVM_ABI Expected<uint64_t> computeChunkCount(uint64_t PlaintextSize,
                                              uint8_t ChunkSizeLog2);

/// Compute expected total LVLT file size (128 + PlaintextSize + 16 * N).
LLVM_ABI Expected<uint64_t> computeExpectedTotalSize(uint64_t PlaintextSize,
                                                     uint8_t ChunkSizeLog2);

/// Verify structural size match and HeaderMAC for a parsed VaultHeader.
LLVM_ABI Expected<const VaultKey *>
verifyHeaderAndFindKey(const VaultHeader &Header, uint64_t RawFileSize,
                       const VaultKeyRing &Keys);

/// Encrypt \p Plaintext into LVLT v1 binary format appended/written to \p Out.
LLVM_ABI Error
encryptVaultData(ArrayRef<uint8_t> Plaintext, const VaultKey &Key,
                 SmallVectorImpl<uint8_t> &OutCiphertext,
                 uint8_t ChunkSizeLog2 = VaultDefaultChunkSizeLog2);

/// Decrypt LVLT v1 \p Ciphertext directly into \p OutPlaintext.
/// \p OutPlaintext must have exact size equal to Header.PlaintextSize.
LLVM_ABI Error decryptVaultData(ArrayRef<uint8_t> Ciphertext,
                                const VaultKeyRing &Keys,
                                MutableArrayRef<uint8_t> OutPlaintext,
                                const VaultHeader *PreParsedHeader = nullptr);

/// Decrypt LVLT v1 \p Ciphertext into a null-terminated MemoryBuffer that
/// securely wipes plaintext memory upon destruction.
LLVM_ABI ErrorOr<std::unique_ptr<MemoryBuffer>>
decryptVaultBuffer(ArrayRef<uint8_t> Ciphertext, const VaultKeyRing &Keys,
                   const Twine &BufferName,
                   const VaultHeader *PreParsedHeader = nullptr);

/// Copy \p Data into a null-terminated VaultMemoryBuffer that securely wipes
/// memory upon destruction.
LLVM_ABI std::unique_ptr<MemoryBuffer>
createSecureVaultBufferCopy(ArrayRef<uint8_t> Data, const Twine &BufferName);

/// Fill \p Out with cryptographically secure random bytes.
LLVM_ABI std::error_code fillSecureRandom(MutableArrayRef<uint8_t> Out);

/// Securely wipe sensitive memory preventing dead-store elimination.
LLVM_ABI void secureZeroMemory(void *Ptr, size_t Size);

/// Format an 8-byte KeyId as 16 lowercase hexadecimal characters.
LLVM_ABI std::string formatVaultKeyId(ArrayRef<uint8_t> KeyId);

} // namespace vault
} // namespace llvm

namespace std {
template <>
struct is_error_code_enum<llvm::vault::VaultErrc> : std::true_type {};
} // namespace std

#endif // LLVM_SUPPORT_VAULTCRYPTO_H
