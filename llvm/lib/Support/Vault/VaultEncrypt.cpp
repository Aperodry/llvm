//===- VaultEncrypt.cpp - LVLT v2 Public-Key Encryption ---------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "ChaCha20Poly1305.h"
#include "X25519.h"
#include "llvm/Support/VaultCrypto.h"
#include <algorithm>
#include <cstring>

namespace llvm::vault {

Error encryptVaultDataWithPublicKey(ArrayRef<uint8_t> Plaintext,
                                    ArrayRef<uint8_t> RecipientPublicKey,
                                    ArrayRef<uint8_t> ToolchainId,
                                    SmallVectorImpl<uint8_t> &OutCiphertext,
                                    uint8_t ChunkSizeLog2, uint16_t Flags) {
  if (RecipientPublicKey.size() != VaultPublicKeySize ||
      ToolchainId.size() != VaultToolchainIdSize)
    return errorCodeToError(make_error_code(VaultErrc::InvalidHeader));
  if ((Flags & VaultCriticalFlagsMask & ~VaultKnownCriticalFlags) != 0)
    return errorCodeToError(make_error_code(VaultErrc::UnsupportedFlags));

  Expected<uint64_t> TotalSizeOrErr =
      computeExpectedTotalSize(Plaintext.size(), ChunkSizeLog2);
  if (!TotalSizeOrErr)
    return TotalSizeOrErr.takeError();
  Expected<uint64_t> ChunksOrErr =
      computeChunkCount(Plaintext.size(), ChunkSizeLog2);
  if (!ChunksOrErr)
    return ChunksOrErr.takeError();

  VaultHeader Header;
  Header.Version = VaultVersionV2;
  Header.Flags = Flags;
  Header.CipherId = VaultCipherX25519ChaCha20Poly1305;
  Header.ChunkSizeLog2 = ChunkSizeLog2;
  Header.Reserved = 0;
  std::memcpy(Header.ToolchainId.data(), ToolchainId.data(),
              VaultToolchainIdSize);
  Header.PlaintextSize = Plaintext.size();

  std::array<uint8_t, VaultKeySize> EphemeralSecret = {};
  std::array<uint8_t, VaultKeySize> FileKey = {};
  std::array<uint8_t, VaultKeySize> SharedSecret = {};
  std::array<uint8_t, VaultKeySize> WrapKey = {};
  std::array<uint8_t, VaultKeySize> HeaderMACKey = {};
  std::array<uint8_t, VaultKeySize> StreamKey = {};

  auto WipeSecrets = [&]() {
    secureZeroMemory(EphemeralSecret.data(), EphemeralSecret.size());
    secureZeroMemory(FileKey.data(), FileKey.size());
    secureZeroMemory(SharedSecret.data(), SharedSecret.size());
    secureZeroMemory(WrapKey.data(), WrapKey.size());
    secureZeroMemory(HeaderMACKey.data(), HeaderMACKey.size());
    secureZeroMemory(StreamKey.data(), StreamKey.size());
  };

  if (std::error_code EC = fillSecureRandom(EphemeralSecret)) {
    WipeSecrets();
    return errorCodeToError(EC);
  }
  if (std::error_code EC = fillSecureRandom(FileKey)) {
    WipeSecrets();
    return errorCodeToError(EC);
  }
  if (std::error_code EC = fillSecureRandom(Header.StreamNonce)) {
    WipeSecrets();
    return errorCodeToError(EC);
  }

  detail::x25519ScalarMultBase(Header.EphemeralPubKey.data(),
                               EphemeralSecret.data());
  if (!detail::x25519ScalarMult(SharedSecret.data(), EphemeralSecret.data(),
                                RecipientPublicKey.data())) {
    WipeSecrets();
    return errorCodeToError(make_error_code(VaultErrc::AuthenticationFailed));
  }

  std::array<uint8_t, VaultHeaderSize> HeaderBytes = {};
  Header.serialize(HeaderBytes);

  detail::deriveWrapKey(
      SharedSecret, Header.EphemeralPubKey, RecipientPublicKey,
      ArrayRef<uint8_t>(HeaderBytes.data(), VaultHeaderWrapPrefixSize),
      WrapKey);

  uint8_t WrapNonce[VaultAEADNonceSize];
  detail::deriveWrapNonce(Header.EphemeralPubKey, Header.StreamNonce,
                          WrapNonce);

  detail::chacha20Poly1305Encrypt(WrapKey.data(), WrapNonce, HeaderBytes.data(),
                                  VaultHeaderAADPrefixSize, FileKey.data(),
                                  FileKey.size(), Header.SealedFileKey.data(),
                                  Header.SealedFileKey.data() + VaultKeySize);

  std::memcpy(HeaderBytes.data() + 0x50, Header.SealedFileKey.data(),
              VaultSealedKeySize);
  std::memset(HeaderBytes.data() + 0x80, 0, VaultHeaderReservedSize);

  detail::deriveHeaderMACKey(WrapKey, Header.StreamNonce, HeaderMACKey);
  detail::computeHeaderMAC(
      HeaderMACKey,
      ArrayRef<uint8_t>(HeaderBytes.data(), VaultHeaderAuthPrefixSize),
      Header.HeaderMAC);
  std::memcpy(HeaderBytes.data() + 0xA0, Header.HeaderMAC.data(),
              VaultHeaderMACSize);

  detail::deriveStreamKey(FileKey, Header.StreamNonce, Header.HeaderMAC,
                          StreamKey);

  OutCiphertext.resize(static_cast<size_t>(*TotalSizeOrErr));
  std::memcpy(OutCiphertext.data(), HeaderBytes.data(), VaultHeaderSize);

  const uint64_t ChunkSize = Header.getChunkSize();
  const uint64_t NumChunks = *ChunksOrErr;
  size_t InOff = 0;
  size_t OutOff = VaultHeaderSize;

  for (uint64_t ChunkIdx = 0; ChunkIdx < NumChunks; ++ChunkIdx) {
    bool IsLast = (ChunkIdx + 1 == NumChunks);
    size_t ChunkPlainLen =
        std::min(static_cast<size_t>(ChunkSize), Plaintext.size() - InOff);

    uint8_t Nonce[VaultAEADNonceSize];
    detail::makeChunkNonce(ChunkIdx, IsLast, Nonce);

    detail::chacha20Poly1305Encrypt(
        StreamKey.data(), Nonce, Header.HeaderMAC.data(), VaultHeaderMACSize,
        ChunkPlainLen > 0 ? (Plaintext.data() + InOff) : nullptr, ChunkPlainLen,
        ChunkPlainLen > 0 ? (OutCiphertext.data() + OutOff) : nullptr,
        OutCiphertext.data() + OutOff + ChunkPlainLen);

    InOff += ChunkPlainLen;
    OutOff += ChunkPlainLen + VaultTagSize;
  }

  WipeSecrets();
  return Error::success();
}

Error encryptVaultDataWithEmbeddedKey(ArrayRef<uint8_t> Plaintext,
                                      SmallVectorImpl<uint8_t> &OutCiphertext,
                                      uint8_t ChunkSizeLog2, uint16_t Flags) {
  return encryptVaultDataWithPublicKey(Plaintext, getEmbeddedPublicKey(),
                                       getEmbeddedToolchainId(), OutCiphertext,
                                       ChunkSizeLog2, Flags);
}

} // namespace llvm::vault
