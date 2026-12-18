//===- llvm-vault.cpp - LLVM Vault Encryption/Inspection CLI ----*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Parallel.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/Threading.h"
#include "llvm/Support/VaultCrypto.h"
#include "llvm/Support/raw_ostream.h"
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <string>

using namespace llvm;
using namespace llvm::vault;

namespace {

cl::OptionCategory VaultCat("llvm-vault Options");

cl::SubCommand KeygenCmd("keygen", "Generate a new LVLT v1 master key");
cl::SubCommand EncryptCmd("encrypt", "Encrypt a source file or directory tree");
cl::SubCommand DecryptCmd("decrypt", "Decrypt an LVLT file or directory tree");
cl::SubCommand InspectCmd("inspect", "Inspect an LVLT encrypted file header");

cl::opt<bool> KeygenQuiet("q", cl::desc("Print only the LVLT key string"),
                          cl::sub(KeygenCmd));

cl::opt<std::string> EncSrc("src", cl::desc("Source file or directory"),
                            cl::value_desc("path"), cl::Required,
                            cl::sub(EncryptCmd));
cl::opt<std::string> EncDst("dst", cl::desc("Destination file or directory"),
                            cl::value_desc("path"), cl::Required,
                            cl::sub(EncryptCmd));
cl::opt<std::string>
    EncExts("ext",
            cl::desc("Comma-separated extensions to encrypt in directory mode"),
            cl::init(".c,.cc,.cpp,.cxx,.h,.hpp,.hh,.hxx,.inl,.ixx"),
            cl::sub(EncryptCmd));
cl::opt<std::string> EncExclude(
    "exclude",
    cl::desc("Comma-separated directory names to skip (e.g. .git,.vs,build)"),
    cl::init(""), cl::sub(EncryptCmd));
cl::opt<std::string>
    EncKey("key", cl::desc("LVLT master key (overrides LLVM_VAULT_KEY)"),
           cl::init(""), cl::sub(EncryptCmd));
cl::opt<unsigned> EncJobs("jobs", cl::desc("Number of worker threads (0=auto)"),
                          cl::init(0), cl::sub(EncryptCmd));
cl::opt<unsigned>
    EncChunkLog2("chunk-log2",
                 cl::desc("STREAM chunk size exponent [12..20] (default 16)"),
                 cl::init(VaultDefaultChunkSizeLog2), cl::sub(EncryptCmd));
cl::opt<bool> EncSkipEncrypted(
    "skip-encrypted",
    cl::desc("Copy already-encrypted LVLT files instead of failing"),
    cl::init(false), cl::sub(EncryptCmd));

cl::opt<std::string> DecSrc("src", cl::desc("Source file or directory"),
                            cl::value_desc("path"), cl::Required,
                            cl::sub(DecryptCmd));
cl::opt<std::string> DecDst("dst", cl::desc("Destination file or directory"),
                            cl::value_desc("path"), cl::Required,
                            cl::sub(DecryptCmd));
cl::opt<std::string> DecKey("key",
                            cl::desc("LVLT key(s) (overrides LLVM_VAULT_KEY)"),
                            cl::init(""), cl::sub(DecryptCmd));
cl::opt<unsigned> DecJobs("jobs", cl::desc("Number of worker threads (0=auto)"),
                          cl::init(0), cl::sub(DecryptCmd));

cl::opt<std::string> InspectFile(cl::Positional, cl::desc("<file>"),
                                 cl::Required, cl::sub(InspectCmd));
cl::opt<std::string>
    InspectKey("key", cl::desc("LVLT key(s) for HeaderMAC verification"),
               cl::init(""), cl::sub(InspectCmd));
cl::opt<bool>
    InspectVerifyPayload("verify",
                         cl::desc("Also verify full STREAM payload decryption"),
                         cl::init(false), cl::sub(InspectCmd));

struct CopyOrCryptTask {
  std::string SrcPath;
  std::string DstPath;
  bool ProcessCrypt = false;
};

Expected<VaultKeyRing> resolveKeyRing(StringRef ExplicitKey) {
  StringRef Raw = ExplicitKey.trim();
  if (Raw.empty()) {
    const char *Env = std::getenv(VaultEnvVarName);
    if (Env)
      Raw = StringRef(Env).trim();
  }
  if (Raw.empty())
    return createStringError(make_error_code(VaultErrc::KeyNotFound),
                             "no key provided: pass --key or set %s",
                             VaultEnvVarName);
  Expected<VaultKeyRing> RingOrErr = VaultKeyRing::parseFromEnvString(Raw);
  if (!RingOrErr)
    return RingOrErr.takeError();
  if (RingOrErr->empty())
    return createStringError(make_error_code(VaultErrc::InvalidKeyFormat),
                             "empty key list");
  return RingOrErr;
}

StringSet<> parseLowerList(StringRef CSV) {
  StringSet<> Set;
  SmallVector<StringRef, 16> Items;
  CSV.split(Items, ',', /*MaxSplit=*/-1, /*KeepEmpty=*/false);
  for (StringRef Item : Items) {
    Item = Item.trim();
    if (!Item.empty())
      Set.insert(Item.lower());
  }
  return Set;
}

Error ensureParentDirectory(StringRef FilePath) {
  StringRef Parent = sys::path::parent_path(FilePath);
  if (Parent.empty())
    return Error::success();
  if (std::error_code EC = sys::fs::create_directories(Parent))
    return createStringError(EC, "cannot create directory '%s'",
                             Parent.str().c_str());
  return Error::success();
}

Error writeFileBytes(StringRef DstPath, ArrayRef<uint8_t> Bytes) {
  std::error_code EC;
  raw_fd_ostream OS(DstPath, EC, sys::fs::OF_None);
  if (EC)
    return createStringError(EC, "failed to open output '%s'",
                             DstPath.str().c_str());
  if (!Bytes.empty())
    OS.write(reinterpret_cast<const char *>(Bytes.data()), Bytes.size());
  OS.flush();
  if (OS.has_error())
    return createStringError(OS.error(), "failed to write output '%s'",
                             DstPath.str().c_str());
  return Error::success();
}

Error ensureNotNestedDestination(StringRef SrcDir, StringRef DstDir) {
  SmallString<256> AbsSrc(SrcDir), AbsDst(DstDir);
  if (std::error_code EC = sys::fs::make_absolute(AbsSrc))
    return errorCodeToError(EC);
  if (std::error_code EC = sys::fs::make_absolute(AbsDst))
    return errorCodeToError(EC);
  sys::path::remove_dots(AbsSrc, /*remove_dot_dot=*/true);
  sys::path::remove_dots(AbsDst, /*remove_dot_dot=*/true);

  if (sys::fs::equivalent(AbsSrc, AbsDst))
    return createStringError(inconvertibleErrorCode(),
                             "destination cannot be the same as source");

  SmallString<256> Rel(AbsDst);
  // Append separator before prefix check to avoid matching /proj vs /proj2.
  if (!AbsSrc.ends_with(sys::path::get_separator()))
    AbsSrc.append(sys::path::get_separator());
#ifdef _WIN32
  if (StringRef(Rel).starts_with_insensitive(AbsSrc))
#else
  if (StringRef(Rel).starts_with(AbsSrc))
#endif
    return createStringError(
        inconvertibleErrorCode(),
        "destination directory cannot be inside source directory");
  return Error::success();
}

int runKeygen() {
  Expected<VaultKey> KeyOrErr = VaultKey::generateRandom();
  if (!KeyOrErr) {
    errs() << "error: " << toString(KeyOrErr.takeError()) << "\n";
    return 1;
  }
  if (KeygenQuiet) {
    outs() << KeyOrErr->toString() << "\n";
  } else {
    outs() << "Key   : " << KeyOrErr->toString() << "\n";
    outs() << "KeyID : " << KeyOrErr->formatKeyId() << "\n";
  }
  return 0;
}

int runEncrypt() {
  if (EncChunkLog2 < VaultMinChunkSizeLog2 ||
      EncChunkLog2 > VaultMaxChunkSizeLog2) {
    errs() << "error: --chunk-log2 must be within [" << VaultMinChunkSizeLog2
           << ", " << VaultMaxChunkSizeLog2 << "]\n";
    return 1;
  }

  Expected<VaultKeyRing> RingOrErr = resolveKeyRing(EncKey);
  if (!RingOrErr) {
    errs() << "error: " << toString(RingOrErr.takeError()) << "\n";
    return 1;
  }
  const VaultKey &Key = RingOrErr->getKeys().back();

  sys::fs::file_status SrcStat;
  if (std::error_code EC = sys::fs::status(EncSrc, SrcStat)) {
    errs() << "error: cannot stat '" << EncSrc << "': " << EC.message() << "\n";
    return 1;
  }

  auto StartTime = std::chrono::steady_clock::now();

  if (SrcStat.type() == sys::fs::file_type::regular_file) {
    if (Error Err = ensureParentDirectory(EncDst)) {
      errs() << "error: " << toString(std::move(Err)) << "\n";
      return 1;
    }
    auto BufOrErr = MemoryBuffer::getFile(EncSrc, /*IsText=*/false,
                                          /*RequiresNullTerminator=*/false);
    if (!BufOrErr) {
      errs() << "error: cannot read '" << EncSrc
             << "': " << BufOrErr.getError().message() << "\n";
      return 1;
    }
    ArrayRef<uint8_t> PlainBytes(
        reinterpret_cast<const uint8_t *>((*BufOrErr)->getBufferStart()),
        (*BufOrErr)->getBufferSize());
    if (VaultHeader::hasVaultMagic(PlainBytes)) {
      errs() << "error: '" << EncSrc << "' is already LVLT encrypted\n";
      return 1;
    }
    SmallVector<uint8_t, 0> OutBytes;
    if (Error Err = encryptVaultData(PlainBytes, Key, OutBytes,
                                     static_cast<uint8_t>(EncChunkLog2))) {
      errs() << "error: " << toString(std::move(Err)) << "\n";
      return 1;
    }
    if (Error Err = writeFileBytes(EncDst, OutBytes)) {
      errs() << "error: " << toString(std::move(Err)) << "\n";
      return 1;
    }
    outs() << "Encrypted 1 file (KeyID=" << Key.formatKeyId() << ")\n";
    return 0;
  }

  if (SrcStat.type() != sys::fs::file_type::directory_file) {
    errs() << "error: unsupported source file type for '" << EncSrc << "'\n";
    return 1;
  }

  if (Error Err = ensureNotNestedDestination(EncSrc, EncDst)) {
    errs() << "error: " << toString(std::move(Err)) << "\n";
    return 1;
  }

  if (std::error_code EC = sys::fs::create_directories(EncDst)) {
    errs() << "error: cannot create destination directory '" << EncDst
           << "': " << EC.message() << "\n";
    return 1;
  }

  StringSet<> ExtSet = parseLowerList(EncExts);
  StringSet<> ExcludeSet = parseLowerList(EncExclude);

  SmallString<256> NormSrc(EncSrc);
  sys::path::remove_dots(NormSrc, /*remove_dot_dot=*/true);

  std::vector<CopyOrCryptTask> Tasks;
  StringSet<> CreatedDirs;

  std::error_code WalkEC;
  for (sys::fs::recursive_directory_iterator It(NormSrc, WalkEC), End;
       It != End && !WalkEC; It.increment(WalkEC)) {
    StringRef EntryPath = It->path();
    StringRef RelPath = EntryPath;
    RelPath.consume_front(NormSrc);
    while (!RelPath.empty() && sys::path::is_separator(RelPath.front()))
      RelPath = RelPath.drop_front(1);

    StringRef BaseName = sys::path::filename(EntryPath);
    if (It->type() == sys::fs::file_type::directory_file) {
      if (!ExcludeSet.empty() && ExcludeSet.contains(BaseName.lower())) {
        It.no_push();
        continue;
      }
      continue;
    }
    if (It->type() != sys::fs::file_type::regular_file)
      continue;

    SmallString<256> DstPath(EncDst);
    sys::path::append(DstPath, RelPath);

    StringRef DstParent = sys::path::parent_path(DstPath);
    if (!DstParent.empty() && CreatedDirs.insert(DstParent).second) {
      if (std::error_code EC = sys::fs::create_directories(DstParent)) {
        errs() << "error: cannot create directory '" << DstParent
               << "': " << EC.message() << "\n";
        return 1;
      }
    }

    std::string LowerExt = sys::path::extension(EntryPath).lower();
    bool EncryptThis = ExtSet.contains(LowerExt);
    Tasks.push_back(
        {std::string(EntryPath), std::string(DstPath), EncryptThis});
  }
  if (WalkEC) {
    errs() << "error walking '" << EncSrc << "': " << WalkEC.message() << "\n";
    return 1;
  }

  parallel::strategy = llvm::hardware_concurrency(EncJobs);
  std::atomic<uint64_t> EncryptedCount{0};
  std::atomic<uint64_t> CopiedCount{0};

  Error Err =
      parallelForEachError(Tasks, [&](const CopyOrCryptTask &T) -> Error {
        if (!T.ProcessCrypt) {
          if (std::error_code EC = sys::fs::copy_file(T.SrcPath, T.DstPath))
            return createStringError(EC, "failed to copy '%s' to '%s'",
                                     T.SrcPath.c_str(), T.DstPath.c_str());
          CopiedCount.fetch_add(1, std::memory_order_relaxed);
          return Error::success();
        }

        auto BufOrErr = MemoryBuffer::getFile(T.SrcPath, /*IsText=*/false,
                                              /*RequiresNullTerminator=*/false);
        if (!BufOrErr)
          return createStringError(BufOrErr.getError(), "failed to read '%s'",
                                   T.SrcPath.c_str());

        ArrayRef<uint8_t> PlainBytes(
            reinterpret_cast<const uint8_t *>((*BufOrErr)->getBufferStart()),
            (*BufOrErr)->getBufferSize());
        if (VaultHeader::hasVaultMagic(PlainBytes)) {
          if (EncSkipEncrypted) {
            if (std::error_code EC = sys::fs::copy_file(T.SrcPath, T.DstPath))
              return createStringError(EC, "failed to copy '%s'",
                                       T.SrcPath.c_str());
            CopiedCount.fetch_add(1, std::memory_order_relaxed);
            return Error::success();
          }
          return createStringError(
              make_error_code(VaultErrc::InvalidHeader),
              "'%s' is already LVLT encrypted (pass --skip-encrypted to copy)",
              T.SrcPath.c_str());
        }

        SmallVector<uint8_t, 0> OutBytes;
        if (Error E = encryptVaultData(PlainBytes, Key, OutBytes,
                                       static_cast<uint8_t>(EncChunkLog2)))
          return createStringError(
              inconvertibleErrorCode(), "failed encrypting '%s': %s",
              T.SrcPath.c_str(), toString(std::move(E)).c_str());

        if (Error E = writeFileBytes(T.DstPath, OutBytes))
          return E;

        EncryptedCount.fetch_add(1, std::memory_order_relaxed);
        return Error::success();
      });

  if (Err) {
    errs() << "error: " << toString(std::move(Err)) << "\n";
    return 1;
  }

  auto ElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now() - StartTime)
                       .count();
  outs() << "Encrypted " << EncryptedCount.load() << " files, copied "
         << CopiedCount.load() << " files in " << ElapsedMs
         << " ms (KeyID=" << Key.formatKeyId() << ")\n";
  return 0;
}

int runDecrypt() {
  Expected<VaultKeyRing> RingOrErr = resolveKeyRing(DecKey);
  if (!RingOrErr) {
    errs() << "error: " << toString(RingOrErr.takeError()) << "\n";
    return 1;
  }
  const VaultKeyRing &Keys = *RingOrErr;

  sys::fs::file_status SrcStat;
  if (std::error_code EC = sys::fs::status(DecSrc, SrcStat)) {
    errs() << "error: cannot stat '" << DecSrc << "': " << EC.message() << "\n";
    return 1;
  }

  auto StartTime = std::chrono::steady_clock::now();

  if (SrcStat.type() == sys::fs::file_type::regular_file) {
    if (Error Err = ensureParentDirectory(DecDst)) {
      errs() << "error: " << toString(std::move(Err)) << "\n";
      return 1;
    }
    auto BufOrErr = MemoryBuffer::getFile(DecSrc, /*IsText=*/false,
                                          /*RequiresNullTerminator=*/false);
    if (!BufOrErr) {
      errs() << "error: cannot read '" << DecSrc
             << "': " << BufOrErr.getError().message() << "\n";
      return 1;
    }
    ArrayRef<uint8_t> RawBytes(
        reinterpret_cast<const uint8_t *>((*BufOrErr)->getBufferStart()),
        (*BufOrErr)->getBufferSize());
    auto PlainOrErr = decryptVaultBuffer(RawBytes, Keys, DecDst);
    if (!PlainOrErr) {
      errs() << "error: " << PlainOrErr.getError().message() << "\n";
      return 1;
    }
    ArrayRef<uint8_t> PlainBytes(
        reinterpret_cast<const uint8_t *>((*PlainOrErr)->getBufferStart()),
        (*PlainOrErr)->getBufferSize());
    if (Error Err = writeFileBytes(DecDst, PlainBytes)) {
      errs() << "error: " << toString(std::move(Err)) << "\n";
      return 1;
    }
    outs() << "Decrypted 1 file\n";
    return 0;
  }

  if (SrcStat.type() != sys::fs::file_type::directory_file) {
    errs() << "error: unsupported source file type for '" << DecSrc << "'\n";
    return 1;
  }

  if (Error Err = ensureNotNestedDestination(DecSrc, DecDst)) {
    errs() << "error: " << toString(std::move(Err)) << "\n";
    return 1;
  }

  if (std::error_code EC = sys::fs::create_directories(DecDst)) {
    errs() << "error: cannot create destination directory '" << DecDst
           << "': " << EC.message() << "\n";
    return 1;
  }

  SmallString<256> NormSrc(DecSrc);
  sys::path::remove_dots(NormSrc, /*remove_dot_dot=*/true);

  std::vector<CopyOrCryptTask> Tasks;
  StringSet<> CreatedDirs;
  std::error_code WalkEC;
  for (sys::fs::recursive_directory_iterator It(NormSrc, WalkEC), End;
       It != End && !WalkEC; It.increment(WalkEC)) {
    if (It->type() != sys::fs::file_type::regular_file)
      continue;
    StringRef EntryPath = It->path();
    StringRef RelPath = EntryPath;
    RelPath.consume_front(NormSrc);
    while (!RelPath.empty() && sys::path::is_separator(RelPath.front()))
      RelPath = RelPath.drop_front(1);

    SmallString<256> DstPath(DecDst);
    sys::path::append(DstPath, RelPath);
    StringRef DstParent = sys::path::parent_path(DstPath);
    if (!DstParent.empty() && CreatedDirs.insert(DstParent).second) {
      if (std::error_code EC = sys::fs::create_directories(DstParent)) {
        errs() << "error: cannot create directory '" << DstParent
               << "': " << EC.message() << "\n";
        return 1;
      }
    }
    Tasks.push_back({std::string(EntryPath), std::string(DstPath), true});
  }
  if (WalkEC) {
    errs() << "error walking '" << DecSrc << "': " << WalkEC.message() << "\n";
    return 1;
  }

  parallel::strategy = llvm::hardware_concurrency(DecJobs);
  std::atomic<uint64_t> DecryptedCount{0};
  std::atomic<uint64_t> CopiedCount{0};

  Error Err =
      parallelForEachError(Tasks, [&](const CopyOrCryptTask &T) -> Error {
        auto BufOrErr = MemoryBuffer::getFile(T.SrcPath, /*IsText=*/false,
                                              /*RequiresNullTerminator=*/false);
        if (!BufOrErr)
          return createStringError(BufOrErr.getError(), "failed to read '%s'",
                                   T.SrcPath.c_str());

        ArrayRef<uint8_t> RawBytes(
            reinterpret_cast<const uint8_t *>((*BufOrErr)->getBufferStart()),
            (*BufOrErr)->getBufferSize());
        if (!VaultHeader::hasVaultMagic(RawBytes)) {
          if (std::error_code EC = sys::fs::copy_file(T.SrcPath, T.DstPath))
            return createStringError(EC, "failed to copy '%s'",
                                     T.SrcPath.c_str());
          CopiedCount.fetch_add(1, std::memory_order_relaxed);
          return Error::success();
        }

        auto PlainOrErr = decryptVaultBuffer(RawBytes, Keys, T.DstPath);
        if (!PlainOrErr)
          return createStringError(PlainOrErr.getError(),
                                   "failed decrypting '%s'", T.SrcPath.c_str());

        ArrayRef<uint8_t> PlainBytes(
            reinterpret_cast<const uint8_t *>((*PlainOrErr)->getBufferStart()),
            (*PlainOrErr)->getBufferSize());
        if (Error E = writeFileBytes(T.DstPath, PlainBytes))
          return E;

        DecryptedCount.fetch_add(1, std::memory_order_relaxed);
        return Error::success();
      });

  if (Err) {
    errs() << "error: " << toString(std::move(Err)) << "\n";
    return 1;
  }

  auto ElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now() - StartTime)
                       .count();
  outs() << "Decrypted " << DecryptedCount.load() << " files, copied "
         << CopiedCount.load() << " files in " << ElapsedMs << " ms\n";
  return 0;
}

int runInspect() {
  auto BufOrErr = MemoryBuffer::getFile(InspectFile, /*IsText=*/false,
                                        /*RequiresNullTerminator=*/false);
  if (!BufOrErr) {
    errs() << "error: cannot read '" << InspectFile
           << "': " << BufOrErr.getError().message() << "\n";
    return 1;
  }

  ArrayRef<uint8_t> RawBytes(
      reinterpret_cast<const uint8_t *>((*BufOrErr)->getBufferStart()),
      (*BufOrErr)->getBufferSize());
  Expected<VaultHeader> HeaderOrErr = VaultHeader::parse(RawBytes);
  if (!HeaderOrErr) {
    errs() << "error: " << toString(HeaderOrErr.takeError()) << "\n";
    return 1;
  }

  const VaultHeader &H = *HeaderOrErr;
  Expected<uint64_t> ExpectedSizeOrErr =
      computeExpectedTotalSize(H.PlaintextSize, H.ChunkSizeLog2);

  outs() << "Format        : LVLT v" << H.Version << "\n";
  outs() << "Flags         : 0x" << format_hex_no_prefix(H.Flags, 4) << "\n";
  outs() << "Cipher        : ChaCha20-Poly1305 STREAM (0x"
         << format_hex_no_prefix(H.CipherId, 2) << ")\n";
  outs() << "ChunkSize     : " << H.getChunkSize() << " bytes (2^"
         << static_cast<unsigned>(H.ChunkSizeLog2) << ")\n";
  outs() << "KeyID         : " << formatVaultKeyId(H.KeyId) << "\n";
  outs() << "PlaintextSize : " << H.PlaintextSize << " bytes\n";
  if (ExpectedSizeOrErr) {
    bool Match = (*ExpectedSizeOrErr == RawBytes.size());
    outs() << "ActualSize    : " << RawBytes.size() << " bytes (Expected "
           << *ExpectedSizeOrErr << " - " << (Match ? "OK" : "MISMATCH")
           << ")\n";
  } else {
    consumeError(ExpectedSizeOrErr.takeError());
  }

  StringRef ExplicitOrEnv = InspectKey;
  if (ExplicitOrEnv.empty()) {
    if (const char *Env = std::getenv(VaultEnvVarName))
      ExplicitOrEnv = Env;
  }
  if (!ExplicitOrEnv.trim().empty()) {
    Expected<VaultKeyRing> RingOrErr =
        VaultKeyRing::parseFromEnvString(ExplicitOrEnv);
    if (!RingOrErr) {
      errs() << "HeaderMAC     : ERROR (" << toString(RingOrErr.takeError())
             << ")\n";
      return 1;
    }
    Expected<const VaultKey *> VerifyOrErr =
        verifyHeaderAndFindKey(H, RawBytes.size(), *RingOrErr);
    if (!VerifyOrErr) {
      outs() << "HeaderMAC     : FAILED (" << toString(VerifyOrErr.takeError())
             << ")\n";
      return 1;
    }
    outs() << "HeaderMAC     : OK\n";

    if (InspectVerifyPayload) {
      auto PlainOrErr =
          decryptVaultBuffer(RawBytes, *RingOrErr, InspectFile, &H);
      if (!PlainOrErr) {
        outs() << "Payload       : FAILED (" << PlainOrErr.getError().message()
               << ")\n";
        return 1;
      }
      outs() << "Payload       : OK (" << (*PlainOrErr)->getBufferSize()
             << " bytes verified)\n";
    }
  } else if (InspectVerifyPayload) {
    errs() << "error: --verify requires --key or " << VaultEnvVarName << "\n";
    return 1;
  }

  return 0;
}

} // namespace

int main(int argc, char **argv) {
  InitLLVM X(argc, argv);

  cl::HideUnrelatedOptions(VaultCat);
  cl::ParseCommandLineOptions(
      argc, argv, "LLVM Vault source encryption and inspection tool\n");

  if (KeygenCmd)
    return runKeygen();
  if (EncryptCmd)
    return runEncrypt();
  if (DecryptCmd)
    return runDecrypt();
  if (InspectCmd)
    return runInspect();

  cl::PrintHelpMessage(/*Hidden=*/false, /*Categorized=*/true);
  return 1;
}
