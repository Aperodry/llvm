//===- llvm-vault.cpp - LLVM Vault v2 Encryption & Inspection ---*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// Public-key-only CLI tool for encrypting source trees into LVLT v2 format and
// inspecting LVLT v2 headers. Does NOT link LLVMVaultDecrypt or the secret key.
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
#include "llvm/Support/GlobPattern.h"
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Parallel.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/Threading.h"
#include "llvm/Support/VaultCrypto.h"
#include "llvm/Support/raw_ostream.h"
#include <atomic>
#include <chrono>
#include <deque>
#include <string>
#include <vector>

using namespace llvm;
using namespace llvm::vault;

namespace {

cl::OptionCategory VaultCat("llvm-vault Options");

cl::SubCommand EncryptCmd("encrypt", "Encrypt a source file or directory tree");
cl::SubCommand InspectCmd("inspect", "Inspect an LVLT v2 encrypted header");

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
cl::opt<std::string> EncExcludeFiles(
    "exclude-file",
    cl::desc("Comma-separated filename glob patterns copied as plaintext "
             "(e.g. resource.h,*_resources.hpp)"),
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

cl::opt<std::string> InspectFile(cl::Positional, cl::desc("<file>"),
                                 cl::Required, cl::sub(InspectCmd));

struct CopyOrEncryptTask {
  std::string SrcPath;
  std::string DstPath;
  bool EncryptFile = false;
};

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

struct ExcludeFileMatcher {
  std::deque<std::string> PatternStorage;
  std::vector<GlobPattern> Globs;

  bool matches(StringRef LowerName) const {
    for (const GlobPattern &Pat : Globs) {
      if (Pat.match(LowerName))
        return true;
    }
    return false;
  }
};

Error parseExcludeFileGlobs(StringRef CSV, ExcludeFileMatcher &Matcher) {
  SmallVector<StringRef, 16> Items;
  CSV.split(Items, ',', /*MaxSplit=*/-1, /*KeepEmpty=*/false);
  for (StringRef Item : Items) {
    Item = Item.trim();
    if (Item.empty())
      continue;
    Matcher.PatternStorage.push_back(Item.lower());
    Expected<GlobPattern> PatOrErr =
        GlobPattern::create(Matcher.PatternStorage.back());
    if (!PatOrErr)
      return PatOrErr.takeError();
    Matcher.Globs.push_back(std::move(*PatOrErr));
  }
  return Error::success();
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

int runEncrypt() {
  if (EncChunkLog2 < VaultMinChunkSizeLog2 ||
      EncChunkLog2 > VaultMaxChunkSizeLog2) {
    errs() << "error: --chunk-log2 must be within [" << VaultMinChunkSizeLog2
           << ", " << VaultMaxChunkSizeLog2 << "]\n";
    return 1;
  }

  ExcludeFileMatcher ExcludeMatcher;
  if (Error Err = parseExcludeFileGlobs(EncExcludeFiles, ExcludeMatcher)) {
    errs() << "error: invalid --exclude-file pattern: "
           << toString(std::move(Err)) << "\n";
    return 1;
  }

  sys::fs::file_status SrcStat;
  if (std::error_code EC = sys::fs::status(EncSrc, SrcStat)) {
    errs() << "error: cannot stat '" << EncSrc << "': " << EC.message() << "\n";
    return 1;
  }

  const std::string ToolchainHex =
      formatVaultToolchainId(getEmbeddedToolchainId());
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
    if (Error Err = encryptVaultDataWithEmbeddedKey(
            PlainBytes, OutBytes, static_cast<uint8_t>(EncChunkLog2))) {
      errs() << "error: " << toString(std::move(Err)) << "\n";
      return 1;
    }
    if (Error Err = writeFileBytes(EncDst, OutBytes)) {
      errs() << "error: " << toString(std::move(Err)) << "\n";
      return 1;
    }
    outs() << "Encrypted 1 file (ToolchainId=" << ToolchainHex << ")\n";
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
  StringSet<> ExcludeDirSet = parseLowerList(EncExclude);

  SmallString<256> NormSrc(EncSrc);
  sys::path::remove_dots(NormSrc, /*remove_dot_dot=*/true);

  std::vector<CopyOrEncryptTask> Tasks;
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
      if (!ExcludeDirSet.empty() && ExcludeDirSet.contains(BaseName.lower())) {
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
    std::string LowerBase = BaseName.lower();
    bool EncryptThis =
        ExtSet.contains(LowerExt) && !ExcludeMatcher.matches(LowerBase);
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
      parallelForEachError(Tasks, [&](const CopyOrEncryptTask &T) -> Error {
        if (!T.EncryptFile) {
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
        if (Error E = encryptVaultDataWithEmbeddedKey(
                PlainBytes, OutBytes, static_cast<uint8_t>(EncChunkLog2)))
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
         << " ms (ToolchainId=" << ToolchainHex << ")\n";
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
  bool ToolchainMatches = vault::detail::constantTimeEquals(
      H.ToolchainId, getEmbeddedToolchainId());

  outs() << "Format        : LVLT v" << H.Version << "\n";
  outs() << "Flags         : 0x" << format_hex_no_prefix(H.Flags, 4) << "\n";
  outs() << "Cipher        : X25519 + BLAKE3 + ChaCha20-Poly1305 STREAM (0x"
         << format_hex_no_prefix(H.CipherId, 2) << ")\n";
  outs() << "ChunkSize     : " << H.getChunkSize() << " bytes (2^"
         << static_cast<unsigned>(H.ChunkSizeLog2) << ")\n";
  outs() << "ToolchainId   : " << formatVaultToolchainId(H.ToolchainId) << " ("
         << (ToolchainMatches ? "MATCH" : "MISMATCH") << ")\n";
  outs() << "PlaintextSize : " << H.PlaintextSize << " bytes\n";
  if (ExpectedSizeOrErr) {
    bool Match = (*ExpectedSizeOrErr == RawBytes.size());
    outs() << "ActualSize    : " << RawBytes.size() << " bytes (Expected "
           << *ExpectedSizeOrErr << " - " << (Match ? "OK" : "MISMATCH")
           << ")\n";
  } else {
    consumeError(ExpectedSizeOrErr.takeError());
  }

  return ToolchainMatches ? 0 : 1;
}

} // namespace

int main(int argc, char **argv) {
  InitLLVM X(argc, argv);

  cl::HideUnrelatedOptions(VaultCat);
  cl::ParseCommandLineOptions(
      argc, argv, "LLVM Vault v2 source encryption and inspection tool\n");

  if (EncryptCmd)
    return runEncrypt();
  if (InspectCmd)
    return runInspect();

  cl::PrintHelpMessage(/*Hidden=*/false, /*Categorized=*/true);
  return 1;
}
