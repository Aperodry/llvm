//===- llvm-vault-decrypt.cpp - Local LVLT v2 Recovery Tool -----*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// Local-only recovery tool built ONLY when -DLLVM_VAULT_ENABLE_DECRYPT=ON.
// Not built or distributed in default cloud/remote compiler release packages.
//
//===----------------------------------------------------------------------===//

#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Parallel.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/Threading.h"
#include "llvm/Support/VaultCrypto.h"
#include "llvm/Support/raw_ostream.h"
#include <atomic>
#include <chrono>
#include <string>
#include <vector>

using namespace llvm;
using namespace llvm::vault;

namespace {

cl::OptionCategory VaultDecryptCat("llvm-vault-decrypt Options");

cl::opt<std::string> DecSrc("src", cl::desc("Encrypted file or directory"),
                            cl::value_desc("path"), cl::Required,
                            cl::cat(VaultDecryptCat));
cl::opt<std::string> DecDst("dst", cl::desc("Destination file or directory"),
                            cl::value_desc("path"), cl::Required,
                            cl::cat(VaultDecryptCat));
cl::opt<unsigned> DecJobs("jobs", cl::desc("Number of worker threads (0=auto)"),
                          cl::init(0), cl::cat(VaultDecryptCat));

struct DecryptTask {
  std::string SrcPath;
  std::string DstPath;
};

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

} // namespace

int main(int argc, char **argv) {
  InitLLVM X(argc, argv);
  ScopedAllowVaultDecryption AllowDecrypt(true);

  cl::HideUnrelatedOptions(VaultDecryptCat);
  cl::ParseCommandLineOptions(
      argc, argv, "LLVM Vault v2 local source decryption recovery tool\n");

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
    auto PlainOrErr = decryptVaultBuffer(RawBytes, DecDst);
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

  std::vector<DecryptTask> Tasks;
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
    Tasks.push_back({std::string(EntryPath), std::string(DstPath)});
  }
  if (WalkEC) {
    errs() << "error walking '" << DecSrc << "': " << WalkEC.message() << "\n";
    return 1;
  }

  parallel::strategy = llvm::hardware_concurrency(DecJobs);
  std::atomic<uint64_t> DecryptedCount{0};
  std::atomic<uint64_t> CopiedCount{0};

  Error Err = parallelForEachError(Tasks, [&](const DecryptTask &T) -> Error {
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
        return createStringError(EC, "failed to copy '%s'", T.SrcPath.c_str());
      CopiedCount.fetch_add(1, std::memory_order_relaxed);
      return Error::success();
    }

    auto PlainOrErr = decryptVaultBuffer(RawBytes, T.DstPath);
    if (!PlainOrErr)
      return createStringError(PlainOrErr.getError(), "failed decrypting '%s'",
                               T.SrcPath.c_str());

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
