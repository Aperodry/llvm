include(CheckSymbolExists)

set(LLVM_VAULT_FILES
  ChaCha20Poly1305.cpp
  ChaCha20_SSE2.cpp
  ChaCha20_AVX2.cpp
  VaultCrypto.cpp
  VaultFileSystem.cpp
)

if (MSVC)
  check_symbol_exists(_M_X64 "" VAULT_IS_X64)
  check_symbol_exists(_M_ARM64EC "" VAULT_IS_ARM64EC)
  if (VAULT_IS_X64 AND NOT VAULT_IS_ARM64EC)
    set_source_files_properties(ChaCha20_AVX2.cpp PROPERTIES COMPILE_OPTIONS "/arch:AVX2")
  endif()
elseif (CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64")
  set_source_files_properties(ChaCha20_AVX2.cpp PROPERTIES COMPILE_OPTIONS "-mavx2")
endif()

add_library(LLVMSupportVault OBJECT EXCLUDE_FROM_ALL ${LLVM_VAULT_FILES})
set_target_properties(LLVMSupportVault PROPERTIES FOLDER "LLVM/Libraries")
llvm_update_compile_flags(LLVMSupportVault)
if(LLVM_BUILD_LLVM_DYLIB OR BUILD_SHARED_LIBS)
  # Match LLVMSupportBlake3: annotate public symbols for Windows DLL exports.
  target_compile_definitions(LLVMSupportVault PRIVATE LLVM_EXPORTS)
endif()
