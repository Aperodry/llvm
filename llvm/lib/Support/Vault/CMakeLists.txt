include(CheckSymbolExists)

set(LLVM_VAULT_KEY_SEED "" CACHE STRING
  "Explicit seed used to derive the embedded LVLT v2 X25519 key pair")
option(LLVM_VAULT_ENABLE_DECRYPT
  "Build local-only llvm-vault-decrypt recovery tool" OFF)
option(LLVM_VAULT_SELF_OBFUSCATE
  "Compile LLVMVaultDecrypt with Arkari -mllvm obfuscation passes" OFF)
set(LLVM_VAULT_OBFUSCATE_CLANG_CL "" CACHE FILEPATH
  "Optional Arkari clang-cl.exe path used to self-obfuscate VaultDecrypt.cpp when building with MSVC")

set(VAULT_KEYGEN_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/gen_vault_keys.py")
set(VAULT_PUBLIC_KEY_INC "${CMAKE_CURRENT_BINARY_DIR}/VaultEmbeddedPublicKey.inc")
set(VAULT_SECRET_KEY_INC "${CMAKE_CURRENT_BINARY_DIR}/VaultEmbeddedSecretKey.inc")
set(VAULT_SEED_FILE "${CMAKE_BINARY_DIR}/vault_key_seed.txt")

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
  "${VAULT_KEYGEN_SCRIPT}"
)

set(VAULT_KEYGEN_ARGS
  "${VAULT_KEYGEN_SCRIPT}"
  "--out-public" "${VAULT_PUBLIC_KEY_INC}"
  "--out-secret" "${VAULT_SECRET_KEY_INC}"
)
if (NOT "${LLVM_VAULT_KEY_SEED}" STREQUAL "")
  list(APPEND VAULT_KEYGEN_ARGS "--seed" "${LLVM_VAULT_KEY_SEED}")
else()
  list(APPEND VAULT_KEYGEN_ARGS "--seed-file" "${VAULT_SEED_FILE}")
endif()

execute_process(
  COMMAND "${Python3_EXECUTABLE}" ${VAULT_KEYGEN_ARGS}
  RESULT_VARIABLE VAULT_KEYGEN_RC
  OUTPUT_VARIABLE VAULT_KEYGEN_OUT
  ERROR_VARIABLE VAULT_KEYGEN_ERR
  OUTPUT_STRIP_TRAILING_WHITESPACE
)
if (NOT VAULT_KEYGEN_RC EQUAL 0)
  message(FATAL_ERROR
    "Failed to generate LVLT v2 embedded keys: ${VAULT_KEYGEN_ERR}")
endif()
message(STATUS "${VAULT_KEYGEN_OUT}")

# Public/common object library linked into LLVMSupport (NEVER contains SK).
set(LLVM_VAULT_PUBLIC_FILES
  ChaCha20Poly1305.cpp
  ChaCha20_SSE2.cpp
  ChaCha20_AVX2.cpp
  X25519.cpp
  VaultCommon.cpp
  VaultEncrypt.cpp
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

add_library(LLVMSupportVault OBJECT EXCLUDE_FROM_ALL ${LLVM_VAULT_PUBLIC_FILES})
target_include_directories(LLVMSupportVault PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
set_target_properties(LLVMSupportVault PROPERTIES FOLDER "LLVM/Libraries")
llvm_update_compile_flags(LLVMSupportVault)
if(LLVM_BUILD_LLVM_DYLIB OR BUILD_SHARED_LIBS)
  # Match LLVMSupportBlake3: annotate public symbols for Windows DLL exports.
  target_compile_definitions(LLVMSupportVault PRIVATE LLVM_EXPORTS)
endif()

# Private decryption objects containing obfuscated SK shares.
# Never built into a standalone .lib or installed; linked ONLY into trusted
# compiler driver (clang), SupportTests, and optional local llvm-vault-decrypt.
set(VAULT_DECRYPT_CORE_FILES
  VaultFileSystem.cpp
)

set(VAULT_USE_EXTERNAL_OBF_DECRYPT OFF)
if (LLVM_VAULT_SELF_OBFUSCATE AND MSVC AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND EXISTS "${LLVM_VAULT_OBFUSCATE_CLANG_CL}")
  set(VAULT_USE_EXTERNAL_OBF_DECRYPT ON)
endif()

if (NOT VAULT_USE_EXTERNAL_OBF_DECRYPT)
  list(APPEND VAULT_DECRYPT_CORE_FILES VaultDecrypt.cpp)
endif()

add_library(LLVMVaultDecryptCore OBJECT EXCLUDE_FROM_ALL ${VAULT_DECRYPT_CORE_FILES})
target_include_directories(LLVMVaultDecryptCore PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
set_target_properties(LLVMVaultDecryptCore PROPERTIES FOLDER "LLVM/Libraries")
llvm_update_compile_flags(LLVMVaultDecryptCore)

if (LLVM_VAULT_SELF_OBFUSCATE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  target_compile_options(LLVMVaultDecryptCore PRIVATE
    "SHELL:-mllvm -irobf-cse"
    "SHELL:-mllvm -irobf-indbr"
    "SHELL:-mllvm -irobf-cie"
    "SHELL:-mllvm -irobf-fla"
  )
endif()

add_library(LLVMVaultDecrypt INTERFACE)
target_sources(LLVMVaultDecrypt INTERFACE $<BUILD_INTERFACE:$<TARGET_OBJECTS:LLVMVaultDecryptCore>>)

if (VAULT_USE_EXTERNAL_OBF_DECRYPT)
  set(VAULT_DEC_OBJ "${CMAKE_CURRENT_BINARY_DIR}/VaultDecrypt.obf.obj")
  if (CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(VAULT_DEC_TARGET "--target=x86_64-pc-windows-msvc")
  else()
    set(VAULT_DEC_TARGET "--target=i686-pc-windows-msvc")
  endif()
  if ("${CMAKE_MSVC_RUNTIME_LIBRARY}" STREQUAL "MultiThreaded")
    set(VAULT_DEC_CRT "/MT")
  else()
    set(VAULT_DEC_CRT "/MD")
  endif()
  if (LLVM_ENABLE_ASSERTIONS)
    set(VAULT_DEC_ASSERT_DEF "-UNDEBUG")
  else()
    set(VAULT_DEC_ASSERT_DEF "-DNDEBUG")
  endif()

  add_custom_command(
    OUTPUT "${VAULT_DEC_OBJ}"
    COMMAND "${LLVM_VAULT_OBFUSCATE_CLANG_CL}"
      ${VAULT_DEC_TARGET}
      /nologo /c /O2 ${VAULT_DEC_CRT} /std:c++17 /EHs-c- /GR- /utf-8
      ${VAULT_DEC_ASSERT_DEF} -D_HAS_EXCEPTIONS=0
      "-I${LLVM_MAIN_INCLUDE_DIR}"
      "-I${LLVM_INCLUDE_DIR}"
      "-I${CMAKE_CURRENT_SOURCE_DIR}"
      "-I${CMAKE_CURRENT_BINARY_DIR}"
      -mllvm -irobf-cse
      -mllvm -irobf-indbr
      -mllvm -irobf-cie
      -mllvm -irobf-fla
      "/Fo${VAULT_DEC_OBJ}"
      "${CMAKE_CURRENT_SOURCE_DIR}/VaultDecrypt.cpp"
    DEPENDS
      "${CMAKE_CURRENT_SOURCE_DIR}/VaultDecrypt.cpp"
      "${CMAKE_CURRENT_SOURCE_DIR}/ChaCha20Poly1305.h"
      "${CMAKE_CURRENT_SOURCE_DIR}/X25519Impl.h"
      "${VAULT_SECRET_KEY_INC}"
      "${LLVM_MAIN_INCLUDE_DIR}/llvm/Support/VaultCrypto.h"
    COMMENT "Building Arkari-obfuscated VaultDecrypt.obf.obj"
    VERBATIM
  )
  add_custom_target(LLVMVaultDecryptObf DEPENDS "${VAULT_DEC_OBJ}")
  add_dependencies(LLVMVaultDecrypt LLVMVaultDecryptObf)
  set_source_files_properties("${VAULT_DEC_OBJ}" PROPERTIES EXTERNAL_OBJECT TRUE GENERATED TRUE)
  target_sources(LLVMVaultDecrypt INTERFACE "$<BUILD_INTERFACE:${VAULT_DEC_OBJ}>")
  message(STATUS "LVLT v2 self-obfuscation enabled via ${LLVM_VAULT_OBFUSCATE_CLANG_CL}")
elseif (LLVM_VAULT_SELF_OBFUSCATE AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(WARNING
    "LLVM_VAULT_SELF_OBFUSCATE=ON requires Clang host compiler or LLVM_VAULT_OBFUSCATE_CLANG_CL")
endif()
