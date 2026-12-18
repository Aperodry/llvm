if (NOT LLVM_VAULT_ENABLE_DECRYPT)
  return()
endif()

set(LLVM_LINK_COMPONENTS
  Support
  )

# Optional local-only recovery tool: never built or installed by default.
add_llvm_tool(llvm-vault-decrypt
  llvm-vault-decrypt.cpp
  )
target_link_libraries(llvm-vault-decrypt PRIVATE $<BUILD_INTERFACE:LLVMVaultDecrypt>)
