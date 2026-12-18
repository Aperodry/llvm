set(LLVM_LINK_COMPONENTS
  Support
  )

# Distribution tool: links ONLY LLVMSupport (contains PK only, zero SK).
add_llvm_tool(llvm-vault
  llvm-vault.cpp
  )
