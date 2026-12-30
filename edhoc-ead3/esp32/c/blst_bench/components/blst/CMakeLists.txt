# blst 0.3.17 (crates.io, sha256-verified), portable C build: no assembly, 32-bit limbs on Xtensa.
idf_component_register(SRCS "src/server.c" INCLUDE_DIRS "bindings")
target_compile_options(${COMPONENT_LIB} PRIVATE -D__BLST_NO_ASM__ -O2 -Wno-unused-function -Wno-error)
