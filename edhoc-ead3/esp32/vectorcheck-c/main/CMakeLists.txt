idf_component_register(SRCS "main.c" "../../c/common/role_proof.c" INCLUDE_DIRS "../../c/common")
# vectors.h is generated at build time from the shared known-answer file.
idf_build_get_property(python PYTHON)
set(json "${CMAKE_CURRENT_SOURCE_DIR}/../../../vectors/role_proof.json")
set(gen "${CMAKE_CURRENT_BINARY_DIR}/vectors.h")
add_custom_command(OUTPUT "${gen}"
  COMMAND "${python}" "${CMAKE_CURRENT_SOURCE_DIR}/../gen_vectors.py" "${json}" "${gen}"
  DEPENDS "${json}" "${CMAKE_CURRENT_SOURCE_DIR}/../gen_vectors.py" VERBATIM)
add_custom_target(role_vectors_h DEPENDS "${gen}")
add_dependencies(${COMPONENT_LIB} role_vectors_h)
target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
