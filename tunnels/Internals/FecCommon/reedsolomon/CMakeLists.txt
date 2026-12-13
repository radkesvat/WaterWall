add_library(FecCodec STATIC
    reedsolomon.cc
    matrix.cc
    galois.cc
    galois_noasm.cc)
target_compile_features(FecCodec PUBLIC cxx_std_17)
target_include_directories(FecCodec PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/ww/libc)
target_link_libraries(FecCodec PRIVATE waterwall_runtime_options "$<LINK_ONLY:ww>")

# LINK_ONLY keeps ww's C headers and flags out of these C++ targets. Propagate
# the selected instrumentation to both FecBlocks and the KCP adapter as well.
target_compile_options(FecCodec PUBLIC
    $<$<AND:$<CONFIG:Debug>,$<BOOL:${ENABLE_ASAN}>>:-fsanitize=address>
    $<$<AND:$<CONFIG:Debug>,$<BOOL:${ENABLE_TSAN}>>:-fsanitize=thread>
    $<$<AND:$<CONFIG:Debug>,$<BOOL:${ENABLE_LSAN}>>:-fsanitize=leak>
    $<$<AND:$<CONFIG:Debug>,$<BOOL:${ENABLE_USAN}>>:-fsanitize=undefined>)
