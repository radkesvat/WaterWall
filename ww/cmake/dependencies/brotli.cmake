# One copy of the vendored Brotli C implementation. The certificate adapter and
# its BoringSSL dependency belong to TlsClient alone.
set(ww_brotli_dir "${CMAKE_CURRENT_SOURCE_DIR}/ww/vendor/brotli")
add_library(ww_brotli STATIC
  ${ww_brotli_dir}/common/constants.c
  ${ww_brotli_dir}/common/context.c
  ${ww_brotli_dir}/common/dictionary.c
  ${ww_brotli_dir}/common/platform.c
  ${ww_brotli_dir}/common/shared_dictionary.c
  ${ww_brotli_dir}/common/transform.c
  ${ww_brotli_dir}/dec/bit_reader.c
  ${ww_brotli_dir}/dec/decode.c
  ${ww_brotli_dir}/dec/huffman.c
  ${ww_brotli_dir}/dec/prefix.c
  ${ww_brotli_dir}/dec/state.c
  ${ww_brotli_dir}/dec/static_init.c
)
if(INCLUDE_AUTHENTICATION_CLIENT OR INCLUDE_AUTHENTICATION_SERVER)
  target_sources(ww_brotli PRIVATE
    ${ww_brotli_dir}/enc/backward_references.c
    ${ww_brotli_dir}/enc/backward_references_hq.c
    ${ww_brotli_dir}/enc/bit_cost.c
    ${ww_brotli_dir}/enc/block_splitter.c
    ${ww_brotli_dir}/enc/brotli_bit_stream.c
    ${ww_brotli_dir}/enc/cluster.c
    ${ww_brotli_dir}/enc/command.c
    ${ww_brotli_dir}/enc/compound_dictionary.c
    ${ww_brotli_dir}/enc/compress_fragment.c
    ${ww_brotli_dir}/enc/compress_fragment_two_pass.c
    ${ww_brotli_dir}/enc/dictionary_hash.c
    ${ww_brotli_dir}/enc/encode.c
    ${ww_brotli_dir}/enc/encoder_dict.c
    ${ww_brotli_dir}/enc/entropy_encode.c
    ${ww_brotli_dir}/enc/fast_log.c
    ${ww_brotli_dir}/enc/histogram.c
    ${ww_brotli_dir}/enc/literal_cost.c
    ${ww_brotli_dir}/enc/memory.c
    ${ww_brotli_dir}/enc/metablock.c
    ${ww_brotli_dir}/enc/static_dict.c
    ${ww_brotli_dir}/enc/static_dict_lut.c
    ${ww_brotli_dir}/enc/static_init.c
    ${ww_brotli_dir}/enc/utf8_util.c
  )
  # A codec scratch-budget refusal must return control to the caller.
  target_compile_definitions(ww_brotli PRIVATE BROTLI_ENCODER_CLEANUP_ON_OOM)
  if(UNIX AND NOT APPLE)
    target_link_libraries(ww_brotli PRIVATE m)
  endif()
endif()
target_include_directories(ww_brotli PUBLIC "${ww_brotli_dir}/include")
# Frame bodies and Brotli match offsets need not be word aligned. Keep the
# vendor's memcpy-based accesses even on CPUs that tolerate unaligned loads.
target_compile_definitions(ww_brotli PRIVATE BROTLI_USE_PACKED_FOR_UNALIGNED=0)
# The encoder and decoder have private symbols with the same names.
set_target_properties(ww_brotli PROPERTIES UNITY_BUILD OFF)
waterwall_configure_runtime_dependency(ww_brotli)
add_library(WaterWall::Brotli ALIAS ww_brotli)
unset(ww_brotli_dir)
