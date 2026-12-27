add_library(HttpCommon STATIC
  src/http_def.c
  src/http1.c
  src/settings.c
  src/h2_config.c
  src/h2_data.c
  src/h2_output.c
  src/chunk_decoder.c
  src/websocket_decoder.c
  src/receive.c
)
target_include_directories(HttpCommon PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(HttpCommon PUBLIC ww nghttp2_static)
if(NOT APPLE)
  target_precompile_headers(HttpCommon REUSE_FROM ww)
endif()
