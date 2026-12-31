add_library(QuicClient STATIC
  instance/create.c
  instance/node.c
  instance/stop.c
  instance/destroy.c
)
target_include_directories(QuicClient PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(QuicClient PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/QuicClient)
target_link_libraries(QuicClient PRIVATE ww QuicCommon)
if(NOT APPLE)
  target_precompile_headers(QuicClient REUSE_FROM ww)
endif()
