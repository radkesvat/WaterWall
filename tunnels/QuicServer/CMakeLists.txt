add_library(QuicServer STATIC
  instance/create.c
  instance/node.c
  instance/stop.c
  instance/destroy.c
)
target_include_directories(QuicServer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(QuicServer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/QuicServer)
target_link_libraries(QuicServer PRIVATE ww QuicCommon)
if(NOT APPLE)
  target_precompile_headers(QuicServer REUSE_FROM ww)
endif()
