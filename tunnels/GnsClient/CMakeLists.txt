add_library(GnsClient STATIC
  instance/create.c
  instance/node.c
  upstream/init.c
)
target_include_directories(GnsClient PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(GnsClient PRIVATE ww GnsCommon)
if(NOT APPLE)
  target_precompile_headers(GnsClient REUSE_FROM ww)
endif()
