add_library(GnsServer STATIC
  common/service.c
  instance/create.c
  instance/node.c
  upstream/init.c
)
target_include_directories(GnsServer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(GnsServer PRIVATE ww GnsCommon)
if(NOT APPLE)
  target_precompile_headers(GnsServer REUSE_FROM ww)
endif()
