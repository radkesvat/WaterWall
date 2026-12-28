add_library(EnetClient STATIC
  instance/create.c
  instance/node.c
  common/output.c
  upstream/init.c
  upstream/payload.c
  upstream/fin.c
  downstream/est.c
  downstream/payload.c
  downstream/fin.c
)
target_include_directories(EnetClient PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(EnetClient PRIVATE ww EnetTunnelCommon)
if(NOT APPLE)
  target_precompile_headers(EnetClient REUSE_FROM ww)
endif()
