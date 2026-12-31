add_library(RtmpServer STATIC
    instance/create.c
    instance/node.c
    upstream/init.c
)
target_include_directories(RtmpServer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(RtmpServer PUBLIC ww PRIVATE RtmpTunnelCommon)
if(NOT APPLE)
    target_precompile_headers(RtmpServer REUSE_FROM ww)
endif()
