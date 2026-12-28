
add_library(MuxServer STATIC
                    instance/create.c
                    instance/destroy.c
                    instance/api.c
                    instance/node.c
                    instance/stop.c
                    common/helpers.c
                    common/line_state.c
                    common/open.c
                    upstream/init.c
                    upstream/fin.c
                    upstream/payload.c
                    downstream/est.c
                    downstream/fin.c
                    downstream/payload.c
  
)

target_include_directories(MuxServer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(MuxServer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/MuxServer)

target_link_libraries(MuxServer PRIVATE ww MuxCommon)
if(NOT APPLE)
    target_precompile_headers(MuxServer REUSE_FROM ww)
endif()
