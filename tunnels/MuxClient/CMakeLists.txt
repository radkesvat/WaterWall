
add_library(MuxClient STATIC
                    instance/create.c
                    instance/destroy.c
                    instance/api.c
                    instance/node.c
                    instance/stop.c
                    common/helpers.c
                    common/keepalive.c
                    common/line_state.c
                    credit/parent.c
                    reactive/send.c
                    reactive/receive.c
                    reactive/output.c
                    reactive/retention.c
                    upstream/init.c
                    upstream/fin.c
                    upstream/payload.c
                    upstream/pause.c
                    upstream/resume.c
                    downstream/est.c
                    downstream/fin.c
                    downstream/payload.c
                    downstream/pause.c
                    downstream/resume.c
  
)

target_include_directories(MuxClient PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(MuxClient PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/MuxClient)

target_link_libraries(MuxClient PRIVATE ww MuxCommon)
if(NOT APPLE)
    target_precompile_headers(MuxClient REUSE_FROM ww)
endif()
