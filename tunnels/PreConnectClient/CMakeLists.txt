add_library(PreConnectClient STATIC
                    instance/create.c
                    instance/destroy.c
                    instance/node.c
                    instance/start.c
                    instance/stop.c
                    common/spare.c
                    common/handoff.c
                    common/refill.c
                    common/line_state.c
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

target_include_directories(PreConnectClient PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(PreConnectClient PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/PreConnectClient)

target_link_libraries(PreConnectClient ww)
if(NOT APPLE)
    target_precompile_headers(PreConnectClient REUSE_FROM ww)
endif()
