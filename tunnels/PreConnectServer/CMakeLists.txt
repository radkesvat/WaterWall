add_library(PreConnectServer STATIC
                    instance/create.c
                    instance/destroy.c
                    instance/node.c
                    instance/stop.c
                    common/helpers.c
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

target_include_directories(PreConnectServer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(PreConnectServer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/PreConnectServer)

target_link_libraries(PreConnectServer ww NextInitGate)
if(NOT APPLE)
    target_precompile_headers(PreConnectServer REUSE_FROM ww)
endif()
