add_library(SpeedTestServer STATIC
                    instance/create.c
                    instance/destroy.c
                    instance/node.c
                    instance/prepare.c
                    common/helpers.c
                    common/line_state.c
                    upstream/init.c
                    upstream/fin.c
                    upstream/payload.c
)

target_include_directories(SpeedTestServer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(SpeedTestServer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/SpeedTestServer)

target_link_libraries(SpeedTestServer ww)
if(NOT APPLE)
    target_precompile_headers(SpeedTestServer REUSE_FROM ww)
endif()

