add_library(SpeedTestClient STATIC
                    instance/create.c
                    instance/destroy.c
                    instance/api.c
                    instance/node.c
                    instance/prepair.c
                    instance/start.c
                    instance/stop.c
                    common/helpers.c
                    common/line_state.c
                    upstream/init.c
                    upstream/fin.c
                    upstream/payload.c
                    downstream/est.c
                    downstream/fin.c
                    downstream/payload.c
)

target_include_directories(SpeedTestClient PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(SpeedTestClient PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/SpeedTestClient)

target_link_libraries(SpeedTestClient ww)
if(NOT APPLE)
    target_precompile_headers(SpeedTestClient REUSE_FROM ww)
endif()

