add_library(LoggerTunnel STATIC
                    instance/create.c
                    instance/destroy.c
                    instance/stop.c
                    instance/api.c
                    instance/node.c
                    common/helpers.c
                    upstream/payload.c
                    downstream/payload.c
)

target_include_directories(LoggerTunnel PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

target_include_directories(LoggerTunnel PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(LoggerTunnel PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/LoggerTunnel)

target_link_libraries(LoggerTunnel ww)
if(NOT APPLE)
    target_precompile_headers(LoggerTunnel REUSE_FROM ww)
endif()
