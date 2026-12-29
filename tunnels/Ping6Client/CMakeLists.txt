add_library(Ping6Client STATIC
                    instance/create.c
                    instance/node.c
)

target_include_directories(Ping6Client PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(Ping6Client PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/Ping6Client)

target_link_libraries(Ping6Client PRIVATE PingCommon ww)
if(NOT APPLE)
    target_precompile_headers(Ping6Client REUSE_FROM ww)
endif()
