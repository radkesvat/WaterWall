add_library(PacketCounter STATIC
                    instance/create.c
                    instance/destroy.c
                    instance/node.c
                    instance/prepare.c
                    instance/start.c
                    instance/stop.c
                    common/helpers.c
                    upstream/payload.c
                    downstream/payload.c
)

target_include_directories(PacketCounter PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(PacketCounter PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/PacketCounter)

target_link_libraries(PacketCounter PUBLIC ww PRIVATE PingCommon)
if(NOT APPLE)
    target_precompile_headers(PacketCounter REUSE_FROM ww)
endif()
