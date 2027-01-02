add_library(PacketDuplicator STATIC
    instance/node.c
    instance/create.c
    instance/chain.c
    upstream/init.c
    upstream/est.c
    upstream/fin.c
    upstream/pause.c
    upstream/resume.c
    upstream/payload.c
    downstream/payload.c
)

target_include_directories(PacketDuplicator PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(PacketDuplicator PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/PacketDuplicator)
target_link_libraries(PacketDuplicator ww)
if(NOT APPLE)
    target_precompile_headers(PacketDuplicator REUSE_FROM ww)
endif()
