# RdpClient uses the repository's BoringSSL (WW_BSSL prefix). The TLS adapter is
# compiled here with BoringSSL headers (its symbols are renamed rdptlsBoring*);
# TlsBufferBio's BoringSSL copy is supplied by TlsClient.
add_library(RdpClient STATIC
    ../Internals/RdpTlsEngine/src/rdp_tls_engine.c
    instance/node.c
    instance/create.c
    instance/destroy.c
    instance/api.c
    common/session.c
    common/hello_profile.c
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

target_include_directories(RdpClient PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(RdpClient PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/RdpClient)
target_include_directories(RdpClient PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../Internals/RdpTlsEngine/include)

target_link_libraries(RdpClient PRIVATE WaterWall::BoringSSL)
target_link_libraries(RdpClient PUBLIC ww)
target_link_libraries(RdpClient PRIVATE RdpCommon TlsClient)
if(NOT APPLE)
    target_precompile_headers(RdpClient REUSE_FROM ww)
endif()
