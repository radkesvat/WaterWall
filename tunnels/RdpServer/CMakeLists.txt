# RdpServer terminates the private RDP-style transport with OpenSSL. The TLS
# adapter source and TlsBufferBio are compiled into this library with OpenSSL's
# headers; RdpClient compiles its own BoringSSL copies (symbols are renamed by
# OPENSSL_IS_BORINGSSL), so SSL objects never cross the provider boundary.
add_library(RdpServer STATIC
    ../Internals/RdpTlsEngine/src/rdp_tls_engine.c
    instance/node.c
    instance/create.c
    instance/destroy.c
    instance/api.c
    instance/chain.c
    common/keys.c
    common/session.c
    common/records.c
    common/fallback.c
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

target_include_directories(RdpServer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(RdpServer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/RdpServer)
target_include_directories(RdpServer PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../Internals/TlsBufferBio/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../Internals/RdpTlsEngine/include)

target_link_libraries(RdpServer PUBLIC ww)
# TlsBufferBio symbols come from TlsServer (same OpenSSL provider); linking it
# avoids a second copy of buffer_bio.c in the final static link.
target_link_libraries(RdpServer PRIVATE RdpCommon NextInitGate TlsServer)
if(NOT APPLE)
    target_precompile_headers(RdpServer REUSE_FROM ww)
endif()
