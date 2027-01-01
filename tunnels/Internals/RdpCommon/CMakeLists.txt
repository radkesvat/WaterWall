# Provider-neutral RDP transport core: TPKT/X.224 prelude parsing, canonical DER
# envelope recognition, ClientAuth/ServerAccept tokens, HMAC proofs, private
# framing and strict settings helpers. No SSL objects live here, so RdpClient
# (BoringSSL) and RdpServer (OpenSSL) can both link it.
add_library(RdpCommon STATIC
    src/rdp_prelude.c
    src/rdp_private.c
    src/rdp_frame.c
    src/rdp_config.c
)

target_include_directories(RdpCommon PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(RdpCommon PUBLIC ww)

if(NOT APPLE)
    target_precompile_headers(RdpCommon REUSE_FROM ww)
endif()
