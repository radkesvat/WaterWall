
add_library(HttpClient STATIC
                    instance/create.c
                    instance/settings.c
                    instance/destroy.c
                    instance/api.c
                    instance/node.c
                    common/transport.c
                    common/http1.c
                    common/http2.c
                    common/websocket.c
                    common/upgrade.c
                    common/carrier.c
                    common/close.c
                    common/split.c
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

target_include_directories(HttpClient PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(HttpClient PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/HttpClient)

target_link_libraries(HttpClient ww HttpCommon)

if(NOT TARGET nghttp2_static)
    message(FATAL_ERROR "HttpClient requires nghttp2_static, but it was not created")
endif()

target_link_libraries(HttpClient nghttp2_static)

if(NOT APPLE)
    target_precompile_headers(HttpClient REUSE_FROM ww)
endif()
