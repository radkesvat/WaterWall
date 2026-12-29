if(TARGET ww)
  if(TARGET HttpServer)
    waterwall_add_native_executable(httpserver_base64_compat_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/httpserver_base64_compat_test.c
      ${CMAKE_SOURCE_DIR}/tunnels/HttpServer/common/http_base64.c)
    target_include_directories(httpserver_base64_compat_test PRIVATE
      ${CMAKE_SOURCE_DIR}/tunnels/HttpServer/include
      ${CMAKE_SOURCE_DIR}/tunnels/HttpServer/include/HttpServer
    )
    target_link_libraries(httpserver_base64_compat_test PRIVATE ww)
    add_waterwall_unit_test(
      waterwall.httpserver_base64_compat_unit
      httpserver_base64_compat_test
      "unit;tunnels;httpserver;base64;compatibility"
    )

    waterwall_add_native_executable(httpserver_authority_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/httpserver_authority_test.c)
    target_link_libraries(httpserver_authority_test PRIVATE HttpServer ww)
    add_waterwall_unit_test(
      waterwall.httpserver_authority_unit
      httpserver_authority_test
      "unit;tunnels;httpserver;authority;ipv6"
    )
  endif()
endif()

if(TARGET HttpCommon)
  waterwall_add_native_executable(http_h2_data_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/http_h2_data_test.c)
  target_link_libraries(http_h2_data_test PRIVATE HttpCommon nghttp2_static ww)
  target_link_options(http_h2_data_test PRIVATE
    "-Wl,--wrap=bufferpoolGetLargeBuffer"
    "-Wl,--wrap=bufferpoolTryGetBestFit"
    "-Wl,--wrap=bufferpoolGetBestFit"
    "-Wl,--wrap=bufferpoolGetSpliceBuffer"
    "-Wl,--wrap=bufferpoolGetMediumBuffer"
    "-Wl,--wrap=bufferpoolGetSmallBuffer"
    "-Wl,--wrap=bufferpoolReuseBuffer"
    "-Wl,--wrap=sbufDestroy"
  )
  add_waterwall_unit_test(waterwall.http_h2_data_unit http_h2_data_test "unit;tunnels;http;http2;ownership" 30)
endif()

if(TARGET nghttp2_static)
  waterwall_add_native_executable(nghttp2_large_recv_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/nghttp2_large_recv_test.c)
  target_link_libraries(nghttp2_large_recv_test PRIVATE nghttp2_static ww)
  add_waterwall_unit_test(waterwall.nghttp2_large_recv_unit nghttp2_large_recv_test "unit;tunnels;http;nghttp2")
endif()

if(TARGET HttpCommon)
  foreach(component IN ITEMS def chunk_decoder websocket_decoder receive)
    waterwall_add_native_executable(http_${component}_test SUPPORT
      SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/http_${component}_test.c)
    target_link_libraries(http_${component}_test PRIVATE HttpCommon ww)
    if(component STREQUAL "receive")
      target_link_options(http_${component}_test PRIVATE "-Wl,--wrap=bufferpoolReuseBuffer")
    endif()
    add_waterwall_unit_test(waterwall.http_${component}_unit http_${component}_test
      "unit;tunnels;http;framing;limits")
  endforeach()
endif()
foreach(node IN ITEMS HttpClient HttpServer)
  if(TARGET ${node})
    string(TOLOWER ${node} lower)
    waterwall_add_native_executable(${lower}_receive_streaming_test SUPPORT
      SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/http_receive_streaming_test.c
      ${WATERWALL_LINE_FAILURE_WW_SOURCES})
    if(node STREQUAL "HttpClient")
      target_compile_definitions(${lower}_receive_streaming_test PRIVATE TEST_HTTP_CLIENT=1)
      set(http_finish httpclientTunnelUpstreamFinish)
    else()
      set(http_finish httpserverTunnelDownstreamFinish)
    endif()
    waterwall_line_failure_test_use_tunnel(${lower}_receive_streaming_test ${node})
    target_link_options(${lower}_receive_streaming_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
      "-Wl,--wrap=sbufCreateWithPadding" "-Wl,--wrap=getHRTimeUs"
      "-Wl,--wrap=bufferpoolGetLargeBufferSize" "-Wl,--wrap=${http_finish}")
    target_link_libraries(${lower}_receive_streaming_test PRIVATE ww)
    if(LINUX AND TARGET TlsClient AND TARGET TlsServer AND TARGET TcpAdapterCommon)
      target_compile_definitions(${lower}_receive_streaming_test PRIVATE
        WW_TEST_HTTP_TLS=1
        TLSSERVER_TEST_CERT_FILE="${CMAKE_SOURCE_DIR}/tests/cases/tls_roundtrip/server.crt"
        TLSSERVER_TEST_KEY_FILE="${CMAKE_SOURCE_DIR}/tests/cases/tls_roundtrip/server.key")
      target_link_options(${lower}_receive_streaming_test PRIVATE "-Wl,--wrap=send")
      target_link_libraries(${lower}_receive_streaming_test PRIVATE TlsClient TlsServer TcpAdapterCommon)
    endif()
    add_waterwall_unit_test(waterwall.${lower}_receive_streaming_unit ${lower}_receive_streaming_test
      "unit;tunnels;http;framing;limits;reentrant" 60)
  endif()
endforeach()

if(TARGET HttpClient OR TARGET HttpServer)
  waterwall_add_native_executable(http_settings_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/http_settings_test.c
    LIBRARIES $<TARGET_NAME_IF_EXISTS:HttpClient> $<TARGET_NAME_IF_EXISTS:HttpServer> ww
    DEFINITIONS $<$<TARGET_EXISTS:HttpClient>:WW_TEST_HTTP_CLIENT=1>
                $<$<TARGET_EXISTS:HttpServer>:WW_TEST_HTTP_SERVER=1>)
  add_waterwall_unit_test(waterwall.http_settings_unit http_settings_test
    "unit;tunnels;httpclient;httpserver;configuration")
endif()

if(TARGET HttpClient)
  waterwall_add_native_executable(httpclient_wire_profile_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/httpclient_wire_profile_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(httpclient_wire_profile_test HttpClient)
  target_link_options(httpclient_wire_profile_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=wtimerAdd"
    "-Wl,--wrap=nghttp2_session_callbacks_set_on_header_callback"
    "-Wl,--wrap=nghttp2_session_callbacks_set_on_data_chunk_recv_callback"
    "-Wl,--wrap=nghttp2_session_callbacks_set_on_frame_recv_callback"
    "-Wl,--wrap=nghttp2_session_callbacks_set_on_stream_close_callback"
    "-Wl,--wrap=nghttp2_session_callbacks_set_on_frame_send_callback"
  )
  target_link_libraries(httpclient_wire_profile_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.httpclient_wire_profile_unit
    httpclient_wire_profile_test
    "unit;tunnels;httpclient;framing;http2;reentrant"
    30
  )

  waterwall_add_native_executable(httpclient_chunked_terminator_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/httpclient_chunked_terminator_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(httpclient_chunked_terminator_test HttpClient)
  target_link_options(httpclient_chunked_terminator_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(httpclient_chunked_terminator_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.httpclient_chunked_terminator_unit
    httpclient_chunked_terminator_test
    "unit;tunnels;httpclient;chunked;framing"
    30
  )

  waterwall_add_native_executable(httpclient_reentrant_finish_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/httpclient_reentrant_finish_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(httpclient_reentrant_finish_test HttpClient)
  target_link_options(httpclient_reentrant_finish_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=getHRTimeUs"
    "-Wl,--wrap=bufferpoolGetLargeBufferSize"
  )
  target_link_libraries(httpclient_reentrant_finish_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.httpclient_reentrant_finish_unit
    httpclient_reentrant_finish_test
    "unit;tunnels;httpclient;reentrant;finish;line"
  )

  waterwall_add_native_executable(httpclient_split_id_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/httpclient_split_id_test.c)
  target_link_libraries(httpclient_split_id_test PRIVATE HttpClient ww)
  add_waterwall_unit_test(
    waterwall.httpclient_split_id_unit
    httpclient_split_id_test
    "unit;tunnels;httpclient;split;id;random"
    30
  )
endif()

if(TARGET HttpServer)
  waterwall_add_native_executable(httpserver_chunked_terminator_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/httpserver_chunked_terminator_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(httpserver_chunked_terminator_test HttpServer)
  target_link_options(httpserver_chunked_terminator_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(httpserver_chunked_terminator_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.httpserver_chunked_terminator_unit
    httpserver_chunked_terminator_test
    "unit;tunnels;httpserver;chunked;framing"
    30
  )

  waterwall_add_native_executable(httpserver_reentrant_finish_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/httpserver_reentrant_finish_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(httpserver_reentrant_finish_test HttpServer)
  target_link_options(httpserver_reentrant_finish_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=bufferpoolGetLargeBufferSize"
    "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=wtimerAdd"
    "-Wl,--wrap=nghttp2_session_callbacks_set_on_begin_headers_callback"
    "-Wl,--wrap=nghttp2_session_callbacks_set_on_header_callback"
    "-Wl,--wrap=nghttp2_session_callbacks_set_on_data_chunk_recv_callback"
    "-Wl,--wrap=nghttp2_session_callbacks_set_on_frame_recv_callback"
    "-Wl,--wrap=nghttp2_session_callbacks_set_on_stream_close_callback"
    "-Wl,--wrap=nghttp2_session_callbacks_set_on_frame_send_callback"
  )
  target_link_libraries(httpserver_reentrant_finish_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.httpserver_reentrant_finish_unit
    httpserver_reentrant_finish_test
    "unit;tunnels;httpserver;reentrant;finish;line"
  )

  waterwall_add_native_executable(httpserver_split_callback_boundary_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/http/httpserver_split_callback_boundary_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(httpserver_split_callback_boundary_test HttpServer)
  target_link_options(httpserver_split_callback_boundary_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=getHRTimeUs"
    "-Wl,--wrap=pipeTo" "-Wl,--wrap=pipeReplayUpstreamPayload" "-Wl,--wrap=sbufCreateWithPadding")
  target_link_libraries(httpserver_split_callback_boundary_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.httpserver_split_callback_boundary_unit
    httpserver_split_callback_boundary_test
    "unit;tunnels;httpserver;split;backpressure;line"
  )
endif()
