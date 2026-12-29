if(TARGET ww)
  waterwall_add_native_executable(wsocket_validation_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/wsocket_validation_test.c)
  target_link_libraries(wsocket_validation_test PRIVATE ww)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(wsocket_validation_test PRIVATE WW_TEST_WRAP_GETADDRINFO=1)
    target_link_options(wsocket_validation_test PRIVATE "-Wl,--wrap=getaddrinfo")
  endif()
  add_waterwall_unit_test(waterwall.wsocket_validation_unit wsocket_validation_test "unit;net;socket;validation")

  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    waterwall_add_native_executable(tcp_socket_diag_test SUPPORT
      SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/tcp_socket_diag_test.c LIBRARIES ww)
    target_link_options(tcp_socket_diag_test PRIVATE
      "-Wl,--wrap=socket" "-Wl,--wrap=sendto" "-Wl,--wrap=recvmsg")
    add_waterwall_unit_test(waterwall.tcp_socket_diag_unit tcp_socket_diag_test "unit;net;socket;diagnostics")
  endif()

  waterwall_add_native_executable(wsocket_windows_interface_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/wsocket_windows_interface_test.c)
  target_link_libraries(wsocket_windows_interface_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.wsocket_windows_interface_unit
    wsocket_windows_interface_test
    "unit;net;socket;windows;interface"
  )

  waterwall_add_native_executable(socket_narrowing_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/socket_narrowing_test.c)
  target_link_libraries(socket_narrowing_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.socket_narrowing_unit
    socket_narrowing_test
    "unit;net;socket;narrowing;bounds"
  )

  waterwall_add_native_executable(address_context_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/address_context_test.c)
  target_link_libraries(address_context_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.address_context_unit address_context_test "unit;net;address-context")

  waterwall_add_native_executable(ipv4_packet_view_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/ipv4_packet_view_test.c)
  target_link_libraries(ipv4_packet_view_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.ipv4_packet_view_unit ipv4_packet_view_test "unit;net;packet-view")

  waterwall_add_native_executable(udp_zero_length_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/udp_zero_length_test.c)
  target_link_libraries(udp_zero_length_test PRIVATE ww)
  if(LINUX)
    target_compile_definitions(udp_zero_length_test PRIVATE WW_UDP_READ_IOCTL_TEST=1)
    target_link_options(udp_zero_length_test PRIVATE "-Wl,--wrap=ioctl" "-Wl,--wrap=bind")
  endif()
  add_waterwall_unit_test(waterwall.udp_zero_length_unit udp_zero_length_test "unit;event;udp")
endif()

if(TARGET ww AND LINUX)
  # Wraps send/sendto for a deterministic EAGAIN/EINTR/ENOBUFS seam.
  waterwall_add_native_executable(udp_datagram_write_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/udp_datagram_write_test.c)
  target_link_libraries(udp_datagram_write_test PRIVATE ww)
  target_link_options(udp_datagram_write_test PRIVATE
    "-Wl,--wrap=splice" "-Wl,--wrap=read"
    "-Wl,--wrap=sendto"
    "-Wl,--wrap=send"
  )
  # The splice fixture also binds ::1, which can be disabled on the host.
  waterwall_register_native_test(waterwall.udp_datagram_write_unit udp_datagram_write_test
    "unit;event;udp;datagram" AGGREGATE waterwall_unit_tests NETWORK_NAMESPACE)

  waterwall_add_native_executable(udp_datagram_write_no_splice_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/udp_datagram_write_test.c
    ${CMAKE_SOURCE_DIR}/ww/event/udp_send.c)
  target_compile_definitions(udp_datagram_write_no_splice_test PRIVATE WW_HAVE_SPLICE=0)
  target_link_libraries(udp_datagram_write_no_splice_test PRIVATE ww)
  target_link_options(udp_datagram_write_no_splice_test PRIVATE "-Wl,--wrap=sendto" "-Wl,--wrap=send")
  add_waterwall_unit_test(waterwall.udp_datagram_write_no_splice_unit udp_datagram_write_no_splice_test
    "unit;event;udp;datagram;no-splice")

  waterwall_add_native_executable(os_helpers_bbr_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/os_helpers_bbr_test.c
    ${CMAKE_SOURCE_DIR}/core/os_helpers.c)
  target_include_directories(os_helpers_bbr_test PRIVATE ${CMAKE_SOURCE_DIR}/core)
  target_link_libraries(os_helpers_bbr_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.os_helpers_bbr_unit
    os_helpers_bbr_test
    "unit;core;linux;bbr"
  )

  waterwall_add_native_executable(os_helpers_tcp_tune_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/os_helpers_tcp_tune_test.c
    ${CMAKE_SOURCE_DIR}/core/os_helpers.c)
  target_include_directories(os_helpers_tcp_tune_test PRIVATE ${CMAKE_SOURCE_DIR}/core)
  target_link_libraries(os_helpers_tcp_tune_test PRIVATE ww)
  target_link_options(os_helpers_tcp_tune_test PRIVATE "-Wl,--wrap=sysinfo" "-Wl,--wrap=sysconf")
  add_waterwall_unit_test(
    waterwall.os_helpers_tcp_tune_unit
    os_helpers_tcp_tune_test
    "unit;core;linux;tcp;startup"
  )

  waterwall_add_native_executable(os_helpers_pipe_limit_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/os_helpers_pipe_limit_test.c
    ${CMAKE_SOURCE_DIR}/core/os_helpers.c)
  target_include_directories(os_helpers_pipe_limit_test PRIVATE ${CMAKE_SOURCE_DIR}/core)
  target_link_libraries(os_helpers_pipe_limit_test PRIVATE ww)
  target_link_options(os_helpers_pipe_limit_test PRIVATE "-Wl,--wrap=sysconf" "-Wl,--wrap=getrlimit" "-Wl,--wrap=opendir")
  add_waterwall_unit_test(
    waterwall.os_helpers_pipe_limit_unit
    os_helpers_pipe_limit_test
    "unit;core;linux;pipe;startup"
  )
endif()
