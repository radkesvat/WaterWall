if(TARGET ww)
  waterwall_add_native_executable(raw_windows_send_policy_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/raw_windows_send_policy_test.c)
  target_include_directories(raw_windows_send_policy_test PRIVATE ${CMAKE_SOURCE_DIR}/ww/devices/raw)
  target_link_libraries(raw_windows_send_policy_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.raw_windows_send_policy_unit
    raw_windows_send_policy_test
    "unit;net;raw;windows;send;failure"
  )
endif()

if(TARGET ww AND LINUX)
  waterwall_add_native_executable(raw_writer_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/devices/raw_writer_test.c
    ${CMAKE_SOURCE_DIR}/ww/devices/raw/raw_writer.c)
  target_link_libraries(raw_writer_test PRIVATE ww)
  target_link_options(raw_writer_test PRIVATE
    "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
    "-Wl,--wrap=sendWorkerMessageTimedWithCleanup"
    "-Wl,--wrap=sbufDestroy"
    "-Wl,--wrap=requestProgramShutdown")
  add_waterwall_unit_test(waterwall.raw_writer_unit raw_writer_test "unit;net;device;lifetime;writer")

  waterwall_add_native_executable(raw_linux_writer_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/raw_linux_writer_test.c
    ${CMAKE_SOURCE_DIR}/ww/devices/raw/raw_writer.c
    ${CMAKE_SOURCE_DIR}/ww/devices/raw/raw_linux.c)
  target_link_options(raw_linux_writer_test PRIVATE
    "-Wl,--wrap=rawLinuxNotrackInstall"
    "-Wl,--wrap=rawLinuxNotrackRemove"
    "-Wl,--wrap=sendmmsg"
    "-Wl,--wrap=poll"
    "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
    "-Wl,--wrap=sendWorkerMessageTimedWithCleanup"
    "-Wl,--wrap=bufferpoolReuseBuffer"
    "-Wl,--wrap=sbufDestroy"
    "-Wl,--wrap=requestProgramShutdown"
    "-Wl,--wrap=abortProgramNow"
  )
  target_link_libraries(raw_linux_writer_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.raw_linux_writer_unit
    raw_linux_writer_test
    "unit;net;raw;linux;lifetime;writer"
  )

  waterwall_add_native_executable(raw_linux_notrack_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/raw_linux_notrack_test.c)
  target_link_libraries(raw_linux_notrack_test PRIVATE ww)
  target_link_options(raw_linux_notrack_test PRIVATE
    "-Wl,--wrap=procRunArgvWithDeadline"
    "-Wl,--wrap=setsockopt"
    "-Wl,--wrap=fastRand32"
    "-Wl,--wrap=fastRand64"
  )
  add_waterwall_unit_test(
    waterwall.raw_linux_notrack_unit
    raw_linux_notrack_test
    "unit;net;raw;linux;conntrack"
  )

  if(TARGET RawSocket)
    waterwall_add_native_executable(rawsocket_config_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/rawsocket/rawsocket_config_test.c)
    target_link_libraries(rawsocket_config_test PRIVATE RawSocket ww)
    add_waterwall_unit_test(
      waterwall.rawsocket_config_unit
      rawsocket_config_test
      "unit;net;rawsocket;config"
    )

    waterwall_add_native_executable(rawsocket_startup_failure_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/rawsocket/rawsocket_startup_failure_test.c
      ${CMAKE_SOURCE_DIR}/tunnels/RawSocket/instance/start.c)
    target_include_directories(rawsocket_startup_failure_test PRIVATE
      ${CMAKE_SOURCE_DIR}/tunnels/RawSocket/include
      ${CMAKE_SOURCE_DIR}/tunnels/RawSocket/include/RawSocket
    )
    target_link_options(rawsocket_startup_failure_test PRIVATE
      "-Wl,--wrap=caputredeviceCreate"
      "-Wl,--wrap=capturedeviceSetOpaqueFlowMode"
      "-Wl,--wrap=caputredeviceBringUp"
      "-Wl,--wrap=caputredeviceBringDown"
      "-Wl,--wrap=capturedeviceDestroy"
      "-Wl,--wrap=rawdeviceCreate"
      "-Wl,--wrap=rawdeviceBringUp"
      "-Wl,--wrap=rawdeviceBringDown"
      "-Wl,--wrap=rawdeviceDestroy"
    )
    target_link_libraries(rawsocket_startup_failure_test PRIVATE ww)
    add_waterwall_unit_test(
      waterwall.rawsocket_startup_failure_unit
      rawsocket_startup_failure_test
      "unit;net;rawsocket;startup;failure"
    )

    waterwall_add_native_executable(rawsocket_write_only_startup_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/rawsocket/rawsocket_write_only_startup_test.c
      ${CMAKE_SOURCE_DIR}/tunnels/RawSocket/instance/start.c
      ${CMAKE_SOURCE_DIR}/tunnels/RawSocket/instance/stop.c
      ${CMAKE_SOURCE_DIR}/tunnels/RawSocket/instance/destroy.c)
    target_include_directories(rawsocket_write_only_startup_test PRIVATE
      ${CMAKE_SOURCE_DIR}/tunnels/RawSocket/include
      ${CMAKE_SOURCE_DIR}/tunnels/RawSocket/include/RawSocket
    )
    target_link_options(rawsocket_write_only_startup_test PRIVATE
      "-Wl,--wrap=caputredeviceCreate"
      "-Wl,--wrap=caputredeviceBringUp"
      "-Wl,--wrap=capturedeviceRequestStop"
      "-Wl,--wrap=caputredeviceBringDown"
      "-Wl,--wrap=capturedeviceDestroy"
      "-Wl,--wrap=rawdeviceCreate"
      "-Wl,--wrap=rawdeviceBringUp"
      "-Wl,--wrap=rawdeviceRequestStop"
      "-Wl,--wrap=rawdeviceBringDown"
      "-Wl,--wrap=rawdeviceDestroy"
    )
    target_link_libraries(rawsocket_write_only_startup_test PRIVATE ww)
    add_waterwall_unit_test(
      waterwall.rawsocket_write_only_startup_unit
      rawsocket_write_only_startup_test
      "unit;net;rawsocket;startup;write-only"
    )
  endif()
endif()

if(LINUX AND TARGET RawSocket)
  waterwall_add_native_executable(rawsocket_ipv4_boundary_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/rawsocket/rawsocket_ipv4_boundary_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(rawsocket_ipv4_boundary_test RawSocket)
  target_link_options(rawsocket_ipv4_boundary_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=rawdeviceWrite"
  )
  target_link_libraries(rawsocket_ipv4_boundary_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.rawsocket_ipv4_boundary_unit
    rawsocket_ipv4_boundary_test
    "unit;net;packet;rawsocket;boundary"
  )
endif()
