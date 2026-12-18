if(TARGET ww)
  waterwall_add_native_executable(tun_windows_lifetime_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/tun_windows_lifetime_test.c)
  target_include_directories(tun_windows_lifetime_test PRIVATE ${CMAKE_SOURCE_DIR}/ww/devices/tun)
  target_link_libraries(tun_windows_lifetime_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.tun_windows_lifetime_unit
    tun_windows_lifetime_test
    "unit;net;tun;windows;lifetime"
  )

  waterwall_add_native_executable(tun_lifecycle_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/tun_lifecycle_test.c)
  target_include_directories(tun_lifecycle_test PRIVATE ${CMAKE_SOURCE_DIR}/ww)
  target_link_libraries(tun_lifecycle_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.tun_lifecycle_unit
    tun_lifecycle_test
    "unit;net;tun;lifecycle"
  )

  waterwall_add_native_executable(tun_windows_receive_policy_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/tun_windows_receive_policy_test.c)
  target_include_directories(tun_windows_receive_policy_test PRIVATE ${CMAKE_SOURCE_DIR}/ww/devices/tun)
  target_link_libraries(tun_windows_receive_policy_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.tun_windows_receive_policy_unit
    tun_windows_receive_policy_test
    "unit;net;tun;windows;receive;drop"
  )
endif()

if(TARGET ww AND LINUX)
  waterwall_add_native_executable(tun_writer_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/devices/tun_writer_test.c
    ${CMAKE_SOURCE_DIR}/ww/devices/tun/tun_writer.c)
  target_link_libraries(tun_writer_test PRIVATE ww)
  target_link_options(tun_writer_test PRIVATE
    "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
    "-Wl,--wrap=sbufDestroy"
    "-Wl,--wrap=requestProgramShutdown")
  add_waterwall_unit_test(waterwall.tun_writer_unit tun_writer_test "unit;net;device;lifetime;writer")

  waterwall_add_native_executable(tun_linux_command_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/tun_linux_command_test.c
    ${CMAKE_SOURCE_DIR}/ww/devices/tun/tun_linux.c
    ${CMAKE_SOURCE_DIR}/ww/devices/tun/tun_linux_config.c
    ${CMAKE_SOURCE_DIR}/ww/devices/tun/tun_linux_io.c)
  target_link_options(tun_linux_command_test PRIVATE
    "-Wl,--wrap=fopen"
    "-Wl,--wrap=ioctl"
    "-Wl,--wrap=procRunArgvWithDeadline"
    "-Wl,--wrap=procCommandResultDrop"
  )
  target_link_libraries(tun_linux_command_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.tun_linux_command_unit tun_linux_command_test
    "unit;net;tun;process;deadline")

  waterwall_add_native_executable(tun_linux_dns_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/tun_linux_dns_test.c
    ${CMAKE_SOURCE_DIR}/ww/devices/tun/tun_linux_config.c)
  target_link_options(tun_linux_dns_test PRIVATE
    "-Wl,--wrap=procRunArgvWithDeadline"
    "-Wl,--wrap=procCommandResultDrop"
    "-Wl,--wrap=ioctl")
  target_link_libraries(tun_linux_dns_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.tun_linux_dns_unit tun_linux_dns_test
    "unit;net;tun;dns;shutdown")

  if(PYTHON3_EXECUTABLE)
    add_test(NAME waterwall.tun_linux_dns_bus_unit
      COMMAND "${PYTHON3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tun_linux_dns_bus_test.py"
        --build-dir "${CMAKE_BINARY_DIR}" --config "$<CONFIG>"
        --cmake "${CMAKE_COMMAND}" --source-dir "${CMAKE_SOURCE_DIR}"
        --fixture-dir "${CMAKE_CURRENT_SOURCE_DIR}/fixtures"
        --test-name waterwall.tun_linux_dns_bus_unit "$<TARGET_FILE_DIR:tun_linux_dns_test>/$<TARGET_FILE_NAME:tun_linux_dns_test>")
    set_tests_properties(waterwall.tun_linux_dns_bus_unit PROPERTIES
      TIMEOUT 215 SKIP_RETURN_CODE 77 LABELS "unit;net;tun;dns;process"
      RESOURCE_LOCK waterwall_unit_test_build)
  endif()

  waterwall_add_native_executable(tundevice_policy_cleanup_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/tundevice_policy_cleanup_test.c)
  target_include_directories(tundevice_policy_cleanup_test PRIVATE
    "${PROJECT_SOURCE_DIR}/tunnels/TunDevice/include/TunDevice")
  target_link_libraries(tundevice_policy_cleanup_test PRIVATE ww)
  set_target_properties(tundevice_policy_cleanup_test PROPERTIES DISABLE_PRECOMPILE_HEADERS ON UNITY_BUILD OFF)
  add_waterwall_unit_test(waterwall.tundevice_policy_cleanup_unit tundevice_policy_cleanup_test
    "unit;tunnels;tun;shutdown")

  # Linux TUN queued-message lifetime. tun_linux.c is compiled directly and
  # privileged syscalls/thread creation are wrapped so the real device
  # lifecycle and message paths run without root or /dev/net/tun.
  waterwall_add_native_executable(tun_linux_message_lifetime_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/tun_linux_message_lifetime_test.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_reader_session.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_reader_budget.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_reader_dispatch.c
    ${CMAKE_SOURCE_DIR}/ww/devices/tun/tun_writer.c
    ${CMAKE_SOURCE_DIR}/ww/devices/tun/tun_linux.c
    ${CMAKE_SOURCE_DIR}/ww/devices/tun/tun_linux_config.c
    ${CMAKE_SOURCE_DIR}/ww/devices/tun/tun_linux_io.c
    ${CMAKE_SOURCE_DIR}/ww/devices/tun/tun_linux_reader.c)
  target_link_options(tun_linux_message_lifetime_test PRIVATE
    "-Wl,--wrap=procRunArgvWithDeadline"
    "-Wl,--wrap=open"
    "-Wl,--wrap=ioctl"
    "-Wl,--wrap=socket"
    "-Wl,--wrap=read"
    "-Wl,--wrap=write"
    "-Wl,--wrap=writev"
    "-Wl,--wrap=poll"
    "-Wl,--wrap=wioGetBorrowed"
    "-Wl,--wrap=wioAdd"
    "-Wl,--wrap=wioDel"
    "-Wl,--wrap=wioReleaseNoClose"
    "-Wl,--wrap=tunLinuxGsoMaxSegmentsConfigure"
    "-Wl,--wrap=tunLinuxOffloadPrepareSegment"
    "-Wl,--wrap=tunLinuxOffloadCompleteChecksum"
    "-Wl,--wrap=deviceReaderSessionEnableWorkerQueue"
    "-Wl,--wrap=deviceReaderSessionConfigureOutputBudget"
    "-Wl,--wrap=tunConfigureWorkerGso"
    "-Wl,--wrap=fcntl"
    "-Wl,--wrap=bufferpoolGetBestFit"
    "-Wl,--wrap=sbufCreateWithPadding"
    "-Wl,--wrap=memoryAllocate"
    "-Wl,--wrap=deviceReaderSessionTryReserveWork"
    "-Wl,--wrap=deviceReaderSessionPostWork"
    "-Wl,--wrap=sbufDestroy"
    "-Wl,--wrap=pthread_create"
    "-Wl,--wrap=pthread_join"
    "-Wl,--wrap=fork"
    "-Wl,--wrap=execvp"
    "-Wl,--wrap=waitpid"
    "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
    "-Wl,--wrap=memoryFree"
    "-Wl,--wrap=masterpoolDestroy"
    "-Wl,--wrap=bufferpoolReuseBuffer"
    # tun_linux.c is compiled into this test, so its process-shutdown request
    # is intercepted instead of tearing the test process down.
    "-Wl,--wrap=requestProgramShutdown"
    "-Wl,--wrap=abortProgramNow"
  )
  target_link_libraries(tun_linux_message_lifetime_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.tun_linux_message_lifetime_unit
    tun_linux_message_lifetime_test
    "unit;net;tun;linux;lifetime;tsan"
  )

  waterwall_add_native_executable(tun_linux_offload_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/tun_linux_offload_test.c)
  target_link_libraries(tun_linux_offload_test PRIVATE ww)
  target_link_options(tun_linux_offload_test PRIVATE "-Wl,--wrap=calcGenericChecksum")
  add_waterwall_unit_test(
    waterwall.tun_linux_offload_unit
    tun_linux_offload_test
    "unit;net;tun;linux;offload"
  )

  if(TARGET TunDevice)
    waterwall_add_native_executable(tundevice_routes_configuration_test SUPPORT SOURCES
      ${WATERWALL_UNIT_SOURCE_ROOT}/devices/tundevice_routes_configuration_test.c)
    target_link_libraries(tundevice_routes_configuration_test PRIVATE TunDevice)
    target_link_options(tundevice_routes_configuration_test PRIVATE
      "-Wl,--wrap=tundeviceCreate" "-Wl,--wrap=tundeviceAddRoute"
      "-Wl,--wrap=tundeviceDetectDefaultInterface")
    add_waterwall_unit_test(waterwall.tundevice_routes_configuration_unit tundevice_routes_configuration_test
      "unit;net;tun;linux;configuration;routes")

    waterwall_add_native_executable(tundevice_gso_configuration_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/tundevice_gso_configuration_test.c)
    target_link_libraries(tundevice_gso_configuration_test PRIVATE TunDevice)
    add_waterwall_unit_test(
      waterwall.tundevice_gso_configuration_unit
      tundevice_gso_configuration_test
      "unit;net;tun;linux;configuration;tsan"
    )

    # Compile the small tunnel wrapper directly so the test can inject one
    # lower-layer refusal and verify it does not add a duplicate diagnostic.
    waterwall_add_native_executable(tundevice_writer_refusal_log_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/tundevice_writer_refusal_log_test.c
      ${CMAKE_SOURCE_DIR}/tunnels/TunDevice/common/helpers.c)
    target_include_directories(tundevice_writer_refusal_log_test PRIVATE
      ${CMAKE_SOURCE_DIR}/tunnels/TunDevice/include
      ${CMAKE_SOURCE_DIR}/tunnels/TunDevice/include/TunDevice
    )
    target_link_options(tundevice_writer_refusal_log_test PRIVATE "-Wl,--wrap=bufferpoolReuseBuffer")
    target_link_libraries(tundevice_writer_refusal_log_test PRIVATE ww)
    add_waterwall_unit_test(
      waterwall.tundevice_writer_refusal_log_unit
      tundevice_writer_refusal_log_test
      "unit;net;tun;linux;writer;logger"
    )
  endif()
endif()
