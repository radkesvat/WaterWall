if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
  waterwall_add_native_executable(capture_linux_steering_test SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/devices/capture_linux_steering_test.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux_steering.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_flow_hash.c)
  target_link_libraries(capture_linux_steering_test PRIVATE waterwall_runtime_options)
  add_waterwall_unit_test(waterwall.capture_linux_steering_unit capture_linux_steering_test
    "unit;net;device;capture;multiqueue")
endif()

if(TARGET ww)
  waterwall_add_native_executable(capture_windows_lifetime_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/capture_windows_lifetime_test.c)
  target_include_directories(capture_windows_lifetime_test PRIVATE ${CMAKE_SOURCE_DIR}/ww/devices/capture)
  target_link_libraries(capture_windows_lifetime_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.capture_windows_lifetime_unit
    capture_windows_lifetime_test
    "unit;net;capture;windows;lifetime"
  )

  waterwall_add_native_executable(capture_lifecycle_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/capture_lifecycle_test.c)
  target_include_directories(capture_lifecycle_test PRIVATE ${CMAKE_SOURCE_DIR}/ww)
  target_link_libraries(capture_lifecycle_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.capture_lifecycle_unit
    capture_lifecycle_test
    "unit;net;capture;lifecycle"
  )

  waterwall_add_native_executable(capture_windows_checksum_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/capture_windows_checksum_test.c)
  target_link_libraries(capture_windows_checksum_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.capture_windows_checksum_unit
    capture_windows_checksum_test
    "unit;net;capture;checksum"
  )
endif()

if(TARGET ww AND LINUX)
  waterwall_add_native_executable(capture_linux_nfqueue_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/capture_linux_nfqueue_test.c)
  target_link_libraries(capture_linux_nfqueue_test PRIVATE ww)
  target_link_options(capture_linux_nfqueue_test PRIVATE
    "-Wl,--wrap=recvmsg" "-Wl,--wrap=sendto" "-Wl,--wrap=poll"
    "-Wl,--wrap=recvmmsg" "-Wl,--wrap=sendmmsg")
  add_waterwall_unit_test(
    waterwall.capture_linux_nfqueue_unit
    capture_linux_nfqueue_test
    "unit;net;capture;nfqueue"
  )

  # Capture command wiring. capture_linux.c is compiled directly so the wrap of
  # the generic runner intercepts Capture's own calls without opening a real
  # NFQUEUE socket or requiring root.
  waterwall_add_native_executable(capture_linux_command_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/capture_linux_command_test.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux_io.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux_nfqueue.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux_rules.c)
  target_link_options(capture_linux_command_test PRIVATE
    "-Wl,--wrap=procRunArgvWithDeadline"
    "-Wl,--wrap=procCommandResultDrop"
    "-Wl,--wrap=capturedeviceReaderOperational"
  )
  target_link_libraries(capture_linux_command_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.capture_linux_command_unit
    capture_linux_command_test
    "unit;net;capture;process;deadline"
  )

  # Worker-owned Capture reads use real loops and socketpair transport, with
  # explicit message settlement and no privileged firewall/NFQUEUE setup.
  waterwall_add_native_executable(capture_linux_reader_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/capture_linux_reader_test.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_reader_session.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_reader_budget.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_reader_dispatch.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux_io.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux_nfqueue.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux_rules.c)
  target_link_options(capture_linux_reader_test PRIVATE
    "-Wl,--wrap=deviceReaderSessionTryPost"
    "-Wl,--wrap=deviceFragAffinityOffer"
    "-Wl,--wrap=sbufDestroy"
    "-Wl,--wrap=pthread_create"
    "-Wl,--wrap=recvmsg"
    "-Wl,--wrap=recvmmsg"
    "-Wl,--wrap=sendto"
    "-Wl,--wrap=sendmmsg"
    "-Wl,--wrap=wioGetBorrowed"
    "-Wl,--wrap=wioAdd"
    "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
    "-Wl,--wrap=memoryFree"
    "-Wl,--wrap=requestProgramShutdown"
    "-Wl,--wrap=abortProgramNow"
  )
  target_link_libraries(capture_linux_reader_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.capture_linux_reader_unit
    capture_linux_reader_test
    "unit;net;capture;lifecycle;worker;reader"
  )

  waterwall_add_native_executable(capture_linux_message_lifetime_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/capture_linux_message_lifetime_test.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_reader_session.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_reader_budget.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_reader_dispatch.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux_io.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux_nfqueue.c
    ${CMAKE_SOURCE_DIR}/ww/devices/capture/capture_linux_rules.c)
  target_link_options(capture_linux_message_lifetime_test PRIVATE
    "-Wl,--wrap=procRunArgvWithDeadline"
    "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
    "-Wl,--wrap=memoryFree"
    "-Wl,--wrap=masterpoolDestroy"
    "-Wl,--wrap=sbufDestroy"
    "-Wl,--wrap=socket" "-Wl,--wrap=bind" "-Wl,--wrap=setsockopt" "-Wl,--wrap=getsockopt" "-Wl,--wrap=close"
    "-Wl,--wrap=sendto" "-Wl,--wrap=recvmsg" "-Wl,--wrap=poll" "-Wl,--wrap=fastRand64"
    "-Wl,--wrap=recvmmsg" "-Wl,--wrap=sendmmsg"
  )
  target_link_libraries(capture_linux_message_lifetime_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.capture_linux_message_lifetime_unit
    capture_linux_message_lifetime_test
    "unit;net;capture;linux;lifetime"
  )
endif()
