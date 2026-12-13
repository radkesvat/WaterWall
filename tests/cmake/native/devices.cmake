if(TARGET ww)
  waterwall_add_native_executable(device_flow_affinity_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/device_flow_affinity_test.c)
  target_link_libraries(device_flow_affinity_test PRIVATE ww)
  if(LINUX)
    target_compile_definitions(device_flow_affinity_test PRIVATE DEVICE_FLOW_AFFINITY_TEST_TRACKING=1)
    target_link_options(device_flow_affinity_test PRIVATE
      "-Wl,--wrap=bufferpoolReuseBuffer"
      "-Wl,--wrap=deviceFragAffinityOffer"
    )
  endif()
  add_waterwall_unit_test(
    waterwall.device_flow_affinity_unit
    device_flow_affinity_test
    "unit;net;device;affinity"
  )

  waterwall_add_native_executable(device_checksum_validity_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/device_checksum_validity_test.c)
  target_link_libraries(device_checksum_validity_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.device_checksum_validity_unit
    device_checksum_validity_test
    "unit;net;devices;checksum"
  )

  waterwall_add_native_executable(device_frag_affinity_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/device_frag_affinity_test.c)
  target_link_libraries(device_frag_affinity_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.device_frag_affinity_unit
    device_frag_affinity_test
    "unit;net;devices;fragment;affinity;lifetime"
  )
endif()

if(TARGET ww AND LINUX)
  waterwall_add_native_executable(device_reader_session_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/device_reader_session_test.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_reader_session.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_reader_budget.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_reader_dispatch.c)
  target_link_options(device_reader_session_test PRIVATE
    "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
    "-Wl,--wrap=memoryFree"
    "-Wl,--wrap=masterpoolDestroy"
    "-Wl,--wrap=bufferpoolReuseBuffer"
  )
  target_compile_definitions(device_reader_session_test PRIVATE DEVICE_READER_SESSION_TEST_HOOKS=1)
  target_link_libraries(device_reader_session_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.device_reader_session_unit
    device_reader_session_test
    "unit;net;device;lifetime;reader;tsan"
  )

  waterwall_add_native_executable(device_writer_channel_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/device_writer_channel_test.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_writer_channel.c)
  target_compile_definitions(device_writer_channel_test PRIVATE DEVICE_WRITER_CHANNEL_TEST_HOOKS=1)
  target_link_libraries(device_writer_channel_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.device_writer_channel_unit
    device_writer_channel_test
    "unit;net;device;lifetime;writer"
  )
endif()
