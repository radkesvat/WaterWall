if(TARGET PreConnectClient AND LINUX)
  waterwall_add_native_executable(preconnectclient_refill_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/preconnect/preconnectclient_refill_test.c
    LIBRARIES PreConnectClient ww)
  target_compile_definitions(preconnectclient_refill_test PRIVATE WW_IDLE_TABLE_TEST_SEAM=1 WW_EVENT_MEMORY_TEST_SEAM=1)
  target_link_options(preconnectclient_refill_test PRIVATE
    "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
    "-Wl,--wrap=wtimerAddDeadline"
    "-Wl,--wrap=getHRTimeUs"
    "-Wl,--wrap=sbufDestroy" "-Wl,--wrap=bufferpoolReuseBuffer"
    "-Wl,--wrap=bufferpoolGetSmallBuffer" "-Wl,--wrap=bufferpoolGetMediumBuffer"
    "-Wl,--wrap=bufferpoolGetLargeBuffer" "-Wl,--wrap=bufferpoolGetBestFit"
    "-Wl,--wrap=bufferpoolTryGetBestFit" "-Wl,--wrap=bufferpoolGetSpliceBuffer")
  add_waterwall_unit_test(waterwall.preconnectclient_refill_unit preconnectclient_refill_test
    "unit;tunnels;preconnectclient;ownership;shutdown")
endif()

if(TARGET PreConnectServer AND LINUX)
  waterwall_add_native_executable(preconnectserver_deadline_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/preconnect/preconnectserver_deadline_test.c
    LIBRARIES PreConnectServer NextInitGate ww)
  target_compile_definitions(preconnectserver_deadline_test PRIVATE WW_IDLE_TABLE_TEST_SEAM=1)
  target_link_options(preconnectserver_deadline_test PRIVATE
    "-Wl,--wrap=getHRTimeUs"
    "-Wl,--wrap=sbufDestroy" "-Wl,--wrap=bufferpoolReuseBuffer"
    "-Wl,--wrap=bufferpoolGetSmallBuffer" "-Wl,--wrap=bufferpoolGetMediumBuffer"
    "-Wl,--wrap=bufferpoolGetLargeBuffer" "-Wl,--wrap=bufferpoolGetBestFit"
    "-Wl,--wrap=bufferpoolTryGetBestFit" "-Wl,--wrap=bufferpoolGetSpliceBuffer")
  add_waterwall_unit_test(waterwall.preconnectserver_deadline_unit preconnectserver_deadline_test
    "unit;tunnels;preconnectserver;ownership;shutdown")
endif()
