if(TARGET ww AND LINUX)
  waterwall_add_native_executable(signal_manager_registration_failure_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/core/signal_manager_registration_failure_test.c
    ${CMAKE_SOURCE_DIR}/ww/managers/signal_manager.c)
  target_link_options(signal_manager_registration_failure_test PRIVATE "-Wl,--wrap=wioGetFile" "-Wl,--wrap=wioRead")
  target_link_libraries(signal_manager_registration_failure_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.signal_manager_registration_failure_unit
    signal_manager_registration_failure_test
    "unit;signal-manager;startup;failure"
  )
endif()

if(TARGET ww AND LINUX AND UNIX)
  waterwall_add_native_executable(shutdown_manager_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/core/shutdown_manager_test.c)
  target_compile_definitions(ww PUBLIC APPLICATION_SHUTDOWN_TEST_HOOKS=1)
  target_compile_definitions(shutdown_manager_test PRIVATE APPLICATION_SHUTDOWN_TEST_HOOKS=1)
  target_link_options(shutdown_manager_test PRIVATE
    "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=epoll_ctl" "-Wl,--wrap=close"
    "-Wl,--wrap=wloopDestroy" "-Wl,--wrap=workerWaitForPhase" "-Wl,--wrap=workerJoin"
    "-Wl,--wrap=workerSpawn")
  target_link_libraries(shutdown_manager_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.shutdown_manager_unit
    shutdown_manager_test
    "unit;signal-manager;shutdown;worker;lifetime;tsan"
  )

  waterwall_add_native_executable(shutdown_signal_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/core/shutdown_signal_test.c)
  target_compile_definitions(ww PUBLIC SIGNAL_MANAGER_TEST_HOOKS=1)
  target_compile_definitions(shutdown_signal_test PRIVATE SIGNAL_MANAGER_TEST_HOOKS=1)
  target_link_libraries(shutdown_signal_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.shutdown_signal_unit
    shutdown_signal_test
    "unit;signal-manager;shutdown;signals;tsan"
  )
endif()
