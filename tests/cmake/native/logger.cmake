if(TARGET ww)
  waterwall_add_native_executable(log_rate_limiter_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/log_rate_limiter_test.c)
  target_link_libraries(log_rate_limiter_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.log_rate_limiter_unit
    log_rate_limiter_test
    "unit;logger;rate-limit"
  )

  if(LINUX)
    waterwall_add_native_executable(wlog_file_queue_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/base/wlog_file_queue_test.c)
    target_link_options(wlog_file_queue_test PRIVATE
      "-Wl,--wrap=pthread_create" "-Wl,--wrap=gettimeofday" "-Wl,--wrap=localtime_r"
      "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=fwrite")
    target_link_libraries(wlog_file_queue_test PRIVATE ww)
    add_waterwall_unit_test(
      waterwall.wlog_file_queue_unit
      wlog_file_queue_test
      "unit;logger;file;concurrency;tsan"
    )
  endif()
endif()

# File diagnostics use native Linux filesystem failures without network access.
if(LINUX AND TARGET LoggerTunnel)
  waterwall_add_native_executable(logger_file_diagnostics_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/logger/logger_file_diagnostics_test.c
    LIBRARIES LoggerTunnel ww)
  add_waterwall_unit_test(waterwall.logger_file_diagnostics_unit logger_file_diagnostics_test
    "unit;tunnels;logger;diagnostics")
endif()
