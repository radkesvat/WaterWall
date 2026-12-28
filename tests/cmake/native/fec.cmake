if(TARGET FecClient AND TARGET FecServer)
  waterwall_add_native_executable(fec_session_test SUPPORT
    SOURCES "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/fec/fec_session_test.c"
    LIBRARIES FecClient FecServer FecCommon ww)
  target_link_options(fec_session_test PRIVATE "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=bufferqueueTryPushBack")
  add_waterwall_unit_test(waterwall.fec_session_unit fec_session_test "unit;tunnels;fec;line;timers")
endif()
