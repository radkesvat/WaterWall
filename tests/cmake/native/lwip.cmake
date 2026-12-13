if(TARGET ww)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING)
    foreach(variant IN ITEMS backend variants)
      set(checksum_test lwip_checksum_${variant}_test)
      waterwall_add_native_executable(${checksum_test} SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/lwip/lwip_checksum_backend_test.c)
      target_link_libraries(${checksum_test} PRIVATE ww)
      target_link_options(${checksum_test} PRIVATE "-Wl,--wrap=wwLwipChecksum")
      if(variant STREQUAL "variants")
        target_compile_definitions(${checksum_test} PRIVATE WW_CHECKSUM_TEST_VARIANT=1)
      endif()
      add_waterwall_unit_test(waterwall.lwip_checksum_${variant}_unit ${checksum_test} "unit;net;lwip;checksum")
    endforeach()
  endif()

  waterwall_add_native_executable(lwip_pbuf_copy_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/lwip/lwip_pbuf_copy_test.c)
  target_link_libraries(lwip_pbuf_copy_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.lwip_pbuf_copy_unit lwip_pbuf_copy_test "unit;net;lwip;buffers")

  waterwall_add_native_executable(lwip_pretend_udp_dispatch_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/lwip/lwip_pretend_udp_dispatch_test.c)
  target_link_libraries(lwip_pretend_udp_dispatch_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.lwip_pretend_udp_dispatch_unit
    lwip_pretend_udp_dispatch_test
    "unit;net;lwip;udp;pretend;ownership"
  )
endif()

if(TARGET ww AND LINUX)
  waterwall_add_native_executable(lwip_shutdown_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/lwip/lwip_shutdown_test.c)
  target_link_libraries(lwip_shutdown_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.lwip_shutdown_unit
    lwip_shutdown_test
    "unit;net;lwip;lifetime;shutdown;tsan"
  )

  waterwall_add_native_executable(lwip_random_isn_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/lwip/lwip_random_isn_test.c)
  target_link_libraries(lwip_random_isn_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.lwip_random_isn_unit
    lwip_random_isn_test
    "unit;net;lwip;random;tcp;isn;security"
  )
endif()
