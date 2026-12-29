if(TARGET SoftIpLimiter)
  waterwall_add_native_executable(softiplimiter_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/softiplimiter/softiplimiter_test.c)
  target_include_directories(softiplimiter_test PRIVATE
    ${CMAKE_SOURCE_DIR}/tunnels/SoftIpLimiter/include
  )
  target_link_libraries(softiplimiter_test PRIVATE SoftIpLimiter ww)
  add_waterwall_unit_test(waterwall.softiplimiter_unit softiplimiter_test "unit;tunnels;softiplimiter")
endif()

if(TARGET SpeedLimit)
  # Keep timer admission and buffer releases visible to the linker wrappers in Release.
  waterwall_add_native_executable(speedlimit_line_failure_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/speedlimit/speedlimit_line_failure_test.c
    ${CMAKE_SOURCE_DIR}/ww/net/traffic_shaper.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(speedlimit_line_failure_test SpeedLimit)
  target_link_options(speedlimit_line_failure_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=wtimerAdd"
  )
  target_link_libraries(speedlimit_line_failure_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(
    waterwall.speedlimit_line_failure_unit
    speedlimit_line_failure_test
    "unit;tunnels;speedlimit;failure;line"
  )
endif()

if(LINUX)
  if(TARGET SpeedLimit)
    waterwall_add_native_executable(speedlimit_shared_credit_test SUPPORT SOURCES
      ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/speedlimit/speedlimit_shared_credit_test.c
      ${CMAKE_SOURCE_DIR}/ww/net/traffic_shaper.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
    waterwall_line_failure_test_use_tunnel(speedlimit_shared_credit_test SpeedLimit)
    target_link_options(speedlimit_shared_credit_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
    target_link_libraries(speedlimit_shared_credit_test PRIVATE ww)
    add_waterwall_unit_test(waterwall.speedlimit_shared_credit_unit speedlimit_shared_credit_test
      "unit;tunnels;speedlimit;workers;tsan")
  endif()
  foreach(limiter_entry "SoftIpLimiter|softiplimiter" "SpeedLimit|speedlimit")
    string(REPLACE "|" ";" limiter_fields "${limiter_entry}")
    list(GET limiter_fields 0 limiter_node)
    list(GET limiter_fields 1 limiter_family)
    if(TARGET ${limiter_node})
      foreach(mode IN ITEMS splice no_splice)
        set(limiter_target "${limiter_family}_${mode}_test")
        waterwall_add_native_executable(${limiter_target} SUPPORT SOURCES
          "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/${limiter_family}/${limiter_family}_splice_test.c"
          ${WATERWALL_LINE_FAILURE_WW_SOURCES})
        waterwall_line_failure_test_use_tunnel(${limiter_target} ${limiter_node})
        if(limiter_node STREQUAL "SpeedLimit")
          target_sources(${limiter_target} PRIVATE ${CMAKE_SOURCE_DIR}/ww/net/traffic_shaper.c)
          if(TARGET UdpOverTcpServer)
            target_link_libraries(${limiter_target} PRIVATE UdpOverTcpServer)
            target_compile_definitions(${limiter_target} PRIVATE TEST_PACED_UDP_OVER_TCP=1)
          endif()
          if(TARGET Template)
            target_link_libraries(${limiter_target} PRIVATE Template)
            target_compile_definitions(${limiter_target} PRIVATE TEST_PACED_TEMPLATE=1)
          endif()
          target_link_options(${limiter_target} PRIVATE "-Wl,--wrap=wtimerReset" "-Wl,--wrap=getHRTimeUs")
        endif()
        target_link_libraries(${limiter_target} PRIVATE ww)
        target_link_options(${limiter_target} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
        if(mode STREQUAL "no_splice")
          target_compile_definitions(${limiter_target} PRIVATE WW_HAVE_SPLICE=0)
        else()
          target_link_options(${limiter_target} PRIVATE "-Wl,--wrap=read")
        endif()
        add_waterwall_unit_test(waterwall.${limiter_family}_${mode}_unit ${limiter_target}
          "unit;tunnels;${limiter_family};splice;flow;lifetime")
      endforeach()
    endif()
  endforeach()
endif()
