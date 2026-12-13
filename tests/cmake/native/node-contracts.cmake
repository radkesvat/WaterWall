if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET HeaderClient AND TARGET Bridge AND TARGET BlackHole
    AND TARGET UserController AND TARGET JunkDatagramSender)
  waterwall_add_native_executable(easy_nodes_splice_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/easy/easy_nodes_splice_test.c ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/easy/easy_nodes_splice_header.c ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/easy/easy_nodes_splice_bridge.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/easy/easy_nodes_splice_user.c ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/easy/easy_nodes_splice_junk.c)
  target_link_libraries(easy_nodes_splice_test PRIVATE HeaderClient Bridge BlackHole UserController AuthenticationClient JunkDatagramSender ww)
  target_link_options(easy_nodes_splice_test PRIVATE
    "-Wl,--wrap=sbufDestroy" "-Wl,--wrap=bufferpoolReuseBuffer" "-Wl,--wrap=snprintf" "-Wl,--wrap=__snprintf_chk"
    "-Wl,--wrap=authenticationclientUserObservePayload"
    "-Wl,--wrap=authenticationclientUserBandwidthPreview"
    "-Wl,--wrap=authenticationclientUserCommitDelivery"
    "-Wl,--wrap=authenticationclientUserReleaseConnection")
  add_waterwall_unit_test(waterwall.easy_nodes_splice_unit easy_nodes_splice_test "unit;tunnels;splice;buffers;ownership")
endif()

if(LINUX)
  foreach(est_entry "HeaderServer|header" "SoftIpLimiter|softiplimiter" "VlessServer|vless")
    string(REPLACE "|" ";" est_fields "${est_entry}")
    list(GET est_fields 0 est_node)
    list(GET est_fields 1 est_family)
    if(TARGET ${est_node})
      string(TOLOWER "${est_node}" est_lower)
      set(est_target "${est_lower}_est_ordering_test")
      waterwall_add_native_executable(${est_target} SOURCES "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/${est_family}/${est_target}.c" ${WATERWALL_LINE_FAILURE_WW_SOURCES})
      waterwall_line_failure_test_use_tunnel(${est_target} ${est_node})
      target_link_options(${est_target} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
      if(est_node STREQUAL "SoftIpLimiter")
        target_link_options(${est_target} PRIVATE "-Wl,--wrap=sbufAppendMerge")
      endif()
      target_link_libraries(${est_target} PRIVATE ww ww_test_support)
      add_waterwall_unit_test(waterwall.${est_lower}_est_ordering_unit ${est_target} "unit;tunnels;${est_lower};lifecycle;reentry")
    endif()
  endforeach()
endif()
