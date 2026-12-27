if(TARGET ConnectionFisherClient)
  waterwall_add_native_executable(connectionfisherclient_reentrant_selection_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/connectionfisher/connectionfisherclient_reentrant_selection_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(connectionfisherclient_reentrant_selection_test ConnectionFisherClient)
  target_link_options(connectionfisherclient_reentrant_selection_test PRIVATE
    ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=wtimerAddDeadline" "-Wl,--wrap=getHRTimeUs"
  )
  target_link_libraries(connectionfisherclient_reentrant_selection_test PRIVATE ww ww_test_support)
  if(LINUX AND TARGET HttpProxyClient)
    target_compile_definitions(connectionfisherclient_reentrant_selection_test PRIVATE FISHER_PROXY_CHAIN=1)
    target_link_libraries(connectionfisherclient_reentrant_selection_test PRIVATE HttpProxyClient)
  endif()
  add_waterwall_unit_test(
    waterwall.connectionfisherclient_reentrant_selection_unit
    connectionfisherclient_reentrant_selection_test
    "unit;tunnels;connectionfisherclient;reentrant;lifetime;ownership"
  )
endif()

if(LINUX)
  foreach(fisher_side Client Server)
    if(TARGET ConnectionFisher${fisher_side})
      string(TOLOWER "${fisher_side}" fisher_lower)
      foreach(mode IN ITEMS splice no_splice)
        set(fisher_target "connectionfisher${fisher_lower}_${mode}_test")
        waterwall_add_native_executable(${fisher_target} SUPPORT SOURCES
          "${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/connectionfisher/connectionfisher_splice_test.c"
          ${WATERWALL_LINE_FAILURE_WW_SOURCES})
        waterwall_line_failure_test_use_tunnel(${fisher_target} ConnectionFisher${fisher_side})
        target_link_libraries(${fisher_target} PRIVATE ww)
        target_link_options(${fisher_target} PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
          "-Wl,--wrap=read" "-Wl,--wrap=sbufAppendMerge"
          "-Wl,--wrap=sbufDuplicate")
        if(fisher_side STREQUAL "Server")
          target_compile_definitions(${fisher_target} PRIVATE TEST_FISHER_SERVER=1)
        else()
          target_link_options(${fisher_target} PRIVATE "-Wl,--wrap=bufferqueueTryPushBack")
        endif()
        if(mode STREQUAL "no_splice")
          target_compile_definitions(${fisher_target} PRIVATE WW_HAVE_SPLICE=0)
        endif()
        add_waterwall_unit_test(waterwall.connectionfisher${fisher_lower}_${mode}_unit ${fisher_target}
          "unit;tunnels;connectionfisher;splice;handshake;reentrant;lifetime")
      endforeach()
    endif()
  endforeach()
endif()

if(LINUX AND TARGET ConnectionFisherServer)
  waterwall_add_native_executable(connectionfisherserver_est_reentry_test SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/connectionfisher/connectionfisherserver_est_reentry_test.c ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  waterwall_line_failure_test_use_tunnel(connectionfisherserver_est_reentry_test ConnectionFisherServer)
  target_link_options(connectionfisherserver_est_reentry_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  target_link_libraries(connectionfisherserver_est_reentry_test PRIVATE ww ww_test_support)
  add_waterwall_unit_test(waterwall.connectionfisherserver_est_reentry_unit connectionfisherserver_est_reentry_test "unit;tunnels;connectionfisherserver;est;reentrant;lifetime;ownership")
endif()
