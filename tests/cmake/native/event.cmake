if(TARGET ww AND LINUX)
  waterwall_add_native_executable(wio_fd_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/event/wio_fd_test.c)
  target_link_libraries(wio_fd_test PRIVATE ww)
  target_link_options(wio_fd_test PRIVATE "-Wl,--wrap=pipe2" "-Wl,--wrap=read" "-Wl,--wrap=send" "-Wl,--wrap=splice"
      "-Wl,--wrap=memoryReAllocate" "-Wl,--wrap=fcntl"
      "-Wl,--wrap=sbufSpliceIsReusable" "-Wl,--wrap=ioctl" "-Wl,--wrap=tcpSocketPeerHasWriteShutdown")
  add_waterwall_unit_test(waterwall.wio_fd_unit wio_fd_test "unit;event;fd;pipe;lifetime")

  waterwall_add_native_executable(wio_fd_no_splice_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/event/wio_fd_test.c ${CMAKE_SOURCE_DIR}/ww/event/wevent.c
      ${CMAKE_SOURCE_DIR}/ww/event/nio.c ${CMAKE_SOURCE_DIR}/ww/bufio/shiftbuffer.c
      ${CMAKE_SOURCE_DIR}/ww/bufio/splice_buffer.c)
  target_compile_definitions(wio_fd_no_splice_test PRIVATE WW_HAVE_SPLICE=0)
  target_link_libraries(wio_fd_no_splice_test PRIVATE ww)
  target_link_options(wio_fd_no_splice_test PRIVATE "-Wl,--wrap=send" "-Wl,--wrap=ioctl" "-Wl,--wrap=tcpSocketPeerHasWriteShutdown")
  add_waterwall_unit_test(waterwall.wio_fd_no_splice_unit wio_fd_no_splice_test "unit;event;fd;lifetime")
  foreach(wio_variant IN ITEMS wio_fd wio_fd_no_splice)
    waterwall_register_native_test(waterwall.${wio_variant}_read_eof_unit
      ${wio_variant}_test "unit;event;fd;ordered-eof;lifetime"
      ARGUMENTS --read-eof AGGREGATE waterwall_unit_tests)
  endforeach()

  waterwall_add_native_executable(select_fd_range_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/event/select_fd_range_test.c
    ${CMAKE_SOURCE_DIR}/ww/event/select.c)
  target_compile_definitions(select_fd_range_test PRIVATE
    EVENT_SELECT=1
    iowatcherInit=selectTestIowatcherInit
    iowatcherCleanUp=selectTestIowatcherCleanUp
    iowatcherAddEvent=selectTestIowatcherAddEvent
    iowatcherDelEvent=selectTestIowatcherDelEvent
    iowatcherPollEvents=selectTestIowatcherPollEvents
  )
  target_link_libraries(select_fd_range_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.select_fd_range_unit
    select_fd_range_test
    "unit;event;select;bounds"
  )

  waterwall_add_native_executable(select_registration_failure_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/event/select_registration_failure_test.c
    ${CMAKE_SOURCE_DIR}/ww/event/wloop.c
    ${CMAKE_SOURCE_DIR}/ww/event/nio.c
    ${CMAKE_SOURCE_DIR}/ww/event/select.c)
  target_compile_definitions(select_registration_failure_test PRIVATE EVENT_SELECT=1)
  target_link_options(select_registration_failure_test PRIVATE "-Wl,--wrap=connect" "-Wl,--wrap=eventfd")
  target_link_libraries(select_registration_failure_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.select_registration_failure_unit
    select_registration_failure_test
    "unit;event;select;registration;lifetime"
  )

  waterwall_add_native_executable(wloop_timer_fairness_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/net/event/wloop_timer_fairness_test.c)
  target_link_libraries(wloop_timer_fairness_test PRIVATE ww)
  target_link_options(wloop_timer_fairness_test PRIVATE
    "-Wl,--wrap=epoll_wait" "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=time"
    "-Wl,--wrap=gettimeofday" "-Wl,--wrap=usleep")
  add_waterwall_unit_test(waterwall.wloop_timer_fairness_unit wloop_timer_fairness_test
    "unit;event;timer;worker;fairness;shutdown")

  waterwall_add_native_executable(wloop_stop_request_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/event/wloop_stop_request_test.c)
  target_link_options(wloop_stop_request_test PRIVATE
    "-Wl,--wrap=connect" "-Wl,--wrap=epoll_ctl" "-Wl,--wrap=eventfd" "-Wl,--wrap=eventloopZalloc" "-Wl,--wrap=getHRTimeUs"
    "-Wl,--wrap=send" "-Wl,--wrap=write" "-Wl,--wrap=wloopInvokeWriteCallback")
  target_link_libraries(wloop_stop_request_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.wloop_stop_request_unit
    wloop_stop_request_test
    "unit;event;shutdown;worker;lifetime;tsan"
  )

  foreach(wloop_wakeup_backend IN ITEMS pipe socketpair)
    set(wloop_wakeup_target "wloop_wakeup_${wloop_wakeup_backend}_test")
    waterwall_add_native_executable(${wloop_wakeup_target} SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/event/wloop_wakeup_coalescing_test.c
      ${CMAKE_SOURCE_DIR}/ww/event/wloop.c
      ${CMAKE_SOURCE_DIR}/ww/event/nio.c
      ${CMAKE_SOURCE_DIR}/ww/event/select.c)
    target_compile_definitions(${wloop_wakeup_target} PRIVATE
      EVENT_SELECT=1
      HAVE_EVENTFD=0
      WATERWALL_WLOOP_TEST_HOOKS=1
    )
    if(wloop_wakeup_backend STREQUAL "pipe")
      target_compile_definitions(${wloop_wakeup_target} PRIVATE
        HAVE_PIPE=1
        WLOOP_TEST_PIPE_BACKEND=1
      )
    else()
      target_compile_definitions(${wloop_wakeup_target} PRIVATE HAVE_PIPE=0)
    endif()
    target_link_libraries(${wloop_wakeup_target} PRIVATE ww)
    add_waterwall_unit_test(
      waterwall.wloop_wakeup_${wloop_wakeup_backend}
      ${wloop_wakeup_target}
      "unit;event;wakeup;coalescing;${wloop_wakeup_backend};tsan"
    )
  endforeach()
endif()
