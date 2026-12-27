if(TARGET ww AND LINUX)
  waterwall_add_native_executable(thread_creation_failure_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/core/thread_creation_failure_test.c)
  target_link_options(thread_creation_failure_test PRIVATE "-Wl,--wrap=pthread_create")
  target_link_libraries(thread_creation_failure_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.thread_creation_failure_unit
    thread_creation_failure_test
    "unit;thread;startup;failure"
  )

  waterwall_add_native_executable(worker_identity_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/worker/worker_identity_test.c)
  target_link_libraries(worker_identity_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.worker_identity_unit
    worker_identity_test
    "unit;worker;identity;threads"
  )

  waterwall_add_native_executable(worker_context_helpers_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/worker/worker_context_helpers_test.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/net/worker/worker_fixture.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/net/worker/worker_accessors_cases.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/net/worker/worker_messages_cases.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/net/worker/worker_teardown_cases.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/net/worker/pipe_tunnel_cases.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/net/worker/halfduplex_workers_cases.c
    ${WATERWALL_UNIT_SOURCE_ROOT}/net/worker/connectionstripe_workers_cases.c
    ${CMAKE_SOURCE_DIR}/ww/instance/worker_messages.c
    ${CMAKE_SOURCE_DIR}/ww/net/pipe_tunnel.c)
  set_target_properties(worker_context_helpers_test PROPERTIES UNITY_BUILD OFF)
  target_compile_definitions(worker_context_helpers_test PRIVATE
    WW_WORKER_MESSAGE_TEST_SEAM=1
    WW_PIPE_TUNNEL_TEST_SEAM=1
    WW_EVENT_MEMORY_TEST_SEAM=1
  )
  if(NOT MSVC)
    target_compile_definitions(worker_context_helpers_test PRIVATE WW_WORKER_MESSAGE_LINK_WRAP=1)
    target_link_options(worker_context_helpers_test PRIVATE
      "-Wl,--wrap=getHRTimeUs"
      "-Wl,--wrap=wloopPostEvent"
      "-Wl,--wrap=signalmanagerRequestShutdownPreservingAcceptedStatus"
    )
  endif()
  target_link_libraries(worker_context_helpers_test PRIVATE ww)
  if(TARGET HalfDuplexServer)
    target_link_libraries(worker_context_helpers_test PRIVATE HalfDuplexServer)
    target_compile_definitions(worker_context_helpers_test PRIVATE WW_TEST_HALFDUPLEX_WORKERS=1)
  endif()
  if(TARGET HttpServer)
    target_sources(worker_context_helpers_test PRIVATE ${WATERWALL_UNIT_SOURCE_ROOT}/net/worker/http_split_workers_cases.c)
    target_link_libraries(worker_context_helpers_test PRIVATE HttpServer)
    target_compile_definitions(worker_context_helpers_test PRIVATE WW_TEST_HTTP_SPLIT_WORKERS=1)
  endif()
  if(TARGET ConnectionStripeServer AND NOT MSVC)
    target_link_libraries(worker_context_helpers_test PRIVATE ConnectionStripeServer ConnectionStripeCommon)
    target_compile_definitions(worker_context_helpers_test PRIVATE WW_TEST_CONNECTIONSTRIPE_WORKERS=1)
    target_link_options(worker_context_helpers_test PRIVATE "-Wl,--wrap=fastRand64")
  endif()
  target_link_options(worker_context_helpers_test PRIVATE "-Wl,--wrap=sbufDestroy" "-Wl,--wrap=bufferpoolReuseBuffer")
  add_waterwall_unit_test(
    waterwall.worker_context_helpers_unit
    worker_context_helpers_test
    "unit;worker;identity;messages;buffers;tsan"
  )

  waterwall_add_native_executable(line_task_scheduling_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/net/line_task_scheduling_test.c
    ${CMAKE_SOURCE_DIR}/ww/instance/worker_messages.c)
  target_compile_definitions(line_task_scheduling_test PRIVATE
    WW_WORKER_MESSAGE_TEST_SEAM=1
    WW_EVENT_MEMORY_TEST_SEAM=1
  )
  target_link_libraries(line_task_scheduling_test PRIVATE ww)
  target_link_options(line_task_scheduling_test PRIVATE "-Wl,--wrap=sbufDestroy" "-Wl,--wrap=bufferpoolReuseBuffer"
    "-Wl,--wrap=gettimeofday")
  add_waterwall_unit_test(
    waterwall.line_task_scheduling_unit
    line_task_scheduling_test
    "unit;net;line;worker;messages;buffers;cancellation;concurrency;tsan"
  )
endif()
