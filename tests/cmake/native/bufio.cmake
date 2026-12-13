if(TARGET ww)
  waterwall_add_native_executable(sbuf_capacity_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/bufio/sbuf_capacity_test.c)
  target_link_options(sbuf_capacity_test PRIVATE "-Wl,--wrap=memoryAllocateAligned")
  target_link_libraries(sbuf_capacity_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.sbuf_capacity_unit
    sbuf_capacity_test
    "unit;bufio;sbuf;bufferpool;capacity;overflow"
  )

  waterwall_add_native_executable(bufio_contract_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/bufio/bufio_contract_test.c)
  target_link_libraries(bufio_contract_test PRIVATE ww)
  if(LINUX)
    target_link_options(bufio_contract_test PRIVATE "-Wl,--wrap=read" "-Wl,--wrap=splice")
  endif()
  add_waterwall_unit_test(
    waterwall.bufio_contract_unit
    bufio_contract_test
    "unit;bufio;sbuf;buffer-stream;invariant"
  )

  if(LINUX)
    waterwall_add_native_executable(bufio_queue_failure_test SUPPORT
      SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/bufio/bufio_queue_failure_test.c)
    target_link_libraries(bufio_queue_failure_test PRIVATE ww)
    target_link_options(bufio_queue_failure_test PRIVATE
      "-Wl,--wrap=mi_realloc" "-Wl,--wrap=realloc" "-Wl,--wrap=abortProgramNow")
    add_waterwall_unit_test(waterwall.bufio_queue_failure_unit bufio_queue_failure_test
      "unit;bufio;buffer-stream;context-queue;failure")

    # Compile the actual stream and splice primitives with splice disabled.
    # Linking only the normal ww objects would not exercise these code paths.
    waterwall_add_native_executable(bufio_contract_no_splice_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/bufio/bufio_contract_test.c
      ${CMAKE_SOURCE_DIR}/ww/bufio/buffer_reader.c
      ${CMAKE_SOURCE_DIR}/ww/bufio/splice_stream.c
      ${CMAKE_SOURCE_DIR}/ww/bufio/splice_frame_reader.c
      ${CMAKE_SOURCE_DIR}/ww/bufio/buffer_stream.c
      ${CMAKE_SOURCE_DIR}/ww/bufio/splice_buffer.c
      ${CMAKE_SOURCE_DIR}/ww/bufio/buffer_pool.c
      ${CMAKE_SOURCE_DIR}/ww/bufio/shiftbuffer.c)
    target_compile_definitions(bufio_contract_no_splice_test PRIVATE WW_HAVE_SPLICE=0)
    target_link_libraries(bufio_contract_no_splice_test PRIVATE ww)
    add_waterwall_unit_test(
      waterwall.bufio_contract_no_splice_unit
      bufio_contract_no_splice_test
      "unit;bufio;sbuf;buffer-stream;invariant;no-splice"
    )
  endif()

  waterwall_add_native_executable(buffer_pool_best_fit_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/bufio/buffer_pool_best_fit_test.c)
  target_link_libraries(buffer_pool_best_fit_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.buffer_pool_best_fit_unit buffer_pool_best_fit_test "unit;bufio;buffer-pool")

  waterwall_add_native_executable(buffer_pool_splice_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/bufio/buffer_pool_splice_test.c)
  target_link_libraries(buffer_pool_splice_test PRIVATE ww)
  if(LINUX)
    waterwall_add_native_executable(buffer_pool_splice_bypass_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/bufio/buffer_pool_splice_test.c)
    target_compile_definitions(buffer_pool_splice_bypass_test PRIVATE WW_SPLICE_POOL_BYPASS_TEST=1)
    target_link_libraries(buffer_pool_splice_bypass_test PRIVATE ww)
    target_link_options(buffer_pool_splice_bypass_test PRIVATE "-Wl,--wrap=pipe2" "-Wl,--wrap=fcntl" "-Wl,--wrap=read" "-Wl,--wrap=splice")
    add_waterwall_unit_test(waterwall.buffer_pool_splice_bypass_unit buffer_pool_splice_bypass_test "unit;bufio;buffer-pool;splice")
    target_link_options(buffer_pool_splice_test PRIVATE "-Wl,--wrap=pipe2" "-Wl,--wrap=fcntl" "-Wl,--wrap=read" "-Wl,--wrap=splice")
  endif()
  add_waterwall_unit_test(waterwall.buffer_pool_splice_unit buffer_pool_splice_test "unit;bufio;buffer-pool;splice")
endif()

if(TARGET ww AND LINUX)
  waterwall_add_native_executable(buffer_pool_thread_transfer_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/bufio/buffer_pool_thread_transfer_test.c)
  target_link_libraries(buffer_pool_thread_transfer_test PRIVATE ww)
  add_waterwall_unit_test(
    waterwall.buffer_pool_thread_transfer_unit
    buffer_pool_thread_transfer_test
    "unit;bufio;lifetime;thread"
  )
endif()
