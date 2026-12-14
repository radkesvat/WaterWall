# Non-gating benchmark targets.
#
# These are EXCLUDE_FROM_ALL so a normal build never compiles them and CTest
# never runs them. Build explicitly with:
#
#   cmake --build --preset linux --target users_benchmark
#
# and run the resulting binary by hand. Wall-clock results are diagnostic only
# and are intentionally not registered as CTest pass/fail thresholds.

if(TARGET ww AND UNIX)
  add_executable(bufferstream_optimization_benchmark EXCLUDE_FROM_ALL bufferstream_optimization_benchmark.c)
  target_link_libraries(bufferstream_optimization_benchmark PRIVATE ww)
  get_filename_component(WW_BENCHMARK_BUILD_TREE "${CMAKE_BINARY_DIR}" NAME)
  target_compile_definitions(bufferstream_optimization_benchmark PRIVATE
    WW_BENCHMARK_COMPILER_ID="${CMAKE_C_COMPILER_ID}"
    WW_BENCHMARK_COMPILER_VERSION="${CMAKE_C_COMPILER_VERSION}"
    WW_BENCHMARK_BUILD_TREE="${WW_BENCHMARK_BUILD_TREE}"
    WW_BENCHMARK_BUILD_CONFIG="$<CONFIG>")

  add_executable(device_writer_channel_benchmark EXCLUDE_FROM_ALL
    device_writer_channel_benchmark.c
    ${CMAKE_SOURCE_DIR}/ww/devices/device_writer_channel.c)
  target_link_libraries(device_writer_channel_benchmark PRIVATE ww)

  add_executable(users_benchmark EXCLUDE_FROM_ALL users_benchmark.c)
  target_link_libraries(users_benchmark PRIVATE ww)

  add_executable(wfrand_benchmark EXCLUDE_FROM_ALL wfrand_benchmark.c)
  target_link_libraries(wfrand_benchmark PRIVATE ww)

  if(TARGET AuthenticationClient AND TARGET AuthenticationServer AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(authentication_brotli_screen EXCLUDE_FROM_ALL authentication/brotli_screen.c)
    target_link_libraries(authentication_brotli_screen PRIVATE WaterWall::Brotli)
  endif()

  if(TARGET StreamToPackets)
    add_executable(streamtopackets_selection_benchmark EXCLUDE_FROM_ALL streamtopackets_selection_benchmark.c)
    target_link_libraries(streamtopackets_selection_benchmark PRIVATE StreamToPackets ww)
  endif()

  if(TARGET WireGuardClient AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_library(wireguard_client_bench_pending OBJECT EXCLUDE_FROM_ALL
      ${CMAKE_SOURCE_DIR}/tunnels/WireGuardClient/common/pending.c)
    target_compile_definitions(wireguard_client_bench_pending PRIVATE WW_WG_QUEUE_BENCHMARK)
    target_include_directories(wireguard_client_bench_pending PRIVATE
      ${CMAKE_SOURCE_DIR}/tunnels/WireGuardClient/include
      ${CMAKE_SOURCE_DIR}/tunnels/WireGuardClient/include/WireGuardClient)
    target_link_libraries(wireguard_client_bench_pending PRIVATE WireGuardCommon ww)

    add_executable(wireguard_queue_benchmark EXCLUDE_FROM_ALL
      wireguard_queue_benchmark.c
      $<TARGET_OBJECTS:wireguard_client_bench_pending>)
    target_link_libraries(wireguard_queue_benchmark PRIVATE WireGuardClient WireGuardCommon ww)
  endif()
endif()
