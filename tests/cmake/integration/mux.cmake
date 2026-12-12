# Explicit integration registrations; preserve namespace and family variants.
add_waterwall_integration_test(waterwall.mux_tcp_splice_roundtrip mux_tcp_splice_roundtrip)
set_tests_properties(waterwall.mux_tcp_splice_roundtrip PROPERTIES ENVIRONMENT "WATERWALL_TEST_SPLICE=true")
add_waterwall_integration_test(waterwall.mux_tcp_no_splice_roundtrip mux_tcp_splice_roundtrip)
set_tests_properties(waterwall.mux_tcp_no_splice_roundtrip PROPERTIES ENVIRONMENT "WATERWALL_TEST_SPLICE=false")
add_waterwall_integration_test(waterwall.mux_counter_roundtrip mux_counter_roundtrip)
add_waterwall_integration_test(waterwall.mux_timer_roundtrip mux_timer_roundtrip)
add_waterwall_integration_test(waterwall.mux_fixed_connections_count_roundtrip mux_fixed_connections_count_roundtrip)
add_waterwall_integration_test(waterwall.mux_parent_buffer_limit_roundtrip mux_parent_buffer_limit_roundtrip)

add_waterwall_probe_integration_test(waterwall.mux_flow_control_probe mux_flow_control_probe 20)
add_waterwall_test_labels(waterwall.mux_flow_control_probe "mux")

# Keep the Reactive Mux defaults in the original cases and select Credit Mux in private copies.
function(add_waterwall_mux_credit_case suffix case runner seconds splice)
  set(name waterwall.mux_credit_${suffix})
  add_waterwall_isolated_test(${name}
    "${PYTHON3_EXECUTABLE}" "${WATERWALL_TEST_SOURCE_ROOT}/mux_credit_case.py"
    "${BASH_EXECUTABLE}" "${runner}" "$<TARGET_FILE:${WATERWALL_TEST_TARGET}>" "${case}" "${seconds}" ${ARGN})
  set_tests_properties(${name} PROPERTIES TIMEOUT 120 ENVIRONMENT "WATERWALL_TEST_SPLICE=${splice}")
  add_waterwall_test_labels(${name} "integration" "tunnels" "mux")
  if(runner STREQUAL "run_waterwall_probe_case.sh")
    add_waterwall_test_labels(${name} "probe")
  elseif(ARGC GREATER 5)
    add_waterwall_test_labels(${name} "negative")
  endif()
  add_waterwall_case_resource_lock(${name} ${case})
endfunction()

foreach(mode IN ITEMS counter timer fixed_connections_count parent_buffer_limit)
  add_waterwall_mux_credit_case(${mode}_roundtrip mux_${mode}_roundtrip run_waterwall_case.sh 30 true)
endforeach()
add_waterwall_mux_credit_case(tcp_splice_roundtrip mux_tcp_splice_roundtrip run_waterwall_case.sh 30 true)
add_waterwall_mux_credit_case(tcp_no_splice_roundtrip mux_tcp_splice_roundtrip run_waterwall_case.sh 30 false)
add_waterwall_mux_credit_case(first_frame_probe mux_first_frame_probe run_waterwall_probe_case.sh 30 true)
add_waterwall_mux_credit_case(udp_boundaries_probe mux_udp_boundaries_probe run_waterwall_probe_case.sh 15 true)
add_waterwall_mux_credit_case(udp_boundaries_no_splice_probe mux_udp_boundaries_probe run_waterwall_probe_case.sh 15 false)
add_waterwall_probe_integration_test(waterwall.mux_credit_wire_probe mux_credit_wire_probe 40)
add_waterwall_mux_credit_case(invalid_version mux_parent_buffer_limit_roundtrip run_waterwall_case.sh 10 true
  MuxClient wire-version true "MuxClient: \"wire-version\"")
add_waterwall_mux_credit_case(invalid_flow_control mux_parent_buffer_limit_roundtrip run_waterwall_case.sh 10 true
  MuxServer flow-control "\"adaptive\"" "MuxServer: \"flow-control\"")
add_waterwall_mux_credit_case(conflicting_selectors mux_parent_buffer_limit_roundtrip run_waterwall_case.sh 10 true
  MuxServer wire-version 1 "conflicting selectors")
add_waterwall_mux_credit_case(unlimited_parent mux_parent_buffer_limit_roundtrip run_waterwall_case.sh 10 true
  MuxServer parent-buffer-limit 0 "Mux: \"parent-buffer-limit\"")
add_waterwall_mux_credit_case(insufficient_budget mux_parent_buffer_limit_roundtrip run_waterwall_case.sh 10 true
  MuxClient child-buffer-limit 1048576 "Credit Mux: infeasible limits")
add_waterwall_mux_credit_case(parent_pressure_probe mux_parent_pressure_probe run_waterwall_probe_case.sh 100 true)
add_waterwall_test_labels(waterwall.mux_credit_parent_pressure_probe "stress")
add_waterwall_mux_credit_case(parent_pressure_no_splice_probe mux_parent_pressure_probe run_waterwall_probe_case.sh 100 false)
add_waterwall_test_labels(waterwall.mux_credit_parent_pressure_no_splice_probe "stress")

add_waterwall_integration_test(waterwall.shutdown_production_sequence shutdown_production_sequence)
add_waterwall_integration_test(waterwall.config_variables_roundtrip config_variables_roundtrip)
# StreamToPackets chooses a return carrier per inner flow by rendezvous hashing,
# so adding or removing a stream line remaps some flows to a different carrier and
# a packet may overtake one already in flight on the old carrier. That is a
# documented property of the node, and the tester pair is a strictly ordered
# integrity checker, so every bridge case has to keep one of the two out of play:
#
#   - the three multi-chunk cases below run on one worker (workers.txt), which
#     gives them one stream line and no membership change to reorder around;
#   - the multi-worker case keeps four workers for the affinity contract and uses
#     chunk-count 1, so each worker exchanges a single packet and has no ordering
#     of its own to violate.
#
# Cross-worker ownership and per-flow selection are covered precisely and
# deterministically by streamtopackets_ownership_test and
# packetstostream_bridge_affinity_test.
