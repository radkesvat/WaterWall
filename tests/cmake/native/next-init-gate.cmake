if(LINUX)
  waterwall_add_native_executable(next_init_gate_test SUPPORT
    SOURCES
      ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/next_init_gate/next_init_gate_test.c
      ${WATERWALL_LINE_FAILURE_WW_SOURCES}
    LIBRARIES ww)
  target_link_options(next_init_gate_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  add_waterwall_unit_test(waterwall.next_init_gate_unit next_init_gate_test
    "unit;tunnels;startup;reentrant;lifetime;ownership")
endif()
