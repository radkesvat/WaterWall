if(TARGET ww)
  waterwall_add_native_executable(socket_manager_rules_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/socket_manager/socket_manager_rules_test.c)
  target_link_libraries(socket_manager_rules_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.socket_manager_rules_unit socket_manager_rules_test "unit;net;socket-manager")

  waterwall_add_native_executable(socket_manager_selection_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/devices/socket_manager/socket_manager_selection_test.c)
  target_include_directories(socket_manager_selection_test PRIVATE ${CMAKE_SOURCE_DIR}/ww/managers)
  target_link_libraries(socket_manager_selection_test PRIVATE ww)
  add_waterwall_unit_test(waterwall.socket_manager_selection_unit socket_manager_selection_test
    "unit;net;socket-manager;selection")

  waterwall_add_native_executable(socket_manager_iptables_recovery_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/socket_manager/socket_manager_iptables_recovery_test.c)
  target_link_libraries(socket_manager_iptables_recovery_test PRIVATE ww)
  if(LINUX)
    # Keep real lease cleanup failure coverage at the OS boundary.
    target_link_options(socket_manager_iptables_recovery_test PRIVATE
      "-Wl,--wrap=close"
    )
  endif()
  add_waterwall_unit_test(
    waterwall.socket_manager_iptables_recovery_unit
    socket_manager_iptables_recovery_test
    "unit;net;socket-manager;iptables"
  )
endif()

# Exercise the real SocketManager constructor/destructor on Linux as well as in
# portable native builds. The production source is compiled directly so the
# synchronization and staged-constructor seams cover the actual singleton.

waterwall_add_native_executable(socket_manager_lifetime_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/devices/socket_manager/socket_manager_lifetime_test.c)
set_target_properties(socket_manager_lifetime_test PROPERTIES INTERPROCEDURAL_OPTIMIZATION OFF)
target_compile_definitions(socket_manager_lifetime_test PRIVATE
  WW_SYNC_INIT_TEST_SEAM=1
  WW_SOCKET_MANAGER_CONSTRUCTOR_TEST_SEAM=1
  WW_SOCKET_MANAGER_REGISTRATION_TEST_SEAM=1
)
target_include_directories(socket_manager_lifetime_test PRIVATE
  ${CMAKE_SOURCE_DIR}/ww/managers
)
target_link_libraries(socket_manager_lifetime_test PRIVATE ww)
if(LINUX)
  target_link_options(socket_manager_lifetime_test PRIVATE "-Wl,--wrap=udpSendBuffer")
endif()
target_link_options(socket_manager_lifetime_test PRIVATE
  "-Wl,--wrap=memoryAllocateZero" "-Wl,--wrap=setsockopt" "-Wl,--wrap=close"
  "-Wl,--wrap=bufferpoolGetLargeBuffer" "-Wl,--wrap=bufferpoolGetSmallBuffer"
  "-Wl,--wrap=bufferpoolGetMediumBuffer" "-Wl,--wrap=bufferpoolTryGetBestFit"
  "-Wl,--wrap=bufferpoolGetBestFit" "-Wl,--wrap=bufferpoolGetSpliceBuffer"
  "-Wl,--wrap=bufferpoolReuseBuffer" "-Wl,--wrap=sbufDestroy")
add_waterwall_unit_test(
  waterwall.socket_manager_lifetime_unit
  socket_manager_lifetime_test
  "unit;socket-manager;synchronization;lifecycle;failure;linux"
)
