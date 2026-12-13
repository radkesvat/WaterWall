if(TARGET ww)
  waterwall_add_native_executable(users_runtime_migration_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/core/users_runtime_migration_test.c
    ${CMAKE_SOURCE_DIR}/ww/objects/user.c)
  target_link_libraries(users_runtime_migration_test PRIVATE ww)
  if(LINUX)
    target_compile_definitions(users_runtime_migration_test PRIVATE WCRYPTO_TEST_LINKER_WRAP=1)
    target_link_options(users_runtime_migration_test PRIVATE
      "-Wl,--wrap=gettimeofday"
      "-Wl,--wrap=getHRTimeUs"
      "-Wl,-u,wCryptoSHA224"
      "-Wl,-u,wCryptoSHA256"
      "-Wl,-u,wCryptoX25519"
      "-Wl,--wrap=wCryptoSHA224"
      "-Wl,--wrap=wCryptoSHA256"
      "-Wl,--wrap=wCryptoX25519"
    )
  endif()
  add_waterwall_unit_test(waterwall.users_runtime_migration_unit users_runtime_migration_test "unit;objects;users")

  # Focused lookup-index correctness/instrumentation test. user.c and users.c are
  # compiled directly so linker wrappers and the retained credential-snapshot
  # wipe counter observe this executable's lookup and update paths.
  waterwall_add_native_executable(users_index_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/core/users_index_test.c
    ${CMAKE_SOURCE_DIR}/ww/objects/user.c
    ${CMAKE_SOURCE_DIR}/ww/objects/users.c
    ${CMAKE_SOURCE_DIR}/ww/objects/users_index.c
    ${CMAKE_SOURCE_DIR}/ww/objects/users_allowed_ip.c
    ${CMAKE_SOURCE_DIR}/ww/objects/users_update.c
    ${CMAKE_SOURCE_DIR}/ww/objects/users_prepared.c
    ${CMAKE_SOURCE_DIR}/ww/objects/users_public.c
    ${CMAKE_SOURCE_DIR}/ww/objects/users_runtime.c)
  target_link_libraries(users_index_test PRIVATE ww)
  # Test-only counter proving every post-snapshot exit of the password change
  # wipes the old credential snapshot; the counter is compiled into the directly
  # built users.c copy and left out of the libww archive copies.
  target_compile_definitions(users_index_test PRIVATE USERS_TEST_CREDENTIAL_SNAPSHOT_WIPE_COUNTER=1 WW_SYNC_INIT_TEST_SEAM=1)
  if(LINUX)
    target_compile_definitions(users_index_test PRIVATE WCRYPTO_TEST_LINKER_WRAP=1)
    # Count allocations without replacing the allocator's fatal failure contract.
    target_compile_definitions(users_index_test PRIVATE USERS_TEST_ALLOC_COUNTING=1)
    target_link_options(users_index_test PRIVATE
      "-Wl,--wrap=abortProgramNow"
      "-Wl,-u,wCryptoSHA224"
      "-Wl,-u,wCryptoSHA256"
      "-Wl,-u,wCryptoX25519"
      "-Wl,--wrap=wCryptoSHA224"
      "-Wl,--wrap=wCryptoSHA256"
      "-Wl,--wrap=wCryptoX25519"
      "-Wl,--wrap=memoryFree"
      "-Wl,--wrap=memoryAllocate"
      "-Wl,--wrap=memoryReAllocate"
      "-Wl,--wrap=memoryCalloc"
      "-Wl,--wrap=getHRTimeUs"
    )
  endif()

  set(users_index_timeout 120)
  if((ENABLE_ASAN OR ENABLE_USAN) AND NOT WCRYPTO_BACKEND_OPENSSL AND NOT WCRYPTO_BACKEND_SODIUM)
    # The 16,384-user range-growth fixture creates and validates real credentials.
    # Instrumented software X25519 needs more time; keep the full boundary case.
    set(users_index_timeout 600)
  endif()
  add_waterwall_unit_test(waterwall.users_index_unit users_index_test "unit;objects;users" ${users_index_timeout})

  waterwall_add_native_executable(user_public_views_test SUPPORT
    SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/core/user_public_views_test.c LIBRARIES ww)
  add_waterwall_unit_test(waterwall.user_public_views_unit user_public_views_test "unit;objects;users;concurrency;tsan")
endif()
