if(TARGET AuthenticationServer AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  waterwall_add_native_executable(authenticationserver_api_concurrency_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationserver_api_concurrency_test.c
    ${CMAKE_SOURCE_DIR}/ww/bufio/splice_stream.c
    ${CMAKE_SOURCE_DIR}/ww/bufio/splice_buffer.c
    ${CMAKE_SOURCE_DIR}/ww/bufio/buffer_budget.c
    ${CMAKE_SOURCE_DIR}/ww/bufio/buffer_queue.c
    ${CMAKE_SOURCE_DIR}/ww/bufio/buffer_stream.c
    LIBRARIES AuthenticationServer ww
    INCLUDES ${CMAKE_SOURCE_DIR}/tunnels/AuthenticationServer
      ${CMAKE_SOURCE_DIR}/tunnels/AuthenticationServer/include/AuthenticationServer)
  target_link_options(authenticationserver_api_concurrency_test PRIVATE
    "-Wl,--wrap=abortProgramNow" "-Wl,--wrap=requestProgramShutdown"
    "-Wl,--wrap=bufferpoolGetLargeBuffer" "-Wl,--wrap=bufferpoolGetMediumBuffer"
    "-Wl,--wrap=bufferpoolGetSmallBuffer" "-Wl,--wrap=bufferpoolTryGetBestFit"
    "-Wl,--wrap=bufferpoolGetBestFit" "-Wl,--wrap=bufferpoolGetSpliceBuffer"
    "-Wl,--wrap=bufferpoolReuseBuffer" "-Wl,--wrap=sbufDestroy"
    "-Wl,--wrap=secureRandomBytes" "-Wl,--wrap=nodeApiRegister" "-Wl,--wrap=nodeApiUnregister")
  add_waterwall_unit_test(waterwall.authenticationserver_api_concurrency_unit authenticationserver_api_concurrency_test
    "unit;api;authentication;concurrency;lifecycle;tsan")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET AuthenticationServer)
  waterwall_add_native_executable(authenticationserver_audit_config_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationserver_audit_config_test.c)
  target_link_libraries(authenticationserver_audit_config_test PRIVATE AuthenticationServer ww)
  target_link_options(authenticationserver_audit_config_test PRIVATE "-Wl,--wrap=nodemanagerConfigName")
  add_waterwall_unit_test(waterwall.authenticationserver_audit_config_unit authenticationserver_audit_config_test
    "unit;authentication;audit;configuration;security")
  waterwall_add_native_executable(authenticationserver_audit_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationserver_audit_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  target_link_libraries(authenticationserver_audit_test PRIVATE AuthenticationServer ww)
  target_link_options(authenticationserver_audit_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=authenticationserverAuditWriterAppend" "-Wl,--wrap=authenticationserverAuditWriterClose"
    "-Wl,--wrap=authenticationserverSaveDatabaseLockedForReason"
    "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=gettimeofday")
  add_waterwall_unit_test(waterwall.authenticationserver_audit_unit authenticationserver_audit_test
    "unit;authentication;audit;security;concurrency;tsan")
  waterwall_add_native_executable(authenticationserver_audit_writer_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationserver_audit_writer_test.c)
  target_link_libraries(authenticationserver_audit_writer_test PRIVATE AuthenticationServer ww)
  target_link_options(authenticationserver_audit_writer_test PRIVATE
    "-Wl,--wrap=fwrite" "-Wl,--wrap=fflush" "-Wl,--wrap=rename" "-Wl,--wrap=fclose")
  add_waterwall_unit_test(waterwall.authenticationserver_audit_writer_unit authenticationserver_audit_writer_test
    "unit;authentication;audit;storage;security")
  waterwall_add_native_executable(authenticationserver_password_api_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationserver_password_api_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  target_link_libraries(authenticationserver_password_api_test PRIVATE AuthenticationServer ww)
  target_link_options(authenticationserver_password_api_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
    "-Wl,--wrap=wCryptoSHA224" "-Wl,--wrap=wCryptoSHA256" "-Wl,--wrap=wCryptoX25519")
  add_waterwall_unit_test(waterwall.authenticationserver_password_api_unit authenticationserver_password_api_test
    "unit;authentication;api;security;ownership;concurrency;tsan")
  waterwall_add_native_executable(authenticationserver_create_api_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationserver_create_api_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  target_link_libraries(authenticationserver_create_api_test PRIVATE AuthenticationServer ww)
  target_link_options(authenticationserver_create_api_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup"
    "-Wl,--wrap=pthread_rwlock_init" "-Wl,--wrap=wCryptoSHA224"
    "-Wl,--wrap=wCryptoSHA256" "-Wl,--wrap=wCryptoX25519")
  add_waterwall_unit_test(waterwall.authenticationserver_create_api_unit authenticationserver_create_api_test
    "unit;authentication;api;security;ownership;concurrency;tsan")
  waterwall_add_native_executable(authenticationserver_update_api_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationserver_update_api_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  target_link_libraries(authenticationserver_update_api_test PRIVATE AuthenticationServer ww)
  target_link_options(authenticationserver_update_api_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=sendWorkerMessageForceQueueWithCleanup")
  add_waterwall_unit_test(waterwall.authenticationserver_update_api_unit authenticationserver_update_api_test
    "unit;authentication;api;security;ownership;concurrency;tsan")
  waterwall_add_native_executable(authenticationserver_api_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationserver_api_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  target_link_libraries(authenticationserver_api_test PRIVATE AuthenticationServer ww)
  target_link_options(authenticationserver_api_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS} "-Wl,--wrap=getHRTimeUs")
  add_waterwall_unit_test(waterwall.authenticationserver_api_unit authenticationserver_api_test
    "unit;authentication;api;security;ownership;tsan")
  waterwall_add_native_executable(authenticationserver_storage_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationserver_storage_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  target_include_directories(authenticationserver_storage_test PRIVATE ${CMAKE_SOURCE_DIR}/tunnels/AuthenticationServer)
  target_link_libraries(authenticationserver_storage_test PRIVATE AuthenticationServer ww)
  target_link_options(authenticationserver_storage_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=open" "-Wl,--wrap=fread" "-Wl,--wrap=fwrite" "-Wl,--wrap=fflush" "-Wl,--wrap=fclose"
    "-Wl,--wrap=fsync" "-Wl,--wrap=fchmod" "-Wl,--wrap=rename" "-Wl,--wrap=close"
    "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=time" "-Wl,--wrap=memoryFree"
    "-Wl,--wrap=cJSON_ParseWithLengthOpts" "-Wl,--wrap=cJSON_PrintBuffered"
    "-Wl,--wrap=pthread_rwlock_init" "-Wl,--wrap=remove" "-Wl,--wrap=wCryptoSHA224")
  add_waterwall_unit_test(waterwall.authenticationserver_storage_unit authenticationserver_storage_test
    "unit;authentication;storage;tsan")
  waterwall_add_native_executable(authenticationserver_responses_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationserver_responses_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  target_link_libraries(authenticationserver_responses_test PRIVATE AuthenticationServer ww)
  target_link_options(authenticationserver_responses_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=sbufCreateWithPadding" "-Wl,--wrap=memoryFree" "-Wl,--wrap=getHRTimeUs"
    "-Wl,--wrap=cJSON_PrintPreallocated" "-Wl,--wrap=cJSON_AddStringToObject" "-Wl,--wrap=cJSON_SetValuestring"
    "-Wl,--wrap=cJSON_ParseWithLengthOpts" "-Wl,--wrap=pthread_rwlock_wrlock")
  add_waterwall_unit_test(waterwall.authenticationserver_responses_unit authenticationserver_responses_test
    "unit;authentication;buffer;line")
  waterwall_add_native_executable(authenticationserver_live_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationserver_live_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES}
    LIBRARIES AuthenticationServer ww)
  target_link_options(authenticationserver_live_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS})
  add_waterwall_unit_test(waterwall.authenticationserver_live_unit authenticationserver_live_test
    "unit;authentication;accounting;api;lifecycle")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET AuthenticationClient)
  if(TARGET AuthenticationServer)
    waterwall_add_native_executable(authentication_numeric_settings_test SUPPORT SOURCES
      ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authentication_numeric_settings_test.c)
    target_link_libraries(authentication_numeric_settings_test PRIVATE AuthenticationClient AuthenticationServer ww)
    add_waterwall_unit_test(waterwall.authentication_numeric_settings_unit authentication_numeric_settings_test
      "unit;authentication;configuration")
    waterwall_add_native_executable(authentication_sync_test SUPPORT SOURCES
      ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authentication_sync_test.c
      ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authentication_sync_peer.c)
    target_link_libraries(authentication_sync_test PRIVATE AuthenticationClient AuthenticationServer ww)
    if(TARGET UserController)
      target_sources(authentication_sync_test PRIVATE
        ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authentication_sync_controller.c)
      target_link_libraries(authentication_sync_test PRIVATE UserController)
      target_compile_definitions(authentication_sync_test PRIVATE AUTHENTICATION_SYNC_HAVE_CONTROLLER=1)
      target_link_options(authentication_sync_test PRIVATE "-Wl,--wrap=wloopDefer")
      if(TARGET HttpProxyClient AND TARGET SpeedLimit)
        target_link_libraries(authentication_sync_test PRIVATE HttpProxyClient SpeedLimit)
        target_compile_definitions(authentication_sync_test PRIVATE AUTHENTICATION_SYNC_HAVE_PROXY=1)
        target_link_options(authentication_sync_test PRIVATE "-Wl,--wrap=httpproxyclientTunnelUpstreamPayload")
      endif()
    endif()
    target_link_options(authentication_sync_test PRIVATE "-Wl,--wrap=gettimeofday" "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=usersSnapshotAccounting" "-Wl,--wrap=fastRand32" "-Wl,--wrap=secureRandomBytes")
    # The 4097-account boundary exercises software X25519 under ASan as well.
    add_waterwall_unit_test(waterwall.authentication_sync_unit authentication_sync_test "unit;authentication;accounting;worker;line;tsan" 300)
    waterwall_add_native_executable(authentication_ingress_test SUPPORT SOURCES
      ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authentication_ingress_test.c
      ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authentication_sync_peer.c)
    target_link_libraries(authentication_ingress_test PRIVATE AuthenticationClient AuthenticationServer ww)
    target_link_options(authentication_ingress_test PRIVATE "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=fastRand32")
    add_waterwall_unit_test(waterwall.authentication_ingress_unit authentication_ingress_test
      "unit;authentication;buffer;line" 180)
  endif()
  waterwall_add_native_executable(authenticationclient_ledger_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationclient_ledger_test.c
    LIBRARIES AuthenticationClient ww
    INCLUDES ${CMAKE_SOURCE_DIR}/tunnels/AuthenticationClient
      ${CMAKE_SOURCE_DIR}/tunnels/AuthenticationClient/include/AuthenticationClient)
  target_link_options(authenticationclient_ledger_test PRIVATE "-Wl,--wrap=authenticationJournalAppend" "-Wl,--wrap=fsync")
  add_waterwall_unit_test(waterwall.authenticationclient_ledger_unit authenticationclient_ledger_test
    "unit;authentication;accounting;storage" 300)
  waterwall_add_native_executable(authenticationclient_progress_test SUPPORT SOURCES
    ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationclient_progress_test.c
    ${WATERWALL_LINE_FAILURE_WW_SOURCES})
  target_link_libraries(authenticationclient_progress_test PRIVATE AuthenticationClient ww)
  target_link_options(authenticationclient_progress_test PRIVATE ${WATERWALL_LINE_FAILURE_WRAPS}
    "-Wl,--wrap=getHRTimeUs" "-Wl,--wrap=fastRand32" "-Wl,--wrap=cJSON_PrintUnformatted" "-Wl,--wrap=cJSON_Delete" "-Wl,--wrap=cJSON_free"
    "-Wl,--wrap=wloopPostEvent")
  add_waterwall_unit_test(waterwall.authenticationclient_progress_unit authenticationclient_progress_test
    "unit;authentication;timer;worker;line")
  waterwall_add_native_executable(authenticationclient_profile_test SUPPORT SOURCES ${WATERWALL_UNIT_SOURCE_ROOT}/tunnels/authentication/authenticationclient_profile_test.c)
  target_link_libraries(authenticationclient_profile_test PRIVATE AuthenticationClient ww)
  target_link_options(authenticationclient_profile_test PRIVATE "-Wl,--wrap=stringDuplicate" "-Wl,--wrap=memoryFree")
  add_waterwall_unit_test(waterwall.authenticationclient_profile_unit authenticationclient_profile_test
    "unit;authenticationclient;identity;allocation")
endif()
