/* Included by authentication_sync_test.c. Exercise the consumer directly, so
 * producing and consuming the same erroneous schema cannot make this pass. */
#include "../../../../tunnels/AuthenticationClient/common/internal.h"

static users_t *policyUsers(void)
{
    users_t *users = memoryAllocateAligned(sizeof(*users), 32);
    require(usersCreate(users), "policy fixture table");
    return users;
}

static void policySetup(void)
{
    setup(0);
#if defined(AUTHENTICATION_SYNC_HAVE_PROXY)
    globalstateUpdateAllocationPadding(32);
#endif
    clients[0] = tunnelCreate(NULL, sizeof(authenticationclient_tstate_t), sizeof(authenticationclient_lstate_t));
    require(clients[0] != NULL, "policy fixture client");
    authenticationclient_tstate_t *ts = state(0);
    mutexInit(&ts->control_mutex);
    rwlockinit(&ts->users_lock);
    ts->users   = policyUsers();
    ts->name    = stringDuplicate("edge-a");
    ts->started = ts->distributed = true;
    ts->sync_max_users            = 2;
    ts->sync_max_bytes            = 32768;
    ts->max_pending_requests      = 64;
    ts->next_batch_sequence       = 1;
    ts->traffic_multiplier        = kUserTrafficMultiplierScale;
    memset(ts->accounting_epoch, 'a', 64);
    memset(ts->lineage, 'b', 32);
    require(authenticationclientLedgerSession(ts), "policy fixture ledger");
}

static void policyPage(bool final, unsigned revision, unsigned high_water, unsigned commit)
{
    authenticationclient_tstate_t *ts = state(0);
    if (! final)
    {
        require(! ts->staging.active, "policy fixture leaked staging");
        ts->staging.active = true;
        ts->staging.users  = policyUsers();
        ts->pull_required  = true;
    }
    const char *row       = "{\"id\":42,\"membership\":7,\"password\":\"old\",\"name\":\"alice\"},"
                            "{\"id\":43,\"membership\":8,\"password\":\"untouched\",\"name\":\"bob\"}";
    char        extra[64] = {0};
    if (final)
        snprintf(extra, sizeof(extra), ",\"high-water\":\"%u\"", high_water);
    char      body[2048];
    const int size = snprintf(
        body,
        sizeof(body),
        "{\"instance\":\"%032d\",\"cursor\":\"%032d%016d%016d\",\"config-revision\":\"1\",\"stats-revision\":\"1\","
        "\"total\":\"2\",\"position\":\"%d\",\"count\":\"%d\",\"complete\":true,\"validated\":%s,"
        "\"epoch\":\"%s\",\"sequence\":\"0\",\"digest\":\"%064d\",\"server-time-ms\":\"1000000\","
        "\"accounting-time-ms\":\"1000000\",\"users\":[%s],\"policy-revision\":\"%u\",\"commit\":\"%u\"%s}",
        1,
        1,
        1,
        2,
        final ? 2 : 0,
        final ? 0 : 2,
        final ? "true" : "false",
        ts->accounting_epoch,
        0,
        final ? "" : row,
        revision,
        commit,
        extra);
    require(size > 0 && (size_t) size < sizeof(body) &&
                authenticationclientAcceptUsersPage(
                    clients[0], (const uint8_t *) body, (uint32_t) size, 1, 1, 1, authenticationclientLocalTimeMS()) ==
                    kAuthenticationClientFailureNone,
            "policy fixture rejected snapshot");
}

static bool policyEventAtCut(unsigned revision, unsigned commit, unsigned cut, const char *projection)
{
    char      body[2048];
    const int size = snprintf(body,
                              sizeof(body),
                              "{\"revision\":\"%u\",\"commit\":\"%u\",\"cut\":\"%u\",\"server-time-ms\":\"1000000\","
                              "\"accounting-time-ms\":\"1000000\",%s}",
                              revision,
                              commit,
                              cut,
                              projection);
    require(size > 0 && (size_t) size < sizeof(body), "policy fixture overflow");
    return authenticationclientApplyPolicy(
        clients[0], (const uint8_t *) body, (uint32_t) size, authenticationclientLocalTimeMS());
}

static bool policyEvent(unsigned revision, const char *projection)
{
    return policyEventAtCut(revision, revision, 0, projection);
}

static void policyAck(unsigned sequence, unsigned commit, unsigned total)
{
    authenticationclient_tstate_t *ts = state(0);
    sha256_hash_t                  digest;
    char                           body[512], hex[65] = {0};
    require(wCryptoSHA256(&digest, (const uint8_t *) ts->pending_batch, ts->pending_batch_length) == kWCryptoOk,
            "policy fixture pending digest");
    asciiHexEncodeBytesLower(digest.bytes, sizeof(digest.bytes), (uint8_t *) hex);
    const int size = snprintf(body,
                              sizeof(body),
                              "{\"epoch\":\"%s\",\"sequence\":\"%u\",\"digest\":\"%s\",\"balance-revision\":\"%u\","
                              "\"users\":[{\"id\":\"42\",\"membership\":\"7\",\"up\":\"%u\",\"down\":\"0\"}]}",
                              ts->accounting_epoch,
                              sequence,
                              hex,
                              commit,
                              total);
    require(size > 0 && (size_t) size < sizeof(body) &&
                authenticationclientAcknowledgeUsageBatch(clients[0], (const uint8_t *) body, (uint32_t) size),
            "policy fixture could not settle retained attempt");
}

static void testPolicyBalanceOrdering(void)
{
    policySetup();
    tunnel_t                      *auth = clients[0];
    authenticationclient_tstate_t *ts   = state(0);
    policyPage(false, 10, 0, 10);
    policyPage(true, 10, 10, 10);
    const char *reset = "\"user\":{\"id\":42,\"membership\":7,\"password\":\"reset\"}";
    traffic(0, 10);
    require(! authenticationclientSendUsageBatch(auth, false) && ts->pending_batch != NULL,
            "offline transport failed to retain immutable attempt");
    traffic(0, 3);
    policyAck(1, 12, 117);
    require(! ts->pull_required && ! ts->pull_requested && local(0, false) == 120 && local(0, true) == 117 &&
                policyEventAtCut(11, 11, 0, reset) && local(0, false) == 120 && local(0, true) == 117,
            "policy from before the ACK rolled back a newer accepted balance");
    require(! authenticationclientSendUsageBatch(auth, false) && ts->pending_batch != NULL &&
                ts->pending_entries_count == 1 && ts->pending_entries[0].delta.u == 3,
            "policy rebase changed later unacknowledged usage");
    traffic(0, 5);
    require(policyEventAtCut(12, 13, 1, reset) && local(0, false) == 8 && policyEventAtCut(13, 15, 2, reset) &&
                local(0, false) == 5,
            "reset ignored the accepted cut or consumed newer production");
    policyAck(2, 14, 3);
    require(local(0, false) == 5 && local(0, true) == 0 && ! ts->pull_required && ! ts->pull_requested,
            "older ACK resurrected traffic after reset");
    teardown();
}

/* Real retention eviction, including both sides of the resume boundary.
 * The small history is the only tuning needed to cross it deterministically. */
static void testPolicyHistoryGap(void)
{
    setup(130);
    authTestPeerEnableSync(server);
    authTestPeerLimitPolicy(server, 2);
    stream_fixture = true;
    start(0);
    for (unsigned i = 0; i < 8; ++i)
        pump(1);
    tunnel_t                      *auth = clients[0];
    authenticationclient_tstate_t *ts   = state(0);
    user_handle_t                  handle;
    require(authenticationclientGetUserByPassword(auth, "account-0", &handle) && ts->policy_revision == 0 &&
                ts->encoded_bytes > 1 && page_requests == 1,
            "cold image did not install at revision zero");
    const uint64_t generation = atomicLoadU64(&ts->users_generation);
    authTestPeerExpectPolicy(server, 0, 0, false);

    /* A replacement that is one byte over budget must discard the entire
     * staged prefix and release the server snapshot, leaving admission open. */
    const uint64_t limit = ts->sync_max_bytes;
    ts->sync_max_bytes   = ts->encoded_bytes - 1;
    requestPull(auth);
    require(ts->staging.position == 128 && ts->staging.total == 130 && page_requests == 2,
            "expected one complete page before cumulative budget refusal");
    authTestPeerExpectPolicy(server, 0, 0, true);
    pump(0);
    require(ts->control_line == NULL && ! ts->staging.active &&
                ts->last_failure == kAuthenticationClientFailureSyncLimit &&
                atomicLoadU64(&ts->users_generation) == generation &&
                authenticationclientGetUserByPassword(auth, "account-0", &handle),
            "over-budget image escaped refusal or replaced the cached table");
    authTestPeerExpectPolicy(server, 0, 0, false);
    ts->sync_max_bytes = limit;

    cJSON_Delete(apiPatch("{\"enabled\":false}", NULL));
    cJSON_Delete(apiPatch("{\"enabled\":true}", NULL));
    cJSON_Delete(apiPatch("{\"name\":\"after-gap\"}", NULL));
    hold_pull = true;
    retryConnection(0);
    deliverHeldRequest();
    authTestPeerExpectPolicy(server, 1, 0, true);
    authenticationclient_user_profile_t profile = {0};
    require(ts->staging.active && ts->staging.policy_revision == 3 && ts->staging.position == 128 &&
                ts->policy_revision == 0 && atomicLoadU64(&ts->users_generation) == generation &&
                authenticationclientGetUserByPasswordWithProfile(auth, "account-0", &handle, &profile) ==
                    kAuthenticationClientUserLookupOk &&
                (profile.name == NULL || profile.name[0] == '\0'),
            "gap recovery exposed a staged edit or denied use of the old cache");
    authenticationclientUserProfileClear(&profile);

    /* Account 42's row has crossed the wire. The revocation must apply to the
     * warm cache immediately and survive replay through the terminal mark. */
    cJSON_Delete(apiPatch("{\"enabled\":false}", NULL));
    discard wloopProcessEvents(loops[0], 0);
    require(ts->staging.active && ts->policy_revision == 0 && ! authenticationclientUserHandleIsLive(auth, &handle),
            "urgent revocation waited for the gap image or advanced across missing history");
    for (unsigned i = 0; i < 8; ++i)
        pump(1);
    require(! ts->staging.active && ts->policy_revision == 4 && ! ts->pull_required && page_requests == 3 &&
                atomicLoadU64(&ts->users_generation) == generation + 1 &&
                ! authenticationclientGetUserByPassword(auth, "account-0", &handle),
            "gap image skipped the frozen policy suffix or installed more than once");
    authTestPeerExpectPolicy(server, 1, 0, false);

    /* Exactly two changes still fit. Their replay must apply both events
     * without requesting a second gap image. */
    disconnect(0);
    cJSON_Delete(apiPatch("{\"enabled\":true}", NULL));
    cJSON_Delete(apiPatch("{\"name\":\"resumed\"}", NULL));
    retryConnection(0);
    for (unsigned i = 0; i < 5; ++i)
        pump(1);
    require(! ts->staging.active && ts->policy_revision == 6 && ! ts->pull_required && page_requests == 4 &&
                atomicLoadU64(&ts->users_generation) == generation + 3 &&
                authenticationclientGetUserByPasswordWithProfile(auth, "account-0", &handle, &profile) ==
                    kAuthenticationClientUserLookupOk &&
                profile.name != NULL && strcmp(profile.name, "resumed") == 0,
            "retained history at the exact limit did not restore the warm credential");
    authenticationclientUserProfileClear(&profile);
    authTestPeerExpectPolicy(server, 1, 1, false);
    teardown();
    stream_fixture = false;
}

static void testQuietSubscriptionPressure(void)
{
    stream_fixture = true;
    setup(1);
    authTestPeerEnableSync(server);
    start(0);
    for (unsigned i = 0; i < 6; ++i)
        pump(1);
    authenticationclient_tstate_t *ts   = state(0);
    line_t                        *line = ts->control_line;
    require(line && ts->authenticated && ! ts->pending_count && ! authTestPeerOutputPending(server, line),
            "expected an idle policy subscription");

    // The policy pump sees the hold, but both pressure changes finish in
    // one worker batch before the subscription decision can run.
    require(lineScheduleTask(line, tunnelHoldDownstreamInput, transport, NULL) == kLineTaskSubmitAcceptedAsync,
            "could not queue policy output hold");
    cJSON_Delete(apiPatch("{\"enabled\":false}", NULL));
    require(lineScheduleTask(line, tunnelReleaseDownstreamInput, transport, NULL) == kLineTaskSubmitAcceptedAsync,
            "could not queue policy output release");
    pump(0);
    require(ts->control_line == line && ts->policy_revision == 1,
            "policy delivery waited for a timer after output reopened in the pump's batch");

    // A release between bursts must clear the old deadline even with no replies queued.
    tunnelHoldPressure(transport, line, false);
    pump(59000);
    tunnelReleaseInput(transport, line, false);
    pump(1000);
    authTestPeerTickPolicy(server);
    pump(0);
    require(ts->control_line == line, "released pressure left an expired policy deadline");

    // The converse matters too. A pump that sends between two holds
    // proves that the second stall needs a fresh deadline.
    tunnelHoldPressure(transport, line, false);
    pump(59999);
    require(lineScheduleTask(line, tunnelReleaseDownstreamInput, transport, NULL) == kLineTaskSubmitAcceptedAsync,
            "could not queue policy output release");
    cJSON_Delete(apiPatch("{\"enabled\":true}", NULL));
    require(lineScheduleTask(line, tunnelHoldDownstreamInput, transport, NULL) == kLineTaskSubmitAcceptedAsync,
            "could not queue policy output hold");
    pump(1);
    authTestPeerTickPolicy(server);
    pump(0);
    require(ts->control_line == line && ts->policy_revision == 2,
            "policy pump kept the first deadline after sending between holds");
    tunnelReleaseDownstreamInput(transport, line);
    pump(0);
    require(! ts->pending_count && ! authTestPeerOutputPending(server, line),
            "expected an idle policy subscription after release");

    tunnelHoldPressure(transport, line, false);
    pump(59999);
    tunnelHoldPressure(transport, line, false);
    authTestPeerTickPolicy(server);
    pump(0);
    require(ts->control_line == line, "policy pressure closed the subscription before 60 seconds");
    pump(1);
    authTestPeerTickPolicy(server);
    pump(0);
    require(! ts->control_line, "a repeated hold extended the quiet subscription stall deadline");
    teardown();
    stream_fixture = false;
}

static void testPolicyExpiryClocks(void)
{
    stream_fixture = true;
    setup(1);
    authTestPeerEnableSync(server);
    atomicStoreU64(&client_wall_ms, 1000000);
    start(0);
    for (unsigned i = 0; i < 6; ++i)
        pump(1);
    cJSON_Delete(apiPatch("{\"time\":{\"expire_at_ms\":\"1010000\"}}", NULL));
    cJSON_Delete(apiPatch("{\"name\":\"unchanged-date\"}", NULL));
    for (unsigned i = 0; i < 4; ++i)
        pump(1);
    user_handle_t handle;
    require(state(0)->policy_revision == 2 && authenticationclientGetUserByPassword(clients[0], "account-0", &handle),
            "expiry fixture lost the live membership");
    atomicStoreU64(&server_wall_ms, 1010000);
    atomicStoreU64(&client_wall_ms, 1010000);
    in_server = true;
    authTestPeerTickPolicy(server);
    authTestPeerTickPolicy(server);
    in_server = false;
    for (unsigned i = 0; i < 4; ++i)
        pump(1);
    require(state(0)->policy_revision == 3 && ! authenticationclientUserHandleIsLive(clients[0], &handle),
            "wall expiry used elapsed time or published twice after an unrelated edit");
    cJSON_Delete(apiPatch("{\"time\":{\"expire_at_ms\":\"0\",\"expire_after_first_usage_ms\":\"500\"}}", NULL));
    pump(2);
    require(authenticationclientUserHandleIsLive(clients[0], &handle), "edited expiry did not restore membership");
    traffic(0, 1);
    for (unsigned i = 0; i < 4; ++i)
        pump(1);
    /* The wall clock is already beyond the projected accounting date.
     * Four milliseconds have elapsed since first use. Check both sides. */
    pump(495);
    in_server = true;
    authTestPeerTickPolicy(server);
    in_server = false;
    pump(0);
    require(state(0)->policy_revision == 5 && authenticationclientUserHandleIsLive(clients[0], &handle),
            "wall jump shortened the relative lifetime");
    pump(2);
    require(! authenticationclientUserHandleIsLive(clients[0], &handle),
            "local projected expiry depended on a server tick");
    in_server = true;
    authTestPeerTickPolicy(server);
    in_server = false;
    pump(1);
    require(state(0)->policy_revision == 6 && ! authenticationclientUserHandleIsLive(clients[0], &handle),
            "elapsed lifetime failed to publish with a stationary wall clock");
    teardown();
    stream_fixture = false;
}

static void testRetiredMembership(void)
{
    stream_fixture = true;
    setup(2);
    authTestPeerEnableSync(server);
    start(0);
    for (unsigned i = 0; i < 6; ++i)
        pump(1);
    tunnel_t                      *auth = clients[0];
    authenticationclient_tstate_t *ts   = state(0);
    user_handle_t                  previous, surviving, fresh;
    require(authenticationclientGetUserByPassword(auth, "account-0", &previous) &&
                authenticationclientGetUserByPassword(auth, "account-1", &surviving),
            "retirement fixture cold start");

    /* No ping, live window or periodic usage is configured. Idle expiry has
     * to wake this owner even when no event was pending on the old session. */
    authTestPeerExpireSessions(server);
    pump(0);
    require(ts->control_line == NULL && authenticationclientUserHandleIsLive(auth, &previous),
            "idle expiry silently stranded a subscribed producer or invalidated its cache");
    require(authenticationclientUserAddTraffic(auth, &previous, 11, 0) &&
                authenticationclientUserAddTraffic(auth, &surviving, 7, 0),
            "offline usage after idle expiry");
    char token[49], body[128];
    serverEditToken(token);
    snprintf(body, sizeof(body), "{\"id\":\"42\",\"if_match\":\"%s\"}", token);
    cJSON_Delete(serverApi("delete-user", body, kApiResultOk));
    cJSON_Delete(apiCreate("{\"id\":\"42\",\"password\":\"replacement\"}", NULL));
    cJSON       *response = serverApi("delete-user", body, kApiResultError);
    const cJSON *code = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(response, "error"), "code");
    require(cJSON_IsString(code) && strcmp(code->valuestring, "conflict") == 0,
            "a stale delete removed the new membership");
    cJSON_Delete(response);
    retryConnection(0);
    for (unsigned i = 0; i < 12; ++i)
        pump(1);
    authenticationclientRequestPush(auth);
    for (unsigned i = 0; i < 8; ++i)
        pump(1);
    require(! authenticationclientUserHandleIsLive(auth, &previous) &&
                ! authenticationclientGetUserByPassword(auth, "account-0", &fresh) &&
                authenticationclientGetUserByPassword(auth, "replacement", &fresh) &&
                authenticationclientUserHandleIsLive(auth, &surviving) && ts->orphan_debt_count == 1 &&
                local(0, false) == 0 && authTestPeerStats(server, 42).traffic.u == 0 &&
                authTestPeerStats(server, 43).traffic.u == 7 && page_requests == 2,
            "offline debt crossed memberships or held back the surviving account");
    authTestPeerExpectPolicy(server, 0, 1, false);
    teardown();
    stream_fixture = false;
}

static void testIncrementalPolicy(void)
{
    testPolicyHistoryGap();
    const char *rotation = "\"user\":{\"id\":42,\"membership\":7,\"password\":\"new\",\"name\":\"alice\"}";
    const char *block =
        "\"user\":{\"id\":42,\"membership\":7,\"password\":\"new\",\"name\":\"alice\",\"enabled\":false}";
    const char   *remove = "\"id\":\"42\",\"membership\":\"7\"";
    user_handle_t handle, other;
    policySetup();
    tunnel_t                      *auth = clients[0];
    authenticationclient_tstate_t *ts   = state(0);
    policyPage(false, 10, 0, 10);
    policyPage(true, 10, 12, 10);
    require(ts->staging.validated && ! authenticationclientCanAuthenticate(auth) &&
                ! authenticationclientGetUserByPassword(auth, "old", &handle),
            "terminal page exposed the table before the frozen policy cut");
    require(! policyEvent(12, rotation) && policyEvent(11, block) && ! authenticationclientCanAuthenticate(auth) &&
                ts->staging.policy_revision == 11 && policyEvent(12, rotation) && ! ts->staging.active &&
                ts->policy_revision == 12 && ! authenticationclientGetUserByPassword(auth, "old", &other) &&
                authenticationclientGetUserByPassword(auth, "new", &handle),
            "policy suffix skipped a gap or published incomplete credential indexes");
    const uint64_t generation = atomicLoadU64(&ts->users_generation);
    users_t       *installed  = ts->users;
    const user_t  *sibling    = usersLookupByIdentifier(installed, 43);
    require(policyEvent(12, block) && ! policyEvent(14, block) &&
                ! policyEvent(13, "\"user\":{\"id\":42,\"membership\":7,\"password\":\"untouched\"}") &&
                ! policyEvent(13, "\"user\":{\"id\":42,\"membership\":7,\"password\":\"new\",\"name\":\"bob\"}") &&
                ! policyEvent(13, "\"user\":{\"id\":44,\"membership\":9,\"password\":\"third\"}") &&
                ! policyEvent(13, "\"id\":\"42\",\"membership\":\"6\"") && ts->policy_revision == 12 &&
                atomicLoadU64(&ts->users_generation) == generation &&
                authenticationclientUserHandleIsLive(auth, &handle),
            "invalid, duplicate or colliding update changed the installed table");
    const uint64_t limit = ts->sync_max_bytes;
    ts->sync_max_bytes   = ts->encoded_bytes;
    require(! policyEvent(13, block) && ts->policy_revision == 12, "policy exceeded the installed image byte limit");
    ts->sync_max_bytes = limit;
    traffic(0, 17);
    const user_ip_key_t ip = {.type = 4, .bytes = {10, 0, 0, 1}};
    ts->journal_failed     = true;
    require(! authenticationclientGetUserByPassword(auth, "new", &other) &&
                authenticationclientUserTryAdmitConnection(auth, &handle, &ip, authenticationclientLocalTimeMS()) ==
                    kUserAdmissionInvalid &&
                authenticationclientUserHandleIsLive(auth, &handle),
            "journal failure admitted a new reservation or retired an existing identity");
    ts->journal_failed = false;
    require(authenticationclientUserTryAdmitConnection(auth, &handle, &ip, authenticationclientLocalTimeMS()) ==
                kUserAdmissionOk,
            "policy reservation");
    const char *quota = "\"user\":{\"id\":42,\"membership\":7,\"password\":\"rotate-again\","
                        "\"limit\":{\"traffic\":{\"total\":50}},\"stats\":{\"traffic\":{\"u\":40}}}";
    require(policyEvent(13, quota) && local(0, false) == 57 && local(0, true) == 40 &&
                authenticationclientUserShouldClose(auth, &handle, authenticationclientLocalTimeMS()) &&
                ! authenticationclientGetUserByPassword(auth, "rotate-again", &other) && policyEvent(14, rotation) &&
                authenticationclientUserHandleIsLive(auth, &handle) && local(0, false) == 17 && local(0, true) == 0 &&
                usersLookupByIdentifier(ts->users, 42)->runtime.active_cons_out == 1 && ts->users == installed &&
                usersLookupByIdentifier(installed, 43) == sibling && usersValidate(ts->users) &&
                usersValidate(ts->sync_baseline_users),
            "warm quota, reset or password edit lost debt, reservation or index identity");
    authenticationclient_uuid_candidate_t candidate;
    size_t                                count, next;
    require(authenticationclientCopyUUIDCandidatePage(auth, generation, 0, 1, &candidate, &count, &next) ==
                    kAuthenticationClientUuidSnapshotChanged &&
                count == 0 && next == 0,
            "candidate enumeration silently crossed an index replacement");
    authenticationclientUserReleaseConnection(auth, &handle, &ip);

    policyPage(false, 14, 0, 14);
#if defined(AUTHENTICATION_SYNC_HAVE_CONTROLLER)
    tunnel_t *controller = authTestControllerCreate(auth);
    authTestControllerWatchPolicy(controller);
    line_t *idle = authTestControllerOpen(controller);
    require(lineIsAlive(idle), "policy fixture controller failed to admit idle line");
#if defined(AUTHENTICATION_SYNC_HAVE_PROXY)
    authTestControllerHoldUpload(auth, true);
#endif
#endif
    require(policyEvent(15, block) && ! authenticationclientUserHandleIsLive(auth, &handle) && ts->staging.active &&
                ! ts->staging.validated,
            "warm traversal suppressed revocation");
#if defined(AUTHENTICATION_SYNC_HAVE_CONTROLLER)
    require(lineIsAlive(idle), "policy closed a borrowed line inline");
    pump(0);
    require(! lineIsAlive(idle) && usersLookupByIdentifier(ts->users, 42)->runtime.active_cons_out == 0,
            "owner wake failed to settle idle line before sweep");
    lineUnref(idle);
#if defined(AUTHENTICATION_SYNC_HAVE_PROXY)
    authTestControllerCheckUploadCutoff(false);
#endif
#endif
    policyPage(true, 14, 15, 14);
    require(policyEvent(15, block) && ! ts->staging.active &&
                ! authenticationclientGetUserByPassword(auth, "old", &other) &&
                ! authenticationclientUserHandleIsLive(auth, &handle) && local(0, false) == 17,
            "terminal suffix resurrected a revoked user or lost concurrent traffic");
    require(policyEvent(16, rotation) && authenticationclientUserHandleIsLive(auth, &handle) &&
                policyEvent(17, remove) && ts->orphan_debt_count == 1 &&
                policyEvent(18, "\"user\":{\"id\":42,\"membership\":9,\"password\":\"new-owner\"}") &&
                ! authenticationclientUserHandleIsLive(auth, &handle) &&
                authenticationclientGetUserByPassword(auth, "new-owner", &other) &&
                authenticationclientUserTryAdmitConnection(auth, &other, &ip, authenticationclientLocalTimeMS()) ==
                    kUserAdmissionOk,
            "recreation inherited the old handle or lost retired debt");
    authenticationclientUserReleaseConnection(auth, &handle, &ip);
    require(usersLookupByIdentifier(ts->users, 42)->runtime.active_cons_out == 1 && local(0, false) == 0 &&
                ts->orphan_debt_count == 1 && usersValidate(ts->users) && usersValidate(ts->sync_baseline_users),
            "retired debt or reservation release reached the replacement");
    authenticationclientUserReleaseConnection(auth, &other, &ip);
#if defined(AUTHENTICATION_SYNC_HAVE_CONTROLLER)
    pump(0);
    testWorkerBindWID(1);
    workerMessagesCloseAdmission(&workers[1]);
    workerMessagesCleanupPending(&workers[1]);
    testWorkerBindWID(0);
    ts->policy_listeners = NULL;
#if defined(AUTHENTICATION_SYNC_HAVE_PROXY)
    authTestControllerEndUpload();
#endif
    authTestControllerDestroy(controller);
#endif
    teardown();

    /* Volatile policy history begins again on a different run. The durable
     * store commit and membership still establish continuity. */
    policySetup();
    auth = clients[0];
    ts   = state(0);
    policyPage(false, 15, 0, 22);
    policyPage(true, 15, 15, 22);
    require(authenticationclientGetUserByPassword(auth, "old", &handle), "missing initial membership");
    ts->server_run[0] = 1;
    policyPage(false, 0, 0, 24);
    policyPage(true, 0, 0, 24);
    require(ts->policy_revision == 0 && ts->installed_run[0] == 1 &&
                authenticationclientUserHandleIsLive(auth, &handle),
            "new run could not install a fresh image over an older policy cursor");
    teardown();
}
