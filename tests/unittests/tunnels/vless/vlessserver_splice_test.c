/* The previous mock owns the inbound line. The server owns its UDP backends.
 * Keep client, backend and fallback Finish checks separate during reentrant delivery.
 * The no-splice target exercises ordinary fallback without the pipe wrappers.
 * CTest: waterwall.vlessserver_splice_unit and waterwall.vlessserver_no_splice_unit
 */
#include "AuthenticationClient/interface.h"
#include "VlessServer/interface.h"
#include "VlessServer/internal.h"
#include "fixtures/protocols/flow_probe.h"
#include "tunnel_flow_advanced.h"

#include "fixtures/managed_lines.h"
#include "fixtures/protocols/auth_warning.h"
#include "fixtures/protocols/fallback_finish_lifetime_fixture.h"
#include "fixtures/protocols/proxy_splice_faults.h"
#include "fixtures/protocols/splice_source.h"
#include "net/tunnel_flow_advanced.h"

typedef vlessserver_tstate_t proxy_server_state_t;
#include "fixtures/protocols/proxy_server_topology.h"

static test_splice_inventory_hold_t held_pipes;

static unsigned auth_calls;
static bool     auth_available = true, auth_match = true;

authenticationclient_user_lookup_result_t __wrap_authenticationclientGetUserByUUIDWithProfile(
    tunnel_t *t, const uint8_t *hash, user_handle_t *handle, authenticationclient_user_profile_t *profile);
authenticationclient_user_lookup_result_t __wrap_authenticationclientGetUserByUUIDWithProfile(
    tunnel_t *t, const uint8_t *hash, user_handle_t *handle, authenticationclient_user_profile_t *profile)
{
    discard t;
    discard hash;
    ++auth_calls;
    if (! auth_available)
        return kAuthenticationClientUserLookupUsersUnavailable;
    if (! auth_match)
        return kAuthenticationClientUserLookupUserNotFound;
    userHandleSet(handle, 1, 42);
    profile->name     = stringDuplicate("alice");
    profile->password = stringDuplicate("test");
    return kAuthenticationClientUserLookupOk;
}

typedef struct fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    tunnel_chain_t  *chain;
    node_t           metadata;
    tunnel_t        *t, *prev, *next, *fallback;
    line_t          *line, *remotes[16];
    unsigned         remote_count, inits, ests, finishes, branch_finishes, fallback_inits, branch_aborts;
    unsigned         calls_up, calls_down, calls_fallback, pauses, resumes;
    unsigned         action, boundary;
    sbuf_t          *nested;
    unsigned         admission_entries;
    uint32_t         admission_bytes;
    bool             auto_est, down_paused, database;
    bool             source_paused, resume_input, pause_replacement, close_on_resume;
    bool             trace_tcp_handoff;
    unsigned         source_pauses, source_resumes;
    uint8_t          up[3 * 1024 * 1024], down[3 * 1024 * 1024], replay[3 * 1024 * 1024];
    size_t           up_len, down_len, replay_len, parser_reads;
    sbuf_t          *last;
    bool             last_splice;
    uint16_t         headroom;
    uint16_t         ports[8192];
} fixture_t;
static fixture_t     f;
static const uint8_t uuid[16] = {
    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42};
static sbuf_t *bytes(const void *data, uint32_t n, bool pipe, uint16_t padding)
{
    sbuf_t *b;
#if WW_HAVE_SPLICE
    if (pipe)
    {
        const uint16_t source_padding = padding == 320 ? bufferpoolGetSpliceBufferPadding(f.env.pool) : padding;
        b                             = twfTrackAcquired(testSpliceSourceBuffer(source_padding, n));
        twfRequire(write(sbufSpliceMetadata(b).pipefd[1], data, n) == (ssize_t) n, "source pipe fixture too large");
        b->capacity = b->initial_headroom + n;
    }
    else
#endif
    {
        discard pipe;
        b = padding == 320 ? bufferpoolGetBestFit(f.env.pool, n, padding)
                           : twfTrackAcquired(sbufCreateWithPadding(n, padding));
        if (n != 0)
            sbufWrite(b, data, n);
    }
    sbufSetLength(b, n);
    return b;
}
static uint32_t request(uint8_t *out, unsigned form, bool udp)
{
    memset(out, 0, 278);
    memcpy(out + 1, uuid, 16);
    out[18] = udp ? 2 : 1;
    out[19] = 1;
    out[20] = 0xbb;
    if (form == 0)
    {
        out[21] = 1;
        out[22] = 127;
        out[25] = 1;
        return 26;
    }
    if (form == 1)
    {
        out[21] = 3;
        out[37] = 1;
        return 38;
    }
    out[21] = 2;
    out[22] = form == 2 ? 1 : 255;
    memset(out + 23, 'a', out[22]);
    return 23U + out[22];
}
static uint32_t frame(uint8_t *out, const void *body, uint32_t len)
{
    out[0] = (uint8_t) (len >> 8);
    out[1] = (uint8_t) len;
    if (len != 0)
        memcpy(out + 2, body, len);
    return 2 + len;
}
static void requireUdpRetention(void)
{
    twfRequire(lineIsAlive(f.line) && lineInputCost(f.line, true).charge <= kLinePayloadLimit,
               "UDP retained fragmented input beyond its storage compaction thresholds");
}
/* A backend can trigger owner loss, but only the owner may retire itself.
 * The resolved signal enters its mock callback on the application line. */
static input_result_t loseEndpoint(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(l, trigger);
    tunnelCloseFrom(t, l);
    return kInputReady;
}

static void drainWorker(void)
{
    for (unsigned i = 0; i < 96; ++i)
    {
        bool pending = lineRunnableEventCount(f.line) != 0 || wloopDeferPending(&f.env.worker.dispatch.wake);
        for (unsigned j = 0; j < f.remote_count; ++j)
            pending |= lineRunnableEventCount(f.remotes[j]) != 0;
        if (! pending)
            return;
        discard wloopProcessEvents(f.env.loop, 0);
    }
    twfRequire(false, "VLESS fixture did not settle the worker FIFO");
}

static void act(tunnel_t *self, unsigned boundary, line_t *l)
{
    if (boundary != f.boundary)
        return;
    unsigned action = f.action;
    f.action        = 0;
    if (action == 1 || action == 2)
    {
        tunnelHoldPressure(f.fallback_inits ? f.fallback : f.next, l, true);
        if (action == 2)
            tunnelReleaseInput(f.fallback_inits ? f.fallback : f.next, l, true);
    }
    if (action == 3 || action == 4)
    {
        f.down_paused = true;
        tunnelHoldPressure(f.prev, f.line, false);
        if (action == 4)
        {
            f.down_paused = false;
            tunnelReleaseInput(f.prev, f.line, false);
        }
    }
    if (action == 5)
        tunnelUpstreamPayload(f.t, f.line, bytes("C", 1, false, 320));
    if (action == 6)
    {
        tunnelDownstreamPayload(f.t, l, bytes("Z", 1, true, 320));
        if (f.trace_tcp_handoff)
            twfRequire(f.calls_down == 1 && tunnelIsEnabledForLine(f.t, l) && lineRunnableEventCount(l) == 1,
                       "second response entered during the header handoff");
    }
    if (action == 7)
    {
        if (self == f.prev)
            tunnelCloseFrom(self, f.line);
        else
            tunnelUpstreamPayload(f.prev, f.line, bufferpoolGetSmallBuffer(lineGetBufferPool(f.line)));
    }
    if (action == 8)
        tunnelCloseFrom(self, l);
    if (action == 9 && f.remote_count > 1)
    {
        line_t *target = f.remotes[1];
        if (boundary == 7 && target == l && f.remote_count > 2)
            target = f.remotes[2];
        if (lineIsAlive(target))
            tunnelDownstreamPayload(f.next, target, bufferpoolGetSmallBuffer(lineGetBufferPool(target)));
    }
    if (action == 10)
        tunnelDownstreamEst(f.t, l);
    if (action == 11)
    {
        sbuf_t *nested = f.nested;
        f.nested       = NULL;
        tunnelUpstreamPayload(f.t, f.line, nested);
    }
    if (action == 12)
    {
        uint8_t *data = memoryAllocateZero(f.admission_bytes);
        for (unsigned i = 0; i < f.admission_entries; ++i)
            tunnelUpstreamPayload(f.t, f.line, bytes(data, f.admission_bytes, false, 320));
        sbuf_t *extra = f.admission_bytes == 0 ? twfTrackAcquired(sbufCreateWithPadding(kLinePayloadLimit / 2, 320))
                                               : bytes("Z", 1, false, 320);
        if (f.admission_bytes == 0)
            sbufSetLength(extra, 0);
        tunnelUpstreamPayload(f.t, f.line, extra);
        twfRequire(lineCanStartWork(f.line, f.t) && ! f.calls_up &&
                       lineRunnableEventCount(f.line) >= f.admission_entries + 1,
                   "queued input interrupted branch Init or closed the server");
        memoryFree(data);
    }
    if (action == 16)
    {
        uint8_t *data = memoryAllocateZero(f.admission_bytes);
        for (unsigned i = 0; i < f.admission_entries; ++i)
            tunnelDownstreamPayload(f.t, l, bytes(data, f.admission_bytes, false, 320));
        twfRequire(lineCanStartWork(l, f.t) && f.calls_down == 0 && lineRunnableEventCount(l) >= f.admission_entries,
                   "response ordering refused exact input or ran inside Est");
        tunnelDownstreamPayload(f.t, l, bytes(data, f.admission_bytes == 0 ? 0 : 1, false, 320));
        twfRequire(lineCanStartWork(l, f.t) && ! f.calls_down,
                   "an additional response interrupted Est or exceeded the shared allowance");
        memoryFree(data);
    }
    if (action == 15)
    {
        sbuf_t *nested      = f.nested;
        f.nested            = NULL;
        const uint8_t *wire = sbufGetRawPtr(nested);
        for (uint32_t i = 0; i < sbufGetLength(nested); ++i)
        {
            tunnelUpstreamPayload(f.t, f.line, bytes(wire + i, 1, false, 320));
            requireUdpRetention();
        }
        lineReuseBuffer(f.line, nested);
    }
    if (action == 13)
    {
        for (unsigned i = 0; i < f.remote_count; ++i)
        {
            if (f.remotes[i] != l && lineIsAlive(f.remotes[i]))
            {
                tunnelDownstreamPayload(f.t, f.remotes[i], bytes("late", 4, true, 320));
                tunnelDownstreamEst(f.t, f.remotes[i]);
                break;
            }
        }
    }
}
static input_result_t capture(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t  *b = inputTake(input);
    uint32_t n = sbufGetLength(b);
    uint8_t *out;
    size_t  *length;
    unsigned boundary;
    if (t == f.prev)
    {
        twfRequire(l == f.line, "reply used backend line");
        if (! f.calls_down && ! f.calls_fallback)
            twfRequire(tunnelStreamBufferFits(b), "first response exceeded the stream handoff limit");
        if (f.trace_tcp_handoff)
            twfRequire(f.calls_down == 0 ? tunnelIsEnabledForLine(f.t, l) : tunnelIsTransparentForLine(f.t, l),
                       "server did not switch to transparent forwarding between replies");
        out    = f.down;
        length = &f.down_len;
        ++f.calls_down;
        boundary = 4;
    }
    else
    {
        if (t == f.fallback)
        {
            out    = f.replay;
            length = &f.replay_len;
            ++f.calls_fallback;
        }
        else
        {
            out                   = f.up;
            length                = &f.up_len;
            f.ports[f.calls_up++] = lineGetDestinationAddressContext(l)->port;
        }
        boundary = 3;
    }
    f.parser_reads += splice_faults.reads;
    splice_faults.reads = 0;
    f.last        = b;
    f.last_splice = sbufIsSplice(b);
    f.headroom    = (uint16_t) sbufGetHeadroom(b);
    twfRequire(*length + n <= sizeof(f.up), "capture overflow");
    sbufReadRangeToMemory(b, out + *length, n);
    splice_faults.reads = 0;
    *length += n;
    lineReuseBuffer(l, b);
    act(t, boundary, l);
    return kInputReady;
}
static void ownerFinish(tunnel_t *t, line_t *l)
{
    discard t;
    ++f.finishes;
    twfRequire(l == f.line, "server finished client side on backend line");
}
static void branchCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard t;
    discard l;
    f.branch_aborts += reason == kLineCleanupAbort;
}

static void branchFinish(tunnel_t *t, line_t *l)
{
    discard t;
    ++f.branch_finishes;
    act(t, 7, l);
}
static void onEst(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == f.line, "backend Est escaped association");
    ++f.ests;
    act(t, 2, l);
}
static void onPause(tunnel_t *t, line_t *l)
{
    if (t == f.prev)
    {
        twfRequire(l == f.line, "source Pause used a remote line");
        f.source_paused = true;
        ++f.source_pauses;
    }
    ++f.pauses;
    act(t, 5, l);
}
static void onResume(tunnel_t *t, line_t *l)
{
    if (t == f.prev)
    {
        twfRequire(l == f.line, "source Resume used a remote line");
        f.source_paused = false;
        ++f.source_resumes;
        if (f.close_on_resume)
        {
            tunnelCloseFrom(t, l);
            return;
        }
        if (f.resume_input)
        {
            f.resume_input = false;
            twfRequire(! lineIsAlive(f.remotes[0]), "source resumed before old backend was destroyed");
            if (f.pause_replacement)
            {
                f.boundary = 1;
                f.action   = 1;
            }
            const uint8_t wire[] = {0, 1, 'B'};
            tunnelUpstreamPayload(f.t, l, bytes(wire, sizeof(wire), true, 320));
        }
    }
    ++f.resumes;
    act(t, 6, l);
}
static void onInit(tunnel_t *t, line_t *l)
{
    if (t == f.fallback)
    {
        ++f.fallback_inits;
        twfRequire(! lineIsAuthenticated(l), "fallback received protected credentials");
    }
    else
    {
        ++f.inits;
        const vlessserver_tstate_t *ts = tunnelGetState(f.t);
        if (ts->no_auth)
        {
            twfRequire(! lineIsAuthenticated(l), "anonymous request published authenticated credentials");
        }
        else
        {
            const char *username = f.database ? "alice" : ts->users[0].username;
            twfRequire(lineHasAuthenticatedCredentials(
                           l, username, f.database ? "test" : "42424242-4242-4242-4242-424242424242") &&
                           (username != NULL || lineGetAuthenticatedUsername(l) == NULL),
                       "protected branch lost credentials");
            if (f.database)
                twfRequire(lineGetCurrentUser(l)->user_id == 42, "database user handle lost");
        }
        if (l != f.line)
        {
            twfRequire(f.remote_count < 16, "backend fixture full");
            lineRef(l);
            f.remotes[f.remote_count++] = l;
            const address_context_t *source        = lineGetSourceAddressContext(l);
            const address_context_t *client_source = lineGetSourceAddressContext(f.line);
            twfRequire(lineGetRoutingContext(l)->peer_source_port == lineGetRoutingContext(f.line)->peer_source_port &&
                           lineGetRoutingContext(l)->local_listener_port ==
                               lineGetRoutingContext(f.line)->local_listener_port,
                       "UDP backend lost peer or listener port before Init");
            if (addresscontextIsIp(client_source))
                twfRequire(addresscontextIsIp(source) &&
                               ipAddrEqualsExact(&source->ip_address, &client_source->ip_address) &&
                               source->port == client_source->port && source->proto_tcp == client_source->proto_tcp &&
                               source->proto_udp == client_source->proto_udp,
                           "UDP backend source identity missing before Init");
            const address_context_t    *destination = lineGetDestinationAddressContext(l);
            const vlessserver_lstate_t *client      = lineGetState(f.line, f.t);
            const address_context_t    *target      = &client->udp_target;
            twfRequire(destination->proto_udp && ! destination->proto_tcp && destination->port == target->port &&
                           (addresscontextIsIp(target)
                                ? addresscontextIsIp(destination) &&
                                      ipAddrEqualsExact(&destination->ip_address, &target->ip_address)
                                : addresscontextIsDomain(destination) &&
                                      destination->domain_len == target->domain_len &&
                                      memoryEqual(destination->domain, target->domain, target->domain_len)),
                       "UDP backend destination or protocol changed before Init");
        }
    }
    if (tunnelCanSend(t, l, false))
    {
        static twf_flow_probe_t sink[129];
        twf_flow_probe_t       *probe = &sink[l == f.line ? 0 : f.remote_count];
        twfProbeFlow(probe, t, l, false, NULL, onResume);
        probe->blocked = onPause;
        if (tunnelConsumerPaused(t, l, false))
            onPause(t, l);
    }
    act(t, 1, l);
    if (lineIsAlive(l) && ((vlessserver_lstate_t *) lineGetState(l, f.t))->phase != kVlessServerPhaseClosing &&
        f.auto_est)
        tunnelDownstreamEst(f.t, l);
}
static void beginWithSettings(bool fallback, bool database, uint32_t pool, const char *settings)
{
    memoryZero(&f, sizeof(f));
    memoryZero(&splice_faults, sizeof(splice_faults));
    auth_calls     = 0;
    auth_available = auth_match = true;
    fallbackFinishResetScheduledTask();
    twfWorkerEnvSetupWithBufferSizes(&f.env, pool, 512, 320, 8192, pool);
    f.metadata                    = nodeVlessServerGet();
    f.metadata.hash_next          = 1;
    f.metadata.next               = (char *) "next";
    f.metadata.node_settings_json = cJSON_Parse(settings);
    f.t                           = vlessserverTunnelCreate(&f.metadata);
    twfRequire(f.t != NULL, "server construction failed");
    f.prev     = twfCreatePrevTunnel(&f.trace);
    f.next     = twfCreateNextTunnel(&f.trace);
    f.fallback = twfCreateNextTunnel(&f.trace);
    tunnelBind(f.prev, f.t);
    tunnelBind(f.t, f.next);
    tunnelBindDown(f.t, f.fallback);
    f.prev->fnPayloadU = loseEndpoint;
    f.next->fnPayloadD = f.fallback->fnPayloadD = loseEndpoint;
    f.prev->fnPayloadD = f.next->fnPayloadU = f.fallback->fnPayloadU = capture;
    f.prev->fnFinishD                                                = ownerFinish;
    f.next->fnInitU = f.fallback->fnInitU = onInit;
    f.next->fnFinishU = f.fallback->fnFinishU = branchFinish;
    f.next->onLineCleanup = f.fallback->onLineCleanup = branchCleanup;
    f.prev->fnEstD                                                = onEst;
    f.auto_est                                                    = true;
    f.database                                                    = database;
    vlessserver_tstate_t *ts                                      = tunnelGetState(f.t);
    ts->fallback_tunnel                                           = fallback ? f.fallback : NULL;
    ts->fallback_replay_config.delay_ms = ts->fallback_replay_config.jitter_ms = 0;
    if (database)
        ts->auth_client_tunnel = f.next;
    tunnel_t *path[]         = {f.fallback, f.prev, f.next, f.t};
    f.chain                  = twfChainCreate(path, ARRAY_SIZE(path), false);
    f.chain->supports_splice = WW_HAVE_SPLICE;
    f.line                   = twfObservedLine(f.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.line), IP_PROTO_TCP);
    static twf_flow_probe_t source;
    tunnelNextUpstreamInit(f.prev, f.line);
    twfProbeFlow(&source, f.prev, f.line, true, onPause, onResume);
}
static void begin(bool fallback, bool database, uint32_t pool)
{
    beginWithSettings(fallback,
                      database,
                      pool,
                      "{\"users\":[{\"username\":\"alice\",\"uuid\":\"42424242-4242-4242-4242-424242424242\"}]}");
}
static void end(void)
{
    f.action = 0;
    if (lineIsAlive(f.line))
    {
        tunnelCloseFrom(f.prev, f.line);
    }
    if (g_fallback_finish_task.pending)
        fallbackFinishDriveDelayedTask();
    twfRequireLineStateZeroed(f.line, f.t, "client state survived close");
    twfRequire(twfLineRefCount(f.line) == 1, "association leaked a reference");
    twfReleaseObservedLine(f.line);
    for (unsigned i = 0; i < f.remote_count; ++i)
    {
        twfRequire(! lineIsAlive(f.remotes[i]), "owned backend survived close");
        twfRequireLineStateZeroed(f.remotes[i], f.t, "backend state survived close");
        twfRequire(twfLineRefCount(f.remotes[i]) == 1, "backend reference leaked");
        twfReleaseObservedLine(f.remotes[i]);
    }
    twfChainDestroy(f.chain);
    f.t->onDestroy(f.t, wwLifecycleStartupRollback());
    tunnelDestroy(f.prev);
    tunnelDestroy(f.next);
    tunnelDestroy(f.fallback);
    cJSON_Delete(f.metadata.node_settings_json);
    memoryFree(f.metadata.type);
    testSpliceInventoryReleaseHeld(&held_pipes);
    twfWorkerEnvTeardown(&f.env);
}
static void startUdp(void)
{
    uint8_t  wire[320];
    uint32_t n = request(wire, 0, true);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
}
static void datagram(uint16_t port, const void *data, uint32_t n, bool pipe)
{
    uint8_t  wire[9000];
    discard  port;
    uint32_t len = frame(wire, data, n);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, len, pipe && len <= 4096, 320));
}

static void testUdpSourceIdentity(void)
{
    const char *sources[] = {"127.0.0.2", "2001:db8::2"};
    for (unsigned i = 0; i < 2; ++i)
    {
        twfSetCase("UDP backend preserves IPv4/IPv6 source before Init and recreation");
        begin(false, false, 128);
        twfRequire(
            addresscontextSetIpAddressPortProtocol(lineGetSourceAddressContext(f.line), sources[i], 1234, IP_PROTO_TCP),
            "invalid source fixture");
        lineGetRoutingContext(f.line)->local_listener_port = 1234;
        lineGetRoutingContext(f.line)->peer_source_port    = 53142;
        twfRequire(addresscontextSetIpAddressPortProtocol(
                       lineGetDestinationAddressContext(f.line), "198.51.100.9", 8443, IP_PROTO_TCP),
                   "invalid client destination fixture");
        startUdp();
        datagram(0, "A", 1, true);
        twfRequire(f.remote_count == 1 && f.calls_up == 1, "first UDP backend was not created");
        tunnelCloseFrom(f.next, f.remotes[0]);
        twfRequire(! lineIsAlive(f.remotes[0]) && lineIsAlive(f.line),
                   "backend Finish leaked its line or destroyed the borrowed client");
        datagram(0, "B", 1, true);
        twfRequire(f.remote_count == 2 && f.calls_up == 2, "UDP backend was not recreated");
        tunnelCloseFrom(f.prev, f.line);
        twfRequire(! lineIsAlive(f.line) && ! lineIsAlive(f.remotes[1]) && f.finishes == 0,
                   "client Finish reflected or left the backend attached");
        end();
    }
}

static void testUdpPressureRelease(void)
{
    twfSetCase("paused UDP backend close releases a stopped source exactly once");
    begin(false, false, 128);
    startUdp();
    datagram(443, "A", 1, true);
    tunnelHoldPressure(f.next, f.remotes[0], true);
    twfRequire(f.source_paused, "backend did not stop the source");
    tunnelCloseFrom(f.next, f.remotes[0]);
    twfRequire(! f.source_paused && f.source_resumes == 1, "removed backend stranded the paused source");
    if (! f.source_paused)
        datagram(443, "B", 1, true);
    twfRequire(f.remote_count == 2 && f.calls_up == 2 && ! memcmp(f.up, "AB", 2) && f.ests == 1 &&
                   f.branch_finishes == 0,
               "released source did not replace backend or reflected Finish");
    tunnelReleaseInput(f.next, f.remotes[1], true);
    tunnelHoldPressure(f.next, f.remotes[1], true);
    tunnelHoldPressure(f.next, f.remotes[1], true);
    tunnelReleaseInput(f.next, f.remotes[1], true);
    tunnelReleaseInput(f.next, f.remotes[1], true);
    twfRequire(f.source_pauses == 2 && f.source_resumes == 2, "duplicate signals created extra holds/releases");
    tunnelCloseFrom(f.next, f.remotes[1]);
    twfRequire(f.source_resumes == 2, "unpaused close emitted Resume");
    end();

    twfSetCase("Resume reentry can close client or install an immediately paused replacement");
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        begin(false, false, 128);
        startUdp();
        datagram(443, "A", 1, true);
        tunnelHoldPressure(f.next, f.remotes[0], true);
        /* Receiver pressure is independent and must reach the replacement. */
        tunnelHoldPressure(f.prev, f.line, false);
        f.close_on_resume   = mode == 0;
        f.resume_input      = mode != 0;
        f.pause_replacement = mode == 2;
        tunnelCloseFrom(f.next, f.remotes[0]);
        twfRequire(f.source_resumes == 1 && ! lineIsAlive(f.remotes[0]), "old backend pressure was not settled");
        if (mode == 0)
            twfRequire(! lineIsAlive(f.line) && f.remote_count == 1, "Resume closure restarted the association");
        else
        {
            vlessserver_lstate_t *ls = lineGetState(f.line, f.t);
            twfRequire(lineIsAlive(f.line) && f.remote_count == 2 && ls->udp_remote_line == f.remotes[1] &&
                           f.calls_up == 2 && f.ests == 1 && f.pauses == (mode == 2 ? 4 : 3) &&
                           f.source_paused == (mode == 2),
                       "replacement pressure or association state was overwritten");
            tunnelReleaseInput(f.next, f.remotes[1], true);
            twfRequire(! f.source_paused, "replacement pressure could not release");
        }
        end();
    }
    twfSetCase("a pending shutdown request permits source Resume in the admitted turn");
    begin(false, false, 128);
    startUdp();
    datagram(443, "A", 1, true);
    tunnelHoldPressure(f.next, f.remotes[0], true);
    wloopRequestQuiesce(f.env.loop);
    twfRequire(! wloopIsQuiescing(f.env.loop), "request prematurely closed the owner's phase");
    f.resume_input = true;
    tunnelCloseFrom(f.next, f.remotes[0]);
    twfRequire(f.source_resumes == 1 && ! f.source_paused && lineIsAlive(f.line) && f.remote_count == 2 &&
                   f.calls_up == 2 && f.up_len == 2 && memoryEqual(f.up, "AB", 2),
               "request suppressed final-turn Resume or its reentrant payload");
    end();

    twfSetCase("client teardown and effective shutdown suppress backend pressure restart");
    for (unsigned shutdown = 0; shutdown < 2; ++shutdown)
    {
        begin(false, false, 128);
        startUdp();
        datagram(443, "A", 1, true);
        tunnelHoldPressure(f.next, f.remotes[0], true);
        if (shutdown)
        {
            wloopRequestQuiesce(f.env.loop);
            wloopQuiesceNormalWork(f.env.loop);
            tunnelCloseFrom(f.next, f.remotes[0]);
            twfRequire(lineIsAlive(f.line), "shutdown backend close destroyed borrowed client");
        }
        else
        {
            tunnelCloseFrom(f.prev, f.line);
        }
        twfRequire(f.source_resumes == 0 && ! lineIsAlive(f.remotes[0]), "teardown restarted source work");
        end();
    }
}

static void testFirstResponse(void)
{
    twfSetCase("first TCP/UDP reply combines the response header without gating Est or later splice");
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned early = 0; early < 2; ++early)
            for (unsigned mode = 0; mode < 3; ++mode)
            {
                begin(false, false, 128);
                f.auto_est = ! early;
                uint8_t  wire[320];
                uint32_t n = request(wire, 0, udp);
                if (udp)
                    n += frame(wire + n, "A", 1);
                tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, false, 320));
                line_t *backend = udp ? f.remotes[0] : f.line;
                twfRequire(f.ests == ! early && f.calls_down == 0, "Est emitted a standalone response header");
                tunnelHoldPressure(f.prev, f.line, false);
                tunnelReleaseInput(f.prev, f.line, false);
                if (! udp)
                    tunnelDownstreamPayload(f.t, backend, bytes("", 0, mode != 0, 320));
                twfRequire(f.calls_down == 0, "Resume or empty input emitted a standalone response header");
                twfRequire(tunnelIsEnabledForLine(f.t, f.line), "server turned transparent before its first response");

                sbuf_t *first = bytes(mode == 2 ? "ply" : "reply", mode == 2 ? 3 : 5, mode != 0, mode == 0 ? 0 : 320);
                if (mode == 2)
                {
                    sbufShiftLeft(first, 2);
                    sbufWrite(first, "re", 2);
                }
                /* A synchronous admitted reply can complete after receiver Pause. */
                tunnelHoldPressure(f.prev, f.line, false);
                tunnelDownstreamPayload(f.t, backend, first);
                const uint8_t  tcp_expected[] = {0, 0, 'r', 'e', 'p', 'l', 'y'};
                const uint8_t  udp_expected[] = {0, 0, 0, 5, 'r', 'e', 'p', 'l', 'y'};
                const uint8_t *expected       = udp ? udp_expected : tcp_expected;
                size_t         length         = udp ? sizeof(udp_expected) : sizeof(tcp_expected);
                uint16_t       minimum_padding = 320 - kVlessResponseLen - kVlessUdpHeaderLen - (mode == 2 ? 2 : 0);
                twfRequire(f.calls_down == 1 && f.down_len == length && ! f.last_splice &&
                               memoryCompare(f.down, expected, length) == 0 && f.headroom >= minimum_padding,
                           "first response was split, corrupted, pipe-backed, or lost onward padding");
                twfRequire(udp ? lineCanStartWork(f.line, f.t) : tunnelIsTransparentForLine(f.t, f.line),
                           "first response retired UDP state or retained settled TCP state");
                if (udp)
                    twfRequire(tunnelIsEnabledForLine(f.t, backend), "server lost its owned UDP backend");
                else
                    twfRequireLineStateZeroed(f.line, f.t, "TCP handoff retained server state");
                tunnelDownstreamEst(f.t, backend);
                tunnelDownstreamEst(f.t, backend);
                tunnelReleaseInput(f.prev, f.line, false);
                twfRequire(f.ests == (udp ? 1U : 2U + ! early) && f.calls_down == 1,
                           "repeated Est was suppressed on TCP or repeated the response header");
                sbuf_t *later = bytes("tail", 4, true, 320);
                tunnelDownstreamPayload(f.t, backend, later);
                twfRequire(f.calls_down == 2 && f.last == later && f.last_splice == (WW_HAVE_SPLICE != 0) &&
                               f.down_len == length + (udp ? 6 : 4) &&
                               memoryCompare(f.down + length, udp ? "\0\4tail" : "tail", udp ? 6 : 4) == 0,
                           "later reply lost its representation, repeated the header, or changed bytes");
                end();
            }
}

static void testOrdinaryResponsePadding(void)
{
    twfSetCase("ordinary first replies reuse available padding for both response and UDP headers");
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned padding = 0; padding <= 4; ++padding)
        {
            begin(false, false, 128);
            uint8_t  wire[320];
            uint32_t n = request(wire, 0, udp);
            if (udp)
                n += frame(wire + n, "A", 1);
            tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, false, 320));
            sbuf_t *first = bytes("reply", 5, false, 320);
            /* Leave exact headroom, including values smaller than buffer alignment. */
            sbufShiftLeft(first, sbufGetHeadroom(first) - padding);
            sbufSetLength(first, 5);
            sbufWrite(first, "reply", 5);
            tunnelDownstreamPayload(f.t, udp ? f.remotes[0] : f.line, first);
            const uint8_t tcp_expected[] = {0, 0, 'r', 'e', 'p', 'l', 'y'};
            const uint8_t udp_expected[] = {0, 0, 0, 5, 'r', 'e', 'p', 'l', 'y'};
            size_t        length         = udp ? sizeof(udp_expected) : sizeof(tcp_expected);
            unsigned      headers        = udp ? 4 : 2;
            twfRequire(f.calls_down == 1 && f.down_len == length && ! f.last_splice &&
                           memoryCompare(f.down, udp ? udp_expected : tcp_expected, length) == 0,
                       "ordinary first reply changed bytes or was split");
            if (padding >= headers)
            {
                twfRequire(f.headroom == padding - headers, "ordinary first reply did not use its reserved headroom");
#ifndef DEBUG
                /* Debug queue admission deliberately duplicates ordinary buffers. */
                twfRequire(f.last == first, "ordinary first reply was copied despite sufficient headroom");
#endif
            }
            else
                twfRequire(f.headroom >= 320 - 4, "replacement response lost onward padding");
            twfRequire(f.metadata.required_padding_left == 4, "VlessServer did not advertise both first UDP headers");
            end();
        }
}

static void testResponseOrdering(void)
{
    twfSetCase("combined first response preserves reentry order, full-sized bodies and silent close");
    uint8_t wire[320];
    begin(false, false, 128);
    uint32_t n = request(wire, 0, false);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, false, 320));
    f.boundary = 4;
    f.action   = 6;
    f.trace_tcp_handoff = true;
    tunnelDownstreamPayload(f.t, f.line, bytes("X", 1, true, 320));
    const uint8_t expected[] = {0, 0, 'X', 'Z'};
    twfRequire(f.calls_down == 2 && f.down_len == sizeof(expected) &&
                   memoryCompare(f.down, expected, sizeof(expected)) == 0,
               "reentrant reply split or repeated the response header, or overtook the first body");
    twfRequire(tunnelIsTransparentForLine(f.t, f.line), "server retained settled reentrant TCP response state");
    twfRequireLineStateZeroed(f.line, f.t, "reentrant response handoff retained server state");
    end();

    begin(false, false, 128);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, false, 320));
    uint8_t *body = memoryAllocate((2 * kTunnelPayloadHandoffBytes));
    memorySet(body, 'L', (2 * kTunnelPayloadHandoffBytes));
    tunnelDownstreamPayload(f.t, f.line, bytes(body, (2 * kTunnelPayloadHandoffBytes), false, 320));
    drainWorker();
    twfRequire(lineIsAlive(f.line) && f.calls_down == 2 && f.down_len == (2 * kTunnelPayloadHandoffBytes) + 2 &&
                   f.down[0] == 0 && f.down[1] == 0 &&
                   memoryCompare(f.down + 2, body, (2 * kTunnelPayloadHandoffBytes)) == 0,
               "first reply did not use two bounded pieces with a single response header");
    end();

    begin(false, false, 128);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, false, 320));
    tunnelDownstreamPayload(f.t, f.line, bytes(body, kTunnelPayloadHandoffBytes, false, 0));
    drainWorker();
    twfRequire(f.calls_down == 2 && f.down_len == kTunnelPayloadHandoffBytes + 2 && ! f.down[0] && ! f.down[1] &&
                   memoryEqual(f.down + 2, body, kTunnelPayloadHandoffBytes),
               "first response lost its suffix when the header needed a copy");
    memoryFree(body);
    end();

    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(false, false, 128);
        n = request(wire, 0, udp);
        if (udp)
            n += frame(wire + n, "A", 1);
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, false, 320));
        tunnelCloseFrom(f.next, udp ? f.remotes[0] : f.line);
        twfRequire(f.ests == 1 && f.calls_down == 0, "backend Finish sent a header without a reply");
        end();
        twfRequire(f.calls_down == 0, "source Finish flushed a standalone response header");
    }
}

static void testRequests(void)
{
    twfSetCase("initial request splits, auth caching, exact header consumption and TCP identity");
    uint8_t wire[1024];
    for (unsigned form = 0; form < 4; ++form)
    {
        uint32_t n = request(wire, form, false);
        memoryCopy(wire + n, "AB", 2);
        for (unsigned split = 17; split <= n + 2; ++split)
        {
            begin(false, true, 128);
            tunnelUpstreamPayload(f.t, f.line, bytes(wire, split, true, 320));
            if (split != n + 2)
                tunnelUpstreamPayload(f.t, f.line, bytes(wire + split, n + 2 - split, true, 320));
            twfRequire(f.inits == 1 && f.ests == 1 && auth_calls == 1, "request repeated authentication or Init/Est");
            twfRequire(f.up_len == 2 && memcmp(f.up, "AB", 2) == 0, "TCP request consumed body");
            twfRequire(f.parser_reads == (WW_HAVE_SPLICE ? n : 0), "TCP parser read body bytes");
            tunnelDownstreamPayload(f.t, f.line, bytes("first", 5, true, 320));
            for (unsigned dir = 0; dir < 2; ++dir)
            {
                sbuf_t *b = bytes("opaque", 6, true, 320);
                if (dir)
                    tunnelUpstreamPayload(f.t, f.line, b);
                else
                    tunnelDownstreamPayload(f.t, f.line, b);
                twfRequire(f.last == b, "established TCP buffer replaced");
            }
            end();
        }
    }
    begin(false, false, 128);
    uint32_t n = request(wire, 0, false);
    sbuf_t  *b = bytes("AB", 2, true, 320);
    sbufShiftLeft(b, n);
    sbufWrite(b, wire, n);
    tunnelUpstreamPayload(f.t, f.line, b);
    twfRequire(f.parser_reads == 0 && memcmp(f.up, "AB", 2) == 0, "resident request header read a pipe body");
    end();
    begin(false, false, 128);
    uint8_t *large = memoryAllocate(1024 * 1024 + 320);
    n              = request(large, 3, false);
    memset(large + n, 'L', 1024 * 1024);
    tunnelUpstreamPayload(f.t, f.line, bytes(large, 17, true, 320));
    tunnelUpstreamPayload(f.t, f.line, bytes(large + 17, n + 1024 * 1024 - 17, false, 320));
    twfRequire(f.up_len == 1024 * 1024 && f.up[0] == 'L' && f.up[f.up_len - 1] == 'L', "coalesced 1 MiB body rejected");
    memoryFree(large);
    end();
}
static void testFallback(void)
{
    twfSetCase("mixed delayed fallback replay, pressure, task rejection and teardown");
    for (unsigned fault = 0; fault < 4; ++fault)
    {
        begin(true, false, 128);
        vlessserver_tstate_t *ts                 = tunnelGetState(f.t);
        ts->fallback_replay_config.delay_ms      = 7;
        ts->fallback_replay_config.jitter_ms     = 1;
        uint8_t probe[2048];
        memset(probe, 'x', sizeof(probe));
        tunnelUpstreamPayload(f.t, f.line, bytes(probe, sizeof(probe), true, 320));
        tunnelUpstreamPayload(f.t, f.line, bytes(probe, sizeof(probe), true, 320));
        tunnelUpstreamPayload(f.t, f.line, bytes(probe, sizeof(probe), false, 320));
        twfRequire(f.fallback_inits == 1 && f.calls_fallback == 0 && g_fallback_finish_task.pending,
                   "fallback delay not retained");
        twfRequire(g_fallback_finish_task.delay_ms >= 6 && g_fallback_finish_task.delay_ms <= 8,
                   "fallback jitter changed");
        if (fault == 1)
            held_pipes = testSpliceInventoryHoldAvailable(getCurrentWorkerBufferPool());
        splice_faults.pressure           = fault == 2;
        splice_faults.immediate_pressure = fault == 3;
        fallbackFinishDriveDelayedTask();
        twfRequire(f.calls_fallback == 1 && f.replay_len == 6144, "fallback batch not delivered once");
        tunnelDownstreamEst(f.t, f.line);
        tunnelDownstreamEst(f.t, f.line);
        twfRequire(tunnelIsEnabledForLine(f.t, f.line) && f.ests == 3,
                   "fallback bypassed its selected branch or suppressed repeated Est");
        for (size_t i = 0; i < f.replay_len; ++i)
            twfRequire(f.replay[i] == 'x', "fallback replay corrupted");
        end();
    }
    begin(true, false, 128);
    ((vlessserver_tstate_t *) tunnelGetState(f.t))->fallback_replay_config.delay_ms = 7;
    g_fallback_finish_task.refuse                                                 = true;
    tunnelUpstreamPayload(f.t, f.line, bytes("probe", 5, true, 320));
    twfRequire(! lineIsAlive(f.line), "task refusal did not close fallback");
    end();
}

static bool local_reply_pipe;
static input_result_t localFallbackReplyAndFinish(tunnel_t *t, line_t *l, input_t *input)
{
    discard capture(t, l, input);
    tunnelDownstreamPayload(f.t, l, bytes("response", 8, local_reply_pipe, 320));
    tunnelCloseFrom(t, l);
    return kInputReady;
}

static void testFallbackLocalReplies(void)
{
    twfSetCase("fallback local reply precedes Finish without requiring Est or an idle upstream pump");
    for (unsigned pipe = 0; pipe < 2; ++pipe)
    {
        for (unsigned delayed = 0; delayed < 2; ++delayed)
        {
            for (unsigned established = 0; established < 2; ++established)
            {
                begin(true, false, 128);
                f.auto_est             = established != 0;
                local_reply_pipe       = pipe != 0;
                f.fallback->fnPayloadU = localFallbackReplyAndFinish;
                ((vlessserver_tstate_t *) tunnelGetState(f.t))->fallback_replay_config.delay_ms = delayed ? 7 : 0;
                tunnelUpstreamPayload(f.t, f.line, bytes("probe", 5, pipe != 0, 320));
                if (delayed)
                    fallbackFinishDriveDelayedTask();
                twfRequire(f.down_len == 8 && memcmp(f.down, "response", 8) == 0,
                           "fallback response was discarded by immediate Finish");
                twfRequire(! lineIsAlive(f.line) && f.finishes == 1 && f.branch_finishes == 0,
                           "fallback Finish leaked or reflected");
                end();
            }
        }
    }

    twfSetCase("fallback admitted replies preserve reentry order before Est and through Pause");
    for (unsigned action = 3; action <= 6; ++action)
    {
        if (action == 5)
            continue;
        begin(true, false, 128);
        f.auto_est = false;
        tunnelUpstreamPayload(f.t, f.line, bytes("probe", 5, true, 320));
        f.down_paused = true;
        tunnelHoldPressure(f.prev, f.line, false);
        f.boundary = 4;
        f.action   = action;
        tunnelDownstreamPayload(f.t, f.line, bytes("A", 1, true, 320));
        tunnelDownstreamPayload(f.t, f.line, bytes("B", 1, false, 320));
        twfRequire(f.ests == 0 && f.down_len == (action == 6 ? 3U : 2U) &&
                       memcmp(f.down, action == 6 ? "AZB" : "AB", f.down_len) == 0,
                   "fallback admitted replies stalled or reordered");
        end();
    }

    twfSetCase("fallback local reply survives reentrant source close without a reflected Finish");
    begin(true, false, 128);
    f.auto_est             = false;
    local_reply_pipe       = true;
    f.fallback->fnPayloadU = localFallbackReplyAndFinish;
    f.boundary             = 4;
    f.action               = 7;
    tunnelUpstreamPayload(f.t, f.line, bytes("probe", 5, true, 320));
    twfRequire(f.down_len == 8 && ! lineIsAlive(f.line) && f.branch_finishes == 0 && f.finishes == 0,
               "source close during fallback reply was not settled once");
    end();
}

static void testServerSettings(void)
{
    twfSetCase("server constructor rejects malformed settings and duplicate UUIDs");
    const char *invalid[] = {
        "\"udp\":\"false\"",
        "\"connect\":0",
        "\"verbose\":null",
        "\"no-auth\":\"true\"",
        "\"no-auth\":true",
        "\"no-auth\":false,\"no-auth\":true",
        "\"udp\":false,\"connect\":false",
        "\"fallback-intentional-delay-ms\":0.9",
        "\"fallback-intentional-delay-ms\":4294967296",
        "\"fallback-intentional-delay-ms\":false",
        "\"fallback-intentional-delay-jitter-ms\":-1",
        "\"fallback-intentional-delay-jitter-ms\":4294967296",
        "\"fallback-intentional-delay-jitter-ms\":\"1\"",
        "\"id\":\"11111111111111111111111111111111\"",
        "\"users\":[{\"username\":\"alice\"}]",
        "\"users\":[{\"id\":\"11111111111111111111111111111111\",\"user-id\":\"22222222222222222222222222222222\"}]",
        "\"users\":[\"11111111111111111111111111111111\"],\"clients\":[\"22222222222222222222222222222222\"]",
        "\"users\":[{\"id\":\"42424242424242424242424242424242\",\"username\":\"bob\"}]",
        "\"uuids\":[]",
        "\"users\":[{\"uuid\":\"11111111111111111111111111111111\",\"username\":\"alice\"},false]"};

    begin(false, false, 128);
    node_t node = f.metadata;
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        char settings[256];
        snprintf(settings, sizeof(settings), "{\"uuid\":\"42424242-4242-4242-4242-424242424242\",%s}", invalid[i]);
        node.node_settings_json = cJSON_Parse(settings);
        twfRequire(node.node_settings_json != NULL, "invalid constructor JSON fixture");
        twfRequire(vlessserverTunnelCreate(&node) == NULL, invalid[i]);
        cJSON_Delete(node.node_settings_json);
    }

    const char *invalid_auth[] = {
        "{\"no-auth\":false}",
        "{\"no-auth\":true,\"no-auth\":false}",
        "{\"no-auth\\u0000suffix\":true}",
        "{\"no-auth\":true,\"auth-client-node-name\":\"accounts\"}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid_auth); ++i)
    {
        node.node_settings_json = cJSON_Parse(invalid_auth[i]);
        twfRequire(node.node_settings_json != NULL, "invalid constructor JSON fixture");
        twfRequire(vlessserverTunnelCreate(&node) == NULL, invalid_auth[i]);
        cJSON_Delete(node.node_settings_json);
    }

    twfSetCase("server flag defaults and unsigned millisecond boundaries");
    const struct
    {
        const char *settings;
        bool        connect, udp, verbose;
        uint32_t    delay, jitter;
    } valid[] = {
        {"{\"uuid\":\"42424242424242424242424242424242\"}", true, true, false, 7, 1},
        {"{\"id\":\"42424242424242424242424242424242\",\"connect\":false,\"verbose\":true,"
         "\"fallback-intentional-delay-ms\":0,\"fallback-intentional-delay-jitter-ms\":4294967295}",
         false,
         true,
         true,
         0,
         UINT32_MAX},
        {"{\"id\":\"42424242424242424242424242424242\",\"udp\":false,\"no-auth\":false,"
         "\"fallback-intentional-delay-ms\":4294967295,\"fallback-intentional-delay-jitter-ms\":0}",
         true,
         false,
         false,
         UINT32_MAX,
         0},
    };
    for (size_t i = 0; i < ARRAY_SIZE(valid); ++i)
    {
        node.node_settings_json = cJSON_Parse(valid[i].settings);
        tunnel_t *server        = vlessserverTunnelCreate(&node);
        twfRequire(server != NULL, "server rejected valid boolean or delay boundary");
        const vlessserver_tstate_t *ts = tunnelGetState(server);
        twfRequire(! ts->no_auth && ts->allow_connect == valid[i].connect && ts->allow_udp == valid[i].udp &&
                       ts->verbose == valid[i].verbose && ts->fallback_replay_config.delay_ms == valid[i].delay &&
                       ts->fallback_replay_config.jitter_ms == valid[i].jitter,
                   "server narrowed a supplied delay or ignored a boolean");
        server->onDestroy(server, wwLifecycleStartupRollback());
        cJSON_Delete(node.node_settings_json);
    }
    end();
}

static void testLocalUsers(void)
{
    twfSetCase("unsorted local UUIDs preserve username and reject missing keys");
    const char *settings =
        "{\"uuid\":\"00000000000000000000000000000003\",\"uuids\":[\"00000000000000000000000000000001\"],"
        "\"clients\":[{\"user-id\":\"00000000000000000000000000000002\",\"username\":\"alice\"}]}";
    for (uint8_t key = 0; key <= 4; ++key)
    {
        beginWithSettings(true, false, 128, settings);
        f.next->fnInitU = twfNextInit;
        uint8_t  wire[320];
        uint32_t n = request(wire, 0, false);
        memoryZero(wire + 1, kWwUuidBytesLen);
        wire[kWwUuidBytesLen] = key;
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, false, 320));
        if (key == 0 || key == 4)
            twfRequire(f.trace.next_init == 0 && f.fallback_inits == 1, "unknown UUID reached protected branch");
        else
        {
            char password[kWwUuidCanonicalStringLen + 1];
            wwUuidToCanonicalString(wire + 1, password);
            twfRequire(f.trace.next_init == 1 && f.fallback_inits == 0 &&
                           lineHasAuthenticatedCredentials(f.line, key == 2 ? "alice" : NULL, password) &&
                           (key == 2 || lineGetAuthenticatedUsername(f.line) == NULL),
                       "local lookup lost UUID or username");
        }
        end();
    }
}

static void testCredentialSnapshots(void)
{
    twfSetCase("complete local credential snapshots with optional username");
    for (unsigned bare = 0; bare < 2; ++bare)
    {
        if (bare)
            beginWithSettings(true, false, 128, "{\"uuid\":\"42424242-4242-4242-4242-424242424242\"}");
        else
            begin(true, false, 128);
        uint8_t  wire[320];
        uint32_t n = request(wire, 0, false);
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
        vlessserver_lstate_t *ls = lineGetState(f.line, f.t);
        twfRequire(lineIsAlive(f.line) && f.inits == 1 && f.fallback_inits == 0 && ls->auth_password != NULL &&
                       (ls->auth_username == NULL) == (bare != 0),
                   "local credential snapshot lost identity or optional username");
        tunnelDownstreamPayload(f.t, f.line, bytes("X", 1, false, 320));
        twfRequire(
            tunnelIsTransparentForLine(f.t, f.line) &&
                lineHasAuthenticatedCredentials(f.line, bare ? NULL : "alice", "42424242-4242-4242-4242-424242424242"),
            "TCP protocol cleanup discarded authenticated line credentials");
        end();
    }
}

static void beginWarningInstance(void)
{
    begin(true, false, 128);
    f.auto_est = false;
}

static void checkSegmentWarning(void)
{
    static const char data[] = "fixture-data";
    const size_t      before = f.replay_len;
    line_t           *line   = twfObservedLine(f.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelUpstreamInit(f.t, line);
    tunnelUpstreamPayload(f.t, line, bytes(data, sizeof(data) - 1, false, 320));
    twfRequire(lineIsAlive(line) && f.inits == 0 && f.replay_len == before + sizeof(data) - 1 &&
                   memoryEqual(f.replay + before, data, sizeof(data) - 1),
               "warning suppression changed the fallback transcript");
    tunnelCloseFrom(f.prev, line);
    twfRequireLineStateZeroed(line, f.t, "fallback retained line state");
    twfReleaseObservedLine(line);
}

static void testAuthentication(void)
{
    twfSetCase("first callback credentials and authenticated rejection");
    uint8_t wire[512];
    for (unsigned length = 0; length < 17; ++length)
    {
        begin(true, false, 128);
        request(wire, 0, false);
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, length, true, 320));
        twfRequire(f.fallback_inits == 1 && f.replay_len == length && ! memcmp(f.replay, wire, length),
                   "short first credential replay changed");
        end();
    }
    for (unsigned fault = 0; fault < 10; ++fault)
    {
        begin(true, fault != 1, 128);
        uint32_t n = request(wire, 0, false);
        if (fault == 0)
            wire[0] = 1;
        if (fault == 1)
            wire[1] ^= 1;
        if (fault == 2)
            auth_match = false;
        if (fault == 3)
            auth_available = false;
        if (fault == 4)
            wire[17] = 1;
        if (fault == 5)
            wire[18] = 7;
        if (fault == 6)
            wire[21] = 7;
        if (fault == 7)
            wire[19] = wire[20] = 0;
        if (fault == 8)
        {
            wire[21] = 2;
            wire[22] = 0;
        }
        if (fault == 9)
        {
            wire[21] = kVlessAtypDomain;
            wire[22] = 3;
            wire[23] = 'x';
            wire[24] = 0;
            wire[25] = 'y';
        }
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
        if (fault == 3)
            twfRequire(auth_calls == 1, "unavailable account table must be handled by the profile lookup");
        if (fault < 4)
            twfRequire(f.fallback_inits == 1 && f.replay_len == n && ! memcmp(f.replay, wire, n) && f.down_len == 0,
                       "unauthenticated replay lost inspected bytes");
        else
            twfRequire(! lineIsAlive(f.line) && f.fallback_inits == 0, "authenticated malformed input fell back");
        end();
    }
    begin(false, true, 128);
    uint32_t n = request(wire, 0, false);
    sbuf_t  *b = bytes(wire + 8, 9, true, 320);
    sbufShiftLeft(b, 8);
    sbufWrite(b, wire, 8);
    tunnelUpstreamPayload(f.t, f.line, b);
    twfRequire(auth_calls == 1 && f.inits == 0, "mixed 17-byte credential was not authenticated");
    tunnelUpstreamPayload(f.t, f.line, bytes(wire + 17, n - 17, true, 320));
    twfRequire(auth_calls == 1 && f.inits == 1, "cached authentication repeated");
    end();
    begin(true, true, 128);
    request(wire, 0, false);
    wire[17] = 255;
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, 18, true, 320));
    twfRequire(lineIsAlive(f.line), "incomplete addons rejected early");
    memset(wire, 0, 255);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, 255, true, 320));
    twfRequire(! lineIsAlive(f.line) && f.fallback_inits == 0, "unsupported addons accepted");
    end();
}

static void testNoAuth(void)
{
    const char *settings = "{\"no-auth\":true}";
    twfSetCase("no-auth forwards arbitrary UUIDs for TCP and UDP without account state");
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        beginWithSettings(true, false, 128, settings);
        const vlessserver_tstate_t *ts = tunnelGetState(f.t);
        twfRequire(ts->no_auth && ts->users == NULL && ts->auth_client_node == NULL &&
                       ts->user_controller.instance == NULL,
                   "no-auth initialized account state");
        uint8_t  wire[320];
        uint32_t n = request(wire, 0, udp != 0);
        memset(wire + 1, udp ? 0x7f : 0, kWwUuidBytesLen);
        if (udp)
            n += frame(wire + n, "X", 1);
        else
            wire[n++] = 'X';
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, kVlessCredentialLen, false, 320));
        twfRequire(lineIsAlive(f.line) && f.inits == 0 && f.fallback_inits == 0,
                   "no-auth did not wait for the remaining request header");
        tunnelUpstreamPayload(f.t, f.line, bytes(wire + kVlessCredentialLen, n - kVlessCredentialLen, true, 320));
        twfRequire(lineIsAlive(f.line) && ! lineIsAuthenticated(f.line) && f.inits == 1 && f.fallback_inits == 0 &&
                       f.remote_count == udp && auth_calls == 0 && f.up_len == 1 && f.up[0] == 'X',
                   "no-auth rejected an arbitrary UUID or failed to forward anonymously");
        end();
    }

    twfSetCase("no-auth preserves VLESS fallback and malformed-request boundaries");
    beginWithSettings(true, false, 128, settings);
    uint8_t wire[320];
    request(wire, 0, false);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, kVlessCredentialLen - 1, false, 320));
    twfRequire(f.inits == 0 && f.fallback_inits == 1 && f.replay_len == kVlessCredentialLen - 1 &&
                   memoryEqual(f.replay, wire, f.replay_len),
               "no-auth changed short-credential fallback");
    end();

    beginWithSettings(true, false, 128, settings);
    uint32_t n                = request(wire, 0, false);
    wire[kVlessCommandOffset] = 0;
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, false, 320));
    twfRequire(! lineIsAlive(f.line) && f.inits == 0 && f.fallback_inits == 0 && f.finishes == 1,
               "no-auth accepted or replayed a malformed request");
    end();
}

static void testUdp(void)
{
    twfSetCase("fixed UDP target, exact extraction, fragments and reply framing");
    uint8_t *wire = memoryAllocate(65540), *body = memoryAllocate(65536);
    memset(body, 'P', 65536);
    for (unsigned split = 1; split < 6; ++split)
    {
        begin(false, false, 128);
        startUdp();
        uint32_t n = frame(wire, "ABCD", 4);
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, split, true, 320));
        twfRequire(f.calls_up == 0, "incomplete UDP emitted");
        tunnelUpstreamPayload(f.t, f.line, bytes(wire + split, n - split, true, 320));
        twfRequire(f.calls_up == 1 && f.up_len == 4 && ! memcmp(f.up, "ABCD", 4) && f.ports[0] == 443,
                   "UDP frame or fixed target changed");
        twfRequire(f.headroom >= bufferpoolGetLargeBufferPadding(f.env.pool), "UDP lost onward padding");
        end();
    }
    for (unsigned n = 1; n <= 65535; n = n == 1 ? 1500 : n == 1500 ? 65535 : 65536)
    {
        begin(false, false, 128);
        startUdp();
        uint32_t total = frame(wire, body, n);
        for (unsigned off = 0; off < total;)
        {
            unsigned count = min(n == 1500 ? 1U : 2048U, total - off);
            tunnelUpstreamPayload(f.t, f.line, bytes(wire + off, count, n != 1500, 320));
            requireUdpRetention();
            off += count;
        }
        twfRequire(f.calls_up == 1 && f.up_len == n && ! memcmp(f.up, body, n), "UDP fragment or maximum body lost");
        end();
    }
    begin(false, false, 128);
    startUdp();
    uint32_t n = frame(wire, "A", 1);
    n += frame(wire + n, "B", 1);
    wire[n++]  = 0;
    f.boundary = 3;
    f.action   = 1;
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
    twfRequire(f.calls_up == 2 && ! memcmp(f.up, "AB", 2), "Pause stopped accepted UDP batch");
    const uint8_t suffix[] = {1, 'C'};
    tunnelUpstreamPayload(f.t, f.line, bytes(suffix, 2, true, 320));
    twfRequire(f.calls_up == 3 && f.up[2] == 'C', "UDP incomplete suffix lost");
    for (unsigned pad = 0; pad <= 320; pad += 320)
    {
        tunnelDownstreamPayload(f.t, f.remotes[0], bytes("reply", 5, true, pad));
        twfRequire(! memcmp(f.down + f.down_len - 7, "\0\5reply", 7), "UDP reply prepend corrupted pipe");
    }
    size_t before = f.down_len;
    tunnelDownstreamPayload(f.t, f.remotes[0], bytes(body, 0, false, 0));
    twfRequire(f.down_len == before + 2 && ! memcmp(f.down + before, "\0\0", 2), "empty UDP reply lost its frame");
    before = f.down_len;
    tunnelDownstreamPayload(f.t, f.remotes[0], bytes(body, 65536, false, 0));
    twfRequire(f.down_len == before && lineIsAlive(f.remotes[0]), "oversized local reply changed drop policy");
    tunnelDownstreamPayload(f.t, f.remotes[0], bytes(body, 65535, false, 0));
    twfRequire(f.down_len == before + 65537, "maximum reply rejected");
    tunnelCloseFrom(f.next, f.remotes[0]);
    datagram(443, "D", 1, true);
    twfRequire(f.remote_count == 2 && f.ests == 1 && f.up[3] == 'D', "backend replacement lost Est latch or data");
    tunnelUpstreamPayload(f.t, f.line, bytes("\0\0", 2, true, 320));
    twfRequire(lineIsAlive(f.line) && f.calls_up == 5 && f.up_len == 4,
               "zero-length frame did not deliver one empty datagram");
    end();
    memoryFree(wire);
    memoryFree(body);
}

static void testUdpEmptyFrames(void)
{
    twfSetCase("empty UDP frames preserve datagram delivery, ordering and backend lifetime");
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        begin(false, false, 128);
        uint8_t  wire[320];
        uint32_t n = request(wire, 0, true);
        n += frame(wire + n, NULL, 0);
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, mode != 0, 320));
        twfRequire(lineIsAlive(f.line) && f.calls_up == 1 && f.up_len == 0 && f.remote_count == 1 && f.down_len == 0 &&
                       f.ports[0] == 443 && f.headroom >= bufferpoolGetLargeBufferPadding(f.env.pool),
                   "initial empty UDP frame lost its datagram, target or padding");

        tunnelUpstreamPayload(f.t, f.line, bytes("\0", 1, mode != 0, 320));
        twfRequire(lineIsAlive(f.line) && f.calls_up == 1, "incomplete empty-frame header emitted a datagram");
        tunnelUpstreamPayload(f.t, f.line, bytes("\0\0\0", 3, mode != 0, 320));
        twfRequire(lineIsAlive(f.line) && f.calls_up == 3 && f.up_len == 0,
                   "split or consecutive empty frames lost datagrams");

        const uint8_t batch[] = {0, 0, 0, 1, 'A', 0, 0, 0, 1, 'B', 0, 0};
        sbuf_t       *input   = bytes(batch + (mode == 2), sizeof(batch) - (mode == 2), mode != 0, 320);
        if (mode == 2)
        {
            sbufShiftLeft(input, 1);
            sbufWrite(input, batch, 1);
        }
        tunnelUpstreamPayload(f.t, f.line, input);
        twfRequire(lineIsAlive(f.line) && f.calls_up == 8 && f.up_len == 2 && ! memcmp(f.up, "AB", 2) &&
                       f.remote_count == 1 && f.finishes == 0,
                   "empty frames disrupted nonempty UDP boundaries or order");
        twfRequire(! tunnelInputHasItem(f.t, f.line, true) && ! lineInputCost(f.line, true).charge,
                   "empty frames retained parser bytes or buffers");

        tunnelCloseFrom(f.next, f.remotes[0]);
        tunnelUpstreamPayload(f.t, f.line, bytes("\0\0", 2, mode != 0, 320));
        twfRequire(lineIsAlive(f.line) && f.remote_count == 2 && f.calls_up == 9 && f.up_len == 2,
                   "empty UDP frame did not recreate its backend and deliver a datagram");
        datagram(443, "C", 1, mode != 0);
        twfRequire(f.remote_count == 2 && f.calls_up == 10 && f.up_len == 3 && ! memcmp(f.up, "ABC", 3),
                   "nonempty UDP after empty frames lost its backend or payload");
        end();
    }

    for (unsigned close = 0; close < 5; ++close)
    {
        begin(false, false, 128);
        startUdp();
        const uint8_t  batch[2 * 4097] = {0};
        const unsigned frames          = close ? 1500 : 4097;
        f.boundary                = 3;
        /* Independent backend loss retires the receiver. Source loss
         * waits behind every datagram submitted before that request. */
        f.action = close == 2 ? 8 : close == 1 ? 7 : close == 0 ? 1 : 0;
        tunnelUpstreamPayload(f.t, f.line, bytes(batch, frames * 2, false, 320));
        twfRequire(lineIsAlive(f.line) && tunnelInputHasItem(f.t, f.line, true) &&
                       (tunnelInputAwaitingResume(f.t, f.line, true) || tunnelFinishIsDeferred(f.t, f.line)),
                   "UDP batch did not retain the unread wire suffix through a yield");
        if (close == 3)
            f.action = 7;
        if (close == 4)
        {
            wloopRequestQuiesce(f.env.loop);
            wloopQuiesceNormalWork(f.env.loop);
            twfRequire(! wloopDeferPending(&f.env.worker.dispatch.wake), "Stop left a runnable backend parser");
            tunnelCloseFrom(f.prev, f.line);
        }
        drainWorker();
        /* A retired backend cancels only its own submitted batch. Source
         * Finish must drain all complete frames still on the wire cursor. */
        const unsigned expected = close == 2 ? 1 + frames - kVlessUdpBurst : close == 4 ? kVlessUdpBurst : frames;
        twfRequire(f.calls_up == expected && f.up_len == 0 && lineIsAlive(f.line) == (close == 0 || close == 2) &&
                       f.remote_count == (close == 2 ? 2U : 1U) && f.ests == 1,
                   "empty UDP batch ignored receiver retirement or the ordered suffix");
        end();
    }
}

static void testEmptyUdpReplies(void)
{
    twfSetCase("first empty UDP reply includes response and datagram headers before or after Est");
    for (unsigned early = 0; early < 2; ++early)
        for (unsigned mode = 0; mode < 3; ++mode)
        {
            begin(false, false, 128);
            f.auto_est = ! early;
            startUdp();
            line_t *backend = f.remotes[0];
            tunnelHoldPressure(f.prev, f.line, false);
            tunnelDownstreamPayload(f.t, backend, bytes("", 0, mode != 0, mode == 1 ? 320 : 0));
            twfRequire(lineIsAlive(f.line) && lineIsAlive(backend) && f.calls_down == 1 && f.down_len == 4 &&
                           ! memcmp(f.down, "\0\0\0\0", 4) && ! f.last_splice && f.ests == ! early,
                       "first empty UDP reply lost combined headers, waited for Est or used a pipe body");
            tunnelDownstreamEst(f.t, backend);
            tunnelDownstreamEst(f.t, backend);
            tunnelReleaseInput(f.prev, f.line, false);
            twfRequire(f.ests == 1 && f.calls_down == 1 && f.down_len == 4,
                       "Est or Resume duplicated the first empty UDP reply");
            tunnelDownstreamPayload(f.t, backend, bytes("", 0, mode != 0, mode == 1 ? 320 : 0));
            tunnelDownstreamPayload(f.t, backend, bytes("R", 1, mode != 0, 320));
            twfRequire(f.calls_down == 3 && f.down_len == 9 && ! memcmp(f.down, "\0\0\0\0\0\0\0\1R", 9),
                       "later empty or nonempty UDP reply repeated response metadata or lost ordering");
            end();
        }
}

static void testReentry(void)
{
    twfSetCase("Init, Est, payload reentry and exact-line close");
    uint8_t wire[512];
    for (unsigned fallback = 0; fallback < 2; ++fallback)
        for (unsigned boundary = 1; boundary <= 3; ++boundary)
        {
            begin(fallback, false, 128);
            unsigned n = request(wire, 0, false);
            wire[n++]  = 'A';
            if (fallback)
                wire[0] = 1;
            f.boundary = boundary;
            f.action   = 5;
            tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
            if (fallback)
                discard wloopProcessEvents(f.env.loop, 0);
            twfRequire(fallback ? f.replay_len == n + 1 && f.replay[n] == 'C'
                                : f.up_len == 2 && ! memcmp(f.up, "AC", 2),
                       "nested input overtook original");
            end();
        }
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned boundary = 1; boundary <= 5; ++boundary)
        {
            begin(false, false, 128);
            f.boundary = boundary;
            f.action   = 7;
            unsigned n = request(wire, 0, udp);
            if (udp)
                n += frame(wire + n, "A", 1);
            else
                wire[n++] = 'A';
            if (boundary == 5)
                tunnelHoldPressure(f.prev, f.line, false);
            tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
            if (boundary == 4)
                tunnelDownstreamPayload(f.t, udp ? f.remotes[0] : f.line, bytes("reply", 5, true, 320));
            twfRequire(! lineIsAlive(f.line), "callback close left client alive");
            end();
        }
    begin(true, false, 128);
    ((vlessserver_tstate_t *) tunnelGetState(f.t))->fallback_replay_config.delay_ms = 7;
    f.boundary                                                                    = 1;
    f.action                                                                      = 7;
    tunnelUpstreamPayload(f.t, f.line, bytes("probe", 5, true, 320));
    twfRequire(! lineIsAlive(f.line) && f.calls_fallback == 1 && f.branch_finishes == 1 && f.replay_len == 5,
               "queued source Finish did not flush the initialized branch once");
    end();
}

static void testFallbackReceiverPressure(void)
{
    twfSetCase("fallback preserves current receiver pressure across Init");
    const unsigned actions[] = {0, 3, 4}; /* None, Pause, Pause then Resume during Init. */
    for (unsigned paused = 0; paused < 2; ++paused)
        for (unsigned i = 0; i < sizeof(actions) / sizeof(actions[0]); ++i)
        {
            begin(true, false, 128);
            if (paused)
                tunnelHoldPressure(f.prev, f.line, false);
            twfRequire(f.pauses == 0, "receiver Pause escaped before fallback Init");
            f.boundary = 1;
            f.action   = actions[i];
            tunnelUpstreamPayload(f.t, f.line, bytes("probe", 5, true, 320));
            bool expected = actions[i] == 3 || (actions[i] == 0 && paused);
            twfRequire(tunnelConsumerPaused(f.fallback, f.line, false) == expected,
                       "fallback backend received stale or missing receiver pressure after Init");
            twfRequire(tunnelConsumerPaused(f.t, f.line, false) == expected,
                       "fallback receiver pressure state did not follow nested callbacks");
            if (expected)
            {
                tunnelReleaseInput(f.prev, f.line, false);
                twfRequire(! tunnelConsumerPaused(f.fallback, f.line, false),
                           "fallback did not release receiver pressure");
            }
            end();
        }

    for (unsigned action = 7; action <= 8; ++action)
    {
        begin(true, false, 128);
        tunnelHoldPressure(f.prev, f.line, false);
        f.boundary = 5;
        f.action   = action; /* Close from either side on observing the inherited hold. */
        tunnelUpstreamPayload(f.t, f.line, bytes("probe", 5, true, 320));
        /* Source Finish may flush one final admitted batch outside Init;
         * backend Finish must receive neither replay nor reflected Finish. */
        unsigned final_batch = action == 7 ? 1 : 0;
        twfRequire(! lineIsAlive(f.line) && f.calls_fallback == final_batch && f.branch_finishes == final_batch,
                   "fallback did not settle receiver-Pause closure exactly once");
        end();
    }
}

static void testTruncatedWire(void)
{
    twfSetCase("wire Finish rejects a partial UDP header and a completely missing body");
    for (unsigned body = 0; body < 2; ++body)
    {
        begin(false, false, 128);
        startUdp();
        uint8_t        wire[320];
        const uint32_t length = frame(wire, "Z", 1);
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, body ? length - 1 : 1, true, 320));
        twfRequire(tunnelInputHasItem(f.t, f.line, true) && ! tunnelInputHeld(f.t, f.line, true),
                   "partial UDP frame blocked its only producer");
        tunnelCloseFrom(f.prev, f.line);
        drainWorker();
        twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! f.calls_up && ! lineInputCost(f.line, true).charge,
                   "truncated frame reached a backend or completed normally");
        end();
    }
}

static void testLimits(void)
{
    twfSetCase("transactional byte/charge budgets and parser settlement");
    uint8_t *data = memoryAllocateZero((2 * kTunnelPayloadHandoffBytes + kVlessMaxUdpFrame) + 512);
    for (unsigned direction = 0; direction < 2; ++direction)
        for (unsigned entries = 0; entries < 2; ++entries)
        {
            begin(direction == 0, false, 128);
            if (direction == 0)
            {
                ((vlessserver_tstate_t *) tunnelGetState(f.t))->fallback_replay_config.delay_ms = 7;
                tunnelUpstreamPayload(f.t, f.line, bytes("", 0, false, 320));
            }
            else
            {
                f.boundary          = 2;
                f.action            = 16;
                f.admission_entries = entries ? 1024 : 1;
                f.admission_bytes   = entries ? 0 : (2 * kTunnelPayloadHandoffBytes) - 1;
                unsigned n = request(data, 0, false);
                tunnelUpstreamPayload(f.t, f.line, bytes(data, n, false, 320));
                drainWorker();
                twfRequire(f.action == 0 && lineIsAlive(f.line) && f.calls_down == (entries ? 0U : 3U) &&
                               f.down_len == (entries ? 0U : (2 * kTunnelPayloadHandoffBytes) + 2),
                           "queued replies lost a body, repeated the header or closed the line");
                end();
                continue;
            }
            buffer_budget_t budget;
            bufferbudgetInit(&budget, (buffer_budget_cost_t) {2 * kTunnelPayloadHandoffBytes, kLinePayloadLimit});
            twfRequire(lineTryRebindBudget(f.t, f.line, true, &budget, SIZE_MAX), "bind delayed replay budget");
            for (unsigned i = 0; i < (entries ? 1024 : 1); ++i)
            {
                sbuf_t *b = bytes(data, entries ? 0 : (2 * kTunnelPayloadHandoffBytes), false, 320);
                tunnelUpstreamPayload(f.t, f.line, b);
            }
            twfRequire(lineIsAlive(f.line) &&
                           tunnelInputBytes(f.t, f.line, true) == (entries ? 0 : 2 * kTunnelPayloadHandoffBytes) &&
                           bufferbudgetGetUsage(&budget).bytes == tunnelInputBytes(f.t, f.line, true),
                       "delayed replay lost its exact input charge");
            tunnelUpstreamPayload(f.t, f.line, bytes(data, entries ? 0 : 1, false, 320));
            twfRequire(entries ? lineIsAlive(f.line) && ! bufferbudgetGetUsage(&budget).charge
                               : ! lineIsAlive(f.line) && f.line->aborting,
                       "empty delayed inputs retained a charge or the line accepted a byte over its budget");
            end();
        }
    begin(false, false, 128);
    f.boundary                 = 2;
    f.action                   = 16;
    f.admission_entries        = 1;
    f.admission_bytes          = (2 * kTunnelPayloadHandoffBytes);
    const unsigned request_len = request(data, 0, false);
    tunnelUpstreamPayload(f.t, f.line, bytes(data, request_len, false, 320));
    drainWorker();
    twfRequire(lineIsAlive(f.line) && f.calls_down == 3 && f.down_len == (2 * kTunnelPayloadHandoffBytes) + 3 &&
                   ! f.branch_finishes && ! f.finishes,
               "a second valid reply was charged to the first response limit");
    end();
    begin(false, false, 128);
    startUdp();
    /* A blocked backend keeps the wire suffix and later queued inputs
     * on one binding. The next fresh byte must exceed that binding. */
    tunnelHoldUpstreamInput(f.next, f.remotes[0]);
    const size_t    limit = 2 * kTunnelPayloadHandoffBytes + kVlessMaxUdpFrame;
    buffer_budget_t budget;
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {limit, kLinePayloadLimit});
    twfRequire(lineTryRebindBudget(f.t, f.line, true, &budget, SIZE_MAX), "bind wire budget");
    memoryZero(data, limit);
    tunnelUpstreamPayload(f.t, f.line, bytes(data, 2 * kVlessUdpBurst + 1, false, 320));
    twfRequire(! tunnelInputAwaitingResume(f.t, f.line, true) && tunnelInputBytes(f.t, f.line, true) == 1 &&
                   ! tunnelNotifyPending(f.t, f.remotes[0], true, kNotifyCapacity),
               "partial UDP length waited for backend capacity");
    tunnelUpstreamPayload(f.t, f.line, bytes(data, 1, true, 320));
    twfRequire(tunnelInputAwaitingResume(f.t, f.line, true) && tunnelInputBytes(f.t, f.line, true) == 2 &&
                   tunnelNotifyPending(f.t, f.remotes[0], true, kNotifyCapacity),
               "complete empty UDP frame did not park behind the full backend");
    tunnelUpstreamPayload(f.t, f.line, bytes(data, limit - 2, false, 320));
    twfRequire(lineIsAlive(f.line) && lineInputCost(f.line, true).bytes == limit &&
                   lineQueuedCost(f.line, true).bytes == limit - 2,
               "delivered and queued wire bytes did not share the exact limit");
    tunnelUpstreamPayload(f.t, f.line, bytes(data, 1, false, 320));
    drainWorker();
    twfRequire(! lineIsAlive(f.line) && f.line->aborting, "wire overflow accepted");
    bufferbudgetAssertEmpty(&budget);
    end();
    begin(false, false, 128);
    unsigned n = request(data, 0, false);
    tunnelUpstreamPayload(f.t, f.line, bytes(data, 17, true, 320));
    twfRequire(tunnelInputBytes(f.t, f.line, true) == 17 && lineInputCost(f.line, true).bytes == 17,
               "credential prefix charge lost");
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {17, kLinePayloadLimit});
    twfRequire(lineTryRebindBudget(f.t, f.line, true, &budget, SIZE_MAX), "bind partial request");
    tunnelUpstreamPayload(f.t, f.line, bytes(data + 17, 1, true, 320));
    twfRequire(! lineIsAlive(f.line) && f.line->aborting, "charge refusal did not settle partial parser");
    bufferbudgetAssertEmpty(&budget);
    end();
    /* The original body precedes each input queued during branch Init. */
    for (unsigned entries = 0; entries < 2; ++entries)
    {
        begin(false, false, 128);
        n                    = request(data, 0, false);
        data[n++]            = 'A';
        f.boundary           = 1;
        f.action             = 12;
        f.admission_entries  = entries ? 1023 : 1;
        f.admission_bytes    = entries ? 0 : (2 * kTunnelPayloadHandoffBytes) - 1;
        tunnelUpstreamPayload(f.t, f.line, bytes(data, n, true, 320));
        drainWorker();
        twfRequire(lineIsAlive(f.line) && f.calls_up == f.admission_entries + 2 && f.up[0] == 'A' &&
                       f.up_len == (entries ? 1U : (2 * kTunnelPayloadHandoffBytes) + 1) &&
                       (entries || f.up[f.up_len - 1] == 'Z'),
                   "startup lost the original body or changed queued input order");
        end();
    }
    memoryFree(data);
}

static void testRepresentationsAndPipePressure(void)
{
    twfSetCase("prefix-only requests, opaque large pipe bodies and complete helper fallback");
    uint8_t wire[8192], body[6000];
    memset(body, 'Q', sizeof(body));
    begin(false, false, 128);
    unsigned n = request(wire, 3, false);
    sbuf_t  *b = bytes("", 0, true, 320);
    sbufShiftLeft(b, n);
    sbufWrite(b, wire, n);
    tunnelUpstreamPayload(f.t, f.line, b);
    twfRequire(f.inits == 1 && f.parser_reads == 0, "prefix-only request accessed pipe metadata");
    end();
    begin(false, false, 128);
    n = request(wire, 0, false);
    memcpy(wire + n, body, 2048);
    b = bytes(wire, n + 2048, true, 320);
    tunnelUpstreamPayload(f.t, f.line, b);
    twfRequire(f.up_len == 2048 && ! memcmp(f.up, body, 2048) && f.parser_reads == (WW_HAVE_SPLICE ? n : 0),
               "large TCP body was read by parser");
#if WW_HAVE_SPLICE
    twfRequire(f.last == b && f.last_splice, "transferable pipe body replaced");
#endif
    end();
    for (unsigned fault = 0; fault < 3; ++fault)
    {
        begin(false, false, 128);
        startUdp();
        n = frame(wire, body, sizeof(body));
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, 3000, true, 320));
        b = bytes(wire + 3000, n - 3000, true, 320);
        if (fault == 0)
            held_pipes = testSpliceInventoryHoldAvailable(getCurrentWorkerBufferPool());
        splice_faults.pressure           = fault == 1;
        splice_faults.immediate_pressure = fault == 2;
        tunnelUpstreamPayload(f.t, f.line, b);
        twfRequire(f.up_len == sizeof(body) && ! memcmp(f.up, body, sizeof(body)), "UDP helper fallback lost bytes");
#if WW_HAVE_SPLICE
        twfRequire(! f.last_splice, "pipe refusal/pressure did not select ordinary fallback");
        if (fault == 0)
            twfRequire(held_pipes.count != 0, "inventory exhaustion not exercised");
        if (fault == 1)
            twfRequire(splice_faults.moves >= 2, "positive-short then pressure not exercised");
        if (fault == 2)
            twfRequire(splice_faults.pressure_refusals != 0, "immediate transfer pressure not exercised");
#endif
        end();
    }
    begin(true, false, 128);
    ((vlessserver_tstate_t *) tunnelGetState(f.t))->fallback_replay_config.delay_ms = 7;
    tunnelUpstreamPayload(f.t, f.line, bytes("probe", 5, true, 320));
    tunnelHoldPressure(f.fallback, f.line, true);
    tunnelUpstreamPayload(f.t, f.line, bytes("-tail", 5, false, 320));
    fallbackFinishDriveDelayedTask();
    twfRequire(! f.calls_fallback && ! g_fallback_finish_task.pending, "due batch crossed Pause or retried its timer");
    tunnelReleaseInput(f.fallback, f.line, true);
    twfRequire(f.calls_fallback == 1 && f.replay_len == 10 && ! memcmp(f.replay, "probe-tail", 10) &&
                   f.last_splice == (WW_HAVE_SPLICE != 0) && ! g_fallback_finish_task.pending,
               "Resume lost a due batch, reordered its FIFO or changed its representation");
    end();
    begin(true, false, 128);
    ((vlessserver_tstate_t *) tunnelGetState(f.t))->fallback_replay_config.delay_ms = 7;
    tunnelUpstreamPayload(f.t, f.line, bytes("probe", 5, true, 320));
    tunnelHoldPressure(f.fallback, f.line, true);
    end();
    twfRequire(f.calls_fallback == 1 && f.replay_len == 5 && ! memcmp(f.replay, "probe", 5) &&
                   f.last_splice == (WW_HAVE_SPLICE != 0),
               "source Finish lost the accepted paused fallback batch or its representation");
}

static void testUdpNestedRetention(void)
{
    twfSetCase("nested UDP fragments compact behind the active suffix without losing FIFO");
    begin(false, false, 128);
    startUdp();
    uint8_t body[1500], wire[1600];
    for (unsigned i = 0; i < sizeof(body); ++i)
        body[i] = (uint8_t) i;
    const uint32_t first = frame(wire, "A", 1);
    const uint32_t total = first + frame(wire + first, body, sizeof(body));
    const uint32_t split = total - sizeof(body) + 1U;
    f.boundary           = 3;
    f.action             = 15;
    f.nested             = bytes(wire + split, total - split, false, 320);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, split, false, 320));
    drainWorker();
    twfRequire(f.calls_up == 2 && f.up_len == sizeof(body) + 1U && f.up[0] == 'A' &&
                   memoryEqual(f.up + 1, body, sizeof(body)),
               "nested UDP compaction reordered the active suffix or fragmented body");
    requireUdpRetention();
    end();
}

static void testShutdownAdmission(void)
{
    twfSetCase("pending shutdown preserves the final turn and owner cleanup settles all selected branches");
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        begin(true, false, 128);
        uint8_t  wire[320];
        uint32_t n = request(wire, 0, mode == 1);
        if (mode == 2)
            wire[0] = 1; // An unsupported version would normally select fallback.
        wloopRequestQuiesce(f.env.loop);
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
        if (mode == 1 && lineIsAlive(f.line))
            datagram(1001, "A", 1, true);
        twfRequire(f.inits + f.fallback_inits == 1, "late request did not exercise its selected branch");
        wloopQuiesceNormalWork(f.env.loop);
        end();
        twfRequire(! f.branch_finishes && f.branch_aborts == f.inits + f.fallback_inits,
                   "cleanup did not settle every initialized direction exactly once");
    }

    begin(false, false, 128);
    uint8_t  wire[320];
    uint32_t n = request(wire, 0, false);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
    wloopRequestQuiesce(f.env.loop);
    tunnelUpstreamPayload(f.t, f.line, bytes("final", 5, true, 320));
    tunnelDownstreamPayload(f.t, f.line, bytes("reply", 5, true, 320));
    twfRequire(lineIsAlive(f.line) && f.up_len == 5 && f.down_len == 7 && f.inits == 1,
               "shutdown suppressed existing TCP forwarding or its response header");
    wloopQuiesceNormalWork(f.env.loop);
    end();

    begin(false, false, 128);
    startUdp();
    datagram(1001, "A", 1, true);
    wloopRequestQuiesce(f.env.loop);
    datagram(1001, "B", 1, true);
    twfRequire(lineIsAlive(f.line) && f.calls_up == 2 && f.inits == 1, "shutdown suppressed an existing UDP backend");
    tunnelCloseFrom(f.next, f.remotes[0]);
    twfRequire(lineIsAlive(f.line) && ! lineIsAlive(f.remotes[0]), "backend Finish lost ownership");
    datagram(1001, "C", 1, true);
    twfRequire(lineIsAlive(f.line) && f.inits == 2 && f.remote_count == 2 && f.calls_up == 3 && f.up_len == 3 &&
                   memoryEqual(f.up, "ABC", 3),
               "late UDP payload did not complete its replacement backend handoff");
    wloopQuiesceNormalWork(f.env.loop);
    end();
    twfRequire(! f.branch_finishes && f.branch_aborts == 1,
               "Stop missed the replacement or reflected a backend Finish");
}

int main(void)
{
    twfRequire(wCryptoGlobalInit() == kWCryptoOk, "crypto init failed");
    twfRequire(globalstateInitializeSecureRandom(), "secure random initialization failed");
    twfRequire(frandGlobalInit(), "random initialization failed");
    twfSetCase("VLESS segmented credential warnings are limited per instance");
    checkAuthWarnings("segmented UUID", beginWarningInstance, checkSegmentWarning, end);
    testServerSettings();
    testProxyServerTopology(nodeVlessServerGet(), vlessserverTunnelDescribe);
    testLocalUsers();
    testUdpSourceIdentity();
    testUdpPressureRelease();
    testOrdinaryResponsePadding();
    testFirstResponse();
    testResponseOrdering();
    testShutdownAdmission();
    testFallbackReceiverPressure();
    testRepresentationsAndPipePressure();
    testRequests();
    testCredentialSnapshots();
    testAuthentication();
    testNoAuth();
    testUdp();
    testUdpNestedRetention();
    testUdpEmptyFrames();
    testEmptyUdpReplies();
    testReentry();
    testFallback();
    testFallbackLocalReplies();
    testTruncatedWire();
    testLimits();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    puts("vlessserver splice tests passed");
    return 0;
}
