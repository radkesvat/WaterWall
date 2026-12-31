/* The previous mock owns the inbound line. The server owns its UDP backends.
 * Keep client, backend and fallback Finish checks separate during reentrant delivery.
 * The no-splice target exercises ordinary fallback without the pipe wrappers.
 * CTest: waterwall.trojanserver_splice_unit and waterwall.trojanserver_no_splice_unit
 */
#include "AuthenticationClient/interface.h"
#include "TrojanServer/interface.h"
#include "TrojanServer/internal.h"
#include "fixtures/protocols/flow_probe.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

#include "fixtures/protocols/fallback_finish_lifetime_fixture.h"
#include "fixtures/protocols/proxy_splice_faults.h"
#include "fixtures/protocols/splice_source.h"

typedef trojanserver_tstate_t proxy_server_state_t;
#include "fixtures/protocols/proxy_server_topology.h"

static test_splice_inventory_hold_t held_pipes;

static bool     count_domain_allocations;
static unsigned domain_allocations;
void           *__real_memoryAllocate(size_t);
void           *__wrap_memoryAllocate(size_t);
void           *__wrap_memoryAllocate(size_t size)
{
    if (size == UINT8_MAX + 1U && count_domain_allocations)
        ++domain_allocations;
    return __real_memoryAllocate(size);
}

static unsigned              auth_calls;
static bool                  auth_available = true, auth_match = true;
bool                         __wrap_authenticationclientCanAuthenticate(tunnel_t *t);
bool                         __wrap_authenticationclientCanAuthenticate(tunnel_t *t)
{
    discard t;
    return auth_available;
}
bool __wrap_authenticationclientGetUserBySHA224WithProfile(tunnel_t *t, const uint8_t *hash, user_handle_t *handle,
                                                           authenticationclient_user_profile_t *profile);
bool __wrap_authenticationclientGetUserBySHA224WithProfile(tunnel_t *t, const uint8_t *hash, user_handle_t *handle,
                                                           authenticationclient_user_profile_t *profile)
{
    discard t;
    discard hash;
    ++auth_calls;
    if (! auth_match)
        return false;
    userHandleSet(handle, 1, 42);
    profile->name     = stringDuplicate("alice");
    profile->password = stringDuplicate("test");
    return true;
}

typedef struct fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    tunnel_chain_t  *chain;
    node_t           metadata;
    tunnel_t        *t, *prev, *next, *fallback;
    line_t          *line, *remotes[128];
    line_t          *expected_remote;
    const uint8_t   *identity_wire;
    bool             rewrite_destination;
    unsigned remote_count, inits, ests, finishes, branch_finishes, fallback_inits, branch_cleanups, branch_aborts;
    unsigned         calls_up, calls_down, calls_fallback, pauses, resumes;
    unsigned         action, boundary;
    sbuf_t          *nested;
    unsigned         admission_entries;
    uint32_t         admission_bytes;
    bool             queue_extra;
    bool             auto_est, down_paused, database;
    uint8_t          up[3 * 1024 * 1024], down[3 * 1024 * 1024], replay[3 * 1024 * 1024];
    size_t           up_len, down_len, replay_len, parser_reads;
    sbuf_t          *last;
    bool             last_splice;
    uint16_t         headroom;
    uint16_t         ports[8192];
} fixture_t;
static fixture_t f;
static uint8_t   hash_hex[56];
static sbuf_t   *bytes(const void *data, uint32_t n, bool pipe, uint16_t padding)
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
static uint32_t address(uint8_t *out, unsigned form, uint16_t port)
{
    uint32_t n;
    if (form == 0)
    {
        out[0] = 1;
        out[1] = 127;
        out[2] = out[3] = 0;
        out[4]          = 1;
        n               = 5;
    }
    else if (form == 1)
    {
        out[0] = 4;
        memset(out + 1, 0, 16);
        out[16] = 1;
        n       = 17;
    }
    else
    {
        out[0] = 3;
        out[1] = form == 2 ? 1 : 255;
        memset(out + 2, 'a', out[1]);
        n = 2 + out[1];
    }
    out[n++] = (uint8_t) (port >> 8);
    out[n++] = (uint8_t) port;
    return n;
}
static uint32_t request(uint8_t *out, unsigned form, bool udp)
{
    memoryCopy(out, hash_hex, 56);
    out[56]    = '\r';
    out[57]    = '\n';
    out[58]    = udp ? 3 : 1;
    uint32_t n = 59 + address(out + 59, form, udp ? 0 : 443);
    out[n++]   = '\r';
    out[n++]   = '\n';
    return n;
}
static uint32_t frame(uint8_t *out, unsigned form, uint16_t port, const void *body, uint32_t len)
{
    uint32_t n = address(out, form, port);
    out[n++]   = (uint8_t) (len >> 8);
    out[n++]   = (uint8_t) len;
    out[n++]   = '\r';
    out[n++]   = '\n';
    if (body != NULL && len != 0)
        memoryCopy(out + n, body, len);
    return n + len;
}
static void requireUdpRetention(void)
{
    twfRequire(lineIsAlive(f.line) && lineInputCost(f.line, true).charge <= kLinePayloadLimit,
               "UDP retained fragmented input beyond its storage compaction thresholds");
}
/* A resolved signal lets the mock at the opposite endpoint initiate
 * its own managed close, including when a sibling is active. */
static input_result_t loseEndpoint(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(l, trigger);
    tunnelCloseFrom(t, l);
    return kInputReady;
}

static void drainWorker(void)
{
    for (unsigned i = 0; i < 256; ++i)
    {
        const trojanserver_lstate_t *ls = lineGetState(f.line, f.t);
        bool                         pending = lineRunnableEventCount(f.line) != 0 ||
                       (ls->waiting_for_creator || tunnelNotifyPending(f.t, f.line, true, kNotifyTurn)) ||
                       wloopDeferPending(&f.env.worker.dispatch.wake);
        for (unsigned j = 0; j < f.remote_count; ++j)
            pending |= lineRunnableEventCount(f.remotes[j]) != 0;
        if (! pending)
            return;
        discard wloopProcessEvents(f.env.loop, 0);
    }
    twfRequire(false, "Trojan fixture did not settle the worker FIFO or parser wake");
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
        tunnelDownstreamPayload(f.t, l, bytes("Z", 1, true, 320));
    if (action == 7)
    {
        if (self == f.prev)
            tunnelCloseFrom(self, f.line);
        else
            tunnelUpstreamPayload(f.prev, f.line, bufferpoolGetSmallBuffer(lineGetBufferPool(f.line)));
    }
    if (action == 8)
    {
        if (self == f.prev)
            tunnelDownstreamPayload(
                f.fallback_inits ? f.fallback : f.next, l, bufferpoolGetSmallBuffer(lineGetBufferPool(l)));
        else
            tunnelCloseFrom(self, l);
    }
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
        if (f.queue_extra)
        {
            sbuf_t *extra = twfTrackAcquired(sbufCreateWithPadding(kLinePayloadLimit, 320));
            sbufSetLength(extra, f.admission_bytes ? 1 : 0);
            tunnelUpstreamPayload(f.t, f.line, extra);
        }
        twfRequire(lineCanStartWork(f.line, f.t) == ! f.queue_extra && f.calls_up == 0 &&
                       lineRunnableEventCount(f.line) >= f.admission_entries,
                   "unexpected branch Init admission or delivery before return");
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
    if (action == 14)
    {
        for (unsigned repeat = 0; repeat < 2; ++repeat)
        {
            tunnelHoldPressure(f.prev, l, false);
            tunnelHoldPressure(f.fallback_inits ? f.fallback : f.next, l, true);
        }
        for (unsigned repeat = 0; repeat < 2; ++repeat)
        {
            tunnelReleaseInput(f.prev, l, false);
            tunnelReleaseInput(f.fallback_inits ? f.fallback : f.next, l, true);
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
            if (f.identity_wire != NULL)
                twfRequire(l == (f.expected_remote ? f.expected_remote : f.remotes[f.remote_count - 1]),
                           "UDP payload selected the wrong original destination");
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
    ++f.branch_cleanups;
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
    if (t != f.prev)
        twfRequire(l != f.line || ! ((trojanserver_lstate_t *) lineGetState(l, f.t))->paused_remotes,
                   "UDP Pause used uninitialized client next state");
    ++f.pauses;
    act(t, 5, l);
}
static void onResume(tunnel_t *t, line_t *l)
{
    discard t;
    ++f.resumes;
    act(t, 6, l);
}
static void onInit(tunnel_t *t, line_t *l)
{
    twfRequire(tunnelIsEnabledForLine(f.t, l), "server turned transparent before backend Init completed");
    if (t == f.fallback)
    {
        ++f.fallback_inits;
        twfRequire(! lineIsAuthenticated(l), "fallback received protected credentials");
    }
    else
    {
        ++f.inits;
        const trojanserver_tstate_t *ts = tunnelGetState(f.t);
        if (! ts->no_auth)
        {
            const char *username = f.database ? "alice" : ts->users[0].username;
            twfRequire(lineHasAuthenticatedCredentials(l, username, "test") &&
                           (username != NULL || lineGetAuthenticatedUsername(l) == NULL),
                       "protected branch lost credentials");
            if (f.database)
                twfRequire(lineGetCurrentUser(l)->user_id == 42, "database user handle lost");
        }
        if (l != f.line)
        {
            twfRequire(f.remote_count < 128, "backend fixture full");
            lineRef(l);
            f.remotes[f.remote_count++]                   = l;
            trojanserver_lstate_t *remote                 = lineGetState(l, f.t);
            if (remote->phase == kTrojanServerPhaseClosing)
                twfRequire(remote->client_line == NULL && ! lineCanStartWork(l, f.t) &&
                               ! lineCanStartWork(f.line, f.t) && remote->remote_key != NULL,
                           "queued Init lost its prepared state during carrier teardown");
            else
            {
                trojanserver_lstate_t                 *client = lineGetState(f.line, f.t);
                const trojanserver_remote_map_t_value *entry =
                    trojanserver_remote_map_t_get(&client->udp_remote_lines, remote->remote_key);
                twfRequire(remote->client_line == f.line && entry != NULL && entry->second == l,
                           "backend Init preceded complete association publication");
            }
            const address_context_t *source        = lineGetSourceAddressContext(l);
            const address_context_t *client_source = lineGetSourceAddressContext(f.line);
            twfRequire(
                lineGetRoutingContext(l)->local_listener_port == lineGetRoutingContext(f.line)->local_listener_port &&
                    lineGetRoutingContext(l)->peer_source_port == lineGetRoutingContext(f.line)->peer_source_port,
                "UDP backend Init lost the listener or peer port");
            if (addresscontextIsIp(client_source))
                twfRequire(addresscontextIsIp(source) &&
                               ipAddrEqualsExact(&source->ip_address, &client_source->ip_address) &&
                               source->port == client_source->port && source->proto_tcp == client_source->proto_tcp &&
                               source->proto_udp == client_source->proto_udp,
                           "UDP backend source identity missing before Init");
            const address_context_t *destination = lineGetDestinationAddressContext(l);
            twfRequire(destination->proto_udp && ! destination->proto_tcp,
                       "UDP backend destination protocol changed before Init");
            if (f.identity_wire != NULL)
            {
                const uint8_t     *wire    = f.identity_wire;
                address_context_t *ctx     = lineGetDestinationAddressContext(l);
                const unsigned     length  = wire[0] == 1 ? 4 : wire[0] == 4 ? 16 : wire[1];
                const unsigned     offset  = wire[0] == 3 ? 2 : 1;
                const void        *address = wire[0] == 3   ? (const void *) ctx->domain
                                             : wire[0] == 1 ? (const void *) &ctx->ip_address.u_addr.ip4.addr
                                                            : (const void *) &ctx->ip_address.u_addr.ip6;
                twfRequire((wire[0] == 1   ? addresscontextIsIpv4(ctx)
                            : wire[0] == 4 ? addresscontextIsIpv6(ctx)
                                           : addresscontextIsDomain(ctx)) &&
                               (wire[0] != 3 || ctx->domain_len == length) &&
                               memoryEqual(address, wire + offset, length) &&
                               ctx->port == ((uint16_t) wire[offset + length] << 8 | wire[offset + length + 1]),
                           "Init received a different destination");
            }
            if (f.rewrite_destination)
                addresscontextSetIpAddressPort(lineGetDestinationAddressContext(l), "203.0.113.9", 444);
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
    if (lineIsAlive(l) && ((trojanserver_lstate_t *) lineGetState(l, f.t))->phase != kTrojanServerPhaseClosing &&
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
    f.metadata           = nodeTrojanServerGet();
    f.metadata.hash_next = 1;
    f.metadata.next      = (char *) "next";
    f.metadata.node_settings_json = cJSON_Parse(settings);
    f.t             = trojanserverTunnelCreate(&f.metadata);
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
    trojanserver_tstate_t *ts                                     = tunnelGetState(f.t);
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
    beginWithSettings(fallback, database, pool, "{\"users\":[{\"username\":\"alice\",\"password\":\"test\"}]}");
}

static void requireTcpTransparent(void)
{
    twfRequire(tunnelIsTransparentForLine(f.t, f.line) && ! lineCanStartWork(f.line, f.t),
               "completed TCP startup did not retain an attached transparent slot");
    twfRequireLineStateZeroed(f.line, f.t, "TCP protocol cleanup retained startup state");
    const trojanserver_tstate_t *ts = tunnelGetState(f.t);
    if (ts->no_auth)
        return;
    const char *username = f.database ? "alice" : ts->users[0].username;
    twfRequire(lineHasAuthenticatedCredentials(f.line, username, "test") &&
                   (username != NULL || lineGetAuthenticatedUsername(f.line) == NULL),
               "TCP protocol cleanup lost line-owned credentials");
    if (f.database)
        twfRequire(lineGetCurrentUser(f.line)->user_id == 42, "TCP protocol cleanup lost database user handle");
}
static void end(void)
{
    f.action = 0;
    if (lineIsAlive(f.line))
    {
        if (f.inits != 0 && f.remote_count == 0 && f.fallback_inits == 0)
            requireTcpTransparent();
        else
            twfRequire(tunnelIsEnabledForLine(f.t, f.line), "UDP, fallback or incomplete request lost protocol state");
        tunnelCloseFrom(f.prev, f.line);
    }
    if (g_fallback_finish_task.pending)
        fallbackFinishDriveDelayedTask();
    drainWorker();
    twfRequireLineStateZeroed(f.line, f.t, "client state survived close");
    twfRequire(twfLineRefCount(f.line) == 1, "association leaked a reference");
    twfReleaseObservedLine(f.line);
    for (unsigned i = 0; i < f.remote_count; ++i)
    {
        twfRequire(! lineTunnelIsAttached(f.remotes[i], f.t), "retired backend still attached");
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
    uint32_t len = frame(wire, 0, port, data, n);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, len, pipe && len <= 4096, 320));
}

static void identityDatagram(const uint8_t *address, size_t length, line_t *expected)
{
    uint8_t wire[264];
    memoryCopy(wire, address, length);
    wire[length]      = 0;
    wire[length + 1]  = 1;
    wire[length + 2]  = '\r';
    wire[length + 3]  = '\n';
    wire[length + 4]  = 'X';
    f.identity_wire   = address;
    f.expected_remote = expected;
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, (uint32_t) length + 5, true, 320));
}

static void testServerSettings(void)
{
    twfSetCase("server constructor validates optional fields before narrowing");
    begin(false, false, 128);
    node_t                   node      = f.metadata;
    static const char *const invalid[] = {
        "\"udp\":\"false\"",
        "\"connect\":0",
        "\"verbose\":null",
        "\"no-auth\":\"true\"",
        "\"no-auth\":true",
        "\"no-auth\":false,\"no-auth\":true",
        "\"no-auth\\u0000suffix\":false",
        "\"udp\":false,\"connect\":false",
        "\"fallback-intentional-delay-ms\":-0.5",
        "\"fallback-intentional-delay-ms\":4294967296",
        "\"fallback-intentional-delay-ms\":\"0\"",
        "\"fallback-intentional-delay-jitter-ms\":-1",
        "\"fallback-intentional-delay-jitter-ms\":0.5",
        "\"fallback-intentional-delay-jitter-ms\":4294967296",
        "\"fallback-intentional-delay-jitter-ms\":false",
        "\"passwords\":[\"first\",\"test\"]",
        "\"users\":[{\"username\":\"other\",\"pass\":\"test\"}]",
        "\"clients\":[\"first\",\"second\",\"first\"]",
        "\"users\":[{\"username\":\"alice\",\"password\":\"valid\"},false]",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        char settings[256];
        snprintf(settings, sizeof(settings), "{\"password\":\"test\",%s}", invalid[i]);
        node.node_settings_json = cJSON_Parse(settings);
        twfRequire(node.node_settings_json != NULL, "invalid constructor JSON fixture");
        twfRequire(trojanserverTunnelCreate(&node) == NULL, invalid[i]);
        cJSON_Delete(node.node_settings_json);
    }

    twfSetCase("server defaults, single protocol settings and delay boundaries");
    static const struct
    {
        const char *settings;
        bool        connect, udp, verbose, no_auth;
        uint32_t    delay, jitter;
    } valid[] = {
        {"{\"password\":\"test\"}", true, true, false, false, 7, 1},
        {"{\"no-auth\":true}", true, true, false, true, 7, 1},
        {"{\"password\":\"test\",\"connect\":false,\"verbose\":true,"
         "\"fallback-intentional-delay-ms\":0,\"fallback-intentional-delay-jitter-ms\":4294967295}",
         false,
         true,
         true,
         false,
         0,
         UINT32_MAX},
        {"{\"password\":\"test\",\"udp\":false,\"no-auth\":false,"
         "\"fallback-intentional-delay-ms\":4294967295,\"fallback-intentional-delay-jitter-ms\":0}",
         true,
         false,
         false,
         false,
         UINT32_MAX,
         0},
    };
    for (size_t i = 0; i < ARRAY_SIZE(valid); ++i)
    {
        node.node_settings_json = cJSON_Parse(valid[i].settings);
        tunnel_t *server        = trojanserverTunnelCreate(&node);
        twfRequire(server != NULL, "valid server settings rejected");
        const trojanserver_tstate_t *ts = tunnelGetState(server);
        twfRequire(ts->allow_connect == valid[i].connect && ts->allow_udp == valid[i].udp &&
                       ts->verbose == valid[i].verbose && ts->no_auth == valid[i].no_auth &&
                       ts->fallback_replay_config.delay_ms == valid[i].delay &&
                       ts->fallback_replay_config.jitter_ms == valid[i].jitter,
                   "server narrowed a supplied delay or ignored a boolean");
        server->onDestroy(server, wwLifecycleStartupRollback());
        cJSON_Delete(node.node_settings_json);
    }
    end();
}

static void testNoAuth(void)
{
    const char *settings = "{\"no-auth\":true}";
    twfSetCase("anonymous TCP and UDP accept any well-formed hash");
    for (unsigned udp = 0; udp <= 1; ++udp)
    {
        beginWithSettings(true, false, 128, settings);
        const trojanserver_tstate_t *ts = tunnelGetState(f.t);
        twfRequire(ts->users == NULL && ts->auth_client_node == NULL && ts->user_controller.instance == NULL,
                   "anonymous mode created authentication state");
        uint8_t  wire[321];
        uint32_t length = request(wire, 0, udp != 0);
        memset(wire, udp ? 'a' : '5', kTrojanPasswordHexLen);
        if (udp)
            lineAddAuthenticatedCredentials(f.line, "outer", "earlier");
        else
            wire[length++] = 'X';
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, kTrojanPasswordHexLen, true, 320));
        twfRequire(f.inits == 0 && f.fallback_inits == 0, "partial anonymous request initialized a branch");
        tunnelUpstreamPayload(
            f.t, f.line, bytes(wire + kTrojanPasswordHexLen, length - kTrojanPasswordHexLen, false, 320));
        if (udp)
        {
            datagram(53, "X", 1, false);
            twfRequire(f.remote_count == 1 && f.line->user_count == 1 && f.remotes[0]->user_count == 1 &&
                           lineHasAuthenticatedCredentials(f.remotes[0], "outer", "earlier"),
                       "anonymous UDP lost or modified ingress identity");
        }
        else
        {
            twfRequire(f.line->user_count == 0 && ! lineIsAuthenticated(f.line), "anonymous TCP published an identity");
        }
        twfRequire(f.inits == 1 && f.fallback_inits == 0 && f.up_len == 1 && f.up[0] == 'X' && auth_calls == 0,
                   "anonymous request did not reach its outbound");
        end();
    }

    twfSetCase("anonymous credential syntax retains the fallback boundary");
    beginWithSettings(true, false, 128, settings);
    uint8_t  wire[320];
    uint32_t length = request(wire, 0, false);
    wire[0]         = 'z';
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, length, true, 320));
    twfRequire(f.inits == 0 && f.fallback_inits == 1 && f.replay_len == length && memcmp(f.replay, wire, length) == 0,
               "anonymous mode accepted a malformed hash");
    end();

    beginWithSettings(true, false, 128, settings);
    uint32_t hash_length = kTrojanPasswordHexLen;
    memset(wire, '5', hash_length);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, hash_length, true, 320));
    tunnelUpstreamPayload(f.t, f.line, bytes("x", 1, false, 320));
    twfRequire(! lineIsAlive(f.line) && f.fallback_inits == 0, "anonymous mode fell back after accepting a hash");
    end();
}

static void testLocalUsers(void)
{
    twfSetCase("unsorted local users preserve names and reject unknown passwords");
    const char *settings = "{\"password\":\"alpha\",\"passwords\":[\"bravo\"],"
                           "\"clients\":[{\"pass\":\"charlie\",\"username\":\"bob\"}]}";
    static const struct
    {
        const char *password;
        const char *username;
        bool        accepted;
    } cases[] = {
        {"alpha", NULL, true},
        {"bravo", NULL, true},
        {"charlie", "bob", true},
        {"missing", NULL, false},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        beginWithSettings(true, false, 128, settings);
        /* An association request publishes credentials without opening a backend. */
        uint8_t       wire[320];
        uint32_t      length = request(wire, 0, true);
        sha224_hash_t hash;
        const char   *password = cases[i].password;
        twfRequire(wCryptoSHA224(&hash, (const unsigned char *) password, stringLength(password)) == kWCryptoOk,
                   "local user digest failed");
        asciiHexEncodeBytesLower(hash.bytes, SHA224_DIGEST_SIZE, wire);
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, length, false, 320));
        if (! cases[i].accepted)
            twfRequire(f.fallback_inits == 1 && ! lineIsAuthenticated(f.line), "unknown local password accepted");
        else
            twfRequire(f.fallback_inits == 0 && lineHasAuthenticatedCredentials(f.line, cases[i].username, password) &&
                           (cases[i].username != NULL || lineGetAuthenticatedUsername(f.line) == NULL),
                       "local lookup lost password or username");
        end();
    }
}

static void onStackedUdpInit(tunnel_t *t, line_t *l)
{
    const char *current = lineGetAuthenticatedUsername(l);
    twfRequire(l->user_count == 2 && lineHasAuthenticatedCredentials(l, "outer", "earlier") && current != NULL &&
                   stringCompare(current, "alice") == 0,
               "UDP backend Init lost or reordered stacked credentials");
    onInit(t, l);
}

static void testUdpSourceIdentity(void)
{
    static const struct
    {
        const char *source;
        bool        database;
    } cases[]                   = {{"127.0.0.2", false}, {"2001:db8::2", true}};
    const uint8_t destination[] = {1, 127, 0, 0, 1, 0, 80};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        twfSetCase("UDP backend preserves source and stacked identity before Init and recreation");
        begin(false, cases[i].database, 128);
        f.next->fnInitU = onStackedUdpInit;
        lineAddAuthenticatedCredentials(f.line, "outer", "earlier");
        lineGetRoutingContext(f.line)->local_listener_port = 1234;
        lineGetRoutingContext(f.line)->peer_source_port    = 53142;
        twfRequire(addresscontextSetIpAddressPortProtocol(
                       lineGetSourceAddressContext(f.line), cases[i].source, 1234, IP_PROTO_TCP),
                   "invalid source fixture");
        twfRequire(addresscontextSetIpAddressPortProtocol(
                       lineGetDestinationAddressContext(f.line), "198.51.100.9", 8443, IP_PROTO_TCP),
                   "invalid client destination fixture");
        startUdp();
        identityDatagram(destination, sizeof(destination), NULL);
        twfRequire(f.remote_count == 1 && f.calls_up == 1, "first UDP backend was not created");
        tunnelCloseFrom(f.next, f.remotes[0]);
        twfRequire(! lineIsAlive(f.remotes[0]) && lineIsAlive(f.line),
                   "backend Finish leaked its line or destroyed the borrowed client");
        identityDatagram(destination, sizeof(destination), NULL);
        twfRequire(f.remote_count == 2 && f.calls_up == 2, "UDP backend was not recreated");
        tunnelCloseFrom(f.prev, f.line);
        twfRequire(! lineIsAlive(f.line) && ! lineIsAlive(f.remotes[1]) && f.finishes == 0,
                   "client Finish did not preserve borrowed ownership and close the backend");
        end();
    }
}

static void testDomainAddressOwnership(void)
{
    twfSetCase("UDP domain reuse keeps a single backend domain across queued datagrams");
    begin(false, false, 128);
    startUdp();
    uint8_t  wire[320];
    uint32_t n = frame(wire, 3, 80, "X", 1);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
    domain_allocations = 0;
    for (unsigned i = 0; i < 2; ++i)
    {
        sbuf_t *input            = bytes(wire, n, true, 320);
        count_domain_allocations = true;
        tunnelUpstreamPayload(f.t, f.line, input);
        count_domain_allocations = false;
    }
    printf("TrojanServer repeated-domain allocation calls: %u\n", domain_allocations);
    twfRequire(domain_allocations == 0 && f.remote_count == 1 && f.calls_up == 3,
               "UDP reuse lost a datagram or duplicated the backend domain");
    end();
}

static void testUdpIdentity(void)
{
    twfSetCase("UDP wildcard family identity, collisions, routing rewrites and exact removal");
    const uint8_t  ipv4[]      = {1, 0, 0, 0, 0, 0, 80};
    const uint8_t  ipv6[]      = {4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 80};
    const uint8_t  domain_ip[] = {3, 7, '0', '.', '0', '.', '0', '.', '0', 0, 80};
    const uint8_t  domain_a[]  = {3, 1, 'a', 0, 80};
    const uint8_t  domain_A[]  = {3, 1, 'A', 0, 80};
    const uint8_t  domain_ab[] = {3, 2, 'a', 'b', 0, 80};
    const uint8_t *vectors[]   = {ipv4, ipv6, domain_ip, domain_a, domain_A, domain_ab};
    const size_t   lengths[]   = {
        sizeof(ipv4), sizeof(ipv6), sizeof(domain_ip), sizeof(domain_a), sizeof(domain_A), sizeof(domain_ab)};
    begin(false, false, 128);
    startUdp();
    f.rewrite_destination = true;
    for (unsigned i = 0; i < 6; ++i)
    {
        identityDatagram(vectors[i], lengths[i], NULL);
        twfRequire(f.remote_count == i + 1, "distinct destinations reused the same UDP backend");
        /* The test map forces collisions. Check the actual key hash separately. */
        const trojanserver_lstate_t *remote = lineGetState(f.remotes[i], f.t);
        twfRequire(remote->remote_key->hash == calcHashBytes(vectors[i], lengths[i]),
                   "backend hash must cover exactly the encoded address and port");
    }
    for (unsigned i = 0; i < 6; ++i)
        identityDatagram(vectors[i], lengths[i], f.remotes[i]);
    twfRequire(f.remote_count == 6, "routing rewrites changed lookup identity");
    for (unsigned i = 0; i < 40; ++i)
    {
        uint8_t wire[] = {1, 127, 0, 0, (uint8_t) i, 1, (uint8_t) i};
        identityDatagram(wire, sizeof(wire), NULL);
    }
    twfRequire(f.remote_count == 46, "map growth aliased a destination");
    tunnelHoldPressure(f.next, f.remotes[0], true);
    tunnelCloseFrom(f.next, f.remotes[0]);
    trojanserver_lstate_t *ls = lineGetState(f.line, f.t);
    twfRequire(trojanserver_remote_map_t_size(&ls->udp_remote_lines) == 45 && f.resumes == 1,
               "removal erased a sibling or stranded pressure");
    for (unsigned i = 1; i < 6; ++i)
        identityDatagram(vectors[i], lengths[i], f.remotes[i]);
    identityDatagram(ipv4, sizeof(ipv4), NULL);
    uint8_t domain[259] = {3, 255};
    memset(domain + 2, 'd', 255);
    domain[257] = 0;
    domain[258] = 80;
    identityDatagram(domain, sizeof(domain), NULL);
    identityDatagram(domain, sizeof(domain), f.remotes[f.remote_count - 1]);
    domain[256] = 'e';
    identityDatagram(domain, sizeof(domain), NULL);
    const uint8_t other_ip[] = {1, 127, 0, 0, 1, 0, 80};
    identityDatagram(other_ip, sizeof(other_ip), NULL);
    identityDatagram(other_ip, sizeof(other_ip), f.remotes[f.remote_count - 1]);
    twfRequire(f.remote_count == 50 && f.calls_up == 63, "maximum-length domain identity or payload count changed");
    end();
}

static void testRequests(void)
{
    twfSetCase("initial request splits, auth caching, exact header consumption and TCP identity");
    uint8_t wire[1024];
    for (unsigned form = 0; form < 4; ++form)
    {
        uint32_t n = request(wire, form, false);
        memoryCopy(wire + n, "AB", 2);
        for (unsigned split = 56; split <= n + 2; ++split)
        {
            begin(false, true, 128);
            tunnelUpstreamPayload(f.t, f.line, bytes(wire, split, true, 320));
            if (split != n + 2)
                tunnelUpstreamPayload(f.t, f.line, bytes(wire + split, n + 2 - split, true, 320));
            twfRequire(f.inits == 1 && f.ests == 1 && auth_calls == 1, "request repeated authentication or Init/Est");
            twfRequire(f.up_len == 2 && memcmp(f.up, "AB", 2) == 0, "TCP request consumed body");
            twfRequire(f.parser_reads == (WW_HAVE_SPLICE ? n : 0), "TCP parser read body bytes");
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
    /* Startup admission replaces ordinary buffers in Debug to catch stale use;
     * only private-pipe identity survives that queue before transparent forwarding. */
    twfRequire((! WW_HAVE_SPLICE || f.last == b) && f.last_splice == (bool) WW_HAVE_SPLICE && f.parser_reads == 0 &&
                   memcmp(f.up, "AB", 2) == 0,
               "resident request header replaced or read a pipe body");
    end();
    begin(false, false, 128);
    uint8_t *large = memoryAllocate(1024 * 1024 + 320);
    n              = request(large, 3, false);
    memset(large + n, 'L', 1024 * 1024);
    tunnelUpstreamPayload(f.t, f.line, bytes(large, 56, true, 320));
    tunnelUpstreamPayload(f.t, f.line, bytes(large + 56, n + 1024 * 1024 - 56, false, 320));
    twfRequire(f.up_len == 1024 * 1024 && f.up[0] == 'L' && f.up[f.up_len - 1] == 'L', "coalesced 1 MiB body rejected");
    memoryFree(large);
    end();
}
static void testCredentialSnapshots(void)
{
    twfSetCase("complete local credential snapshots with optional username");
    for (unsigned bare = 0; bare < 2; ++bare)
    {
        if (bare)
            beginWithSettings(true, false, 128, "{\"password\":\"test\"}");
        else
            begin(true, false, 128);
        uint8_t  wire[320];
        uint32_t n = request(wire, 0, false);
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
        twfRequire(lineIsAlive(f.line) && f.inits == 1 && f.fallback_inits == 0 &&
                       lineHasAuthenticatedCredentials(f.line, bare ? NULL : "alice", "test") &&
                       (lineGetAuthenticatedUsername(f.line) == NULL) == (bare != 0),
                   "local credential snapshot lost identity or optional username");
        requireTcpTransparent();
        end();
    }
}

static void testAuthentication(void)
{
    twfSetCase("fallback replay and pre/post-authentication rejection boundary");
    uint8_t  wire[400];
    uint32_t n = request(wire, 0, false);
    for (unsigned length = 0; length < 56; ++length)
    {
        begin(true, false, 128);
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, length, true, 320));
        twfRequire(f.fallback_inits == 1 && f.inits == 0 && f.replay_len == length &&
                       memcmp(f.replay, wire, length) == 0,
                   "segmented credential did not replay exact probe");
        end();
    }
    for (unsigned fault = 0; fault < 10; ++fault)
    {
        begin(true, true, 128);
        n = request(wire, 0, false);
        if (fault == 0)
            wire[0] = 'z';
        if (fault == 1)
            wire[56] = 'x';
        if (fault == 2)
            auth_match = false;
        if (fault == 3)
            auth_available = false;
        if (fault == 4)
            wire[58] = 7;
        if (fault == 5)
            wire[59] = 7;
        if (fault == 6)
            wire[n - 1] = 'x';
        if (fault == 7)
        {
            wire[64] = 0;
            wire[65] = 0;
        }
        if (fault == 8)
            ((trojanserver_tstate_t *) tunnelGetState(f.t))->allow_connect = false;
        if (fault == 9)
        {
            n                              = request(wire, 3, false);
            wire[kTrojanAddressOffset + 5] = 0;
        }
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
        if (fault < 4)
            twfRequire(f.fallback_inits == 1 && f.replay_len == n && memcmp(f.replay, wire, n) == 0,
                       "unauthenticated replay lost bytes");
        else
            twfRequire(! lineIsAlive(f.line) && f.fallback_inits == 0, "authenticated malformed request fell back");
        end();
    }
    begin(true, true, 128);
    n = request(wire, 0, false);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, 56, true, 320));
    twfRequire(auth_calls == 1 && f.inits == 0, "exact hash was not authenticated once");
    tunnelUpstreamPayload(f.t, f.line, bytes("x", 1, true, 320));
    twfRequire(! lineIsAlive(f.line) && f.fallback_inits == 0, "late bad CRLF fell back after authentication");
    end();
}
static void onTcpReplyDuringInit(tunnel_t *t, line_t *l)
{
    onInit(t, l);
    tunnelPrevDownstreamPayload(t, l, bytes("banner", 6, true, 320));
    tunnelCloseFrom(t, l);
    twfRequire(! f.calls_down && ! f.finishes, "reverse traffic interrupted TCP Init");
}

static void testTcpReplyDuringInit(void)
{
    twfSetCase("TCP backend replies and closes during Init before Est");
    begin(false, false, 128);
    f.auto_est      = false;
    f.next->fnInitU = onTcpReplyDuringInit;
    uint8_t  wire[320];
    uint32_t length = request(wire, 0, false);
    wire[length++]  = 'A';
    tunnelNextUpstreamPayload(f.prev, f.line, bytes(wire, length, true, 320));
    twfRequire(f.inits == 1 && ! f.ests && ! f.calls_up && f.calls_down == 1 && f.down_len == 6 &&
                   memoryEqual(f.down, "banner", 6),
               "TCP handoff lost the queued banner or sent the tail to a closed backend");
    twfRequire(! lineIsAlive(f.line) && ! f.line->aborting && f.finishes == 1 && ! f.branch_finishes,
               "TCP handoff lost or reflected the backend Finish");
    end();
}

static void testReentrancy(void)
{
    twfSetCase("TCP/fallback Init and Est barriers, producer permission and callback death");
    uint8_t wire[400];
    for (unsigned fallback = 0; fallback < 2; ++fallback)
    {
        for (unsigned boundary = 1; boundary <= 2; ++boundary)
        {
            begin(fallback, false, 128);
            uint32_t n = fallback ? 56 : request(wire, 0, false);
            if (fallback)
                memset(wire, 'x', n);
            else
                wire[n++] = 'A';
            f.boundary = boundary;
            f.action   = 5;
            tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
            if (g_fallback_finish_task.pending)
                fallbackFinishDriveDelayedTask();
            if (fallback)
                twfRequire(f.replay_len == 57 && f.replay[56] == 'C', "fallback Init/Est input overtook replay");
            else
                twfRequire(f.up_len == 2 && memcmp(f.up, "AC", 2) == 0, "TCP Init/Est input overtook body");
            end();
        }
        begin(fallback, false, 128);
        uint32_t request_length = request(wire, 0, false);
        if (fallback)
            wire[0] = 'x';
        f.boundary = 2;
        f.action   = 10;
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, request_length, true, 320));
        twfRequire(f.ests == 2, "active TCP or fallback suppressed reentrant Est");
        tunnelDownstreamEst(f.t, f.line);
        twfRequire(f.ests == 3, "completed TCP or fallback suppressed repeated Est");
        end();
        begin(fallback, false, 128);
        request_length = request(wire, 0, false);
        if (fallback)
            wire[0] = 'x';
        f.boundary = 1;
        f.action   = 14;
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, request_length, true, 320));
        twfRequire(! f.pauses && ! f.resumes && ! tunnelConsumerPaused(f.prev, f.line, true),
                   "transient Init pressure escaped");
        end();
        for (unsigned resumed = 0; resumed < 2; ++resumed)
        {
            begin(fallback, false, 128);
            tunnelHoldPressure(f.prev, f.line, false);
            if (resumed)
                tunnelReleaseInput(f.prev, f.line, false);
            request_length = request(wire, 0, false);
            if (fallback)
                wire[0] = 'x';
            tunnelUpstreamPayload(f.t, f.line, bytes(wire, request_length, true, 320));
            twfRequire(f.pauses == (resumed ? 0U : 1U), "branch Init lost or replayed stale pre-Init Pause");
            end();
        }
        for (unsigned boundary = 1; boundary <= 6; ++boundary)
        {
            for (unsigned action = 7; action <= 8; ++action)
            {
                begin(fallback, false, 128);
                uint32_t n = fallback ? 56 : request(wire, 0, false);
                if (fallback)
                    memset(wire, 'x', n);
                else
                    wire[n++] = 'A';
                f.boundary = boundary;
                f.action   = action;
                tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
                if (boundary == 4)
                    tunnelDownstreamPayload(f.t, f.line, bytes("reply", 5, true, 320));
                if (boundary >= 5)
                {
                    tunnelHoldPressure(f.fallback_inits ? f.fallback : f.next, f.line, true);
                    if (boundary == 6)
                        tunnelReleaseInput(f.fallback_inits ? f.fallback : f.next, f.line, true);
                }
                twfRequire(! lineIsAlive(f.line), "callback death left client alive");
                if (! fallback && boundary <= 3)
                {
                    twfRequire(! lineTunnelIsAttached(f.line, f.t), "closed TCP setup left its slot attached");
                    twfRequireLineStateZeroed(f.line, f.t, "early TCP Finish retained startup state");
                }
                if (boundary == 1)
                    twfRequire(f.calls_up + f.calls_fallback == (action == 7 ? 1U : 0U),
                               "queued source Finish overtook startup or retired branch received data");
                end();
            }
        }
    }
    for (unsigned action = 1; action <= 4; ++action)
    {
        begin(false, false, 128);
        uint32_t n = request(wire, 0, false);
        wire[n++]  = 'A';
        f.boundary = 1;
        f.action   = action;
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
        requireTcpTransparent();
        if (action == 1 || action == 3)
            twfRequire(f.pauses == 1, "TCP protocol cleanup discarded pending startup Pause");
        tunnelUpstreamPayload(f.t, f.line, bytes("B", 1, true, 320));
        tunnelDownstreamPayload(f.t, f.line, bytes("R", 1, true, 320));
        if (action == 1)
            twfRequire(f.up_len == 2, "Init Pause stopped admitted TCP");
        if (action == 3)
            twfRequire(f.down_len == 1, "reply Pause stopped admitted TCP");
        f.down_paused = false;
        tunnelReleaseInput(f.prev, f.line, false);
        tunnelReleaseInput(f.fallback_inits ? f.fallback : f.next, f.line, true);
        twfRequire(f.up_len == 2 && memcmp(f.up, "AB", 2) == 0 && f.down_len == 1, "Resume stranded TCP FIFO");
        end();
    }
}
static void testUdpFrames(void)
{
    twfSetCase("UDP destination headers, fragments, empty frames and exact body extraction");
    uint8_t        wire[UINT16_MAX + 263], payload[UINT16_MAX];
    const uint32_t sizes[] = {0, 1, 8192, 8193, UINT16_MAX};
    for (uint32_t i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t) (i * 29U + i / 251U);
    for (unsigned form = 0; form < 4; ++form)
    {
        uint32_t n = frame(wire, form, 443, "AB", 2);
        for (unsigned split = 1; split < n; ++split)
        {
            begin(false, true, 128);
            startUdp();
            tunnelUpstreamPayload(f.t, f.line, bytes(wire, split, true, 320));
            twfRequire(f.calls_up == 0, "partial UDP frame emitted");
            tunnelUpstreamPayload(f.t, f.line, bytes(wire + split, n - split, true, 320));
            twfRequire(f.calls_up == 1 && f.up_len == 2 && memcmp(f.up, "AB", 2) == 0 && f.ports[0] == 443,
                       "UDP split lost destination or bytes");
            if (f.last_splice)
                twfRequire(f.parser_reads == 68 + n - 2, "UDP parser materialized private body");
            twfRequire(f.ests == 1, "backend Est did not map once to association");
            end();
        }
        for (unsigned size_case = 0; size_case < sizeof(sizes) / sizeof(sizes[0]); ++size_case)
        {
            uint32_t size = sizes[size_case];
            begin(false, false, 128);
            startUdp();
            n = frame(wire, form, 443, payload, size);
            for (unsigned off = 0; off < n;)
            {
                unsigned count = min(2048U, n - off);
                tunnelUpstreamPayload(f.t, f.line, bytes(wire + off, count, true, 320));
                twfRequire(lineIsAlive(f.line), "representable UDP frame closed the association");
                off += count;
            }
            twfRequire(f.calls_up == 1 && f.up_len == size && memcmp(f.up, payload, size) == 0,
                       "UDP size or boundary changed");
            end();
        }
    }
    begin(false, false, 128);
    startUdp();
    uint32_t n = frame(wire, 0, 443, payload, 1500);
    for (unsigned i = 0; i < n; ++i)
    {
        tunnelUpstreamPayload(f.t, f.line, bytes(wire + i, 1, false, 320));
        requireUdpRetention();
    }
    twfRequire(f.calls_up == 1 && f.up_len == 1500, "input fragment count incorrectly limited");
    end();
    for (unsigned fault = 0; fault < 5; ++fault)
    {
        begin(true, false, 128);
        startUdp();
        n = frame(wire, 0, 443, "A", 1);
        if (fault == 0)
            wire[0] = 7;
        if (fault == 1)
        {
            wire[0] = 3;
            wire[1] = 0;
        }
        if (fault == 2)
        {
            wire[5] = wire[6] = 0;
        }
        if (fault == 3)
            wire[10] = 'x';
        if (fault == 4)
        {
            n       = frame(wire, 3, 443, "A", 1);
            wire[5] = 0;
        }
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
        twfRequire(! lineIsAlive(f.line) && f.fallback_inits == 0, "malformed UDP survived or fell back");
        end();
    }
}

static void testLargeUdpFramesAndReplies(void)
{
    twfSetCase("coalesced maximum UDP frames preserve datagrams and complete reply payloads");
    uint8_t *body = memoryAllocate(UINT16_MAX + 1U);
    uint8_t *wire = memoryAllocate(2U * (UINT16_MAX + 263U));
    for (uint32_t i = 0; i <= UINT16_MAX; ++i)
        body[i] = (uint8_t) (i * 31U + i / 257U);
    for (unsigned form = 0; form < 4; ++form)
    {
        begin(false, false, 128);
        startUdp();
        uint32_t first = frame(wire, form, 1001, body, UINT16_MAX);
        uint32_t total = first + frame(wire + first, form, 1001, body, UINT16_MAX);
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, total, false, 320));
        twfRequire(lineIsAlive(f.line) && f.calls_up == 2 && f.up_len == 2U * UINT16_MAX &&
                       memcmp(f.up, body, UINT16_MAX) == 0 && memcmp(f.up + UINT16_MAX, body, UINT16_MAX) == 0,
                   "coalesced maximum UDP frames were rejected, split or merged");

        for (unsigned padded = 0; padded < 2; ++padded)
            tunnelDownstreamPayload(f.t, f.remotes[0], bytes(body, UINT16_MAX, false, padded ? 320 : 0));
        twfRequire(lineIsAlive(f.line) && f.calls_down == 2 && f.down_len == total && memcmp(f.down, wire, total) == 0,
                   "maximum UDP reply changed its length, header or payload");

        tunnelDownstreamPayload(f.t, f.remotes[0], bytes(body, UINT16_MAX + 1U, false, 320));
        twfRequire(lineIsAlive(f.line) && ! lineIsAlive(f.remotes[0]) && f.calls_down == 2 && f.down_len == total &&
                       f.branch_finishes == 1,
                   "unrepresentable UDP reply was truncated, emitted or closed the whole association");
        end();
    }
    memoryFree(wire);
    memoryFree(body);
}

static void testUdpPressure(void)
{
    twfSetCase("association-wide backend Pause and ordered pre-Est replies");
    begin(false, false, 128);
    startUdp();
    datagram(1001, "A", 1, true);
    datagram(1002, "B", 1, true);
    tunnelHoldPressure(f.next, f.remotes[0], true);
    tunnelHoldPressure(f.next, f.remotes[1], true);
    tunnelHoldPressure(f.next, f.remotes[0], true);
    datagram(1002, "C", 1, true);
    datagram(1001, "D", 1, true);
    twfRequire(f.calls_up == 4 && f.pauses == 1, "backend Pause stopped input or contributions repeated");
    tunnelReleaseInput(f.next, f.remotes[1], true);
    tunnelReleaseInput(f.next, f.remotes[1], true);
    twfRequire(f.calls_up == 4 && f.resumes == 0, "one Resume overrode another backend Pause");
    tunnelCloseFrom(f.next, f.remotes[0]);
    twfRequire(f.calls_up == 4 && memcmp(f.up, "ABCD", 4) == 0 && f.resumes == 1,
               "closing paused backend stranded input");
    twfRequire(f.ports[2] == 1002 && f.ports[3] == 1001, "destination order changed");
    f.down_paused = true;
    tunnelHoldPressure(f.prev, f.line, false);
    tunnelHoldPressure(f.prev, f.line, false);
    twfRequire(f.pauses == 2, "repeated client Pause notified the same backend twice");
    unsigned count = f.calls_down;
    tunnelDownstreamPayload(f.t, f.remotes[1], bytes("R", 1, true, 0));
    f.boundary = 1;
    f.action   = 6;
    datagram(1003, "E", 1, true);
    twfRequire(f.calls_down == count + 2, "admitted backend replies waited for client Resume");
    for (unsigned i = 0; i < f.remote_count; ++i)
        if (lineIsAlive(f.remotes[i]))
            twfRequire(tunnelConsumerPaused(f.next, f.remotes[i], false),
                       "new initialized backend missed client source Pause");
    f.down_paused = false;
    tunnelReleaseInput(f.prev, f.line, false);
    tunnelReleaseInput(f.prev, f.line, false);
    twfRequire(f.pauses == 3 && f.resumes == 3, "new backend or repeated Resume changed pressure counts");
    twfRequire(f.calls_down == 2 && f.down[11] == 'R' && f.down[23] == 'Z', "shared reply FIFO reordered backends");
    end();
    for (unsigned close_first = 0; close_first < 2; ++close_first)
    {
        begin(false, false, 128);
        startUdp();
        f.auto_est = false;
        datagram(1001, "A", 1, true);
        datagram(1002, "B", 1, true);
        tunnelDownstreamPayload(f.t, f.remotes[0], bytes("X", 1, true, 320));
        tunnelDownstreamPayload(f.t, f.remotes[1], bytes("Y", 1, true, 320));
        tunnelDownstreamEst(f.t, f.remotes[1]);
        twfRequire(f.calls_down == 2 && f.down[11] == 'X' && f.ests == 1, "backend replies waited for Est");
        if (close_first)
            tunnelCloseFrom(f.next, f.remotes[0]);
        else
            tunnelDownstreamEst(f.t, f.remotes[0]);
        twfRequire(f.calls_down == 2 && f.down[f.down_len - 1] == 'Y', "pre-Est close/Est stranded replies");
        end();
    }
    begin(false, false, 128);
    startUdp();
    f.boundary = 1;
    f.action   = 1;
    datagram(1001, "A", 1, true);
    twfRequire(f.calls_up == 1, "backend Init Pause stranded admitted datagram");
    tunnelReleaseInput(f.next, f.remotes[0], true);
    twfRequire(f.calls_up == 1 && f.up[0] == 'A', "selected body lost on Resume");
    end();
}
static void testFallback(void)
{
    twfSetCase("mixed delayed fallback replay, pressure, task rejection and teardown");
    for (unsigned fault = 0; fault < 4; ++fault)
    {
        begin(true, false, 128);
        trojanserver_tstate_t *ts                = tunnelGetState(f.t);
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
        for (size_t i = 0; i < f.replay_len; ++i)
            twfRequire(f.replay[i] == 'x', "fallback replay corrupted");
        end();
    }
    begin(true, false, 128);
    ((trojanserver_tstate_t *) tunnelGetState(f.t))->fallback_replay_config.delay_ms = 7;
    g_fallback_finish_task.refuse                                                  = true;
    tunnelUpstreamPayload(f.t, f.line, bytes("probe", 5, true, 320));
    twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! f.branch_finishes && f.branch_aborts == 1,
               "task refusal left a live fallback or signaled successful completion");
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
                ((trojanserver_tstate_t *) tunnelGetState(f.t))->fallback_replay_config.delay_ms = delayed ? 7 : 0;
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
static void testTruncatedWire(void)
{
    twfSetCase("wire Finish rejects a partial UDP header and a completely missing body");
    for (unsigned body = 0; body < 2; ++body)
    {
        begin(false, false, 128);
        startUdp();
        uint8_t        wire[320];
        const uint32_t length = frame(wire, 0, 1001, "Z", 1);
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

static void testLimitsAndFailures(void)
{
    twfSetCase("fixed budgets, empty reply entries, queue refusal and large reply asymmetry");
    uint8_t *data = memoryAllocateZero((2 * kTunnelPayloadHandoffBytes + kTrojanMaxUdpFrame) + 320);
    for (unsigned pool = 0; pool < 2; ++pool)
    {
        for (unsigned entries = 0; entries < 2; ++entries)
        {
            begin(true, false, pool ? 131072 : 128);
            ((trojanserver_tstate_t *) tunnelGetState(f.t))->fallback_replay_config.delay_ms = 7;
            tunnelUpstreamPayload(f.t, f.line, bytes("", 0, false, 320));
            buffer_budget_t budget;
            const size_t    limit = 2 * kTunnelPayloadHandoffBytes;
            bufferbudgetInit(&budget, (buffer_budget_cost_t) {limit, kLinePayloadLimit});
            twfRequire(lineTryRebindBudget(f.t, f.line, true, &budget, SIZE_MAX), "bind delayed replay budget");
            for (unsigned i = 0; i < (entries ? 1023U : 1U); ++i)
                tunnelUpstreamPayload(f.t, f.line, bytes(data, entries ? 0 : limit, false, 320));
            twfRequire(lineIsAlive(f.line) && tunnelInputBytes(f.t, f.line, true) == (entries ? 0 : limit) &&
                           bufferbudgetGetUsage(&budget).bytes == tunnelInputBytes(f.t, f.line, true),
                       "delayed replay lost its exact input charge");
            tunnelUpstreamPayload(f.t, f.line, bytes(data, entries ? 0 : 1, false, 320));
            twfRequire(entries ? lineIsAlive(f.line) && ! bufferbudgetGetUsage(&budget).charge
                               : ! lineIsAlive(f.line) && f.line->aborting,
                       "empty delayed inputs retained a charge or the line accepted a byte over its budget");
            end();
        }
    }
    begin(false, false, 128);
    startUdp();
    datagram(1001, "A", 1, true);
    tunnelDownstreamPayload(f.t, f.remotes[0], bytes(data, UINT16_MAX, false, 0));
    twfRequire(f.down_len == UINT16_MAX + 11 && lineIsAlive(f.line), "valid maximum backend reply rejected");
    tunnelDownstreamPayload(f.t, f.remotes[0], bytes(data, UINT16_MAX + 1U, false, 0));
    twfRequire(! lineIsAlive(f.remotes[0]) && lineIsAlive(f.line), "oversized reply was not backend-local");
    datagram(1002, "B", 1, true);
    addresscontextSetPort(lineGetDestinationAddressContext(f.remotes[1]), 0);
    tunnelDownstreamPayload(f.t, f.remotes[1], bytes("C", 1, false, 0));
    twfRequire(! lineIsAlive(f.remotes[1]) && lineIsAlive(f.line) && f.calls_down == 1,
               "backend with no reply port emitted an invalid frame or closed its association");
    end();
    begin(false, false, 128);
    discard request(data, 0, false);
    twfRequire(lineTryRebindBudget(f.t, f.line, true, NULL, 0), "set zero retention allowance");
    tunnelUpstreamPayload(f.t, f.line, bytes(data, kTrojanPasswordHexLen, true, 320));
    twfRequire(! lineIsAlive(f.line) && f.line->aborting, "initial retention refusal survived");
    end();
    memoryFree(data);
}
#include "trojanserver_udp_dispatch.h"

static void testBackendReentrancy(void)
{
    twfSetCase("UDP callback death, permission fan-out and backend-local recovery");
    for (unsigned boundary = 1; boundary <= 6; ++boundary)
    {
        begin(false, true, 128);
        startUdp();
        f.boundary = boundary;
        /* Est and reply Payload reach the carrier's source. Init, request
         * Payload and read pressure reach the UDP backend's next peer. */
        f.action = boundary == 2 || boundary == 4 ? 7 : 8;
        datagram(1001, "A", 1, true);
        if (boundary == 4)
            tunnelDownstreamPayload(f.t, f.remotes[0], bytes("reply", 5, true, 320));
        if (boundary >= 5)
        {
            f.down_paused = true;
            tunnelHoldPressure(f.prev, f.line, false);
            if (boundary == 6)
            {
                f.down_paused = false;
                tunnelReleaseInput(f.prev, f.line, false);
            }
        }
        if (boundary == 2 || boundary == 4)
            twfRequire(! lineIsAlive(f.line), "source loss did not settle the carrier");
        else
        {
            twfRequire(lineIsAlive(f.line) && ! lineIsAlive(f.remotes[0]),
                       "backend failure killed association or leaked backend");
            datagram(1002, "B", 1, true);
            twfRequire(f.ports[f.calls_up - 1] == 1002, "backend removal stranded remaining input");
        }
        end();
    }
    begin(false, false, 128);
    startUdp();
    datagram(1001, "A", 1, true);
    datagram(1002, "B", 1, true);
    f.boundary    = 5;
    f.action      = 9;
    f.down_paused = true;
    tunnelHoldPressure(f.prev, f.line, false);
    twfRequire(! lineIsAlive(f.remotes[1]) && lineIsAlive(f.line), "fan-out sibling removal failed");
    f.down_paused = false;
    tunnelReleaseInput(f.prev, f.line, false);
    end();
    begin(false, false, 128);
    startUdp();
    datagram(1001, "A", 1, true);
    datagram(1002, "B", 1, true);
    f.boundary    = 5;
    f.action      = 4;
    f.down_paused = true;
    tunnelHoldPressure(f.prev, f.line, false);
    twfRequire(! tunnelConsumerPaused(f.t, f.line, false), "nested fan-out Resume lost");
    for (unsigned i = 0; i < 2; ++i)
        twfRequire(! tunnelConsumerPaused(f.next, f.remotes[i], false), "stale fan-out Pause survived inline Resume");
    end();
    begin(false, false, 128);
    startUdp();
    datagram(1001, "A", 1, true);
    tunnelHoldPressure(f.next, f.remotes[0], true);
    uint8_t  wire[32];
    uint32_t n = frame(wire, 0, 1001, "B", 1);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, 1, true, 320));
    unsigned resumes = f.resumes;
    tunnelReleaseInput(f.next, f.remotes[0], true);
    twfRequire(f.resumes == resumes + 1, "incomplete frame withheld producer Resume");
    tunnelUpstreamPayload(f.t, f.line, bytes(wire + 1, n - 1, true, 320));
    twfRequire(f.calls_up == 2 && memcmp(f.up, "AB", 2) == 0, "incomplete frame did not recover");
    end();
    begin(false, false, 128);
    startUdp();
    datagram(1001, "A", 1, true);
    datagram(1002, "B", 1, true);
    f.down_paused = true;
    tunnelHoldPressure(f.prev, f.line, false);
    tunnelDownstreamPayload(f.t, f.remotes[0], bytes("kept", 4, true, 320));
    tunnelCloseFrom(f.next, f.remotes[0]);
    f.down_paused = false;
    tunnelReleaseInput(f.prev, f.line, false);
    twfRequire(f.calls_down == 1 && memcmp(f.down + 11, "kept", 4) == 0, "ready reply did not survive backend removal");
    datagram(1003, "C", 1, true);
    f.down_paused = true;
    tunnelHoldPressure(f.prev, f.line, false);
    tunnelDownstreamPayload(f.t, f.remotes[1], bytes("queued", 6, true, 320));
    twfRequire(f.calls_down == 2, "admitted shutdown reply stalled at Pause");
    // Association close may synchronously remove an unvisited sibling.
    f.boundary = 7;
    f.action   = 9;
    tunnelCloseFrom(f.prev, f.line);
    end();
}

static void testClosingSiblingCallbacks(void)
{
    twfSetCase("association teardown suppresses a still-live backend sibling's reply and Est");
    begin(false, false, 128);
    startUdp();
    f.auto_est = false;
    datagram(1001, "A", 1, true);
    datagram(1002, "B", 1, true);
    f.boundary = 7;
    f.action   = 13;
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(f.calls_down == 0 && f.ests == 0, "closing association reflected sibling output");
    end();
}

static void testAdmittedBatches(void)
{
    twfSetCase("one coalesced UDP batch completes thousands of empty datagrams after Pause");
    uint8_t *wire = memoryAllocate(11 * 4096 + 64);
    for (unsigned i = 0; i < 4096; ++i)
        frame(wire + 11 * i, 0, 1001, NULL, 0);
    begin(false, false, 128);
    startUdp();
    f.boundary = 3;
    f.action   = 1;
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, 11 * 4096, false, 320));
    trojanserver_lstate_t *ls = lineGetState(f.line, f.t);
    twfRequire((ls->waiting_for_creator || tunnelNotifyPending(f.t, f.line, true, kNotifyTurn)) &&
                   ls->pending_udp != 0 &&
                   tunnelInputBytes(f.t, f.line, true) == 11 * (4096 - f.calls_up - ls->pending_udp),
               "coalesced input missed the worker yield or lost the unread suffix");
    drainWorker();
    twfRequire(f.calls_up == 4096 && f.pauses == 1 && f.ests == 1 && ls->pending_udp == 0 &&
                   ! tunnelInputHasItem(f.t, f.line, true) && ! lineInputCost(f.line, true).charge,
               "Pause or output entry cap stranded accepted empty datagrams");
    end();

    twfSetCase("fragmented UDP prefix, coalesced frames and nested input retain FIFO and suffix");
    begin(false, false, 128);
    startUdp();
    uint32_t n = frame(wire, 0, 1001, "A", 1);
    n += frame(wire + n, 0, 1001, "B", 1);
    uint32_t last = frame(wire + n, 0, 1001, "C", 1);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, 5, true, 320));
    uint8_t nested[32];
    nested[0]            = 'C';
    uint32_t nested_len  = 1 + frame(nested + 1, 0, 1001, "D", 1);
    nested[nested_len++] = 1;
    f.nested             = bytes(nested, nested_len, true, 320);
    f.boundary           = 3;
    f.action             = 11;
    tunnelUpstreamPayload(f.t, f.line, bytes(wire + 5, n + last - 6, true, 320));
    ls = lineGetState(f.line, f.t);
    twfRequire(f.calls_up == 4 && memcmp(f.up, "ABCD", 4) == 0 && tunnelInputBytes(f.t, f.line, true) == 1,
               "nested parser input overtook older records or lost incomplete suffix");
    n = frame(wire, 0, 1001, "E", 1);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire + 1, n - 1, true, 320));
    twfRequire(f.calls_up == 5 && memcmp(f.up, "ABCDE", 5) == 0 && tunnelInputBytes(f.t, f.line, true) == 0,
               "retained partial header blocked later input");
    end();

    twfSetCase("queued source close follows both already submitted backend datagrams");
    begin(false, false, 128);
    startUdp();
    n = frame(wire, 0, 1001, "A", 1);
    n += frame(wire + n, 0, 1002, "B", 1);
    f.boundary = 3;
    f.action   = 7;
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
    twfRequire(! lineIsAlive(f.line) && f.calls_up == 2 && f.remote_count == 2 && f.up_len == 2 &&
                   memoryEqual(f.up, "AB", 2) && f.finishes == 0,
               "queued owner loss overtook admitted backend writes or reflected Finish");
    end();
    twfSetCase("backend Init refusal drops only the assigned datagram");
    begin(false, false, 128);
    startUdp();
    f.boundary = 1;
    f.action   = 8;
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
    twfRequire(lineIsAlive(f.line) && f.calls_up == 1 && f.remote_count == 2 && ! f.finishes &&
                   ! lineIsAlive(f.remotes[0]) && lineIsAlive(f.remotes[1]) && f.up[0] == 'B' && f.ports[0] == 1002,
               "backend Init refusal dropped unrelated work");
    end();
    memoryFree(wire);
}

static input_result_t queueFirstBackend(tunnel_t *owner, line_t *line, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(line, trigger);
    const size_t controls = kLineControlReserve / tunnelQueuedEventSize();
    for (size_t i = 0; i < controls; ++i)
        tunnelDownstreamEst(owner, line);
    twfRequire(lineRunnableEventCount(line) == controls && lineQueuedCost(line, false).charge == 0,
               "queued Est signals used Payload space or exceeded the control reserve");
    uint8_t        bytes_on_wire[12];
    const uint32_t length = frame(bytes_on_wire, 0, 1001, "A", 1);
    tunnelNextUpstreamPayload(owner, line, bytes(bytes_on_wire, length, false, 320));
    twfRequire(lineCanStartWork(line, f.t) && f.remote_count == 0 && f.calls_up == 0,
               "queued backend Init closed the carrier or ran inside the source");
    return kInputReady;
}

/* The current traversal belongs to the source. It can submit a complete
 * datagram to the server, then finish before the backend Init, Payload
 * and managed close have had their turn. */
static input_result_t submitLastDatagram(tunnel_t *owner, line_t *line, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(line, trigger);
    uint8_t        bytes_on_wire[12];
    const uint32_t length = frame(bytes_on_wire, 0, 1001, "A", 1);
    tunnelNextUpstreamPayload(owner, line, bytes(bytes_on_wire, length, true, 320));
    const trojanserver_lstate_t *ls = lineGetState(line, f.t);
    twfRequire(ls->pending_udp == 1 && f.inits == 0 && f.calls_up == 0,
               "last datagram was not submitted before carrier close");
    tunnelCloseFrom(owner, line);
    return kInputReady;
}

static input_result_t observeLastDatagram(tunnel_t *t, line_t *l, input_t *input)
{
    const trojanserver_lstate_t *remote = lineGetState(l, f.t);
    twfRequire(! lineIsAlive(f.line) && f.remote_count == 1 && l == f.remotes[0] && remote->client_line == NULL &&
                   ! lineCanStartWork(l, f.t) && f.inits == 1 && f.branch_finishes == 0,
               "backend delivered outside the interval between Init and close after carrier retirement");
    discard capture(t, l, input);
    tunnelPrevDownstreamPayload(t, l, bytes("late", 4, true, 320));
    return kInputReady;
}

static void testCarrierFinishBeforeDelivery(void)
{
    twfSetCase("orderly carrier Finish cannot revoke an earlier datagram on the live backend");
    begin(false, false, 128);
    startUdp();
    f.prev->fnPayloadU = submitLastDatagram;
    f.next->fnPayloadU = observeLastDatagram;
    tunnelUpstreamPayload(f.prev, f.line, bufferpoolGetSmallBuffer(lineGetBufferPool(f.line)));
    drainWorker();
    twfRequire(! lineIsAlive(f.line) && f.inits == 1 && f.branch_finishes == 1 && f.calls_down == 0 && f.ests == 0 &&
                   f.finishes == 0,
               "orderly carrier close reflected a reply, duplicated Finish or lost backend setup");
    twfRequireEqualU32(f.calls_up, 1, "orderly carrier close lost the last datagram");
    twfRequire(f.up_len == 1 && f.ports[0] == 1001 && f.up[0] == 'A', "last datagram changed destination or bytes");
    end();

    twfSetCase("a malformed suffix cancels the submitted batch on local rejection");
    begin(false, false, 128);
    startUdp();
    uint8_t  wire[24];
    uint32_t length = frame(wire, 0, 1001, "A", 1);
    length += frame(wire + length, 0, 0, "B", 1);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, length, true, 320));
    drainWorker();
    twfRequire(! lineIsAlive(f.line) && ! f.inits && ! f.calls_up && ! f.calls_down && f.finishes == 1 &&
                   ! f.branch_finishes,
               "protocol refusal admitted a fresh branch or released queued bytes");
    end();
}

static void testUdpParserTurns(void)
{
    testCarrierFinishBeforeDelivery();
    twfSetCase("4,096 datagrams preserve destinations and order through pressure and new backends");
    begin(false, false, 128);
    startUdp();
    tunnelHoldPressure(f.prev, f.line, false);
    uint8_t *wire   = memoryAllocate(12 * 4096);
    uint32_t length = 0;
    for (unsigned i = 0; i < 4096; ++i)
    {
        const uint8_t value = (uint8_t) (i % 251);
        length += frame(wire + length, 0, (uint16_t) (1000 + i % 64), &value, 1);
    }
    f.boundary = 3;
    f.action   = 1;
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, length, false, 320));
    trojanserver_lstate_t *ls = lineGetState(f.line, f.t);
    twfRequire((ls->waiting_for_creator || tunnelNotifyPending(f.t, f.line, true, kNotifyTurn)) &&
                   ls->pending_udp != 0 && ls->pending_udp <= 64 && f.inits && f.calls_up < 64,
               "worker did not yield with initial writes and feedback still queued");
    datagram(1064, "Z", 1, true);
    drainWorker();
    twfRequire(f.calls_up == 4097 && f.up_len == 4097 && f.ests == 1 && f.pauses == 66 && f.remote_count == 65 &&
                   ! ls->pending_udp && tunnelInputBytes(f.t, f.line, true) == 0,
               "queued destination switch, pressure or independent continuation changed the batch");
    unsigned seen[65] = {0};
    for (unsigned i = 0; i < f.calls_up; ++i)
    {
        const unsigned port = f.ports[i] - 1000;
        twfRequire(port < ARRAY_SIZE(seen), "unexpected backend port");
        const unsigned ordinal = seen[port]++;
        twfRequire(port == 64 ? ordinal == 0 && f.up[i] == 'Z' : ordinal < 64 && f.up[i] == (64 * ordinal + port) % 251,
                   "datagram crossed a destination or overtook earlier input on the same backend");
    }
    for (unsigned i = 0; i < ARRAY_SIZE(seen); ++i)
        twfRequire(seen[i] == (i == 64 ? 1U : 64U), "per-destination burst count changed");
    tunnelReleaseInput(f.prev, f.line, false);
    drainWorker();
    twfRequire(f.resumes == 65, "backend permission fan-out missed a peer across a yield");
    end();

    twfSetCase("backend loss on a resumed Init preserves another destination's unread suffix");
    begin(false, false, 128);
    startUdp();
    uint8_t  failed_init[12U * (kTrojanUdpBurst + 2U) + kTrojanMaxUdpHeaderLen];
    uint32_t burst = 0;
    for (unsigned i = 0; i < kTrojanUdpBurst; ++i)
        burst += frame(failed_init + burst, 0, 1000, "A", 1);
    burst += frame(failed_init + burst, 0, 1001, "B", 1);
    burst += frame(failed_init + burst, 0, 1002, "C", 1);
    tunnelUpstreamPayload(f.t, f.line, bytes(failed_init, burst, false, 320));
    f.boundary = 1;
    f.action   = 8;
    drainWorker();
    twfRequire(lineIsAlive(f.line) && f.inits == 3 && f.calls_up == kTrojanUdpBurst + 1 && ! f.finishes &&
                   ! lineIsAlive(f.remotes[1]) && lineIsAlive(f.remotes[2]),
               "failed independent Init closed the carrier or stranded the next destination");
    end();

    twfSetCase("remembered receiver Pause causes selected backend loss before first delivery");
    begin(false, false, 128);
    startUdp();
    tunnelHoldPressure(f.prev, f.line, false);
    f.boundary = 5;
    f.action   = 8;
    datagram(1001, "A", 1, true);
    twfRequire(lineIsAlive(f.line) && f.inits == 1 && ! f.calls_up && ! f.finishes && ! f.branch_finishes &&
                   ! lineIsAlive(f.remotes[0]),
               "selected Pause loss escaped its backend");
    datagram(1002, "B", 1, true);
    twfRequire(f.calls_up == 1 && f.up[0] == 'B' && f.ports[0] == 1002, "saved Pause failure stranded healthy data");
    end();

    twfSetCase("carrier Finish drains complete UDP frames while worker Stop cancels retained input");
    for (unsigned stop = 0; stop < 2; ++stop)
    {
        begin(false, false, 128);
        startUdp();
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, length, false, 320));
        ls = lineGetState(f.line, f.t);
        twfRequire((ls->waiting_for_creator || tunnelNotifyPending(f.t, f.line, true, kNotifyTurn)) &&
                       ls->pending_udp != 0,
                   "shutdown fixture did not retain an input obligation");
        if (stop)
        {
            wloopRequestQuiesce(f.env.loop);
            wloopQuiesceNormalWork(f.env.loop);
            tunnelDispatchQuiesce(&f.env.worker);
            tunnelFailLine(f.prev, f.line);
            tunnelDispatchDrain(&f.env.worker);
        }
        else
        {
            tunnelCloseFrom(f.prev, f.line);
            drainWorker();
        }
        twfRequire(! lineIsAlive(f.line) &&
                       ! (ls->waiting_for_creator || tunnelNotifyPending(f.t, f.line, true, kNotifyTurn)) &&
                       (stop ? f.calls_up <= kTrojanUdpBurst : f.calls_up == 4096 && f.branch_finishes == 64),
                   "carrier Finish lost complete frames or worker Stop continued parsing");
        end();
    }
    memoryFree(wire);

    twfSetCase("backend Init and first datagram follow a large backlog of Est notifications");
    begin(false, false, 128);
    startUdp();
    f.prev->fnPayloadU = queueFirstBackend;
    tunnelUpstreamPayload(f.prev, f.line, bufferpoolGetSmallBuffer(lineGetBufferPool(f.line)));
    drainWorker();
    // The first backend also establishes the client association once.
    twfRequire(lineIsAlive(f.line) && f.inits == 1 && f.calls_up == 1 && f.finishes == 0 &&
                   f.ests == 1 + kLineControlReserve / tunnelQueuedEventSize() && f.branch_finishes == 0 &&
                   f.up_len == 1 && f.up[0] == 'A' && f.ports[0] == 1001,
               "queued backend startup lost earlier work or the first datagram");
    end();
}

static void testRetentionAndIndependentDelay(void)
{
    twfSetCase("branch Init queues later input separately from the retained request");
    uint8_t *wire = memoryAllocateZero((2 * kTunnelPayloadHandoffBytes + kTrojanMaxUdpFrame) + 320);
    for (unsigned entries = 0; entries < 2; ++entries)
    {
        for (unsigned extra = 0; extra < 2; ++extra)
        {
            begin(false, false, 128);
            uint32_t n           = request(wire, 0, false);
            f.boundary           = 1;
            f.action             = 12;
            f.admission_entries  = entries ? 1024 : 1;
            f.admission_bytes    = entries ? 0 : (2 * kTunnelPayloadHandoffBytes);
            f.queue_extra        = extra;
            tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, false, 320));
            drainWorker();
            if (extra)
                twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! f.calls_up && ! f.branch_finishes &&
                               ! f.finishes,
                           "branch Init overflow lost cancellation or delivered ordinary Finish");
            else
                twfRequire(lineIsAlive(f.line) && f.calls_up == f.admission_entries &&
                               f.up_len == (entries ? 0 : (2 * kTunnelPayloadHandoffBytes)),
                           "branch Init lost a queued delivery or changed its size");
            end();
        }
    }
    twfSetCase("the reader charges an accepted suffix across a worker yield");
    begin(false, false, 128);
    startUdp();
    datagram(1001, "init", 4, true);
    tunnelHoldUpstreamInput(f.t, f.remotes[0]);
    uint32_t n = 0;
    for (unsigned i = 0; i < 64; ++i)
        n += frame(wire + n, 0, 1001, NULL, 0);
    const uint32_t suffix = frame(wire + n, 3, 1002, NULL, UINT16_MAX);
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, n + suffix, false, 320));
    trojanserver_lstate_t *ls = lineGetState(f.line, f.t);
    twfRequire((ls->waiting_for_creator || tunnelNotifyPending(f.t, f.line, true, kNotifyTurn)) &&
                   tunnelInputBytes(f.t, f.line, true) == suffix,
               "worker yield failed to preserve the next full datagram");
    const size_t    limit = 2 * kTunnelPayloadHandoffBytes + kTrojanMaxUdpFrame;
    buffer_budget_t budget;
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {limit, kLinePayloadLimit});
    twfRequire(lineTryRebindBudget(f.t, f.line, true, &budget, SIZE_MAX), "bind carrier budget");
    tunnelUpstreamPayload(f.t, f.line, bytes(wire, limit - suffix, false, 320));
    twfRequire(lineIsAlive(f.line) && tunnelInputBytes(f.t, f.line, true) == suffix &&
                   lineInputCost(f.line, true).bytes == limit && lineQueuedCost(f.line, true).bytes == limit - suffix,
               "exact wire budget was not charged while waiting for the worker");
    tunnelUpstreamPayload(f.t, f.line, bytes("x", 1, false, 320));
    drainWorker();
    twfRequire(! lineIsAlive(f.line) &&
                   ! (ls->waiting_for_creator || tunnelNotifyPending(f.t, f.line, true, kNotifyTurn)),
               "wire overflow left a parser wake or reopened the association");
    end();

    twfSetCase("coalesced 2 MiB TCP body precedes input queued during Init or Est");
    for (unsigned boundary = 1; boundary <= 2; ++boundary)
    {
        begin(false, false, 128);
        n = request(wire, 3, false);
        memset(wire + n, 'a', (2 * kTunnelPayloadHandoffBytes));
        f.boundary = boundary;
        f.action   = 5;
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n + (2 * kTunnelPayloadHandoffBytes), false, 320));
        twfRequire(lineIsAlive(f.line) && f.up_len == (2 * kTunnelPayloadHandoffBytes) + 1 &&
                       f.up[(2 * kTunnelPayloadHandoffBytes)] == 'C',
                   "queued input overtook the already submitted body");
        end();
    }

    twfSetCase("pre-Est TCP replies and zero-delay fallback complete under Pause");
    for (unsigned fallback = 0; fallback < 2; ++fallback)
    {
        begin(fallback, false, 128);
        f.auto_est = false;
        n          = request(wire, 0, false);
        if (fallback)
            wire[0] = 'x';
        f.boundary = 1;
        f.action   = 6;
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, false, 320));
        twfRequire(f.calls_down == 1 && f.down[0] == 'Z' && f.ests == 0, "synchronous Init reply waited for Est");
        tunnelHoldPressure(f.fallback_inits ? f.fallback : f.next, f.line, true);
        tunnelUpstreamPayload(f.t, f.line, bytes("X", 1, true, 320));
        twfRequire(fallback ? f.replay[f.replay_len - 1] == 'X' : f.up_len == 1,
                   "admitted TCP or inline fallback waited for Resume");
        end();
    }

    twfSetCase("delayed fallback keeps the due batch ahead of later input through Pause");
    begin(true, false, 128);
    ((trojanserver_tstate_t *) tunnelGetState(f.t))->fallback_replay_config.delay_ms = 7;
    tunnelUpstreamPayload(f.t, f.line, bytes("A", 1, true, 320));
    tunnelHoldPressure(f.fallback_inits ? f.fallback : f.next, f.line, true);
    tunnelUpstreamPayload(f.t, f.line, bytes("B", 1, true, 320));
    fallbackFinishDriveDelayedTask();
    twfRequire(! f.calls_fallback && ! g_fallback_finish_task.pending, "due batch crossed Pause or retried its timer");
    tunnelUpstreamPayload(f.t, f.line, bytes("C", 1, true, 320));
    twfRequire(tunnelReceiverPayloadPending(f.t, f.line, true) && ! g_fallback_finish_task.pending,
               "new input joined a paused batch after its delay elapsed");
    tunnelReleaseInput(f.fallback_inits ? f.fallback : f.next, f.line, true);
    twfRequire(f.calls_fallback == 1 && f.replay_len == 2 && memcmp(f.replay, "AB", 2) == 0 &&
                   g_fallback_finish_task.pending,
               "Resume lost the due batch or skipped the next delay");
    fallbackFinishDriveDelayedTask();
    twfRequire(f.calls_fallback == 2 && f.replay_len == 3 && memcmp(f.replay, "ABC", 3) == 0,
               "advisory Resume lost replay ordering");
    end();
    memoryFree(wire);
}

static void testPipeFallbackAndPadding(void)
{
    twfSetCase("UDP body/reply pipe pressure, mixed sources and full onward padding");
    uint8_t wire[9000], body[8192];
    memset(body, 'p', sizeof(body));
    for (unsigned fault = 0; fault < 4; ++fault)
    {
        begin(false, false, 128);
        startUdp();
        uint32_t n = frame(wire, 0, 1001, body, sizeof(body));
        for (unsigned off = 0; off < n;)
        {
            unsigned count = min(n - off, 2048U);
            sbuf_t  *part  = bytes(wire + off, count, true, 320);
            if (off + count == n)
            {
                if (fault == 1)
                    held_pipes = testSpliceInventoryHoldAvailable(getCurrentWorkerBufferPool());
                splice_faults.pressure           = fault == 2;
                splice_faults.immediate_pressure = fault == 3;
            }
            tunnelUpstreamPayload(f.t, f.line, part);
            off += count;
        }
        twfRequire(f.calls_up == 1 && f.up_len == sizeof(body) && memcmp(f.up, body, sizeof(body)) == 0 &&
                       f.headroom >= 320,
                   "split pipe body fallback lost bytes or padding");
#if WW_HAVE_SPLICE
        if (fault == 1)
            twfRequire(held_pipes.count != 0 && ! f.last_splice, "inventory exhaustion not exercised");
        if (fault == 2)
            twfRequire(splice_faults.moves >= 2 && ! f.last_splice, "partial transfer refusal not exercised");
        if (fault == 3)
            twfRequire(splice_faults.pressure_refusals != 0 && ! f.last_splice,
                       "immediate transfer pressure not exercised");
#endif
        end();
    }
    begin(false, false, 128);
    bufferpoolUpdateAllocationPaddings(f.env.pool, 352, 352, 352, 32);
    startUdp();
    datagram(1001, "A", 1, true);
    sbuf_t *reply = bytes("body", 4, true, 0);
    tunnelDownstreamPayload(f.t, f.remotes[0], reply);
    twfRequire(f.headroom >= 352 - 11 && memcmp(f.down + 11, "body", 4) == 0,
               "insufficient-pad reply lost onward headroom");
    end();
    begin(false, false, 128);
    startUdp();
    datagram(1001, "A", 1, true);
    reply = bytes("body", 4, true, 320);
    sbufShiftLeft(reply, 3);
    sbufWrite(reply, "pre", 3);
    tunnelDownstreamPayload(f.t, f.remotes[0], reply);
    twfRequire(f.down_len == 18 && memcmp(f.down + 11, "prebody", 7) == 0, "reply prepend overwrote resident prefix");
    end();
}

static void testReplyFormsAndRefusal(void)
{
    twfSetCase("UDP reply address forms and partial pipe pressure");
    uint8_t wire[512], expected[512], body[1024];
    memset(body, 'r', sizeof(body));
    for (unsigned form = 0; form < 4; ++form)
    {
        begin(false, false, 128);
        startUdp();
        uint32_t n = frame(wire, form, 1001, "A", 1);
        tunnelUpstreamPayload(f.t, f.line, bytes(wire, n, true, 320));
        sbuf_t *reply = bytes("body", 4, true, 0);
        tunnelDownstreamPayload(f.t, f.remotes[0], reply);
        n = frame(expected, form, 1001, "body", 4);
        twfRequire(f.down_len == n && memcmp(f.down, expected, n) == 0,
                   "reply address or insufficient-pad body changed");
        end();
    }
    begin(false, false, 128);
    startUdp();
    datagram(1001, "A", 1, true);
    sbuf_t *reply = bytes(body, sizeof(body), true, 0);
    splice_faults.pressure = true;
    splice_faults.moves    = 0;
    tunnelDownstreamPayload(f.t, f.remotes[0], reply);
    twfRequire(f.down_len == sizeof(body) + 11 && memcmp(f.down + 11, body, sizeof(body)) == 0,
               "partial reply-pipe transfer lost bytes");
#if WW_HAVE_SPLICE
    twfRequire(splice_faults.moves >= 2 && ! f.last_splice, "reply pressure fallback not exercised");
#endif
    end();
}

static void testUdpNestedRetention(void)
{
    twfSetCase("nested UDP fragments compact behind the active suffix without losing FIFO");
    begin(false, false, 128);
    startUdp();
    uint8_t body[1500], wire[1600];
    for (unsigned i = 0; i < sizeof(body); ++i)
        body[i] = (uint8_t) i;
    const uint32_t first = frame(wire, 0, 443, "A", 1);
    const uint32_t total = first + frame(wire + first, 0, 443, body, sizeof(body));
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
    twfSetCase("shutdown cleanup settles transient branches and preserves accepted forwarding");
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        begin(true, false, 128);
        uint8_t  wire[320];
        uint32_t n = request(wire, 0, mode == 1);
        if (mode == 2)
            wire[0] = '!'; // Unauthenticated input would normally select fallback.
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
    twfRequire(lineIsAlive(f.line) && f.up_len == 5 && f.down_len == 5 && f.inits == 1,
               "shutdown suppressed existing TCP forwarding");
    wloopQuiesceNormalWork(f.env.loop);
    end();

    begin(false, false, 128);
    startUdp();
    datagram(1001, "A", 1, true);
    wloopRequestQuiesce(f.env.loop);
    datagram(1001, "B", 1, true);
    twfRequire(lineIsAlive(f.line) && f.calls_up == 2 && f.inits == 1, "shutdown suppressed an existing UDP backend");
    datagram(1002, "C", 1, true);
    twfRequire(lineIsAlive(f.line) && f.inits == 2 && f.remote_count == 2 && f.calls_up == 3 && f.up_len == 3 &&
                   memoryEqual(f.up, "ABC", 3),
               "late UDP payload did not complete its transient backend handoff");
    wloopQuiesceNormalWork(f.env.loop);
    end();
    twfRequire(! f.branch_finishes && f.branch_aborts == 2, "Stop did not abort both UDP backend directions");
}

int main(void)
{
    twfRequire(wCryptoGlobalInit() == kWCryptoOk, "crypto init failed");
    twfRequire(globalstateInitializeSecureRandom(), "secure random initialization failed");
    twfRequire(frandGlobalInit(), "random initialization failed");
    sha224_hash_t hash;
    twfRequire(wCryptoSHA224(&hash, (const unsigned char *) "test", 4) == kWCryptoOk, "hash failed");
    asciiHexEncodeBytesLower(hash.bytes, SHA224_DIGEST_SIZE, hash_hex);
    testServerSettings();
    testProxyServerTopology(nodeTrojanServerGet(), trojanserverTunnelDescribe);
    testLocalUsers();
    testNoAuth();
    testUdpSourceIdentity();
    testDomainAddressOwnership();
    testUdpIdentity();
    testShutdownAdmission();
    testRequests();
    testCredentialSnapshots();
    testAuthentication();
    testTcpReplyDuringInit();
    testReentrancy();
    testUdpFrames();
    testUdpNestedRetention();
    testLargeUdpFramesAndReplies();
    testUdpPressure();
    testFallback();
    testFallbackLocalReplies();
    testTruncatedWire();
    testLimitsAndFailures();
    testTransientReceiverHold();
    testDestinationRotation();
    testRetiringDestination();
    testCreatorCapacity();
    testParkedBackendClose();
    testBackendReentrancy();
    testClosingSiblingCallbacks();
    testAdmittedBatches();
    testUdpParserTurns();
    testRetentionAndIndependentDelay();
    testPipeFallbackAndPadding();
    testReplyFormsAndRefusal();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    puts("TrojanServer splice, authentication, fallback, UDP pressure and ownership tests passed");
    return 0;
}
