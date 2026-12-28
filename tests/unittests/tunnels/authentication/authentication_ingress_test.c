/* CTest: waterwall.authentication_ingress_unit
 * Real paired authentication handlers: maximum frames, fragmentation, coalescing,
 * callback reentry and terminal cleanup, with both supported medium pool tiers. */
#include "../../../../tunnels/AuthenticationClient/common/internal.h"
#include "../../../../tunnels/Internals/AuthenticationCommon/codec.h"
#include "AuthenticationClient/structure.h"
#include "authentication_sync_peer.h"
#include "fixtures/managed_lines.h"
#include "fixtures/user_runtime.h"
#include "loggers/network_logger.h"
#include "test_assert.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wendian.h"
#include "wevent.h"
#define require(c, m) TEST_REQUIRE(TEST_FAILURE_EXIT, c, m)

static uint64_t    now_us;
unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    return now_us;
}

uint32_t __wrap_fastRand32(void);
uint32_t __wrap_fastRand32(void)
{
    return 0; /* Deterministic lower jitter bound in fake-clock fixtures. */
}

/* Span four dispatch turns without exhausting the shared directional allowance. */
enum
{
    kReverseBurst  = 257,
    kBurstEnvelope = 4096
};

static worker_t                   worker;
static buffer_pool_t             *pools[1];
static wloop_t                   *loops[1];
static threadsafe_generic_pool_t *wios[1];
static master_pool_t             *ordinary[3], *message_master, *wio_master;
static tunnel_chain_t            *chain;
static tunnel_t                  *client, *server, *transport;
static line_t                    *observed_line;
static bool                       capture, fragment, raw, inject, finish_output, finish_input, flood;
static bool                       client_nested, client_flood;
static bool                       suppress_est, pause_on_init, dispatching_init;
static unsigned                   authenticate_requests;
static bool                       compressed_image, compressed_usage;
static sbuf_t                    *raw_retry;
static bool                       pad_next_users_response;
static uint8_t                   *captured;
static size_t                     captured_length;
static uint32_t                   response_ids[kReverseBurst + 1];
static unsigned                   response_count, nested_count;
static uint64_t                   delivered;
static uint32_t                   response_remaining, largest_response;
static uint32_t                   response_padding;
static unsigned                   nested_suffix_mode;

static authenticationclient_tstate_t *state(void)
{
    return tunnelGetState(client);
}

static sbuf_t *bytesBuffer(const void *data, uint32_t length)
{
    sbuf_t *b = bufferpoolGetBestFit(pools[0], length, 64);
    sbufSetLength(b, length);
    if (data != NULL)
        memoryCopy(sbufGetMutablePtr(b), data, length);
    else
        memoryZero(sbufGetMutablePtr(b), length);
    return b;
}

static void put32(uint8_t *p, uint32_t value)
{
    value = htonl(value);
    memoryCopy(p, &value, sizeof(value));
}

/* Ordinary maximum-size envelopes require an authenticated token. */
static sbuf_t *request(uint32_t correlation, uint32_t frame_length)
{
    require(frame_length >= 9, "request frame too short");
    sbuf_t  *b = bytesBuffer(NULL, frame_length + 68);
    uint8_t *p = sbufGetMutablePtr(b);
    put32(p, frame_length + 64);
    memoryCopy(p + 4, state()->token, 64);
    p[68] = kAuthenticationClientRequestTypePing;
    put32(p + 69, correlation);
    put32(p + 73, frame_length - 9);
    return b;
}

static sbuf_t *join(sbuf_t *first, sbuf_t *second)
{
    const uint32_t a = sbufGetLength(first), b = sbufGetLength(second);
    sbuf_t        *combined = bytesBuffer(NULL, a + b);
    memoryCopy(sbufGetMutablePtr(combined), sbufGetRawPtr(first), a);
    memoryCopy(sbufGetMutablePtr(combined) + a, sbufGetRawPtr(second), b);
    lineReuseBuffer(observed_line, first);
    lineReuseBuffer(observed_line, second);
    return combined;
}

static void init(tunnel_t *t, line_t *l)
{
    dispatching_init = true;
    if (pause_on_init)
        tunnelHoldPressure(t, l, true);
    tunnelNextUpstreamInit(t, l);
    dispatching_init = false;
}

static void established(tunnel_t *t, line_t *l)
{
    require(observed_line == NULL, "unexpected extra control line");
    observed_line = l;
    lineRef(l); /* Retain allocation for terminal state/ownership checks. */
    if (! suppress_est)
        tunnelPrevDownstreamEst(t, l);
}

static input_result_t output(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    discard t;
    if (response_remaining == 0)
    {
        uint32_t size;
        require(sbufGetLength(b) >= 4, "short response prefix");
        memoryCopy(&size, sbufGetRawPtr(b), 4);
        response_remaining = ntohl(size) + 4;
        if (sbufGetLength(b) >= 29 &&
            sbufGetRawPtr(b)[20] == (kAuthenticationResponseTypeUsers | kAuthenticationBrotliFlag))
            compressed_image = true;
        if (pad_next_users_response)
        {
            const uint32_t maximum =
                kAuthenticationClientMaxResponsePayload + kAuthenticationClientResponseEnvelopeHeaderSize;
            const uint8_t *prefix = sbufGetRawPtr(b);
            require(sbufGetLength(b) >= 29 && prefix[20] == kAuthenticationClientResponseTypeUsers &&
                        response_remaining <= maximum,
                    "maximum ingress padding requires a bounded Users response");
            uint32_t json_length;
            memoryCopy(&json_length, prefix + 25, 4);
            require(ntohl(json_length) == response_remaining - 29,
                    "maximum ingress padding requires exactly one response frame");
            response_padding = maximum - response_remaining;
            put32(sbufGetMutablePtr(b), maximum - 4);
            put32(sbufGetMutablePtr(b) + 25, maximum - 29);
            pad_next_users_response = false;
        }
        largest_response = max(largest_response, response_remaining + response_padding);
    }
    require(sbufGetLength(b) <= response_remaining, "response chunks crossed envelope boundary");
    response_remaining -= sbufGetLength(b);
    if (response_remaining == 0 && response_padding != 0)
    {
        /* Keep the real admitted row intact while exercising the exact legal
         * wire limit, including the server's normal output chunk boundaries. */
        const uint32_t length = sbufGetLength(b);
        b                     = sbufReserveSpace(b, length + response_padding);
        memset(sbufGetMutablePtr(b) + length, ' ', response_padding);
        sbufSetLength(b, length + response_padding);
        response_padding = 0;
    }
    if (capture)
    {
        captured = memoryReAllocate(captured, captured_length + sbufGetLength(b));
        memoryCopy(captured + captured_length, sbufGetRawPtr(b), sbufGetLength(b));
        captured_length += sbufGetLength(b);
        lineReuseBuffer(l, b);
        return kInputReady;
    }
    if (raw)
    {
        require(sbufGetLength(b) >= 29 && response_count < ARRAY_SIZE(response_ids), "unexpected raw response");
        uint32_t id;
        memoryCopy(&id, (const uint8_t *) sbufGetRawPtr(b) + 21, 4);
        response_ids[response_count++] = ntohl(id);
        lineReuseBuffer(l, b);
        if (inject)
        {
            inject = false;
            tunnelNextUpstreamPayload(t, l, request(3, 9));
        }
        if (nested_suffix_mode != 0)
        {
            const unsigned mode = nested_suffix_mode;
            nested_suffix_mode  = 0;
            sbuf_t *successor   = request(3, mode == 1 ? 9 : 64 * 1024);
            memoryZero(sbufGetMutablePtr(successor) + 4, 64);
            if (mode == 1)
            {
                sbuf_t *prefix = bytesBuffer(sbufGetRawPtr(successor), 2);
                tunnelNextUpstreamPayload(t, l, join(request(2, 64 * 1024), prefix));
            }
            else if (mode == 2)
            {
                sbuf_t *header = bytesBuffer(sbufGetRawPtr(successor), 68);
                tunnelNextUpstreamPayload(t, l, join(request(2, 64 * 1024), header));
            }
            else
            {
                tunnelNextUpstreamPayload(t, l, bytesBuffer((const uint8_t *) sbufGetRawPtr(successor) + 2, 66));
            }
            lineReuseBuffer(l, successor);
        }
        if (flood)
        {
            flood = false;
            for (unsigned i = 0; i < kReverseBurst; ++i)
            {
                ++nested_count;
                tunnelNextUpstreamPayload(t, l, request(100 + i, kBurstEnvelope - 68));
            }
        }
        if (finish_output)
        {
            finish_output = false;
            tunnelCloseFrom(t, l);
        }
        return kInputReady;
    }
    if (client_nested)
    {
        client_nested = false;
        require(sbufGetLength(b) >= 29, "nested response missing envelope");
        /* Its real revision matches its page metadata. The older queued Pong
         * below carries revision 2, so the final revision 1 proves FIFO. */
    }
    delivered += sbufGetLength(b);
    if (! fragment)
    {
        tunnelPrevDownstreamPayload(t, l, b);
        return kInputReady;
    }
    /* Split the first header bytes and each normal output chunk. The copies
     * still use real pool tiers, so tiny payloads do not imply tiny capacity. */
    uint32_t       offset = 0;
    const uint32_t length = sbufGetLength(b);
    while (offset < length)
    {
        const uint32_t n    = min(length - offset, offset < (state()->distributed ? 96U : 5U) ? 1U : 8191U);
        sbuf_t        *part = bytesBuffer((const uint8_t *) sbufGetRawPtr(b) + offset, n);
        offset += n;
        tunnelPrevDownstreamPayload(t, l, part);
    }
    bufferpoolReuseBuffer(pools[0], b);
    return kInputReady;
}

static input_result_t input(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t *b = inputTake(incoming);
    require(! dispatching_init, "control request escaped before the next Init returned");
    if (! raw && sbufGetLength(b) >= 77 &&
        sbufGetRawPtr(b)[68] == (kAuthenticationRequestTypePushUserStats | kAuthenticationBrotliFlag))
    {
        compressed_usage = true;
        require(raw_retry == NULL && state()->pending_batch != NULL, "missing immutable retry");
        raw_retry                        = request(99, 9 + state()->pending_batch_length);
        sbufGetMutablePtr(raw_retry)[68] = kAuthenticationRequestTypePushUserStats;
        memoryCopy(sbufGetMutablePtr(raw_retry) + 77, state()->pending_batch, state()->pending_batch_length);
    }
    if (sbufGetLength(b) >= 77 &&
        ((const uint8_t *) sbufGetRawPtr(b))[68] == kAuthenticationClientRequestTypeAuthenticate)
        ++authenticate_requests;
    /* Reverse output must wait behind this request. A same-direction burst
     * from output() could be consumed in place without retaining anything. */
    if (client_flood)
    {
        client_flood = false;
        for (unsigned i = 0; i < kReverseBurst; ++i)
        {
            ++nested_count;
            sbuf_t  *extra = bytesBuffer(NULL, kBurstEnvelope);
            uint8_t *p     = sbufGetMutablePtr(extra);
            put32(p, kBurstEnvelope - 4);
            p[20] = kAuthenticationClientResponseTypePong;
            put32(p + 21, UINT32_MAX);
            put32(p + 25, kBurstEnvelope - 29);
            tunnelPrevDownstreamPayload(t, l, extra);
        }
        lineReuseBuffer(l, b);
        return kInputReady;
    }
    if (finish_input && sbufGetLength(b) >= 77 &&
        ((const uint8_t *) sbufGetRawPtr(b))[68] == kAuthenticationClientRequestTypeGetAllUsers)
    {
        finish_input = false;
        lineReuseBuffer(l, b);
        tunnelCloseFrom(t, l);
        return kInputReady;
    }
    if (! fragment)
    {
        tunnelNextUpstreamPayload(t, l, b);
        return kInputReady;
    }
    const uint32_t length = sbufGetLength(b);
    uint32_t       offset = 0;
    while (offset < length)
    {
        const uint32_t n    = min(length - offset, offset < (state()->distributed ? 96U : 5U) ? 1U : 8191U);
        sbuf_t        *part = bytesBuffer((const uint8_t *) sbufGetRawPtr(b) + offset, n);
        offset += n;
        tunnelNextUpstreamPayload(t, l, part);
    }
    bufferpoolReuseBuffer(pools[0], b);
    return kInputReady;
}

static void setup(uint32_t medium)
{
    now_us           = 100000000;
    compressed_image = compressed_usage = false;
    capture = fragment = raw = inject = finish_output = finish_input = flood = false;
    client_nested = client_flood = false;
    suppress_est = pause_on_init = dispatching_init = false;
    authenticate_requests                           = 0;
    pad_next_users_response                         = false;
    response_padding                                = 0;
    captured                                        = NULL;
    captured_length = delivered = 0;
    response_count = nested_count = 0;
    observed_line                 = NULL;
    response_remaining = largest_response = 0;
    nested_suffix_mode                    = 0;
    memoryZero(&worker, sizeof(worker));
    GSTATE.flag_initialized      = true;
    GSTATE.line_close_timeout_ms = 600000;
    GSTATE.workers_count         = 1;
    GSTATE.workers               = &worker;
    GSTATE.shortcut_buffer_pools = pools;
    GSTATE.shortcut_loops        = loops;
    GSTATE.shortcut_wios_pools   = wios;
    for (unsigned j = 0; j < 3; ++j)
        ordinary[j] = masterpoolCreateWithCapacity(8);
    pools[0] = bufferpoolCreate(ordinary[0], ordinary[1], ordinary[2], 4, 128 * 1024, medium, 4096, 1048576, 1048576);
    require(pools[0] != NULL, "pool creation failed");
    bufferpoolUpdateAllocationPaddings(pools[0], 64, 64, 64, 64);
    wio_master         = masterpoolCreateWithCapacity(16);
    wios[0]            = threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(wio_master, sizeof(wio_t), 8);
    worker.wid         = 0;
    worker.buffer_pool = pools[0];
    worker.wios_pool   = wios[0];
    loops[0]           = wloopCreate(WLOOP_FLAG_AUTO_FREE, pools[0], 0);
    worker.loop        = loops[0];
    loops[0]->status   = WLOOP_STATUS_RUNNING;
    mutexInit(&worker.control_mutex);
    testWorkerBindWID(0);
    message_master = masterpoolCreateWithCapacity(16);
    workerMessagesInstallMasterPoolCallbacks(message_master);
    GSTATE.masterpool_messages = message_master;
    workerMessagesInit(&worker);
    require(workerMessagesOpenAdmission(&worker), "worker admission failed");

    client    = tunnelCreate(NULL, sizeof(authenticationclient_tstate_t), sizeof(authenticationclient_lstate_t));
    transport = tunnelCreate(NULL, 0, 0);
    require(client != NULL && transport != NULL, "tunnel creation failed");
    server                = authTestPeerCreate();
    transport->fnInitU    = init;
    transport->fnPayloadU = input;
    transport->fnPayloadD = output;
    transport->fnEstD     = established;
    client->required_input_downstream =
        kAuthenticationClientMaxResponsePayload + kAuthenticationClientResponseEnvelopeHeaderSize;
    client->onLineCleanup = authenticationclientReleaseControlLine;
    client->onRetryUpstream = authenticationclientRetryControl;
    client->onProtocolProgress = authenticationclientControlReady;
    client->fnFinishD     = authenticationclientTunnelDownstreamFinish;
    client->fnEstD          = authenticationclientTunnelDownstreamEst;
    client->fnPayloadD    = authenticationclientTunnelDownstreamPayload;
    tunnelBind(client, transport);
    tunnelBind(transport, server);
    chain                             = twfChainCreate((tunnel_t *[]) {client, transport, server}, 3, false);
    authenticationclient_tstate_t *ts = state();
    mutexInit(&ts->control_mutex);
    rwlockinit(&ts->users_lock);
    ts->users = memoryAllocateAligned(sizeof(users_t), 32);
    require(usersCreate(ts->users), "client users failed");
    ts->name                  = stringDuplicate("edge-a");
    ts->secret                = stringDuplicate("secret");
    ts->started               = true;
    ts->users_generation      = 1;
    ts->next_correlation_id   = 1;
    ts->reconnect_interval_ms = 10;
    ts->request_timeout_ms    = 1000;
    ts->max_pending_requests  = 64;
    ts->sync_max_users        = kAuthenticationDefaultSyncMaxUsers;
    ts->sync_max_bytes        = kAuthenticationDefaultSyncMaxBytes;
}

static void drainOutput(void)
{
    for (unsigned i = 0; authTestPeerOutputPending(server, observed_line); ++i)
    {
        require(i < 2 * kReverseBurst, "deferred responses failed to settle");
        discard wloopProcessEvents(loops[0], 0);
    }
}

static void start(void)
{
    authenticationclientOpenControlLine(client);
    require(observed_line != NULL, "control line did not reach the server");
    drainOutput();
}

static void teardown(void)
{
    authenticationclientTunnelOnQuiesceRequest(client, wwLifecycleProcessShutdown());
    authenticationclientTunnelOnWorkerQuiesce(client, 0, wwLifecycleProcessShutdown());
    authenticationclientTunnelOnWorkerStop(client, 0, wwLifecycleProcessShutdown());
    workerMessagesCloseAdmission(&worker);
    workerMessagesCleanupPending(&worker);
    drainOutput();
    require(! lineIsAlive(observed_line), "stop left the owned line alive");
    require(atomicLoadU32Relaxed(&observed_line->allocation_refs) == 1, "line reference leak or duplicate destroy");
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnel_t      *t     = i == 0 ? client : server;
        const uint8_t *bytes = lineGetState(observed_line, t);
        for (uint32_t j = 0; j < t->lstate_size; ++j)
            require(bytes[j] == 0, "ingress state survived Finish");
    }
    twfReleaseObservedLine(observed_line);
    twfChainDestroy(chain);
    authenticationclientTunnelDestroy(client, wwLifecycleProcessShutdown());
    authTestPeerDestroy(server);
    tunnelDestroy(transport);

    tunnelDispatchQuiesce(&worker);
    tunnelDispatchDrain(&worker);
    workerMessagesDestroy(&worker);
    wloopDestroy(&loops[0]);
    mutexDestroy(&worker.control_mutex);
    threadsafegenericpoolDestroy(wios[0]);
    bufferpoolDestroy(pools[0]);
    for (unsigned j = 0; j < 3; ++j)
    {
        masterpoolMakeEmpty(ordinary[j]);
        masterpoolDestroy(ordinary[j]);
    }
    masterpoolMakeEmpty(message_master);
    masterpoolMakeEmpty(wio_master);
    masterpoolDestroy(message_master);
    masterpoolDestroy(wio_master);
    memoryFree(captured);
    testWorkerUnbindWID();
    GSTATE.flag_initialized    = false;
    GSTATE.workers             = NULL;
    GSTATE.masterpool_messages = NULL;
}

/* Single frames carry a big-endian encoded size, then the original size
 * inside the body. Validate the byte order without using the encoder to
 * produce the expected uncompressed bytes. */
static void testCodecLimits(void)
{
    setup(64 * 1024);
    start();
    const uint32_t envelope = kAuthenticationRequestEnvelopeHeaderSize;
    const uint32_t body     = kAuthenticationBrotliMaxBytes;
    sbuf_t        *message  = request(0x01020304, 9 + body);
    uint8_t       *frame    = sbufGetMutablePtr(message) + envelope;
    frame[0]                = kAuthenticationRequestTypePushUserStats;
    memset(frame + 9, 'a', body);
    authenticationCodecEncode(message, envelope, body);
    const uint32_t encoded = sbufGetLength(message) - envelope;
    require(encoded < body + 9 && frame[0] == (kAuthenticationRequestTypePushUserStats | kAuthenticationBrotliFlag) &&
                GET_BE32(sbufGetRawPtr(message)) == envelope + encoded - 4 && GET_BE32(frame + 1) == 0x01020304 &&
                GET_BE32(frame + 5) == encoded - 9 && GET_BE32(frame + 9) == body,
            "compressed frame geometry or correlation changed");

    for (unsigned fault = 0; fault < 8; ++fault)
    {
        sbuf_t  *bad = bytesBuffer(NULL, encoded + 1);
        uint8_t *p   = sbufGetMutablePtr(bad);
        memoryCopy(p, frame, encoded);
        sbufSetLength(bad, encoded);
        switch (fault)
        {
        case 0:
            put32(p + 9, body + 1);
            break;
        case 1:
            put32(p + 9, body - 1);
            break;
        case 2:
            put32(p + 5, encoded - 10);
            sbufSetLength(bad, encoded - 1);
            break;
        case 3:
            put32(p + 5, encoded - 8);
            sbufSetLength(bad, encoded + 1);
            break;
        case 4:
            p[13] = 0x05; /* WBITS 19 */
            break;
        case 5:
            p[13] = 0x11; /* Large-window extension */
            break;
        case 6:
            p[0] = kAuthenticationRequestTypeAuthenticate | kAuthenticationBrotliFlag;
            break;
        case 7:
            put32(p + 5, UINT32_MAX);
            break;
        }
        require(! authenticationCodecDecode(pools[0], &bad, true), "malformed compressed frame was accepted");
        bufferpoolReuseBuffer(pools[0], bad);
    }
    sbufShiftRight(message, envelope);
    require(authenticationCodecDecode(pools[0], &message, true), "exact maximum body did not decode");
    const uint8_t *expanded = sbufGetRawPtr(message);
    require(sbufGetLength(message) == body + 9 && expanded[0] == kAuthenticationRequestTypePushUserStats &&
                GET_BE32(expanded + 1) == 0x01020304 && GET_BE32(expanded + 5) == body && expanded[9] == 'a' &&
                expanded[body + 8] == 'a',
            "lost decoded body or correlation");
    bufferpoolReuseBuffer(pools[0], message);

    message  = request(4, 9 + 4096);
    frame    = sbufGetMutablePtr(message) + envelope;
    frame[0] = kAuthenticationRequestTypeAuthenticate;
    authenticationCodecEncode(message, envelope, 0);
    require(frame[0] == kAuthenticationRequestTypeAuthenticate, "handshake bytes were compressed");
    frame[0] = kAuthenticationRequestTypeLive;
    authenticationCodecEncode(message, envelope, 4097);
    require(frame[0] == kAuthenticationRequestTypeLive, "minimum threshold ignored");
    uint32_t seed = 0x1af69;
    for (size_t i = 9; i < 9 + 4096; ++i)
    {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        frame[i] = (uint8_t) seed;
    }
    authenticationCodecEncode(message, envelope, 0);
    require(frame[0] == kAuthenticationRequestTypeLive && sbufGetLength(message) == envelope + 9 + 4096,
            "incompressible data expanded");
    bufferpoolReuseBuffer(pools[0], message);
    teardown();
}

static void codecPump(void)
{
    for (unsigned i = 0; i < 32; ++i)
    {
        now_us += 1000;
        discard wloopProcessEvents(loops[0], 0);
    }
}

static void testCodecNegotiation(bool client_enabled, bool server_enabled)
{
    setup(64 * 1024);
    fragment = true;
    authTestPeerEnableSync(server);
    if (server_enabled)
        authTestPeerEnableCompression(server);
    state()->distributed        = true;
    state()->brotli_enabled     = client_enabled;
    state()->traffic_multiplier = kUserTrafficMultiplierScale;
    start();
    codecPump();
    const bool negotiated = client_enabled && server_enabled;
    require(authenticate_requests == 1 && state()->brotli_negotiated == negotiated && compressed_image == negotiated &&
                authenticationclientIsReady(client),
            "fragmented image did not follow codec negotiation");
    line_t *other_line = lineCreate(chain, 0);
    sbuf_t *bulk       = request(42, 16385);
    require(authTestPeerBulkAllowed(server, observed_line, bulk) && ! authTestPeerBulkAllowed(server, other_line, bulk),
            "bulk allowance escaped its negotiated line");
    lineReleaseUnregistered(other_line);
    bufferpoolReuseBuffer(pools[0], bulk);
    user_handle_t handle;
    require(authenticationclientGetUserByPassword(client, "account-0", &handle) &&
                authenticationclientUserAddTraffic(client, &handle, 137, 229),
            "could not use installed compressed account");
    authenticationclientRequestPush(client);
    codecPump();
    const user_stat_t stats = authTestPeerStats(server, 42);
    require(stats.traffic.u == 137 && stats.traffic.d == 229 && authTestPeerSequence(server, 0) == 1 &&
                state()->last_ack_sequence == 1 && state()->pending_batch == NULL && compressed_usage == negotiated,
            "codec changed accounting identity or ACK delivery");
    if (negotiated)
    {
        /* Re-submit the sender's original body with a different wire encoding. */
        capture = true;
        tunnelNextUpstreamPayload(client, observed_line, raw_retry);
        raw_retry               = NULL;
        capture                 = false;
        const user_stat_t after = authTestPeerStats(server, 42);
        require(captured_length >= 29 && (captured[20] & ~kAuthenticationBrotliFlag) == kAuthenticationResponseTypeOk &&
                    GET_BE32(captured + 21) == 99 && authTestPeerSequence(server, 0) == 1 && after.traffic.u == 137 &&
                    after.traffic.d == 229,
                "re-encoding a committed usage attempt changed its digest or billed it twice");
    }

    /* An otherwise valid compressed frame on an unnegotiated connection and
     * malformed metadata on a negotiated connection must close before dispatch. */
    sbuf_t *bad                = request(100, 9 + 2048);
    sbufGetMutablePtr(bad)[68] = kAuthenticationRequestTypePushUserStats;
    authenticationCodecEncode(bad, kAuthenticationRequestEnvelopeHeaderSize, 0);
    require(authenticationCodecFlagged(sbufGetRawPtr(bad)[68]), "negative fixture remained raw");
    if (negotiated)
        put32(sbufGetMutablePtr(bad) + 77, UINT32_MAX);
    raw = true;
    tunnelNextUpstreamPayload(client, observed_line, bad);
    require(! lineIsAlive(observed_line) && response_count == 0 && ! state()->brotli_negotiated &&
                authTestPeerSequence(server, 0) == 1,
            "bad codec input reached request dispatch");
    teardown();
}

static void testEarlyAuthentication(bool paused)
{
    setup(64 * 1024);
    suppress_est  = true;
    pause_on_init = paused;
    start();
    if (paused)
    {
        require(authenticate_requests == 0 && state()->pending_count == 0 && state()->request_timer == NULL,
                "Authenticate escaped an Init-time hold");
        tunnelReleaseInput(transport, observed_line, true);
        drainOutput();
    }
    require(authenticate_requests == 1 && ! state()->connected && state()->authenticated &&
                authenticationclientIsReady(client),
            "control session did not authenticate and synchronize before Est");
    require(authenticationclientSendPing(client) && state()->pending_count == 0, "authenticated Ping waited for Est");
    tunnelPrevDownstreamEst(transport, observed_line);
    tunnelPrevDownstreamEst(transport, observed_line);
    require(authenticate_requests == 1 && state()->connected && authenticationclientIsReady(client),
            "late or repeated Est lost readiness or restarted authentication");
    teardown();
}

static void testMaximumResponse(uint32_t medium, bool fragmented)
{
    setup(medium);
    fragment = fragmented;
    start();
    require(authenticationclientIsReady(client), "initial fragmented exchange failed");
    const size_t notes = authTestPeerPadUsersResponse(
        server, observed_line, kAuthenticationClientMaxResponsePayload - kAuthenticationClientResponseHeaderSize);
    delivered               = 0;
    pad_next_users_response = true;
    authenticationclientRequestPull(client);
    drainOutput();
    require(state()->control_line == observed_line && authenticationclientIsReady(client),
            "maximum legal Users response disconnected the client");
    require(largest_response ==
                    kAuthenticationClientMaxResponsePayload + kAuthenticationClientResponseEnvelopeHeaderSize &&
                delivered > largest_response,
            "fixture did not send the exact maximum response");
    require(! state()->pull_in_flight, "maximum response did not complete the pull");
    user_t *user = usersLookupByIdentifier(state()->users, 42);
    require(user != NULL && stringLength(user->notes) == notes && user->notes[notes - 1] == 'a',
            "maximum Users response was truncated or not applied");
    teardown();
}

static void testCombinedResponses(void)
{
    setup(64 * 1024);
    start();
    const size_t notes = authTestPeerPadUsersResponse(
        server, observed_line, kAuthenticationClientMaxResponsePayload - kAuthenticationClientResponseHeaderSize);
    capture                 = true;
    pad_next_users_response = true;
    authenticationclientRequestPull(client);
    drainOutput();
    require(captured_length ==
                kAuthenticationClientMaxResponsePayload + kAuthenticationClientResponseEnvelopeHeaderSize,
            "captured response was not maximum size");
    /* Append a complete stale response. It must be ignored only after the
     * preceding maximum Users envelope is consumed successfully. */
    sbuf_t *tail = bytesBuffer(NULL, 29);
    put32(sbufGetMutablePtr(tail), 25);
    sbufGetMutablePtr(tail)[20] = kAuthenticationClientResponseTypePong;
    put32(sbufGetMutablePtr(tail) + 21, UINT32_MAX);
    sbuf_t *combined = join(bytesBuffer(captured, (uint32_t) captured_length), tail);
    capture          = false;
    tunnelDownstreamPayload(client, observed_line, combined);
    require(state()->control_line == observed_line && ! state()->pull_in_flight,
            "combined complete response envelopes were rejected");
    user_t *user = usersLookupByIdentifier(state()->users, 42);
    require(user != NULL && stringLength(user->notes) == notes, "combined Users response was not applied");
    teardown();
}

static void testRequestsAndReentry(bool fragmented, bool nested)
{
    setup(64 * 1024);
    start();
    raw              = true;
    inject           = nested;
    sbuf_t *combined = join(request(1, kAuthenticationClientMaxMessagePayload), request(2, 9));
    if (fragmented)
    {
        fragment = true;
        tunnelNextUpstreamPayload(client, observed_line, combined);
    }
    else
        tunnelUpstreamPayload(server, observed_line, combined);
    drainOutput();
    require(lineIsAlive(observed_line), "legal request envelopes disconnected the line");
    require(response_count == (nested ? 3U : 2U), "legal request envelope was not processed");
    for (unsigned i = 0; i < response_count; ++i)
        require(response_ids[i] == i + 1, "nested request overtook older input");
    teardown();
}

static input_result_t recordControlPiece(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t      *piece = inputTake(incoming);
    const size_t n     = sbufGetLength(piece);
    require(n && n <= kTunnelPayloadHandoffBytes, "request crossed the stream handoff limit");
    if (! captured_length)
        tunnelHoldUpstreamInput(t, l);
    captured = memoryReAllocate(captured, captured_length + n);
    memoryCopy(captured + captured_length, sbufGetRawPtr(piece), n);
    captured_length += n;
    lineReuseBuffer(l, piece);
    return kInputReady;
}

static void testLargeControlWrite(bool cancel)
{
    setup(64 * 1024);
    start();
    transport->fnPayloadU = recordControlPiece;
    const size_t length   = 2 * kTunnelPayloadHandoffBytes + 1U;
    sbuf_t      *data     = bytesBuffer(NULL, length);
    for (size_t i = 0; i < length; ++i)
        sbufGetMutablePtr(data)[i] = (uint8_t) i;
    require(authenticationclientSendRequest(client, kAuthenticationClientRequestTypePing, sbufGetRawPtr(data), length),
            "large control request did not start");
    require(captured_length == kTunnelPayloadHandoffBytes && state()->write_paused &&
                tunnelRetryPending(client, observed_line, true) && ! authenticationclientSendPing(client),
            "new control work overtook the retained request");
    if (! cancel)
    {
        tunnelReleaseUpstreamInput(transport, observed_line);
        require(captured_length == length + 77 && ! state()->write_paused &&
                    ! tunnelRetryPending(client, observed_line, true) && GET_BE32(captured) == length + 73 &&
                    ! memcmp(captured + 77, sbufGetRawPtr(data), length),
                "control request was truncated, repeated or left the writer stopped");
    }
    lineReuseBuffer(observed_line, data);
    teardown();
}

static void testIncompleteCompaction(void)
{
    setup(64 * 1024);
    start();
    capture = true;
    authenticationclientRequestPull(client);
    capture = false; /* Subsequent Users pages travel through the normal peer. */
    require(captured_length > 29 && state()->pull_in_flight, "missing held Users response");
    sbuf_t *first = sbufCreateWithPadding(32U << 20, 64);
    sbufAppendBytesInPlace(first, captured, 1);
    tunnelDownstreamPayload(client, observed_line, first);
    tunnelDownstreamPayload(client, observed_line, bytesBuffer(captured + 1, 1));
    require(tunnelInputBytes(client, observed_line, false) == 2 &&
                lineInputCost(observed_line, false).charge <= 128U * 1024U,
            "incomplete response fragments did not compact into the allowance");
    tunnelDownstreamPayload(client, observed_line, bytesBuffer(captured + 2, (uint32_t) (captured_length - 2)));
    require(! state()->pull_in_flight && authenticationclientIsReady(client) &&
                ! lineInputCost(observed_line, false).charge,
            "compaction changed byte order or retained the completed response");
    teardown();
}

static void testTruncatedEnvelope(void)
{
    for (unsigned side = 0; side < 2; ++side)
    {
        setup(64 * 1024);
        start();
        const bool upstream = side != 0;
        uint8_t    header[4];
        put32(header, 77);
        if (upstream)
            tunnelUpstreamPayload(server, observed_line, bytesBuffer(header, sizeof(header)));
        else
            tunnelDownstreamPayload(client, observed_line, bytesBuffer(header, sizeof(header)));
        require(lineInputCost(observed_line, upstream).bytes == sizeof(header), "partial input was lost");
        tunnelCloseFrom(transport, observed_line);
        require(! lineIsAlive(observed_line) && observed_line->aborting &&
                    ! lineInputCost(observed_line, upstream).charge,
                "truncated control envelope completed normally or retained input");
        teardown();
    }
}

static void testClientReentry(bool burst)
{
    setup(64 * 1024);
    start();
    capture = true;
    authenticationclientRequestPull(client);
    const size_t second = captured_length;
    require(second > 29 && state()->pull_in_flight, "first response was not held");
    require(authenticationclientSendPing(client), "second request failed");
    require(captured_length > second + 29, "second response was not held");
    authenticationclientRequestPull(client); /* Runs after the held first pull. */
    memoryZero(captured + 4, 8);
    put32(captured + 8, 1);
    memoryZero(captured + second + 4, 8);
    put32(captured + second + 8, 2);
    capture       = false;
    client_nested = ! burst;
    client_flood  = burst;
    tunnelDownstreamPayload(client, observed_line, bytesBuffer(captured, (uint32_t) captured_length));
    if (burst)
    {
        require(nested_count == kReverseBurst && lineRunnableEventCount(observed_line) != 0,
                "client response burst did not cross a dispatch turn");
        drainOutput();
        require(lineIsAlive(observed_line), "stale responses disconnected the control line");
    }
    else
        require(lineIsAlive(observed_line) && state()->pending_count == 0 && state()->remote_config_revision == 1,
                "client nested response overtook older input");
    teardown();
}

static void deliverIngress(bool to_client, sbuf_t *buffer)
{
    if (to_client)
        tunnelDownstreamPayload(client, observed_line, buffer);
    else
        tunnelUpstreamPayload(server, observed_line, buffer);
}

static void testEmptyDeliveries(void)
{
    for (unsigned side = 0; side < 2; ++side)
    {
        setup(64 * 1024);
        start();
        const bool to_client = side == 0;
        sbuf_t    *message;
        if (to_client)
        {
            capture = true;
            authenticationclientRequestPull(client);
            capture = false;
            require(captured_length > 29 && state()->pull_in_flight, "Users response was not held");
            message = bytesBuffer(captured, (uint32_t) captured_length);
        }
        else
        {
            raw     = true;
            message = request(73, 9);
        }
        const uint8_t *bytes  = sbufGetRawPtr(message);
        const uint32_t length = sbufGetLength(message);
        deliverIngress(to_client, bytesBuffer(bytes, 2));
        for (unsigned i = 0; i < 1030 && lineIsAlive(observed_line); ++i)
            deliverIngress(to_client, bytesBuffer(NULL, 0));
        require(lineIsAlive(observed_line) && response_count == 0,
                "empty deliveries closed the line or completed a partial header");
        if (to_client)
            require(state()->pull_in_flight, "empty responses completed the pending pull");
        deliverIngress(to_client, bytesBuffer(bytes + 2, length - 2));
        lineReuseBuffer(observed_line, message);
        require(lineIsAlive(observed_line), "partial message was corrupted by empty deliveries");
        if (to_client)
            require(! state()->pull_in_flight && state()->pending_count == 0 && authenticationclientIsReady(client),
                    "Users response did not complete after empty deliveries");
        else
            require(response_count == 1 && response_ids[0] == 73,
                    "request did not complete correctly after empty deliveries");
        teardown();
    }
}

static void testTerminalPaths(void)
{
    /* Reject the whole response before dispatching any sibling. */
    setup(64 * 1024);
    start();
    sbuf_t *many = bytesBuffer(NULL, 20 + 65 * 9);
    put32(sbufGetMutablePtr(many), 16 + 65 * 9);
    tunnelDownstreamPayload(client, observed_line, many);
    require(! lineIsAlive(observed_line), "client accepted more than 64 response frames");
    teardown();

    /* Finish while the client is parsing Session and sending its initial pull. */
    setup(64 * 1024);
    finish_input = true;
    start();
    require(! lineIsAlive(observed_line), "Finish in client response callback did not close the line");
    teardown();

    /* Finish while the server is parsing the first of two coalesced requests. */
    setup(64 * 1024);
    start();
    raw = finish_output = true;
    tunnelUpstreamPayload(server, observed_line, join(request(1, 9), request(2, 9)));
    require(! lineIsAlive(observed_line) && response_count == 1, "server processed input after Finish");
    teardown();

    /* Queued requests retain their correlation order across dispatch turns. */
    setup(64 * 1024);
    start();
    raw = flood = true;
    tunnelUpstreamPayload(server, observed_line, request(1, 9));
    require(nested_count == kReverseBurst && lineRunnableEventCount(observed_line) != 0,
            "server request burst did not cross a dispatch turn");
    drainOutput();
    require(lineIsAlive(observed_line) && response_count == kReverseBurst + 1,
            "server lost a response during the burst");
    for (unsigned i = 0; i < kReverseBurst; ++i)
        require(response_ids[i + 1] == 100 + i, "queued requests lost their order");
    teardown();

    for (unsigned side = 0; side < 2; ++side)
    {
        setup(64 * 1024);
        start();
        sbuf_t *bad = bytesBuffer(NULL, 4);
        put32(sbufGetMutablePtr(bad), UINT32_MAX);
        if (side == 0)
            tunnelDownstreamPayload(client, observed_line, bad);
        else
            tunnelUpstreamPayload(server, observed_line, bad);
        require(! lineIsAlive(observed_line), "oversized declared message was not refused");
        teardown();
    }
}

static void testPreauthRetention(void)
{
    setup(64 * 1024);
    start();
    raw               = true;
    sbuf_t *oversized = request(1, 16385);
    memoryZero(sbufGetMutablePtr(oversized) + 4, 64);
    const uint8_t *header = sbufGetRawPtr(oversized);
    tunnelUpstreamPayload(server, observed_line, bytesBuffer(header, 4));
    tunnelUpstreamPayload(server, observed_line, bytesBuffer(header + 4, 63));
    require(lineIsAlive(observed_line), "incomplete token header was prematurely rejected");
    tunnelUpstreamPayload(server, observed_line, bytesBuffer(header + 67, 1));
    require(! lineIsAlive(observed_line) && response_count == 0,
            "oversized pre-auth declaration needed body bytes before refusal");
    lineReuseBuffer(observed_line, oversized);
    teardown();

    setup(64 * 1024);
    start();
    raw             = true;
    sbuf_t *message = request(1, 16384);
    memoryZero(sbufGetMutablePtr(message) + 4, 64);
    sbuf_t *carrier = bytesBuffer(NULL, 2 * 1024 * 1024);
    memoryCopy(sbufGetMutablePtr(carrier), sbufGetRawPtr(message), 68);
    sbufSetLength(carrier, 68);
    tunnelUpstreamPayload(server, observed_line, carrier);
    for (unsigned i = 0; i < 100; ++i)
    {
        require(tunnelInputBytes(server, observed_line, true) == 68 + i &&
                    lineInputCost(observed_line, true).charge <= 128 * 1024,
                "pre-auth incomplete input retained oversized backing charge");
        tunnelUpstreamPayload(server, observed_line, bytesBuffer((const uint8_t *) sbufGetRawPtr(message) + 68 + i, 1));
    }
    tunnelUpstreamPayload(server,
                          observed_line,
                          bytesBuffer((const uint8_t *) sbufGetRawPtr(message) + 168, sbufGetLength(message) - 168));
    require(lineIsAlive(observed_line) && response_count == 1, "maximum bounded pre-auth request did not complete");
    lineReuseBuffer(observed_line, message);
    teardown();
}

static void testNestedSuccessorAllowance(void)
{
    for (unsigned mode = 1; mode <= 3; ++mode)
    {
        setup(64 * 1024);
        start();
        raw                = true;
        nested_suffix_mode = mode;
        if (mode == 3)
        {
            sbuf_t *successor = request(3, 64 * 1024);
            memoryZero(sbufGetMutablePtr(successor) + 4, 64);
            sbuf_t *older = join(request(2, 64 * 1024), bytesBuffer(sbufGetRawPtr(successor), 2));
            tunnelUpstreamPayload(server, observed_line, join(request(1, 9), older));
            lineReuseBuffer(observed_line, successor);
        }
        else
            tunnelUpstreamPayload(server, observed_line, request(1, 9));
        drainOutput();
        if (mode != 1)
            require(! lineIsAlive(observed_line), "earlier valid input elevated an oversized unknown-token successor");
        if (mode == 1)
        {
            require(lineIsAlive(observed_line) && response_count == 2 && response_ids[0] == 1 && response_ids[1] == 2,
                    "nested large valid request did not drain before incomplete successor");
            sbuf_t *last = request(3, 9);
            memoryZero(sbufGetMutablePtr(last) + 4, 64);
            tunnelUpstreamPayload(
                server, observed_line, bytesBuffer((const uint8_t *) sbufGetRawPtr(last) + 2, sbufGetLength(last) - 2));
            lineReuseBuffer(observed_line, last);
            require(lineIsAlive(observed_line) && response_count == 3 && response_ids[2] == 3,
                    "small unknown-token successor did not complete after valid envelope");
        }
        teardown();
    }
}

int main(void)
{
    testCaseSet("authentication ingress framing and retention");
    require(createNetworkLogger(NULL, false) != NULL, "logger initialization failed");
    require(userTestRuntimeInitialize(), "random/crypto initialization failed");
    testCodecLimits();
    testCodecNegotiation(true, true);
    testCodecNegotiation(true, false);
    testCodecNegotiation(false, true);
    testEarlyAuthentication(false);
    testEarlyAuthentication(true);
    testMaximumResponse(32 * 1024, false);
    testMaximumResponse(64 * 1024, false);
    testMaximumResponse(32 * 1024, true);
    testMaximumResponse(64 * 1024, true);
    testCombinedResponses();
    testRequestsAndReentry(false, false);
    testRequestsAndReentry(true, false);
    testRequestsAndReentry(false, true);
    testLargeControlWrite(false);
    testLargeControlWrite(true);
    testIncompleteCompaction();
    testTruncatedEnvelope();
    testClientReentry(false);
    testClientReentry(true);
    testEmptyDeliveries();
    testTerminalPaths();
    testPreauthRetention();
    testNestedSuccessorAllowance();
    userTestRuntimeCleanup();
    networkloggerDestroy();
    return 0;
}
