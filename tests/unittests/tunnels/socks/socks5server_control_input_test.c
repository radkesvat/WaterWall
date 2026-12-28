/*
 * Covers: socks5server control input; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: Method/auth/CONNECT reentry, queued bodies, address boundaries, admitted ordering, mixed pipe
 * handshakes and UDP provider preferences.
 * Checks: Exact negotiation replies and coalesced tails, next-Init ordering, borrowed control-line
 * survival, rejection cleanup and ordinary UDP/control reads.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.socks5server_control_input_unit
 */
#include "AuthenticationClient/interface.h"
#include "Socks5Server/internal.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/protocols/auth_warning.h"
#include "fixtures/protocols/splice_source.h"
#include "socks5server_lines.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

static tunnel_t        *server, *prev, *next;
static line_t          *control;
static twf_worker_env_t env;
static tunnel_chain_t     *chain;
static uint8_t          captured[2 * 1024 * 1024];
static size_t           captured_len;
static bool             long_auth, omit_est;
static unsigned         methods, auths, commands, inits, establishments, finishes, callback_depth, max_depth;
static enum
{
    kNoQueuedInput,
    kEmptyBurst,
    kLargeBacking,
    kSpliceBurst
} queued_input;
enum
{
    kSpliceChunks = 256
};
static bool             inject_init_reply, inject_reply_payload;
static bool             inject_method, inject_auth, inject_init, inject_payload, close_reply, reject_auth, pause_init;
static bool                splice_input, independent_sources;
static sbuf_t          *expected_upstream_buffer, *expected_downstream_buffer;
static unsigned            provider_opens, provider_closes;
static bool                session_admitted;
static uint8_t             command_reply_status;
static const user_handle_t login_identity = {.generation = 5, .user_id = 42};
static const uint8_t       request[]      = {5, 1, 0, 1, 127, 0, 0, 1, 0, 80};
static const uint8_t       credentials[]  = {1, 1, 'u', 1, 'p'};

bool __wrap_authenticationclientCanAuthenticate(tunnel_t *t);
bool __wrap_authenticationclientUserCanStartSession(tunnel_t *t, const user_handle_t *handle);
authenticationclient_user_lookup_result_t __wrap_authenticationclientGetUserByPasswordWithResult(tunnel_t   *t,
                                                                                                 const char *password,
                                                                                                 user_handle_t *out);
bool                                      __wrap_authenticationclientCanAuthenticate(tunnel_t *t)
{
    discard t;
    return true;
}
authenticationclient_user_lookup_result_t __wrap_authenticationclientGetUserByPasswordWithResult(tunnel_t   *t,
                                                                                                 const char *password,
                                                                                                 user_handle_t *out)
{
    discard t;
    if (long_auth)
    {
        twfRequire(stringLength(password) == 511 && password[255] == ':', "maximum credential length changed");
        for (unsigned i = 0; i < 255; ++i)
            twfRequire(password[i] == 'u' && password[256 + i] == 'p', "maximum credential bytes changed");
    }
    else
        twfRequire(stringCompare(password, "u:p") == 0, "credential bytes changed");
    *out = reject_auth ? userHandleEmpty() : login_identity;
    return reject_auth ? kAuthenticationClientUserLookupUserNotFound : kAuthenticationClientUserLookupOk;
}
bool __wrap_authenticationclientUserCanStartSession(tunnel_t *t, const user_handle_t *handle)
{
    twfRequire(t == next && handle->generation == login_identity.generation &&
                   handle->user_id == login_identity.user_id,
               "UDP allocation checked a different account from the authenticated control line");
    return session_admitted;
}
static sbuf_t *bytes(const void *data, size_t len)
{
    sbuf_t *b = bufferpoolGetBestFit(env.pool, (uint32_t) len, 300);
    sbufSetLength(b, (uint32_t) len);
    if (len)
        memoryCopy(sbufGetMutablePtr(b), data, len);
    return b;
}
static sbuf_t *spliceBytes(const void *data, size_t len, size_t prefix)
{
    twfRequire(prefix <= len && prefix <= 300, "invalid splice prefix");
    sbuf_t *b = independent_sources ? twfTrackAcquired(testSpliceSourceBuffer(
                                          bufferpoolGetSpliceBufferPadding(env.pool), (uint32_t) (len - prefix)))
                                    : bufferpoolGetSpliceBuffer(env.pool);
    twfRequire(b != NULL, "splice allocation failed");
    const size_t body = len - prefix;
    if (body)
        twfRequire(write(sbufSpliceMetadata(b).pipefd[1], (const uint8_t *) data + prefix, body) == (ssize_t) body,
                   "private pipe population failed");
    b->capacity = b->initial_headroom + (uint32_t) body;
    sbufSetLength(b, (uint32_t) body);
    sbufShiftLeft(b, (uint32_t) prefix);
    if (prefix)
        sbufWrite(b, data, (uint32_t) prefix);
    return b;
}
static void sendBytes(const void *data, size_t len)
{
    tunnelUpstreamPayload(
        server, control, splice_input ? spliceBytes(data, len, min(len / 2, (size_t) 32)) : bytes(data, len));
}
static void noop(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}
static void requireTransparent(line_t *l)
{
    twfRequire(tunnelIsTransparentForLine(server, l), "settled CONNECT remained active");
    const uint8_t *state = lineGetState(l, server);
    for (size_t i = 0; i < server->lstate_size; ++i)
        twfRequire(state[i] == 0, "transparent CONNECT retained line state");
}
static void established(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == control, "transport Est was forwarded on the wrong line");
    ++establishments;
}
static void ownerFinish(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(lineIsAlive(l), "retired owner received Finish");
    ++finishes;
}
static input_result_t upstream(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    discard t;
    size_t  len = sbufGetLength(b);
    twfRequire(len <= sizeof(captured) - captured_len, "capture overflow");
    if (queued_input == kSpliceBurst && captured_len != 0)
        twfRequire(sbufIsSplice(b), "CONNECT materialized a queued splice body before handoff");
    if (splice_input && captured_len == 0 && len == 8192)
        twfRequire(sbufIsSplice(b), "CONNECT materialized a coalesced pipe body");
    if (expected_upstream_buffer)
    {
        twfRequire(b == expected_upstream_buffer && sbufIsSplice(b), "ready upstream splice was replaced");
        expected_upstream_buffer = NULL;
    }
    sbufReadRangeToMemory(b, captured + captured_len, (uint32_t) len);
    captured_len += len;
    lineReuseBuffer(l, b);
    if (inject_payload)
    {
        inject_payload = false;
        sendBytes("P", 1);
    }
    return kInputReady;
}
static input_result_t reply(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    discard t;
    if (sbufGetLength(b) == 0)
    {
        twfRequire(tunnelIsTransparentForLine(server, l), "empty reply reached owner before handoff");
        lineReuseBuffer(l, b);
        return kInputReady;
    }
    if (inject_reply_payload && sbufGetLength(b) == 1)
    {
        uint8_t body;
        sbufReadRangeToMemory(b, &body, sizeof(body));
        twfRequire(commands == 1 && body == 'R', "retained body changed or preceded the success reply");
        lineReuseBuffer(l, b);
        inject_reply_payload = false;
        twfRequire(tunnelIsTransparentForLine(server, l), "backend response overtook transparent handoff");
        tunnelDownstreamPayload(server, l, bytes(NULL, 0));
        sendBytes("P", 1);
        return kInputReady;
    }
    if (expected_downstream_buffer)
    {
        twfRequire(b == expected_downstream_buffer && sbufIsSplice(b), "ready downstream splice was replaced");
        const size_t len = sbufGetLength(b);
        twfRequire(len <= sizeof(captured) - captured_len, "downstream capture overflow");
        sbufReadRangeToMemory(b, captured + captured_len, (uint32_t) len);
        captured_len += len;
        expected_downstream_buffer = NULL;
        lineReuseBuffer(l, b);
        return kInputReady;
    }
    twfRequire(! sbufIsSplice(b), "generated SOCKS reply is pipe backed");
    twfRequire(lineIsAlive(l), "SOCKS reply reached a retired owner");
    ++callback_depth;
    if (callback_depth > max_depth)
        max_depth = callback_depth;
    size_t         n      = sbufGetLength(b);
    const uint8_t *p      = sbufGetRawPtr(b);
    bool           method = n == 2 && p[0] == 5;
    bool           auth   = n == 2 && p[0] == 1;
    if (method)
        ++methods;
    else if (auth)
        ++auths;
    else
    {
        twfRequire(n == 10 && p[0] == 5, "invalid command reply");
        command_reply_status = p[1];
        ++commands;
    }
    lineReuseBuffer(l, b);
    if (close_reply)
    {
        tunnelCloseFrom(t, l);
    }
    else if (method && inject_method)
    {
        inject_method             = false;
        socks5server_tstate_t *ts = tunnelGetState(server);
        if (ts->no_auth)
            sendBytes(request, sizeof(request));
        else
            sendBytes(credentials, sizeof(credentials));
    }
    else if (auth && inject_auth)
    {
        inject_auth = false;
        sendBytes(request, sizeof(request));
    }
    --callback_depth;
    return kInputReady;
}
static void initNext(tunnel_t *t, line_t *l)
{
    discard t;
    ++inits;
    twfRequire(lineGetDestinationAddressContext(l)->port == 80, "wrong destination");
    twfRequire(lineIsAuthenticated(l), "identity not published before Init");
    if (! ((socks5server_tstate_t *) tunnelGetState(server))->no_auth)
    {
        const size_t length = long_auth ? 255U : 1U;
        twfRequire(lineGetUserAuthCount(l) == 1 && stringLength(lineGetAuthenticatedUsername(l)) == length &&
                       stringLength(lineGetAuthenticatedPassword(l)) == length,
                   "credentials unavailable or duplicated in Init");
        for (size_t i = 0; i < length; ++i)
            twfRequire(lineGetAuthenticatedUsername(l)[i] == 'u' && lineGetAuthenticatedPassword(l)[i] == 'p',
                       "published credentials changed");
    }
    if (inject_init)
        sendBytes("I", 1);
    if (inject_init_reply)
    {
        tunnelDownstreamPayload(server, l, bytes(NULL, 0));
        twfRequire(lineIsAlive(l), "empty backend input closed CONNECT");
        twfRequire(commands == 0 && lineRunnableEventCount(l) != 0, "empty backend input passed CONNECT success");
        tunnelDownstreamPayload(server, l, bytes("R", 1));
    }
    if (pause_init)
        tunnelHoldPressure(next, l, true);
    if (queued_input != kNoQueuedInput)
    {
        if (queued_input == kLargeBacking)
        {
            // Leave room for the marker following this large allocation.
            sbuf_t *nested = twfTrackAcquired(sbufCreateWithPadding(7U * 1024U * 1024U, 64));
            sbufSetLength(nested, 1);
            sbufWrite(nested, "B", 1);
            tunnelUpstreamPayload(server, control, nested);
        }
        else if (queued_input == kSpliceBurst)
        {
            tunnelDownstreamEst(server, l);
            uint8_t chunk[4096];
            memset(chunk, 'Q', sizeof(chunk));
            splice_input = independent_sources = true;
            for (unsigned i = 1; i < kSpliceChunks; ++i)
                sendBytes(chunk, sizeof(chunk));
        }
        else
        {
            for (unsigned i = 0; i < 2000; ++i)
                sendBytes(NULL, 0);
        }
        sendBytes("X", 1);
        twfRequire(lineCanStartWork(l, server) && captured_len == 0 && finishes == 0 && commands == 0,
                   "queued input closed CONNECT or ran before Init returned");
        return;
    }
    if (! omit_est)
        tunnelDownstreamEst(server, l);
    twfRequire(commands == 0, "CONNECT succeeded before next Init returned");
    twfRequire(tunnelIsEnabledForLine(server, l), "server turned transparent before next Init returned");
}
static void setupMode(bool auth, bool udp_only)
{
    twfWorkerEnvSetup(&env, 16384, 300);
    twfBufferLedgerReset();
    server = twfSocks5Server();
    prev   = tunnelCreate(NULL, 0, 0);
    next   = tunnelCreate(NULL, 0, 0);
    tunnelBind(prev, server);
    tunnelBind(server, next);
    tunnel_t *path[]       = {prev, server, next};
    chain                  = twfChainCreate(path, ARRAY_SIZE(path), false);
    chain->supports_splice = WW_HAVE_SPLICE;
    prev->fnPayloadD = reply;
    prev->fnFinishD        = ownerFinish;
    prev->fnEstD                                    = established;
    next->fnInitU                                   = initNext;
    next->fnPayloadU                                = upstream;
    next->fnFinishU                                 = noop;
    control                                         = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(control), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(control), IP_PROTO_TCP);
    socks5server_tstate_t *ts = tunnelGetState(server);
    atomicLogRateLimiterInitialize(&ts->auth_rejection_log);
    ts->no_auth               = ! auth;
    ts->allow_connect         = ! udp_only;
    ts->allow_udp             = udp_only;
    ts->auth_client_tunnel    = next;
    long_auth = omit_est = false;
    captured_len = methods = auths = commands = inits = establishments = finishes = callback_depth = max_depth = 0;
    queued_input      = kNoQueuedInput;
    inject_init_reply = inject_reply_payload = false;
    inject_method = inject_auth = inject_init = inject_payload = close_reply = reject_auth = pause_init = false;
    splice_input                                                                                        = false;
    expected_upstream_buffer = expected_downstream_buffer = NULL;
    tunnelUpstreamInit(server, control);
    twfRequire(linePrefersOrdinaryReadUpstream(control) == udp_only &&
                   linePrefersOrdinaryReadDownstream(control) == udp_only,
               "TCP CONNECT or UDP-only initial read preference changed");
}
static void setup(bool auth)
{
    setupMode(auth, false);
}
static void teardown(void)
{
    if (lineIsAlive(control))
    {
        tunnelCloseFrom(prev, control);
    }
    twfRequireEqualU32(twfLineRefCount(control), 1, "temporary reference leak");
    twfReleaseObservedLine(control);
    twfChainDestroy(chain);
    tunnelDestroy(server);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    twfWorkerEnvTeardown(&env);
}
static void mismatchedIngressOffers(void)
{
    twfSetCase("SOCKS5 normal ingress requires a destination compatible with its source role");
    setup(false);
    const struct
    {
        uint8_t source;
        uint8_t destination;
    } cases[] = {{IP_PROTO_TCP, IP_PROTO_UDP}, {IP_PROTO_UDP, IP_PROTO_TCP}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        line_t *l = twfObservedLine(prev);
        addresscontextSetOnlyProtocol(lineGetSourceAddressContext(l), cases[i].source);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), cases[i].destination);
        tunnelUpstreamInit(server, l);
        twfRequire(! lineIsAlive(l), "incompatible destination survived SOCKS ingress Init");
        twfReleaseObservedLine(l);
    }
    twfRequire(finishes == 2 && methods == 0 && inits == 0, "refused ingress entered the SOCKS protocol");
    teardown();
}

static void method(bool auth)
{
    const uint8_t greeting[] = {5, 1, auth ? 2 : 0};
    sendBytes(greeting, sizeof(greeting));
}
static void refuseNextInit(tunnel_t *t, line_t *l)
{
    initNext(t, l);
    tunnelCloseFrom(t, l);
}
static void connectInitResult(void)
{
    uint8_t wire[sizeof(request) + 1];
    memoryCopy(wire, request, sizeof(request));
    wire[sizeof(request)] = 'T';

    for (unsigned late_est = 0; late_est < 2; ++late_est)
    {
        twfSetCase(late_est ? "late transport Est is forwarded after CONNECT"
                            : "CONNECT succeeds and can close without Est");
        setup(false);
        omit_est = true;
        method(false);
        sendBytes(wire, sizeof(wire));
        twfRequire(commands == 1 && command_reply_status == kSocks5ReplySucceeded && inits == 1 && establishments == 0,
                   "CONNECT did not succeed after live Init or manufactured an Est");
        twfRequire(lineIsAlive(control) && captured_len == 1 && captured[0] == 'T' && finishes == 0,
                   "accepted CONNECT lost its queued payload");
        requireTransparent(control);
        if (late_est)
        {
            tunnelDownstreamEst(server, control);
            tunnelDownstreamEst(server, control);
            twfRequire(establishments == 2 && commands == 1,
                       "late transport Est was suppressed or duplicated CONNECT success");
        }
        tunnelCloseFrom(next, control);
        twfRequire(! lineIsAlive(control) && finishes == 1 && commands == 1,
                   "backend Finish after CONNECT did not close the stream without another reply");
        teardown();
    }

    for (unsigned early_est = 0; early_est < 2; ++early_est)
    {
        twfSetCase(early_est ? "next Init refuses CONNECT after synchronous Est" : "next Init refuses CONNECT");
        setup(false);
        omit_est      = early_est == 0;
        next->fnInitU = refuseNextInit;
        method(false);
        sendBytes(wire, sizeof(wire));
        twfRequire(! lineIsAlive(control) && commands == 1 && command_reply_status == kSocks5ReplyGeneralFailure &&
                       inits == 1 && finishes == 1 && establishments == early_est && captured_len == 0,
                   "synchronous refusal sent success or let the queued payload through");
        teardown();
    }
}
static void reentry(bool auth)
{
    twfSetCase(auth ? "auth reply reentry" : "method reply reentry");
    setup(auth);
    inject_method = true;
    inject_auth   = auth;
    method(auth);
    twfRequire(lineIsAlive(control) && methods == 1 && inits == 1 && commands == 1,
               "reentry duplicated negotiation or lost CONNECT");
    twfRequire(auths == (unsigned) auth && max_depth == 1, "parser progressed recursively");
    requireTransparent(control);
    twfRequire(lineIsAuthenticated(control), "protocol cleanup cleared line authentication");
    if (auth)
        twfRequire(stringCompare(lineGetAuthenticatedUsername(control), "u") == 0,
                   "protocol cleanup cleared published credentials");
    teardown();
}
static void body(unsigned mode)
{
    twfSetCase("coalesced/split CONNECT body");
    setup(false);
    method(false);
    uint8_t data[sizeof(request) + 8192];
    memoryCopy(data, request, sizeof(request));
    memset(data + sizeof(request), 'A', 8192);
    if (mode == 0)
        sendBytes(data, sizeof(data));
    else if (mode == 1)
    {
        sendBytes(request, sizeof(request));
        sendBytes(data + sizeof(request), 8192);
    }
    else
    {
        sendBytes(data, 5);
        sendBytes(data + 5, sizeof(data) - 5);
    }
    twfRequire(lineIsAlive(control) && inits == 1 && captured_len == 8192, "large body classified as handshake");
    twfRequire(memoryEqual(captured, data + sizeof(request), 8192), "body changed");
    teardown();
}
static void drainConnect(void)
{
    const size_t turns = lineRunnableEventCount(control) / kTunnelDispatchQuantum + 2;
    for (size_t i = 0; i < turns && lineRunnableEventCount(control); ++i)
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(! lineRunnableEventCount(control) && lineIsAlive(control) && commands == 1 && finishes == 0,
               "CONNECT did not release queued input after handoff");
    requireTransparent(control);
}
static void queuedBodies(bool large_backing)
{
    twfSetCase("request tail precedes queued CONNECT input");
    setup(false);
    method(false);
    queued_input          = large_backing ? kLargeBacking : kEmptyBurst;
    const size_t body_len = large_backing ? 1 : 1024U * 1024U + 1;
    uint8_t     *data     = memoryAllocate(sizeof(request) + body_len);
    memoryCopy(data, request, sizeof(request));
    memset(data + sizeof(request), 'A', body_len);
    sendBytes(data, sizeof(request) + body_len);
    drainConnect();
    twfRequire(captured_len == body_len + (large_backing ? 2 : 1) &&
                   memoryEqual(captured, data + sizeof(request), body_len) && captured[captured_len - 1] == 'X' &&
                   (! large_backing || captured[body_len] == 'B'),
               "CONNECT lost or reordered queued input");
    memoryFree(data);
    teardown();
}
static void advisoryPause(void)
{
    twfSetCase("Init Pause does not delay ordered request output");
    setup(false);
    method(false);
    pause_init = inject_init = inject_payload = true;
    uint8_t data[sizeof(request) + 1];
    memoryCopy(data, request, sizeof(request));
    data[sizeof(request)] = 'A';
    sendBytes(data, sizeof(data));
    twfRequire(captured_len == 3 && memoryEqual(captured, "AIP", 3), "Init Pause delayed or reordered ready input");
    sendBytes("B", 1);
    tunnelReleaseInput(next, control, true);
    twfRequire(captured_len == 4 && memoryEqual(captured, "AIPB", 4), "Resume duplicated or reordered ready input");
    teardown();
}
static void largeReadyTail(void)
{
    twfSetCase("ready coalesced body is not a backlog limit");
    setup(false);
    method(false);
    size_t   n    = 1024U * 1024U + 1;
    uint8_t *data = memoryAllocate(sizeof(request) + n);
    memoryCopy(data, request, sizeof(request));
    memset(data + sizeof(request), 'L', n);
    sendBytes(data, sizeof(request) + n);
    twfRequire(lineIsAlive(control) && captured_len == n && memoryEqual(captured, data + sizeof(request), n),
               "ready body received backlog cap");
    memoryFree(data);
    teardown();
}
static void malformed(void)
{
    for (unsigned i = 0; i < 4; ++i)
    {
        twfSetCase("malformed/unsupported request");
        setup(false);
        method(false);
        uint8_t bad[sizeof(request)];
        memoryCopy(bad, request, sizeof(bad));
        bad[i] = 0xff;
        sendBytes(bad, sizeof(bad));
        twfRequire(! lineIsAlive(control) && inits == 0 && commands == 1 && finishes == 1,
                   "malformed request admitted backend");
        teardown();
    }
}
static void maximumMetadataSplits(void)
{
    uint8_t wire[257 + 513 + 262 + 1];
    size_t  n = 0;
    wire[n++] = 5;
    wire[n++] = 255;
    memset(wire + n, 2, 255);
    n += 255;
    wire[n++] = 1;
    wire[n++] = 255;
    memset(wire + n, 'u', 255);
    n += 255;
    wire[n++] = 255;
    memset(wire + n, 'p', 255);
    n += 255;
    wire[n++] = 5;
    wire[n++] = 1;
    wire[n++] = 0;
    wire[n++] = 3;
    wire[n++] = 255;
    memset(wire + n, 'd', 255);
    n += 255;
    wire[n++] = 0;
    wire[n++] = 80;
    wire[n++] = 'A';
    twfRequire(n == sizeof(wire), "fixture length");
    for (size_t split = 0; split <= n; ++split)
    {
        twfSetCase("every split of maximum method/auth/domain metadata");
        setup(true);
        long_auth    = true;
        splice_input = split == 257 || split == 770;
        sendBytes(wire, split);
        splice_input = split == 1 || split == 512;
        sendBytes(wire + split, n - split);
        twfRequire(lineIsAlive(control) && inits == 1 && methods == 1 && auths == 1 && commands == 1 &&
                       captured_len == 1 && captured[0] == 'A',
                   "maximum metadata split changed output");
        const address_context_t *dest = lineGetDestinationAddressContext(control);
        twfRequire(addresscontextIsDomain(dest) && dest->domain_len == 255 &&
                       memoryEqual(dest->domain, wire + 775, 255),
                   "domain bytes changed");
        teardown();
    }
}
static void addressBoundaries(void)
{
    twfSetCase("empty TCP domain is immediately invalid");
    setup(false);
    method(false);
    const uint8_t empty[] = {5, 1, 0, 3, 0};
    sendBytes(empty, sizeof(empty));
    twfRequire(! lineIsAlive(control) && commands == 1 && inits == 0, "empty domain waited for more TCP input");
    teardown();
    twfSetCase("a byte-counted domain with NUL cannot become a routing string");
    setup(false);
    method(false);
    const uint8_t invalid_domain[] = {5, 1, 0, 3, 3, 'a', 0, 'b', 0, 80};
    sendBytes(invalid_domain, sizeof(invalid_domain));
    twfRequire(! lineIsAlive(control) && commands == 1 && inits == 0 &&
                   command_reply_status == kSocks5ReplyAddrNotSupported,
               "a truncated domain reached backend Init");
    teardown();
    twfSetCase("real reply encoders use independent IPv6/domain vectors");
    setup(false);
    const uint8_t wire[][19] = {{4, 0x20, 1, 0x0d, 0xb8, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x12, 0x34},
                                {3, 3, 'a', 'B', 'c', 0, 80}};
    const size_t  lengths[]  = {19, 7};
    for (unsigned i = 0; i < 2; ++i)
    {
        address_context_t context  = {0};
        size_t            consumed = 0;
        twfRequire(socks5serverParseAddressBytes(wire[i], lengths[i], &context, &consumed) == kSocksAddressComplete,
                   "real node address conversion failed");
        sbuf_t *command = socks5serverCreateCommandReply(control, 0, &context);
        twfRequire(command && sbufGetLength(command) == 3 + lengths[i] &&
                       memoryEqual((const uint8_t *) sbufGetRawPtr(command) + 3, wire[i], lengths[i]),
                   "command address bytes changed");
        lineReuseBuffer(control, command);
        sbuf_t *payload = bytes("X", 1);
        twfRequire(socks5WrapUdpPayload(server, control, &payload, &context), "UDP reply wrap failed");
        const uint8_t *raw = sbufGetRawPtr(payload);
        twfRequire(sbufGetLength(payload) == 4 + lengths[i] && raw[0] == 0 && raw[1] == 0 && raw[2] == 0 &&
                       memoryEqual(raw + 3, wire[i], lengths[i]) && raw[3 + lengths[i]] == 'X',
                   "UDP envelope bytes changed");
        lineReuseBuffer(control, payload);
        addresscontextReset(&context);
    }
    teardown();
}
static void admittedOrdering(void)
{
    twfSetCase("queued application and backend input follows next Init");
    setup(false);
    method(false);
    omit_est = inject_init_reply = inject_reply_payload = true;
    uint8_t request_tail[sizeof(request) + 1];
    memoryCopy(request_tail, request, sizeof(request));
    request_tail[sizeof(request)] = 'A';
    sendBytes(request_tail, sizeof(request_tail));
    sendBytes("B", 1);
    twfRequire(commands == 1 && command_reply_status == kSocks5ReplySucceeded && establishments == 0,
               "the queued input did not follow one success reply after Init");
    twfRequire(! inject_reply_payload && captured_len == 3 && memoryEqual(captured, "APB", 3),
               "response reentry stranded or reordered upstream work before transparent forwarding");
    requireTransparent(control);
    teardown();
    for (unsigned auth = 0; auth < 2; ++auth)
    {
        twfSetCase("method/auth callback input follows original request tail");
        setup(auth != 0);
        uint8_t wire[sizeof(credentials) + sizeof(request_tail)];
        size_t  prefix;
        if (auth)
        {
            method(true);
            memoryCopy(wire, credentials, sizeof(credentials));
            prefix      = sizeof(credentials);
            inject_auth = true;
        }
        else
        {
            wire[0]       = 5;
            wire[1]       = 1;
            wire[2]       = 0;
            prefix        = 3;
            inject_method = true;
        }
        memoryCopy(wire + prefix, request_tail, sizeof(request_tail));
        sendBytes(wire, prefix + sizeof(request_tail));
        twfRequire(inits == 1 && methods == 1 && auths == auth && captured_len == sizeof(request) + 1 &&
                       captured[0] == 'A' && memoryEqual(captured + 1, request, sizeof(request)),
                   "handshake reentry overtook original tail");
        teardown();
    }
}
static void spliceNegotiation(void)
{
    for (unsigned auth = 0; auth < 2; ++auth)
    {
        twfSetCase("splice negotiation and nested parser input");
        setup(auth != 0);
        splice_input                    = true;
        inject_method                   = true;
        inject_auth                     = auth != 0;
        const uint8_t greeting[]        = {5, 1, auth ? 2 : 0};
        tunnelUpstreamPayload(server, control, spliceBytes(greeting, 1, 0));
        sendBytes(greeting + 1, 2);
        twfRequire(lineIsAlive(control) && methods == 1 && auths == auth && inits == 1 && commands == 1 &&
                       max_depth == 1,
                   "splice reply reentry advanced parser recursively or lost request");
        teardown();
    }
    twfSetCase("pipelined splice method/auth/CONNECT retains original application tail before nested input");
    setup(true);
    splice_input                                                       = true;
    inject_auth                                                        = true;
    uint8_t pipeline[3 + sizeof(credentials) + sizeof(request) + 8192] = {5, 1, 2};
    memoryCopy(pipeline + 3, credentials, sizeof(credentials));
    memoryCopy(pipeline + 3 + sizeof(credentials), request, sizeof(request));
    memset(pipeline + 3 + sizeof(credentials) + sizeof(request), 'A', 8192);
    sendBytes(pipeline, sizeof(pipeline));
    twfRequire(inits == 1 && methods == 1 && auths == 1 && commands == 1 && max_depth == 1 &&
                   captured_len == 8192 + sizeof(request) &&
                   memoryEqual(captured, pipeline + 3 + sizeof(credentials) + sizeof(request), 8192) &&
                   memoryEqual(captured + 8192, request, sizeof(request)),
               "pipelined splice authentication reordered or dropped input");
    teardown();
    for (unsigned split = 0; split < 2; ++split)
    {
        twfSetCase("coalesced splice CONNECT preserves large early body and nested FIFO");
        setup(false);
        method(false);
        uint8_t wire[sizeof(request) + 8192];
        memoryCopy(wire, request, sizeof(request));
        memset(wire + sizeof(request), 'A', 8192);
        splice_input = true;
        inject_init = inject_payload = true;
        if (split)
        {
            sendBytes(wire, 5);
            sendBytes(wire + 5, sizeof(wire) - 5);
        }
        else
            sendBytes(wire, sizeof(wire));
        twfRequire(captured_len == 8194 && memoryEqual(captured, wire + sizeof(request), 8192) &&
                       memoryEqual(captured + 8192, "IP", 2),
                   "splice CONNECT body was capped as handshake or nested input overtook it");
        captured_len             = 0;
        const uint8_t opaque[]   = {'R', 'E', 'A', 'D', 'Y', 0, 'U', 'P'};
        expected_upstream_buffer = spliceBytes(opaque, sizeof(opaque), 2);
        tunnelUpstreamPayload(server, control, expected_upstream_buffer);
        twfRequire(expected_upstream_buffer == NULL && captured_len == sizeof(opaque) &&
                       memoryEqual(captured, opaque, sizeof(opaque)),
                   "ready upstream splice bytes changed");
        captured_len               = 0;
        expected_downstream_buffer = spliceBytes(opaque, sizeof(opaque), 0);
        tunnelDownstreamPayload(server, control, expected_downstream_buffer);
        twfRequire(expected_downstream_buffer == NULL && captured_len == sizeof(opaque) &&
                       memoryEqual(captured, opaque, sizeof(opaque)),
                   "ready downstream splice bytes changed");
        teardown();
    }
    twfSetCase("advisory Pause preserves splice request and nested input order");
    setup(false);
    method(false);
    splice_input = true;
    pause_init = inject_init = inject_payload = true;
    uint8_t wire[sizeof(request) + 1];
    memoryCopy(wire, request, sizeof(request));
    wire[sizeof(request)] = 'A';
    sendBytes(wire, sizeof(wire));
    twfRequire(captured_len == 3 && memoryEqual(captured, "AIP", 3), "Init Pause delayed or reordered splice input");
    sendBytes("B", 1);
    tunnelReleaseInput(next, control, true);
    twfRequire(captured_len == 4 && memoryEqual(captured, "AIPB", 4), "Resume duplicated or reordered splice input");
    teardown();
    for (unsigned auth = 0; auth < 2; ++auth)
    {
        twfSetCase("splice method/auth rejection settles unread input");
        setup(auth != 0);
        splice_input = true;
        if (auth)
        {
            method(true);
            reject_auth = true;
            inject_auth = true;
            sendBytes(credentials, sizeof(credentials));
        }
        else
        {
            inject_method = true;
            method(true);
        }
        twfRequire(! lineIsAlive(control) && inits == 0 && finishes == 1, "splice rejection reopened parser");
        teardown();
    }
    twfSetCase("splice incomplete negotiation is released on Finish");
    setup(true);
    const uint8_t partial[] = {5, 2, 2};
    tunnelUpstreamPayload(server, control, spliceBytes(partial, sizeof(partial), 1));
    twfRequire(lineIsAlive(control) && methods == 0 && tunnelInputBytes(server, control, true) == sizeof(partial),
               "incomplete splice greeting advanced");
    tunnelCloseFrom(prev, control);
    twfRequire(! lineIsAlive(control) && control->aborting && inits == 0 && lineInputCost(control, true).charge == 0,
               "truncated splice greeting did not fail cleanly");
    teardown();
    twfSetCase("queued splice input crosses CONNECT handoff intact");
    setup(false);
    method(false);
    queued_input = kSpliceBurst;
    uint8_t chunk[4096];
    memset(chunk, 'Q', sizeof(chunk));
    uint8_t request_tail[sizeof(request) + sizeof(chunk)];
    memoryCopy(request_tail, request, sizeof(request));
    memoryCopy(request_tail + sizeof(request), chunk, sizeof(chunk));
    sendBytes(request_tail, sizeof(request_tail));
    drainConnect();
    twfRequire(captured_len == kSpliceChunks * sizeof(chunk) + 1 && captured[captured_len - 1] == 'X',
               "queued splice input lost bytes or passed the final marker");
    for (unsigned i = 0; i < kSpliceChunks; ++i)
        twfRequire(memoryEqual(captured + i * sizeof(chunk), chunk, sizeof(chunk)), "splice body changed");
    independent_sources = false;
    teardown();
}
static bool providerOpen(tunnel_t *t, wid_t wid, const udplistener_dynamic_endpoint_open_request_t *req,
                         udplistener_dynamic_endpoint_open_result_t *out)
{
    discard t;
    twfRequire(wid == 0 && req->expected_source_port == 0 && linePrefersOrdinaryReadUpstream(control) &&
                   linePrefersOrdinaryReadDownstream(control),
               "UDP ASSOCIATE read preferences were not committed before provider open");
    ++provider_opens;
    *out = (udplistener_dynamic_endpoint_open_result_t) {.handle           = {.owner_wid = 0, .generation = 1},
                                                         .bound_local_port = 1080};
    out->bound_local_addr.sin.sin_family = AF_INET;
    out->bound_local_addr.sin.sin_port   = htons(1080);
    return true;
}
static bool providerActivate(tunnel_t *t, udplistener_dynamic_endpoint_handle_t handle)
{
    discard t;
    twfRequire(handle.owner_wid == 0 && handle.generation == 1, "UDP provider handle changed");
    return true;
}
static void providerClose(tunnel_t *t, udplistener_dynamic_endpoint_handle_t handle)
{
    discard t;
    twfRequire(handle.owner_wid == 0 && handle.generation == 1, "UDP close selected wrong endpoint");
    ++provider_closes;
}
typedef enum udp_login_e
{
    kUdpNoAuth,
    kUdpEligibleAccount,
    kUdpIneligibleAccount,
} udp_login_t;

static void udpControlAdmission(udp_login_t login, bool udp_only)
{
    const bool auth = login != kUdpNoAuth;
    setupMode(auth, udp_only);
    socks5server_tstate_t *ts = tunnelGetState(server);
    ts->allow_udp             = true;
    ts->workers_count         = 1;
    ts->worker_associations   = memoryAllocateZero(sizeof(*ts->worker_associations));
    ts->dynamic_provider      = (udplistener_dynamic_provider_t) {
             .instance = prev, .open = providerOpen, .activate = providerActivate, .close = providerClose};
    twfRequire(ip4addr_aton("127.0.0.1", ip_2_ip4(&ts->udp_reply_ip)), "UDP reply address fixture");
    ts->udp_reply_ip.type = IPADDR_TYPE_V4;
    addresscontextSetIpAddressPort(lineGetSourceAddressContext(control), "127.0.0.1", 1234);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(control), IP_PROTO_TCP);
    provider_opens = provider_closes = 0;
    method(auth);
    if (auth)
    {
        sendBytes(credentials, sizeof(credentials));
        twfRequire(auths == 1 && lineIsAlive(control) && lineGetCurrentUser(control)->user_id == login_identity.user_id,
                   "account login did not reach the command phase");
    }
    session_admitted = login == kUdpEligibleAccount;
    twfRequire(linePrefersOrdinaryReadUpstream(control) == udp_only &&
                   linePrefersOrdinaryReadDownstream(control) == udp_only,
               "mixed-mode method negotiation disabled TCP splice");
    const uint8_t udp_request[] = {5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
    tunnelUpstreamPayload(server, control, spliceBytes(udp_request, sizeof(udp_request), 2));
    if (login == kUdpIneligibleAccount)
    {
        twfRequire(! lineIsAlive(control) && finishes == 1 && commands == 1 &&
                       command_reply_status == kSocks5ReplyGeneralFailure && provider_opens == 0 &&
                       provider_closes == 0,
                   "refused account must receive a failed command and leave the UDP provider untouched");
    }
    else
    {
        twfRequire(lineIsAlive(control) && commands == 1 && command_reply_status == kSocks5ReplySucceeded &&
                       inits == 0 && provider_opens == 1 && tunnelIsEnabledForLine(server, control) &&
                       linePrefersOrdinaryReadUpstream(control) && linePrefersOrdinaryReadDownstream(control) &&
                       ((socks5server_lstate_t *) lineGetState(control, server))->phase == kSocks5ServerPhaseUdpControl,
                   "UDP ASSOCIATE failed to enter ordinary control mode");
        tunnelCloseFrom(prev, control);
        twfRequire(provider_closes == 1, "UDP control close retained its endpoint");
    }
    twfRequire(socks5server_assoc_map_t_size(ts->worker_associations) == 0, "UDP control retained its association");
    socks5server_assoc_map_t_drop(ts->worker_associations);
    memoryFree(ts->worker_associations);
    ts->worker_associations = NULL;
    teardown();
}
static void beginWarningInstance(void)
{
    setup(true);
    reject_auth = true;
}

static void checkRejectionWarning(void)
{
    user_handle_t user = userHandleEmpty();
    twfRequire(! socks5serverAuthenticateAndPublish(server, control, credentials + 2, 1, credentials + 4, 1, &user) &&
                   ! lineIsAuthenticated(control),
               "warning suppression changed a mocked rejection");
}

int main(int argc, char **argv)
{
    if (argc > 1 && stringCompare(argv[1], "body") == 0)
    {
        body(0);
        return 0;
    }
    twfSetCase("SOCKS5 rejection warnings are limited per instance");
    checkAuthWarnings("rejected SOCKS5 authentication", beginWarningInstance, checkRejectionWarning, teardown);
    mismatchedIngressOffers();
    twfSetCase("mixed no-auth control selects ordinary reads at UDP ASSOCIATE");
    udpControlAdmission(kUdpNoAuth, false);
    twfSetCase("UDP-only no-auth control selects ordinary reads in Init");
    udpControlAdmission(kUdpNoAuth, true);
    twfSetCase("an eligible authenticated control may allocate a UDP association");
    udpControlAdmission(kUdpEligibleAccount, false);
    twfSetCase("an account that becomes ineligible after login cannot allocate a UDP association");
    udpControlAdmission(kUdpIneligibleAccount, false);
    spliceNegotiation();
    admittedOrdering();
    addressBoundaries();
    connectInitResult();
    maximumMetadataSplits();
    queuedBodies(false);
    queuedBodies(true);
    advisoryPause();
    largeReadyTail();
    malformed();
    reentry(false);
    reentry(true);
    for (unsigned i = 0; i < 3; ++i)
        body(i);
    for (size_t split = 0; split <= sizeof(request); ++split)
    {
        twfSetCase("request split points and empty input");
        setup(false);
        method(false);
        sendBytes(request, split);
        sendBytes(request + split, sizeof(request) - split);
        twfRequire(lineIsAlive(control) && inits == 1, "split request lost");
        teardown();
    }
    twfSetCase("old tail before nested Init and Payload");
    setup(false);
    method(false);
    inject_init = inject_payload = true;
    uint8_t tail[sizeof(request) + 1];
    memoryCopy(tail, request, sizeof(request));
    tail[sizeof(request)] = 'A';
    sendBytes(tail, sizeof(tail));
    twfRequire(captured_len == 3 && memoryEqual(captured, "AIP", 3), "nested input overtook original tail");
    teardown();
    twfSetCase("method failure rejects reentry");
    setup(false);
    inject_method = true;
    method(true);
    twfRequire(! lineIsAlive(control) && inits == 0 && methods == 1 && finishes == 1,
               "method rejection reopened parser");
    teardown();
    twfSetCase("auth failure rejects reentry");
    setup(true);
    method(true);
    reject_auth = inject_auth = true;
    sendBytes(credentials, sizeof(credentials));
    twfRequire(! lineIsAlive(control) && inits == 0 && auths == 1 && finishes == 1, "auth rejection reopened parser");
    teardown();
    twfSetCase("reply closes borrowed line");
    setup(false);
    close_reply = true;
    method(false);
    twfRequire(! lineIsAlive(control) && inits == 0, "reply close failed");
    teardown();
    twfSetCase("failure reply closes borrowed line");
    setup(false);
    close_reply = true;
    method(true);
    twfRequire(! lineIsAlive(control) && inits == 0, "failure reply close failed");
    teardown();
    puts("SOCKS5 control-input tests passed");
    return 0;
}
