/*
 * Covers: socks5client reply input; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: Large/reentrant bodies, split address/reply boundaries, UDP frames, malformed replies and mixed
 * pipe-prefix handshakes, mixed destination sources and destination preparation before local DNS.
 * Checks: Exact greeting/auth/command and body bytes, FIFO release across worker turns, same splice buffer
 * in ready TCP and ordinary UDP/control read preferences.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.socks5client_reply_input_unit
 */
#include "Socks5Client/internal.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/protocols/flow_probe.h"
#include "socks5client_lines.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

#if WW_HAVE_SPLICE
#include <unistd.h>
#endif

static tunnel_t        *client, *prev, *next;
static twf_worker_env_t env;
static tunnel_chain_t  *chain;
static line_t          *application, *control, *relay;
static bool             authenticate, automatic, pause_body, inject_body, close_body, close_request;
static bool             splice_replies, ordinary_up, ordinary_down;
static sbuf_t          *expected_up, *expected_down;
static unsigned         greetings, auths, commands, established, finishes, request_depth, max_request_depth;
static unsigned         body_depth, max_body_depth, response_rounds, read_pauses, read_resumes;
static size_t           down_length, up_length;
static uint8_t          downstream[3 * 1024 * 1024];
static uint8_t          upstream[3 * 1024 * 1024];
static const uint8_t    command_reply[] = {5, 0, 0, 1, 127, 0, 0, 1, 0x23, 0x28};

static sbuf_t *bytes(const void *data, size_t len)
{
    sbuf_t *b = bufferpoolGetBestFit(env.pool, (uint32_t) len, 300);
    sbufSetLength(b, (uint32_t) len);
    if (len)
        memoryCopy(sbufGetMutablePtr(b), data, len);
    return b;
}
#if WW_HAVE_SPLICE
static sbuf_t *spliceBytes(const void *data, uint32_t length, uint32_t prefix)
{
    sbuf_t *b = bufferpoolGetSpliceBuffer(env.pool);
    twfRequire(b != NULL && prefix <= length && prefix <= sbufGetHeadroom(b), "splice buffer geometry");
    const uint8_t *raw  = data;
    uint32_t       body = length - prefix;
    uint32_t       sent = 0;
    while (sent < body)
    {
        ssize_t n = write(sbufSpliceMetadata(b).pipefd[1], raw + prefix + sent, body - sent);
        if (n < 0 && errno == EINTR)
            continue;
        twfRequire(n > 0, "populate private payload pipe");
        sent += (uint32_t) n;
    }
    b->capacity = b->initial_headroom + body;
    sbufSetLength(b, body);
    if (prefix)
    {
        sbufShiftLeft(b, prefix);
        memoryCopy(sbufGetMutablePtr(b), raw, prefix);
    }
    return b;
}
static void deliverSplice(const void *data, uint32_t length, uint32_t prefix)
{
    tunnelDownstreamPayload(client, control, spliceBytes(data, length, prefix));
}
#endif
static void deliver(const void *data, size_t len)
{
#if WW_HAVE_SPLICE
    if (splice_replies)
    {
        deliverSplice(data, (uint32_t) len, (uint32_t) min(len / 2, 32));
        return;
    }
#endif
    tunnelDownstreamPayload(client, control, bytes(data, len));
}
static void noop(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}
static void ownerFinish(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(lineIsAlive(l), "retired owner received Finish");
    ++finishes;
}
static void est(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == application, "Est escaped on internal line");
    ++established;
}
static void readPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++read_pauses;
}
static void readResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++read_resumes;
}
static input_result_t down(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    discard t;
    ++body_depth;
    if (body_depth > max_body_depth)
        max_body_depth = body_depth;
    size_t n = sbufGetLength(b);
    twfRequire(n <= sizeof(downstream) - down_length, "capture overflow");
    if (expected_down)
    {
        twfRequire(b == expected_down && sbufIsSplice(b), "ready downstream replaced opaque splice buffer");
        expected_down = NULL;
    }
    if (ordinary_down)
        twfRequire(! sbufIsSplice(b), "UDP reply was not materialized");
    sbufReadRangeToMemory(b, downstream + down_length, (uint32_t) n);
    down_length += n;
    lineReuseBuffer(l, b);
    if (close_body)
    {
        tunnelCloseFrom(t, l);
    }
    else
    {
        if (pause_body)
        {
            pause_body = false;
            tunnelHoldPressure(client->prev, l, false);
        }
        if (inject_body)
        {
            inject_body = false;
#if WW_HAVE_SPLICE
            if (splice_replies)
            {
                expected_down = spliceBytes("B", 1, 0);
                tunnelDownstreamPayload(client, control, expected_down);
            }
            else
#endif
                deliver("B", 1);
        }
        if (response_rounds)
        {
            --response_rounds;
            tunnelUpstreamPayload(client, l, bytes("Q", 1));
        }
    }
    --body_depth;
    return kInputReady;
}
static input_result_t up(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *b = inputTake(input);
    discard t;
    ++request_depth;
    if (request_depth > max_request_depth)
        max_request_depth = request_depth;
    size_t n = sbufGetLength(b);
    twfRequire(n <= sizeof(upstream) - up_length, "upstream capture overflow");
    if (ordinary_up)
        twfRequire(! sbufIsSplice(b), "UDP framing retained splice storage");
    sbufReadRangeToMemory(b, upstream + up_length, (uint32_t) n);
    const uint8_t *p        = upstream + up_length;
    bool           greeting = n >= 3 && n <= 4 && p[0] == 5;
    bool           auth     = n >= 3 && p[0] == 1;
    bool           command  = n >= 10 && p[0] == 5;
    if (greeting)
        ++greetings;
    else if (auth)
        ++auths;
    else if (command)
        ++commands;
    else
    {
        if (expected_up)
        {
            twfRequire(b == expected_up && sbufIsSplice(b), "upstream replaced opaque splice buffer");
            expected_up = NULL;
        }
        up_length += n;
    }
    lineReuseBuffer(l, b);
    if (close_request && command)
        tunnelCloseFrom(t, l);
    else if (automatic)
    {
        if (greeting)
        {
            const uint8_t r[] = {5, authenticate ? 2 : 0};
            deliver(r, sizeof(r));
        }
        else if (auth)
        {
            const uint8_t r[] = {1, 0};
            deliver(r, sizeof(r));
        }
        else if (command)
            deliver(command_reply, sizeof(command_reply));
        else
            deliver("R", 1);
    }
    --request_depth;
    return kInputReady;
}
static void nextInit(tunnel_t *t, line_t *l)
{
    static twf_flow_probe_t ingress[2];
    twfProbeFlow(&ingress[lineGetDestinationAddressContext(l)->proto_udp], t, l, false, readPause, readResume);
    discard t;
    if (lineGetDestinationAddressContext(l)->proto_udp)
    {
        relay = l;
        tunnelDownstreamEst(client, l);
    }
    else
    {
        control = l;
        tunnelDownstreamEst(client, l);
        twfRequire(greetings == 0, "synchronous Est started greeting before next Init returned");
    }
}
static void setupBeforeInit(bool auth, bool udp)
{
    twfWorkerEnvSetup(&env, 16384, 300);
    client = twfSocks5Client();
    prev   = tunnelCreate(NULL, 0, 0);
    next   = tunnelCreate(NULL, 0, 0);
    tunnelBind(prev, client);
    tunnelBind(client, next);
    tunnel_t *path[]       = {prev, client, next};
    chain                  = twfChainCreate(path, ARRAY_SIZE(path), false);
    chain->supports_splice = WW_HAVE_SPLICE;
    prev->fnEstD     = est;
    prev->fnFinishD        = ownerFinish;
    prev->fnPayloadD                 = down;
    next->fnInitU                    = nextInit;
    next->fnPayloadU                 = up;
    next->fnFinishU                  = noop;
    application                      = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(application), udp ? IP_PROTO_UDP : IP_PROTO_TCP);
    socks5client_tstate_t *ts = tunnelGetState(client);
    ts->target_addr_source = ts->target_port_source = kDvsConstant;
    ts->protocol                                    = udp ? kSocks5ClientProtocolUdp : kSocks5ClientProtocolTcp;
    addresscontextSetIpAddressPort(&ts->target_addr, "127.0.0.1", 80);
    if (auth)
    {
        ts->username     = stringDuplicate("u");
        ts->password     = stringDuplicate("p");
        ts->username_len = ts->password_len = 1;
    }
    authenticate = auth;
    automatic = pause_body = inject_body = close_body = close_request = false;
    splice_replies = ordinary_up = ordinary_down = false;
    expected_up = expected_down = NULL;
    greetings = auths = commands = established = finishes = request_depth = max_request_depth = 0;
    body_depth = max_body_depth = response_rounds = read_pauses = read_resumes = 0;
    down_length = up_length = 0;
    control = relay = NULL;
}
static void initialize(void)
{
    tunnelUpstreamInit(client, application);
    twfRequire(established == 1 && greetings == 1 && tunnelIsEnabledForLine(client, application),
               "transport Est or greeting missing, or client turned transparent before negotiation");
}
static void setup(bool auth, bool udp)
{
    setupBeforeInit(auth, udp);
    initialize();
}
static void negotiate(void)
{
    const uint8_t method[] = {5, authenticate ? 2 : 0}, auth[] = {1, 0};
    deliver(method, sizeof(method));
    if (authenticate)
        deliver(auth, sizeof(auth));
    twfRequire(commands == 1, "missing CONNECT/ASSOCIATE");
}
static void requireTcpTransparent(void)
{
    /* A queued application drain waits for last-write pressure before
     * releasing its local hold and requesting transparent forwarding. */
    if (wloopDeferPending(&env.worker.dispatch.wake))
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(lineIsAlive(application) && tunnelIsTransparentForLine(client, application),
               "settled TCP client did not turn transparent");
    twfRequireLineStateZeroed(application, client, "TCP protocol cleanup retained client state");
}
static void teardown(void)
{
    if (lineIsAlive(application))
    {
        tunnelCloseFrom(prev, application);
    }
    twfRequire(twfLineRefCount(application) == 1, "temporary application reference leaked");
    twfReleaseObservedLine(application);
    socks5clientTunnelstateDestroy(tunnelGetState(client));
    twfChainDestroy(chain);
    tunnelDestroy(client);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    twfWorkerEnvTeardown(&env);
}
static void pausedControlInit(tunnel_t *t, line_t *l)
{
    nextInit(t, l);
    tunnelHoldPressure(next, l, true);
    tunnelReleaseInput(next, l, true);
    twfRequire(greetings == 0, "synchronous Resume started greeting before next Init returned");
    tunnelHoldPressure(next, l, true);
}

static void udpControlGreetingWaitsForResume(void)
{
    twfSetCase("UDP control greeting queues behind Init and later Pause holds the source");
    setupBeforeInit(false, true);
    next->fnInitU = pausedControlInit;
    tunnelUpstreamInit(client, application);
    twfRequire(established == 1 && greetings == 1 && tunnelConsumerPaused(client, control, true),
               "Init feedback lost the already submitted greeting or the transport Pause");
    tunnelReleaseInput(next, control, true);
    tunnelReleaseInput(next, control, true);
    twfRequire(greetings == 1, "UDP control Resume did not send the greeting exactly once");
    teardown();
}

static void destinationPreparation(void)
{
    for (unsigned local_dns = 0; local_dns < 2; ++local_dns)
    {
        for (unsigned udp = 0; udp < 2; ++udp)
        {
            twfSetCase("mixed destination sources and read preference before DNS, resolved target survives Init");
            setupBeforeInit(false, udp != 0);
            socks5client_tstate_t *ts     = tunnelGetState(client);
            address_context_t     *target = lineGetDestinationAddressContext(application);
            ts->target_port_source        = kDvsFirstOption;
            ts->protocol                  = kSocks5ClientProtocolDestContext;
            ts->resolve_domains           = local_dns != 0;
            ts->domain_strategy           = kDsOnlyIpV4;
            twfRequire(addresscontextSetIpAddressPort(target, "192.0.2.7", 5353), "incoming target setup failed");
            addresscontextSetOnlyProtocol(target, udp ? IP_PROTO_UDP : IP_PROTO_TCP);
            ip_addr_t expected_ip;
            twfRequire(ipaddr_aton(local_dns ? "203.0.113.9" : "127.0.0.1", &expected_ip),
                       "expected target setup failed");
            twfRequire(! linePrefersOrdinaryReadUpstream(application) &&
                           ! linePrefersOrdinaryReadDownstream(application),
                       "fresh line already prefers ordinary reads");
            if (local_dns)
            {
                addresscontextDomainSetByString(&ts->target_addr, "configured.example");
                addresscontextSetPort(&ts->target_addr, 80);
                twfRequire(socks5clientDomainResolverPrepare(NULL, client, application, NULL),
                           "destination prepare hook refused mixed sources");
                twfRequire(addresscontextIsDomain(target) && stringCompare(target->domain, "configured.example") == 0 &&
                               target->port == 5353 && target->proto_udp == (udp != 0) &&
                               target->proto_tcp == (udp == 0) && target->domain_strategy == kDsOnlyIpV4,
                           "prepare hook did not select configured address and inherited port/protocol");
                twfRequire(linePrefersOrdinaryReadUpstream(application) == (udp != 0) &&
                               linePrefersOrdinaryReadDownstream(application) == (udp != 0),
                           "prepare hook did not select read preferences before DNS can retain input");
                twfRequire(greetings == 0 && established == 0 && control == NULL,
                           "destination preparation started the transport");
                twfRequireLineStateZeroed(application, client, "destination preparation initialized client state");

                sockaddr_u resolved;
                twfRequire(sockaddrSetIpAddressPort(&resolved, "203.0.113.9", 5353) == 0,
                           "resolved target setup failed");
                dns_resolved_addr_t answer = {.family = AF_INET, .addrlen = sizeof(struct sockaddr_in)};
                memoryCopy(&answer.addr, &resolved, answer.addrlen);
                twfRequire(dnsstrategyApplyResolvedAddress(target, &answer), "applying DNS result failed");
            }
            initialize();
            socks5client_lstate_t *ls = lineGetState(application, client);
            twfRequire(lineIsAlive(application) && addresscontextIsIp(target) &&
                           ip_addr_cmp(&target->ip_address, &expected_ip) && target->port == 5353 &&
                           target->proto_udp == (udp != 0) && target->proto_tcp == (udp == 0),
                       "Init changed the selected or resolved destination");
            twfRequire(addresscontextIsIp(&ls->target_addr) && ip_addr_cmp(&ls->target_addr.ip_address, &expected_ip) &&
                           ls->target_addr.port == 5353 &&
                           ls->kind == (udp ? kSocks5ClientLineKindUdpApplication : kSocks5ClientLineKindDirect),
                       "Init did not retain the selected destination for SOCKS requests");
            twfRequire(linePrefersOrdinaryReadUpstream(application) == (udp != 0) &&
                           linePrefersOrdinaryReadDownstream(application) == (udp != 0),
                       "Init changed TCP/UDP read preferences");
            twfRequire(ts->target_addr.port == 80, "destination selection modified configured port");
            teardown();
        }
    }
}
static void largeBody(unsigned mode)
{
    twfSetCase("large proxy reply body, coalesced/split/fragmented");
    setup(false, false);
    negotiate();
    uint8_t wire[sizeof(command_reply) + 8192];
    memoryCopy(wire, command_reply, sizeof(command_reply));
    memset(wire + sizeof(command_reply), 'A', 8192);
    size_t split = mode == 0 ? 0 : mode == 1 ? sizeof(command_reply) : 5;
    if (split)
        deliver(wire, split);
    deliver(wire + split, sizeof(wire) - split);
    twfRequire(lineIsAlive(application) && down_length == 8192 &&
                   memoryEqual(downstream, wire + sizeof(command_reply), 8192),
               "coalesced reply body did not follow its header");
    requireTcpTransparent();
    teardown();
}
static void nestedBodies(void)
{
    twfSetCase("reply tail serializes synchronous request/response reentry");
    setup(false, false);
    negotiate();
    automatic       = true;
    response_rounds = 100;
    uint8_t wire[sizeof(command_reply) + 1];
    memoryCopy(wire, command_reply, sizeof(command_reply));
    wire[sizeof(command_reply)] = 'A';
    deliver(wire, sizeof(wire));
    for (unsigned i = 0; i < 8 && wloopDeferPending(&env.worker.dispatch.wake); ++i)
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(lineIsAlive(application) && down_length == 101 && downstream[0] == 'A' && up_length == 100,
               "nested replies lost bytes");
    twfRequire(max_body_depth == 1, "response reentry recursively advanced active input");
    requireTcpTransparent();
    teardown();
}
static unsigned nested_entries;
static size_t   nested_bytes;
static input_result_t fillBacklog(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t *b = inputTake(incoming);
    discard t;
    twfRequire(sbufGetLength(b) == 1 && *sbufGetRawPtr(b) == 'A', "reply tail did not arrive first");
    lineReuseBuffer(l, b);
    prev->fnPayloadD = down;
    tunnelHoldPressure(client->prev, l, false);
    for (unsigned i = 0; i < nested_entries; ++i)
    {
        sbuf_t *input = twfTrackAcquired(sbufCreateWithPadding(nested_bytes, 300));
        sbufSetLength(input, nested_bytes);
        memset(sbufGetMutablePtr(input), 'B', nested_bytes);
        tunnelDownstreamPayload(client, control, input);
    }
    const unsigned empty_entries = 2000;
    for (unsigned i = 0; i < empty_entries; ++i)
        deliver(NULL, 0);
    sbuf_t *extra = twfTrackAcquired(sbufCreateWithPadding(2U * 1024U * 1024U, 300));
    sbufSetLength(extra, 1);
    sbufWrite(extra, "X", 1);
    tunnelDownstreamPayload(client, control, extra);
    twfRequire(lineCanStartWork(application, client) && down_length == 0 &&
                   lineRunnableEventCount(control) == nested_entries + empty_entries + 1,
               "reply input was refused or ran before the tail callback returned");
    return kInputReady;
}
static void queuedReplies(void)
{
    for (unsigned scenario = 0; scenario < 2; ++scenario)
    {
        twfSetCase("reply bursts wait behind the CONNECT tail and advisory Pause");
        setup(false, false);
        negotiate();
        prev->fnPayloadD = fillBacklog;
        nested_entries   = scenario ? 2048 : 1;
        nested_bytes     = scenario ? 1 : 2U * 1024U * 1024U - 1; // Leave room for the final X.
        uint8_t wire[sizeof(command_reply) + 1];
        memoryCopy(wire, command_reply, sizeof(command_reply));
        wire[sizeof(command_reply)] = 'A';
        deliver(wire, sizeof(wire));
        /* A transition to transparent forwarding can precede this burst.
         * Earlier delivery at prev then makes every reply, including empty
         * ones, take two queued hops. Allow a partial pass at each hop. */
        const size_t turns = 2 * (lineRunnableEventCount(control) / kTunnelDispatchQuantum + 2);
        for (size_t i = 0; i < turns && lineRunnableEventCount(control); ++i)
            twfRequire(wloopDeferPending(&env.worker.dispatch.wake) && wloopProcessEvents(env.loop, 0) >= 0,
                       "runnable SOCKS reply lost its dispatcher wake");
        twfRequire(! lineRunnableEventCount(control) && lineIsAlive(application) && read_pauses == 1 &&
                       down_length == nested_entries * nested_bytes + 1 && downstream[0] == 'B' &&
                       downstream[down_length - 1] == 'X',
                   "queued reply bytes were lost or reordered across the TCP handoff");
        requireTcpTransparent();
        teardown();
    }
    twfSetCase("ready reply tail is not capped as backlog");
    setup(false, false);
    negotiate();
    const size_t length = 2U * 1024U * 1024U + 1;
    uint8_t     *wire   = memoryAllocate(sizeof(command_reply) + length);
    memoryCopy(wire, command_reply, sizeof(command_reply));
    memset(wire + sizeof(command_reply), 'L', length);
    deliver(wire, sizeof(command_reply) + length);
    twfRequire(lineIsAlive(application) && down_length == length &&
                   memoryEqual(downstream, wire + sizeof(command_reply), length),
               "ready reply tail hit backlog limit");
    memoryFree(wire);
    teardown();
}
static void addressSplits(void)
{
    uint8_t wire[263] = {5, 0, 0, 3, 255};
    memset(wire + 5, 'd', 255);
    wire[260] = 0;
    wire[261] = 80;
    wire[262] = 'A';
    for (size_t split = 0; split <= sizeof(wire); ++split)
    {
        twfSetCase("maximum bound-domain reply split points");
        setup(false, false);
        negotiate();
        deliver(wire, split);
        deliver(wire + split, sizeof(wire) - split);
        twfRequire(lineIsAlive(application) && down_length == 1 && downstream[0] == 'A',
                   "domain reply framing changed");
        teardown();
    }
    const uint8_t empty_domain[] = {5, 0, 0, 3, 0, 0, 0, 'A'};
    twfSetCase("existing empty bound-domain CONNECT reply policy");
    setup(false, false);
    negotiate();
    deliver(empty_domain, sizeof(empty_domain));
    twfRequire(lineIsAlive(application) && down_length == 1 && downstream[0] == 'A',
               "client bound-address acceptance changed");
    teardown();
    for (unsigned auth = 0; auth < 2; ++auth)
    {
        twfSetCase("method/auth/command replies and body in one input");
        setup(auth != 0, false);
        uint8_t batch[8192 + sizeof(command_reply) + 4];
        size_t  offset  = 0;
        batch[offset++] = 5;
        batch[offset++] = auth ? 2 : 0;
        if (auth)
        {
            batch[offset++] = 1;
            batch[offset++] = 0;
        }
        memoryCopy(batch + offset, command_reply, sizeof(command_reply));
        offset += sizeof(command_reply);
        memset(batch + offset, 'A', 8192);
        deliver(batch, offset + 8192);
        twfRequire(lineIsAlive(application) && commands == 1 && auths == auth && down_length == 8192,
                   "coalesced handshake phases lost body");
        teardown();
    }
}
static void blockedUdpRelay(void)
{
    twfSetCase("a blocked SOCKS UDP relay keeps the ordered startup suffix with the application");
    setup(false, true);
    negotiate();
    tunnelUpstreamPayload(client, application, bytes("A", 1));
    tunnelUpstreamPayload(client, application, bytes("B", 1));
    deliver(command_reply, sizeof(command_reply));
    tunnelHoldUpstreamInput(next, relay);
    socks5client_lstate_t *ls = lineGetState(application, client);
    for (unsigned i = 0; i < 3; ++i)
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(up_length == 0 && tunnelConsumerPaused(prev, application, true) && ! tunnelWakePending(&ls->wake) &&
                   bufferqueueGetEntryCount(&ls->pending_up) != 0,
               "UDP replay ran through a blocked relay");
    tunnelUpstreamPayload(client, application, bytes("C", 1));
    tunnelReleaseUpstreamInput(next, relay);
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(up_length == 33 && upstream[10] == 'A' && upstream[21] == 'B' && upstream[32] == 'C' &&
                   ! tunnelConsumerPaused(prev, application, true),
               "relay lost datagram ordering or the final Resume");
    teardown();
}

static void udpReplayAcrossYield(void)
{
    twfSetCase("SOCKS UDP retains the startup suffix and producer hold across a dispatcher yield");
    enum
    {
        count      = kTunnelDispatchQuantum + 1,
        frame_size = 11
    };
    setupBeforeInit(false, true);
    socks5client_tstate_t *ts = tunnelGetState(client);
    ts->udp_startup_datagrams = count;
    ts->udp_startup_bytes     = 65536;
    initialize();
    negotiate();
    for (unsigned i = 0; i < count; ++i)
    {
        const uint8_t value = (uint8_t) i;
        tunnelUpstreamPayload(client, application, bytes(&value, 1));
    }
    deliver(command_reply, sizeof(command_reply));
    discard                wloopProcessEvents(env.loop, 0);
    socks5client_lstate_t *ls = lineGetState(application, client);
    twfRequire(up_length && up_length < count * frame_size && bufferqueueGetEntryCount(&ls->pending_up) &&
                   tunnelConsumerPaused(prev, application, true) && wloopDeferPending(&env.worker.dispatch.wake),
               "UDP replay skipped the dispatcher yield or released the producer with datagrams pending");
    for (unsigned i = 0; i < 4 && wloopDeferPending(&env.worker.dispatch.wake); ++i)
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(up_length == count * frame_size && ! bufferqueueGetCharge(&ls->pending_up) &&
                   ! socks5clientReplayPending(ls) && ! tunnelConsumerPaused(prev, application, true),
               "UDP replay lost its continuation or left the producer held");
    for (unsigned i = 0; i < count; ++i)
        twfRequire(upstream[(i + 1) * frame_size - 1] == i, "queued relay datagrams changed order");
    teardown();
}

static void udpWireVectors(void)
{
    const uint8_t vectors[][19] = {{1, 192, 0, 2, 1, 0x12, 0x34},
                                   {4, 0x20, 1, 0x0d, 0xb8, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0xff, 0xff},
                                   {3, 1, 'x', 0, 1}};
    const size_t  lengths[]     = {7, 19, 5};
    for (unsigned i = 0; i < 3; ++i)
    {
        twfSetCase("UDP relay endpoint, address encoding with headroom fallback and source decoding");
        setup(false, true);
        negotiate();
        const uint8_t associate[] = {5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
        twfRequire(memoryEqual(upstream, associate, sizeof(associate)), "UDP ASSOCIATE must request 0.0.0.0:0");
        uint8_t reply[3 + sizeof(vectors[i])] = {5, 0, 0};
        memoryCopy(reply + 3, vectors[i], lengths[i]);
        deliver(reply, 4);
        twfRequire(relay == NULL, "partial relay endpoint started the UDP line");
        deliver(reply + 4, lengths[i] - 1);
        twfRequire(lineIsAlive(application) && relay != NULL, "valid UDP relay endpoint rejected");
        const address_context_t *address = lineGetDestinationAddressContext(relay);
        twfRequire(addresscontextDestinationIsPinned(address) && address->proto_udp && ! address->proto_tcp,
                   "relay endpoint did not retain the negotiated transport");
        for (unsigned fallback = 0; fallback < 2; ++fallback)
        {
            sbuf_t *b = bytes("X", 1);
            if (fallback)
            {
                sbufShiftLeft(b, sbufGetHeadroom(b));
                sbufSetLength(b, 1);
                *(uint8_t *) sbufGetMutablePtr(b) = 'X';
            }
            const uint16_t reserved             = client->node->required_padding_left;
            client->node->required_padding_left = 0;
            twfRequire(! socks5WrapUdpPayload(client, application, &b, address) && sbufGetLength(b) == 1,
                       "UDP header spent unadvertised padding");
            client->node->required_padding_left = reserved;
            twfRequire(socks5WrapUdpPayload(client, application, &b, address), "UDP wrapping failed");
            const uint8_t *raw = sbufGetRawPtr(b);
            twfRequire(sbufGetLength(b) == lengths[i] + 4 && raw[0] == 0 && raw[1] == 0 && raw[2] == 0 &&
                           memoryEqual(raw + 3, vectors[i], lengths[i]) && raw[3 + lengths[i]] == 'X',
                       "UDP encoder changed wire bytes");
            tunnelDownstreamPayload(client, relay, b);
        }
        twfRequire(down_length == 2 && memoryEqual(downstream, "XX", 2), "UDP source leaked into the body");
        tunnelUpstreamPayload(client, application, bytes("A", 1));
        const uint8_t outgoing[] = {0, 0, 0, 1, 127, 0, 0, 1, 0, 80, 'A'};
        twfRequire(up_length == sizeof(outgoing) && memoryEqual(upstream, outgoing, sizeof(outgoing)),
                   "UDP reply source replaced the application destination");
        teardown();
    }
}

static void udpInvalidAddresses(void)
{
    const uint8_t empty_domain[] = {5, 0, 0, 3, 0, 0, 80};
    const uint8_t zero_port[]    = {5, 0, 0, 1, 127, 0, 0, 1, 0, 0};
    const uint8_t invalid_domain[] = {5, 0, 0, 3, 3, 'a', 0, 'b', 0, 80};
    for (unsigned i = 0; i < 3; ++i)
    {
        twfSetCase("unusable UDP relay endpoints close the association before relay Init");
        setup(false, true);
        negotiate();
        if (i == 0)
            deliver(empty_domain, sizeof(empty_domain));
        else if (i == 1)
            deliver(zero_port, sizeof(zero_port));
        else
            deliver(invalid_domain, sizeof(invalid_domain));
        twfRequire(! lineIsAlive(application) && finishes == 1 && relay == NULL, "invalid UDP relay accepted");
        teardown();
    }

    twfSetCase("empty UDP source domain and truncated datagrams drop without ending the association");
    setup(false, true);
    negotiate();
    deliver(command_reply, sizeof(command_reply));
    const uint8_t bad[]   = {0, 0, 0, 3, 0, 0, 80, 'X'};
    const uint8_t valid[] = {0, 0, 0, 3, 1, 'x', 0, 80, 'Y'};
    tunnelDownstreamPayload(client, relay, bytes(bad, sizeof(bad)));
    tunnelDownstreamPayload(client, relay, bytes(valid, sizeof(valid) - 2));
    twfRequire(lineIsAlive(application) && down_length == 0, "invalid UDP source reached application or closed relay");
    tunnelDownstreamPayload(client, relay, bytes(valid, sizeof(valid)));
    twfRequire(down_length == 1 && downstream[0] == 'Y', "malformed UDP input blocked next valid datagram");
    teardown();
}

static void rejection(void)
{
    for (unsigned scenario = 0; scenario < 4; ++scenario)
    {
        twfSetCase("proxy rejection disposes parser and queued application input");
        setup(scenario == 2, false);
        tunnelUpstreamPayload(client, application, bytes("Q", 1));
        if (scenario < 2)
        {
            const uint8_t bad[] = {scenario == 0 ? 4 : 5, scenario == 0 ? 0 : 0xff};
            deliver(bad, sizeof(bad));
        }
        else if (scenario == 2)
        {
            const uint8_t method[] = {5, 2}, bad_auth[] = {1, 1};
            deliver(method, sizeof(method));
            deliver(bad_auth, sizeof(bad_auth));
        }
        else
        {
            negotiate();
            uint8_t bad[sizeof(command_reply)];
            memoryCopy(bad, command_reply, sizeof(bad));
            bad[1] = 1;
            deliver(bad, sizeof(bad));
        }
        twfRequire(! lineIsAlive(application) && finishes == 1 && up_length == 0,
                   "rejected proxy released application bytes");
        teardown();
    }

    for (unsigned udp = 0; udp < 2; ++udp)
    {
        twfSetCase("nonzero reserved command byte rejects CONNECT and UDP ASSOCIATE");
        setup(false, udp != 0);
        tunnelUpstreamPayload(client, application, bytes("Q", 1));
        negotiate();
        uint8_t bad[sizeof(command_reply)];
        memoryCopy(bad, command_reply, sizeof(bad));
        bad[2] = 1;
        deliver(bad, 2);
        deliver(bad + 2, sizeof(bad) - 2);
        twfRequire(! lineIsAlive(application) && finishes == 1 && relay == NULL && up_length == 0,
                   "invalid command reply opened a relay or released pending data");
        teardown();
    }
}
#if WW_HAVE_SPLICE
static void spliceHandshake(void)
{
    for (unsigned auth = 0; auth < 2; ++auth)
    {
        for (unsigned fragmented = 0; fragmented < 2; ++fragmented)
        {
            twfSetCase("splice handshake phases, large tail and opaque TCP forwarding");
            setup(auth != 0, false);
            twfRequire(! linePrefersOrdinaryReadUpstream(application) &&
                           ! linePrefersOrdinaryReadDownstream(application),
                       "TCP handshake permanently disabled splice reads");
            expected_up = spliceBytes("queued", 6, 2);
            tunnelUpstreamPayload(client, application, expected_up);
            twfRequire(up_length == 0, "application body escaped before proxy acceptance");

            uint8_t wire[4 + sizeof(command_reply) + 4097];
            size_t  offset = 0;
            if (! fragmented)
            {
                wire[offset++] = 5;
                wire[offset++] = auth ? 2 : 0;
                if (auth)
                {
                    wire[offset++] = 1;
                    wire[offset++] = 0;
                }
            }
            else
            {
                const uint8_t method[] = {5, auth ? 2 : 0}, auth_reply[] = {1, 0};
                deliverSplice(method, 1, 0);
                deliver(method + 1, 1);
                if (auth)
                {
                    deliver(auth_reply, 1);
                    deliverSplice(auth_reply + 1, 1, 0);
                }
            }
            memoryCopy(wire + offset, command_reply, sizeof(command_reply));
            offset += sizeof(command_reply);
            memset(wire + offset, 'A', 4097);
            if (fragmented)
            {
                deliver(wire, 5);
                deliverSplice(wire + 5, (uint32_t) (offset + 4097 - 5), 32);
            }
            else
                deliverSplice(wire, (uint32_t) (offset + 4097), 32);
            twfRequire(lineIsAlive(application) && commands == 1 && auths == auth && down_length == 4097 &&
                           memoryEqual(downstream, wire + offset, 4097) && up_length == 6 &&
                           memoryEqual(upstream, "queued", 6) && expected_up == NULL,
                       "splice handshake changed reply tail or retained application body");
            requireTcpTransparent();

            expected_up   = spliceBytes("direct-up", 9, 2);
            tunnelUpstreamPayload(client, application, expected_up);
            expected_down = spliceBytes("answer", 6, 3);
            tunnelDownstreamPayload(client, control, expected_down);
            twfRequire(expected_up == NULL && expected_down == NULL && up_length == 15 && down_length == 4103 &&
                           memoryEqual(upstream + 6, "direct-up", 9) && memoryEqual(downstream + 4097, "answer", 6),
                       "ready splice TCP bytes changed");
            teardown();
        }
    }
}

static void spliceReentry(void)
{
    twfSetCase("nested splice authentication replies serialize behind active input");
    setup(true, false);
    expected_up = spliceBytes("Q", 1, 0);
    tunnelUpstreamPayload(client, application, expected_up);
    automatic = splice_replies = true;
    const uint8_t method[]     = {5, 2};
    deliverSplice(method, sizeof(method), 0);
    twfRequire(lineIsAlive(application) && auths == 1 && commands == 1 && max_request_depth == 1 &&
                   max_body_depth == 1 && down_length == 1 && downstream[0] == 'R' && up_length == 1 &&
                   upstream[0] == 'Q' && expected_up == NULL,
               "nested splice handshake repeated requests or lost queued bytes");
    teardown();

    twfSetCase("ready nested splice response drains through advisory Pause in FIFO order");
    setup(false, false);
    negotiate();
    splice_replies = pause_body = inject_body = true;
    uint8_t tail[sizeof(command_reply) + 1];
    memoryCopy(tail, command_reply, sizeof(command_reply));
    tail[sizeof(command_reply)] = 'A';
    deliverSplice(tail, sizeof(tail), 3);
    twfRequire(expected_down == NULL && down_length == 2 && memoryEqual(downstream, "AB", 2) && read_pauses == 1 &&
                   lineRunnableEventCount(control) == 0 && max_body_depth == 1,
               "nested splice response lost FIFO, representation or advisory drain");
    tunnelReleaseInput(client->prev, application, false);
    twfRequire(down_length == 2 && read_resumes == 1, "splice response Resume repeated payload");
    teardown();

    twfSetCase("splice reply tail callback closes borrowed application");
    setup(false, false);
    negotiate();
    close_body = true;
    deliverSplice(tail, sizeof(tail), 2);
    twfRequire(! lineIsAlive(application) && down_length == 1, "splice reply callback close failed");
    teardown();

    twfSetCase("splice proxy rejection releases incomplete input and queued pipe");
    setup(false, false);
    tunnelUpstreamPayload(client, application, spliceBytes("Q", 1, 0));
    const uint8_t bad_method[] = {5, 0xff};
    deliverSplice(bad_method, 1, 0);
    deliverSplice(bad_method + 1, 1, 0);
    twfRequire(! lineIsAlive(application) && finishes == 1 && up_length == 0,
               "splice rejection released queued application bytes");
    teardown();
}

static void requireUdpOrdinaryReads(line_t *l)
{
    twfRequire(linePrefersOrdinaryReadUpstream(l) && linePrefersOrdinaryReadDownstream(l),
               "UDP association role did not prefer ordinary reads");
}

static void spliceUdp(void)
{
    twfSetCase("UDP association materializes pipe datagrams and prefers ordinary reads");
    setup(false, true);
    requireUdpOrdinaryReads(application);
    requireUdpOrdinaryReads(control);
    ordinary_up = ordinary_down = true;
    const uint8_t method[]      = {5, 0};
    deliverSplice(method, sizeof(method), 0);
    uint8_t tail[sizeof(command_reply) + 1];
    memoryCopy(tail, command_reply, sizeof(command_reply));
    tail[sizeof(command_reply)] = 'A';
    deliverSplice(tail, sizeof(tail), 3);
    twfRequire(lineIsAlive(application) && relay != NULL && down_length == 0 &&
                   ! tunnelInputHasItem(client, control, false),
               "UDP control splice tail was not discarded");
    twfRequire(tunnelIsEnabledForLine(client, application) && tunnelIsEnabledForLine(client, control) &&
                   tunnelIsEnabledForLine(client, relay),
               "UDP association stopped mapping its lines");
    requireUdpOrdinaryReads(relay);

    tunnelUpstreamPayload(client, application, spliceBytes("XY", 2, 1));
    const uint8_t encoded[] = {0, 0, 0, 1, 127, 0, 0, 1, 0, 80, 'X', 'Y'};
    twfRequire(up_length == sizeof(encoded) && memoryEqual(upstream, encoded, sizeof(encoded)),
               "UDP splice framing changed wire bytes");
    tunnelDownstreamPayload(client, relay, spliceBytes(encoded, sizeof(encoded), 4));
    twfRequire(down_length == 2 && memoryEqual(downstream, "XY", 2), "UDP splice decoder changed datagram bytes");

    for (unsigned no_headroom = 0; no_headroom < 2; ++no_headroom)
    {
        uint8_t  payload[321];
        uint32_t prefix = no_headroom ? sbufAlignLeftPadding(bufferpoolGetLargeBufferPadding(env.pool)) : 1;
        uint32_t length = prefix + 1;
        twfRequire(length <= sizeof(payload), "UDP fixture padding changed");
        memset(payload, 'U', length);
        payload[length - 1] = 'X';
        sbuf_t *b           = spliceBytes(payload, length, prefix);
        if (no_headroom)
            twfRequire(sbufGetHeadroom(b) == 0, "UDP fixture retained headroom");
        twfRequire(
            socks5WrapUdpPayload(
                client, application, &b, &((socks5client_lstate_t *) lineGetState(application, client))->target_addr),
            "UDP splice wrapping failed");
        twfRequire(! sbufIsSplice(b) && sbufGetLength(b) == length + sizeof(encoded) - 2 &&
                       memoryEqual(sbufGetRawPtr(b), encoded, sizeof(encoded) - 2) &&
                       memoryEqual((const uint8_t *) sbufGetRawPtr(b) + sizeof(encoded) - 2, payload, length),
                   "UDP splice wrapping lost prefix or pipe body");
        lineReuseBuffer(application, b);
    }
    uint8_t rejected[sizeof(encoded)];
    memoryCopy(rejected, encoded, sizeof(rejected));
    rejected[2] = 1;
    tunnelDownstreamPayload(client, relay, spliceBytes(rejected, sizeof(rejected), 0));
    twfRequire(lineIsAlive(application) && down_length == 2, "fragmented UDP splice datagram was forwarded");
    rejected[0] = 1;
    tunnelDownstreamPayload(client, relay, spliceBytes(rejected, sizeof(rejected), 0));
    twfRequire(! lineIsAlive(application) && finishes == 1, "invalid UDP splice envelope did not close association");
    teardown();
}
#endif
int main(int argc, char **argv)
{
    if (argc > 1 && stringCompare(argv[1], "reentry") == 0)
    {
        nestedBodies();
        return 0;
    }
    udpControlGreetingWaitsForResume();
    destinationPreparation();
#if WW_HAVE_SPLICE
    spliceHandshake();
    spliceReentry();
    spliceUdp();
#endif
    udpWireVectors();
    blockedUdpRelay();
    udpReplayAcrossYield();
    udpInvalidAddresses();
    rejection();
    queuedReplies();
    addressSplits();
    for (unsigned mode = 0; mode < 3; ++mode)
        largeBody(mode);
    nestedBodies();
    twfSetCase("auth response progression is serialized");
    setup(true, false);
    automatic              = true;
    const uint8_t method[] = {5, 2};
    deliver(method, sizeof(method));
    twfRequire(lineIsAlive(application) && auths == 1 && commands == 1 && max_request_depth == 1,
               "authentication parser recursed or repeated request");
    teardown();
    for (size_t split = 0; split <= sizeof(command_reply); ++split)
    {
        twfSetCase("every IPv4 command split and empty input");
        setup(false, false);
        negotiate();
        deliver(command_reply, split);
        deliver(command_reply + split, sizeof(command_reply) - split);
        requireTcpTransparent();
        teardown();
    }
    twfSetCase("incomplete command reply survives empty TCP input and fails at EOF");
    setup(false, false);
    negotiate();
    deliver(command_reply, 4);
    deliver(command_reply, 0);
    twfRequire(tunnelInputBytes(client, control, false) == 4 && lineInputCost(control, false).bytes == 4,
               "reply prefix escaped the line budget");
    tunnelCloseFrom(next, control);
    twfRequire(! lineIsAlive(application) && application->aborting && lineInputCost(application, false).charge == 0,
               "partial reply survived Finish or leaked input");
    teardown();
    twfSetCase("nested response backlog drains through advisory Pause in FIFO order");
    setup(false, false);
    negotiate();
    pause_body = inject_body = true;
    uint8_t tail[sizeof(command_reply) + 1];
    memoryCopy(tail, command_reply, sizeof(command_reply));
    tail[sizeof(command_reply)] = 'A';
    deliver(tail, sizeof(tail));
    twfRequire(down_length == 2 && memoryEqual(downstream, "AB", 2) && read_pauses == 1 && max_body_depth == 1,
               "advisory Pause blocked nested response or changed FIFO");
    tunnelReleaseInput(client->prev, application, false);
    twfRequire(down_length == 2 && read_resumes == 1, "Resume repeated nested response");
    teardown();
    twfSetCase("reply callback closes borrowed application");
    setup(false, false);
    negotiate();
    close_body = true;
    deliver(tail, sizeof(tail));
    twfRequire(! lineIsAlive(application), "callback close failed");
    teardown();
    twfSetCase("request callback rejects line");
    setup(false, false);
    close_request          = true;
    const uint8_t noauth[] = {5, 0};
    deliver(noauth, sizeof(noauth));
    twfRequire(! lineIsAlive(application) && finishes == 1, "request close failed");
    teardown();
    twfSetCase("UDP control tail is discarded");
    setup(false, true);
    negotiate();
    deliver(tail, sizeof(tail));
    twfRequire(lineIsAlive(application) && relay != NULL && down_length == 0, "UDP association failed");
    twfRequire(! tunnelInputHasItem(client, control, false), "UDP control retained unused TCP tail");
    teardown();
    puts("SOCKS5 client reply-input tests passed");
    return 0;
}
