/*
 * Covers: bgp4 large stream.
 * Cases: testDecodeIdentity, testEncodeAdvisory, testDirectRepresentations, testDecodeFragments,
 * testDecodeAdvisoryAndFallback, testDecoderReentry, testEncoderPipeFallback, testNotificationReentry;
 * the driver lists the remaining cases
 * CTest: waterwall.bgp4_large_stream_unit; waterwall.bgp4_no_splice_unit
 */
#include "Bgp4Client/interface.h"
#include "Bgp4Server/interface.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/splice_source.h"
#include "tunnel_flow_advanced.h"

static unsigned interruption;
static uint32_t pool_size = SPLICE_PAYLOAD_LIMIT;
static sbuf_t  *wire;
static uint32_t received;
static uint32_t calls;
static bool     pause_on_delivery;
static uint8_t  pattern(uint32_t i)
{
    return (uint8_t) (i * 31 + 7);
}

static input_result_t captureWire(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    twfRequire(tunnelStreamBufferFits(buf), "BGP roundtrip frame exceeded the stream handoff limits");
    if (wire == NULL)
        wire = buf;
    else
    {
        wire = sbufReserveSpace(wire, sbufGetLength(wire) + sbufGetLength(buf));
        sbufMoveTo(wire, buf, sbufGetLength(buf));
        lineReuseBuffer(l, buf);
    }
    return kInputReady;
}
static input_result_t receive(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    const uint8_t *p = sbufGetRawPtr(buf);
    for (uint32_t i = 0; i < sbufGetLength(buf); ++i)
        twfRequire(p[i] == pattern(received + i), "roundtrip changed stream bytes");
    received += sbufGetLength(buf);
    ++calls;
    lineReuseBuffer(l, buf);
    if (interruption == 1)
    {
        tunnelCloseFrom(t, l);
        return kInputReady;
    }
    if (pause_on_delivery)
    {
        tunnelHoldPressure(t, l, t->prev != NULL);
    }
    return kInputReady;
}

static void runCase(bool reverse, uint32_t length, uint32_t fragment)
{
    twf_worker_env_t env;
    twfWorkerEnvSetupWithBufferSizes(
        &env, min(pool_size, (uint32_t) LARGE_BUFFER_SIZE_RAM_HIGH), 4096, 128, pool_size, pool_size);
    node_t    client_node = nodeBgp4ClientGet(), server_node = nodeBgp4ServerGet();
    tunnel_t *client = client_node.createHandle(&client_node);
    tunnel_t *server = server_node.createHandle(&server_node);
    twfRequire(client != NULL && server != NULL, "BGP construction");
    twf_trace_t trace = {0};
    tunnel_t   *cp = twfCreatePrevTunnel(&trace), *cn = twfCreateNextTunnel(&trace);
    tunnel_t   *sp = twfCreatePrevTunnel(&trace), *sn = twfCreateNextTunnel(&trace);
    tunnelBind(cp, client);
    tunnelBind(client, cn);
    tunnelBind(sp, server);
    tunnelBind(server, sn);
    tunnel_t       *client_path[] = {cp, client, cn}, *server_path[] = {sp, server, sn};
    tunnel_chain_t *cc  = twfChainCreate(client_path, ARRAY_SIZE(client_path), false);
    tunnel_chain_t *sc  = twfChainCreate(server_path, ARRAY_SIZE(server_path), false);
    cc->supports_splice = sc->supports_splice = WW_HAVE_SPLICE;
    line_t *cl = twfObservedLine(cp), *sl = twfObservedLine(sp);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(cl), kAddressContextTransportBoth);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(sl), kAddressContextTransportBoth);
    tunnelNextUpstreamInit(cp, cl);
    tunnelNextUpstreamInit(sp, sl);
    cn->fnPayloadU = captureWire;
    sp->fnPayloadD = captureWire;
    cp->fnPayloadD = receive;
    sn->fnPayloadU = receive;
    for (unsigned delivery = 0; delivery < 2; ++delivery)
    {
        sbuf_t *input = bufferpoolGetLargeBuffer(env.pool);
        input         = sbufReserveSpace(input, length);
        sbufSetLength(input, length);
        for (uint32_t i = 0; i < length; ++i)
            sbufGetMutablePtr(input)[i] = pattern(i);
        if (reverse)
            tunnelDownstreamPayload(server, sl, input);
        else
            tunnelUpstreamPayload(client, cl, input);
        twfRequire(wire != NULL, "encoder dropped input");
        uint32_t       offset = 0, opens = 0;
        const uint8_t *p = sbufGetRawPtr(wire);
        while (offset < sbufGetLength(wire))
        {
            twfRequire(sbufGetLength(wire) - offset >= 19, "truncated frame header");
            for (unsigned i = 0; i < 16; ++i)
                twfRequire(p[offset + i] == 255, "invalid marker");
            uint32_t body = ((uint32_t) p[offset + 16] << 8) | p[offset + 17];
            twfRequire(body > 1 && body <= sbufGetLength(wire) - offset - 18, "invalid wire length");
            opens += p[offset + 18] == 1;
            offset += 18 + body;
        }
        twfRequire(opens == (! reverse && delivery == 0), "OPEN count is incorrect");
        received = calls  = 0;
        pause_on_delivery = fragment == 0;
        sbuf_t *encoded   = wire;
        wire              = NULL;
        if (interruption == 2)
            sbufGetMutablePtr(encoded)[0] = 0;
        if (fragment == 0)
        {
            if (reverse)
                tunnelDownstreamPayload(client, cl, encoded);
            else
                tunnelUpstreamPayload(server, sl, encoded);
            if (interruption == 1 || interruption == 2)
            {
                twfRequire(! lineIsAlive(reverse ? cl : sl), "decoder interruption did not close through owner");
                twfRequire(calls == (interruption == 1), "malformed frame escaped or close repeated delivery");
                break;
            }
            twfRequire(received == length, "decoder waited for Resume to complete admitted input");
        }
        else
        {
            while (sbufGetLength(encoded) > 0)
            {
                uint32_t n    = min(fragment, sbufGetLength(encoded));
                sbuf_t  *part = sbufCreateWithPadding(n, 128);
                sbufMoveTo(part, encoded, n);
                if (reverse)
                    tunnelDownstreamPayload(client, cl, part);
                else
                    tunnelUpstreamPayload(server, sl, part);
            }
            lineReuseBuffer(cl, encoded);
        }
        twfRequire(received == length, "decoder lost stream bytes");
    }
    if (lineIsAlive(cl))
        tunnelCloseFrom(cp, cl);
    if (lineIsAlive(sl))
        tunnelCloseFrom(sp, sl);
    twfRequireLineStateZeroed(cl, client, "client retained state after Finish");
    twfRequireLineStateZeroed(sl, server, "server retained state after Finish");
    twfReleaseObservedLine(cl);
    twfReleaseObservedLine(sl);
    twfChainDestroy(cc);
    twfChainDestroy(sc);
    tunnelDestroy(cp);
    tunnelDestroy(cn);
    tunnelDestroy(sp);
    tunnelDestroy(sn);
    tunnelDestroy(client);
    tunnelDestroy(server);
    memoryFree(client_node.type);
    memoryFree(server_node.type);
    twfWorkerEnvTeardown(&env);
}
/* Exercise the actual callbacks with deterministic pipe/queue refusals. */
#include "../../../../tunnels/Internals/Bgp4Common/stream.h"
#if WW_HAVE_SPLICE
#include <fcntl.h>
#include <unistd.h>
#endif

static bool fail_queue, pipe_pressure;
#if WW_HAVE_SPLICE
static bool   pipe_refusal;
static size_t first_pipe_move_limit = 257;
#endif
static uint32_t fixture_splice_limit  = 4096;
static bool     fixture_splice_output = WW_HAVE_SPLICE;
static int      fixed_random          = -1;
static unsigned pipe_moves;
static size_t   pipe_read_bytes;
uint32_t        __real_fastRand(void);
uint32_t        __wrap_fastRand(void);
uint32_t        __wrap_fastRand(void)
{
    return fixed_random < 0 ? __real_fastRand() : (uint32_t) fixed_random;
}
bool __real_bufferqueueReserveExtra(buffer_queue_t *, size_t);
bool __wrap_bufferqueueReserveExtra(buffer_queue_t *, size_t);
bool __wrap_bufferqueueReserveExtra(buffer_queue_t *q, size_t count)
{
    if (fail_queue)
    {
        fail_queue = false;
        return false;
    }
    return __real_bufferqueueReserveExtra(q, count);
}
#if WW_HAVE_SPLICE
ssize_t __real_splice(int, off_t *, int, off_t *, size_t, unsigned);
ssize_t __wrap_splice(int, off_t *, int, off_t *, size_t, unsigned);
ssize_t __wrap_splice(int in, off_t *oi, int out, off_t *oo, size_t count, unsigned flags)
{
    /* Inject destination-pipe pressure, not refusal by the discard sink. */
    if ((pipe_pressure || pipe_refusal) && fcntl(out, F_GETPIPE_SZ) < 0)
        return __real_splice(in, oi, out, oo, count, flags);
    if ((pipe_pressure || pipe_refusal) && (pipe_moves++ != 0 || pipe_refusal))
    {
        errno = EAGAIN;
        return -1;
    }
    return __real_splice(in, oi, out, oo, pipe_pressure ? min(count, first_pipe_move_limit) : count, flags);
}
ssize_t __real_read(int, void *, size_t);
ssize_t __wrap_read(int, void *, size_t);
ssize_t __wrap_read(int fd, void *out, size_t count)
{
    ssize_t n = __real_read(fd, out, count);
    if (n > 0)
        pipe_read_bytes += (size_t) n;
    return n;
}
#endif

typedef struct bgp_fixture_s
{
    twf_worker_env_t env;
    tunnel_chain_t  *chain;
    node_t           node;
    tunnel_t        *t, *prev, *next;
    line_t          *line;
    twf_trace_t      trace;
    bool             client, encode;
    unsigned         action, admission_mode, deliveries, ordinary_deliveries, retries, finishes;
    size_t           length, reads_at_delivery;
    uint8_t         *bytes;
    const uint8_t   *reentry_bytes;
    uint32_t         reentry_length;
    sbuf_t          *last_buffer;
    int              last_pipe;
    uint32_t         headroom;
} bgp_fixture_t;
static bgp_fixture_t *active;
static void           fixtureSubmit(bgp_fixture_t *, sbuf_t *);
static void           fixtureSignal(bgp_fixture_t *, bool);
static void           fixtureOutputLimit(bgp_fixture_t *);
static void           fixtureQueuedStorage(bgp_fixture_t *);
static uint32_t       makeWire(uint8_t *, uint32_t, bool, unsigned);

static sbuf_t *fixtureBytes(bgp_fixture_t *f, const void *bytes, uint32_t length, bool splice_input)
{
    sbuf_t *b;
#if WW_HAVE_SPLICE
    if (splice_input)
    {
        b = twfTrackAcquired(testSpliceSourceBuffer(bufferpoolGetSpliceBufferPadding(f->env.pool), length));
        const splice_buffer_metadata_t m = sbufSpliceMetadata(b);
        twfRequire(write(m.pipefd[1], bytes, length) == (ssize_t) length, "small source pipe write failed");
        b->capacity = b->initial_headroom + length;
    }
    else
#endif
    {
        discard splice_input;
        b = bufferpoolGetBestFit(f->env.pool, length, 128);
        sbufWrite(b, bytes, length);
    }
    sbufSetLength(b, length);
    return b;
}
static void fixtureOwnerFinish(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(lineIsAlive(l), "BGP owner received Finish on a dead line");
    ++active->finishes;
}
static bool producerPaused(bgp_fixture_t *f)
{
    const bool up = f->encode == f->client;
    return tunnelConsumerPaused(up ? f->prev : f->next, f->line, up);
}

static void fixtureProducerRetry(tunnel_t *t, line_t *l)
{
    const bool up = active->encode == active->client;
    twfRequire(t == (up ? active->prev : active->next) && tunnelProduce(t, l, up) == kTunnelFlowProceed,
               "retry woke the wrong producer");
    ++active->retries;
    if (active->action == 8)
    {
        active->action = 0;
        fixtureSignal(active, true);
        twfRequire(tunnelProduce(t, l, up) == kTunnelFlowWaiting, "reblocked producer lost its retry");
    }
    else if (active->action == 9)
        tunnelCloseFrom(t, l);
}

static input_result_t fixtureReceive(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t        *b = inputTake(input);
    discard        t;
    bgp_fixture_t *f = active;
    twfRequire(t == (f->encode == f->client ? f->next : f->prev), "Payload direction reversed");
    if (f->encode)
        twfRequire(tunnelStreamBufferFits(b), "encoded BGP frame exceeded the stream handoff limits");
    ++f->deliveries;
    f->ordinary_deliveries += ! sbufIsSplice(b);
    f->last_buffer       = b;
    f->last_pipe         = sbufIsSplice(b) ? sbufSpliceMetadata(b).pipefd[0] : -1;
    f->headroom          = sbufGetHeadroom(b);
    f->reads_at_delivery = pipe_read_bytes;
    uint32_t n           = sbufGetLength(b);
    twfRequire(f->length + n <= 4U * 1024 * 1024, "test capture overflow");
    sbufReadRangeToMemory(b, f->bytes + f->length, n);
    f->length += n;
    lineReuseBuffer(l, b);
    const unsigned action = f->action;
    f->action             = 0;
    if (action == 1 || action == 2 || action == 5 || action == 6)
        fixtureSignal(f, true);
    if (action == 2)
        fixtureSignal(f, false);
    if (action == 3 || action == 5)
    {
        uint8_t value = 0xee;
        fixtureSubmit(f, fixtureBytes(f, &value, 1, false));
    }
    if (action == 6)
    {
        uint8_t frame[20];
        makeWire(frame, 1, false, 0);
        frame[19] = 0xee;
        fixtureSubmit(f, fixtureBytes(f, frame, sizeof(frame), false));
    }
    if (action == 4)
    {
        tunnelCloseFrom(t, l);
    }
    if (action == 11)
        fixtureQueuedStorage(f);
    if (action == 13)
    {
        fixtureSubmit(f, fixtureBytes(f, "x", f->admission_mode, false));
        twfRequire(lineCanStartWork(l, f->t) && f->finishes == 0 && lineRunnableEventCount(l) == 1,
                   "a queued submission interrupted the active decoder");
    }
    if (action == 15)
        fixtureOutputLimit(f);
    if (action == 14)
    {
        fixtureSubmit(f, fixtureBytes(f, f->reentry_bytes, f->reentry_length, WW_HAVE_SPLICE));
        twfRequire(lineIsAlive(l) && f->deliveries == 1, "partial-frame reentry recursively delivered or closed");
    }
    return kInputReady;
}
static void fixtureBegin(bgp_fixture_t *f, bool client, bool encode, uint32_t large)
{
    memoryZero(f, sizeof(*f));
    active    = f;
    f->client = client;
    f->encode = encode;
    twfWorkerEnvSetupWithBufferSizes(&f->env, large, 4096, 128, fixture_splice_limit, large);
    f->node = client ? nodeBgp4ClientGet() : nodeBgp4ServerGet();
    twfRequire((f->node.flags & kNodeFlagSupportsSplice) != 0 && f->node.required_padding_left == (client ? 39 : 19),
               "BGP capability/padding metadata changed");
    f->node.node_settings_json = cJSON_CreateObject();
    f->t                       = f->node.createHandle(&f->node);
    twfRequire(f->t != NULL && (f->t->tstate_size != 0) == client, "only the BGP client should store an OPEN identity");
    f->prev                    = twfCreatePrevTunnel(&f->trace);
    f->next                    = twfCreateNextTunnel(&f->trace);
    tunnelBind(f->prev, f->t);
    tunnelBind(f->t, f->next);
    tunnel_t *path[]          = {f->prev, f->t, f->next};
    f->chain                  = twfChainCreate(path, ARRAY_SIZE(path), false);
    f->chain->supports_splice = fixture_splice_output;
    f->line                   = twfObservedLine(f->prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(f->line), kAddressContextTransportTcp);
    f->prev->fnFinishD  = fixtureOwnerFinish;
    f->prev->fnPayloadD = f->next->fnPayloadU = fixtureReceive;
    f->prev->onRetryUpstream = f->next->onRetryDownstream = fixtureProducerRetry;
    f->bytes                                = memoryAllocate(4U * 1024 * 1024);
    tunnelNextUpstreamInit(f->prev, f->line);
}
static void fixtureEnd(bgp_fixture_t *f)
{
    if (lineIsAlive(f->line))
        tunnelCloseFrom(f->prev, f->line);
    twfRequireLineStateZeroed(f->line, f->t, "BGP teardown retained resources");
    twfReleaseObservedLine(f->line);
    twfChainDestroy(f->chain);
    tunnelDestroy(f->prev);
    tunnelDestroy(f->next);
    tunnelDestroy(f->t);
    cJSON_Delete(f->node.node_settings_json);
    memoryFree(f->node.type);
    memoryFree(f->bytes);
    twfRequireNoLeakedBuffers();
    twfWorkerEnvTeardown(&f->env);
}
static void fixtureSubmit(bgp_fixture_t *f, sbuf_t *b)
{
    if (f->encode == f->client)
        tunnelUpstreamPayload(f->t, f->line, b);
    else
        tunnelDownstreamPayload(f->t, f->line, b);
}
static void fixtureSignal(bgp_fixture_t *f, bool pause)
{
    const bool up       = f->encode == f->client;
    tunnel_t  *receiver = up ? f->next : f->prev;
    if (pause)
        tunnelHoldPressure(receiver, f->line, up);
    else
        tunnelReleaseInput(receiver, f->line, up);
}
static uint32_t makeWire(uint8_t *wire_bytes, uint32_t payload, bool open, unsigned optional)
{
    const uint32_t extra = open ? 10 + optional : 0;
    memorySet(wire_bytes, 0xff, 16);
    const uint32_t length = 1 + extra + payload;
    twfRequire(length <= UINT16_MAX, "invalid test frame length");
    wire_bytes[16] = (uint8_t) (length >> 8);
    wire_bytes[17] = (uint8_t) length;
    wire_bytes[18] = open ? 1 : 2;
    if (open)
    {
        memoryZero(wire_bytes + 19, extra);
        wire_bytes[19] = 4;
        wire_bytes[28] = (uint8_t) optional;
    }
    for (uint32_t i = 0; i < payload; ++i)
        wire_bytes[19 + extra + i] = pattern(i);
    return 19 + extra + payload;
}
static void checkEncoded(bgp_fixture_t *f, uint32_t application, bool extra)
{
    size_t   offset = 0;
    uint32_t count = 0, opens = 0;
    while (offset < f->length)
    {
        uint8_t *h = f->bytes + offset;
        for (unsigned i = 0; i < 16; ++i)
            twfRequire(h[i] == 255, "encoded marker changed");
        uint32_t length = ((uint32_t) h[16] << 8) | h[17];
        twfRequire(length > 1 && offset + 18 + length <= f->length, "encoded frame truncated");
        uint32_t start = 19;
        if (h[18] == 1)
        {
            ++opens;
            twfRequire(f->client && offset == 0 && length > 11 && h[19] == 4, "invalid or repeated client OPEN");
            const bgp_open_identity_t *identity    = tunnelGetConstState(f->t);
            const uint16_t             as_wire     = htons(identity->as_number);
            const uint32_t             router_wire = htonl(identity->router_id);
            twfRequire(memoryEqual(h + 20, &as_wire, sizeof(as_wire)) &&
                           memoryEqual(h + 24, &router_wire, sizeof(router_wire)),
                       "OPEN lost the client's AS number or router ID");
            start += 10 + h[28];
        }
        else
            twfRequire(h[18] >= 2 && h[18] <= 5, "invalid encoded type");
        for (uint32_t i = start; i < length + 18; ++i, ++count)
            twfRequire(h[i] == (extra && count == application ? 0xee : pattern(count)), "frame order or bytes changed");
        offset += 18 + length;
    }
    twfRequire(opens == (unsigned) f->client && count == application + extra, "OPEN/body count incorrect");
}
static void testDecodeIdentity(void)
{
    for (unsigned client = 0; client < 2; ++client)
        for (unsigned enabled = 0; enabled < 2; ++enabled)
        {
            bgp_fixture_t f;
            fixture_splice_output = enabled && WW_HAVE_SPLICE;
            fixtureBegin(&f, client, false, 8192);
            uint8_t  bytes[1100];
            uint32_t n      = makeWire(bytes, 1000, ! client, 3);
            sbuf_t  *input  = fixtureBytes(&f, bytes, n, WW_HAVE_SPLICE);
            int      fd     = WW_HAVE_SPLICE ? sbufSpliceMetadata(input).pipefd[0] : -1;
            pipe_read_bytes = 0;
            fixtureSubmit(&f, input);
            twfRequire(f.length == 1000 && f.deliveries == 1, "direct decode lost a body");
#if WW_HAVE_SPLICE
            if (enabled)
                twfRequire(f.last_buffer == input && f.last_pipe == fd && f.reads_at_delivery == (client ? 19U : 29U),
                           "direct decoder unnecessarily materialized application bytes");
            else
                twfRequire(f.last_pipe == -1, "disabled chain selected private-pipe output");
#else
            discard fd;
#endif
            fixtureEnd(&f);
        }
    fixture_splice_output = WW_HAVE_SPLICE;
    bgp_fixture_t f;
    fixtureBegin(&f, false, true, 8192);
    fixtureSubmit(&f, fixtureBytes(&f, "x", 1, false));
    twfRequire(! ((bgp_stream_t *) lineGetState(f.line, f.t))->open, "reverse output consumed server OPEN state");
    f.encode = false;
    f.length = f.deliveries = 0;
    uint8_t  bytes[64];
    uint32_t n = makeWire(bytes, 2, true, 3);
    fixtureSubmit(&f, fixtureBytes(&f, bytes, n, false));
    twfRequire(f.length == 2 && lineIsAlive(f.line), "early reverse output broke first incoming OPEN");
    fixtureEnd(&f);
}

static void testEncodeAdvisory(void)
{
    uint8_t *data = memoryAllocate(1024 * 1024);
    for (uint32_t i = 0; i < 1024 * 1024; ++i)
        data[i] = pattern(i);
    for (unsigned client = 0; client < 2; ++client)
        for (unsigned action = 1; action <= 5; ++action)
        {
            bgp_fixture_t f;
            fixtureBegin(&f, client, true, 8192);
            f.action = action;
            fixtureSubmit(&f, fixtureBytes(&f, data, 1024 * 1024, false));
            if (action == 4)
                twfRequire(! lineIsAlive(f.line) && f.deliveries == 1, "Finish did not stop batch");
            else
            {
                checkEncoded(&f, 1024 * 1024, action == 3 || action == 5);
                if (action == 1 || action == 5)
                {
                    const unsigned deliveries = f.deliveries;
                    twfRequire(producerPaused(&f), "encoder did not relay advisory Pause");
                    fixtureSignal(&f, true);
                    fixtureSignal(&f, false);
                    fixtureSignal(&f, false);
                    twfRequire(! producerPaused(&f) && f.deliveries == deliveries,
                               "release left pressure or duplicated output");
                }
            }
            fixtureEnd(&f);
        }
    for (unsigned optional = 3; optional <= 10; ++optional)
        for (unsigned delta = 0; delta < 3; ++delta)
        {
            fixed_random          = (int) optional - 3;
            const uint32_t length = kBgpMaxApplication - 10 - optional - 1 + delta;
            bgp_fixture_t  f;
            fixtureBegin(&f, true, true, 8192);
            fixtureSubmit(&f, fixtureBytes(&f, data, length, false));
            twfRequire(f.bytes[28] == optional && f.deliveries == (delta == 2 ? 2U : 1U), "actual OPEN limit not used");
            checkEncoded(&f, length, false);
            fixtureEnd(&f);
        }
    fixed_random = -1;
    memoryFree(data);
}
static void testDirectRepresentations(void)
{
    for (unsigned client = 0; client < 2; ++client)
        for (unsigned splice_input = 0; splice_input <= WW_HAVE_SPLICE; ++splice_input)
        {
            bgp_fixture_t f;
            fixtureBegin(&f, client, true, 8192);
            fixtureSubmit(&f, fixtureBytes(&f, "", 0, splice_input));
            twfRequire(f.deliveries == 0 && ! ((bgp_stream_t *) lineGetState(f.line, f.t))->open,
                       "empty input used OPEN");
            uint8_t body[100];
            for (unsigned i = 0; i < sizeof(body); ++i)
                body[i] = pattern(i);
            sbuf_t *input = fixtureBytes(&f, body + 5, sizeof(body) - 5, splice_input);
            sbufShiftLeft(input, 5);
            sbufWrite(input, body, 5);
            int fd          = splice_input ? sbufSpliceMetadata(input).pipefd[0] : -1;
            pipe_read_bytes = 0;
            fixtureSubmit(&f, input);
            twfRequire(f.last_buffer == input && f.last_pipe == fd && f.reads_at_delivery == 0,
                       "single-frame encoding replaced input or materialized its body");
            uint32_t overhead = client ? 29 + f.bytes[28] : 19;
            twfRequire(f.headroom == 128 - 5 - overhead, "encoding spent unexpected padding");
            checkEncoded(&f, 100, false);
            fixtureEnd(&f);
        }
}
static void testDirectHandoffCharge(void)
{
    twfSetCase("BGP preserves an exact-fit frame and compacts oversized storage before a held receiver");
    for (unsigned client = 0; client < 2; ++client)
        for (unsigned oversized = 0; oversized < 2; ++oversized)
        {
            bgp_fixture_t f;
            fixtureBegin(&f, client, true, 8192);
            tunnel_t    *receiver = client ? f.next : f.prev;
            const size_t limit    = kTunnelStreamHandoffCharge + tunnelQueuedEventSize();
            twfRequire(lineTryRebindBudget(f.t, f.line, client, NULL, limit), "could not limit BGP receiver storage");
            tunnelHoldInput(receiver, f.line, client);

            /* Leave a cache-line-aligned payload capacity on both 64- and
             * 128-byte cache lines. One more padding unit crosses the limit. */
            const size_t   capacity = kTunnelStreamHandoffCharge - 256;
            const uint16_t padding  = 256 - sizeof(sbuf_t) - kSbufAllocationAlignment + oversized * 32;
            sbuf_t        *input    = twfTrackAcquired(sbufCreateWithPadding(capacity, padding));
            twfRequire(sbufGetQueueCharge(input) == kTunnelStreamHandoffCharge + oversized * 32,
                       "unexpected direct BGP allocation charge");
            sbufSetLength(input, 1);
            sbufWriteUI8(input, pattern(0));
            fixtureSubmit(&f, input);
            twfRequire(lineIsAlive(f.line) && ! f.deliveries && linePayloadParked(f.line, client) &&
                           lineQueuedPayloadCount(f.line, client) == 1,
                       "BGP failed to queue one bounded frame at the held receiver");
            const size_t charge = lineQueuedCost(f.line, client).charge;
            twfRequire(oversized ? charge < limit : charge == limit, "BGP compacted the wrong direct frame");
            tunnelReleaseInput(receiver, f.line, client);
            twfRequire(lineIsAlive(f.line) && f.deliveries == 1 && ! lineInputCost(f.line, client).charge,
                       "BGP did not settle the held frame exactly once");
            checkEncoded(&f, 1, false);
            fixtureEnd(&f);
        }
}

static void testDecodeFragments(void)
{
    uint8_t bytes[65553];
    for (unsigned client = 0; client < 2; ++client)
        for (unsigned optional = 0; optional <= 255; optional += 255)
        {
            uint32_t n = makeWire(bytes, 100, ! client, optional);
            for (uint32_t split = 1; split < n; ++split)
            {
                bgp_fixture_t f;
                fixtureBegin(&f, client, false, 8192);
                fixtureSubmit(&f, fixtureBytes(&f, bytes, split, WW_HAVE_SPLICE && split % 2));
                const uint32_t metadata = kBgpFramePrefix + (client ? 0 : 10 + optional);
                const uint32_t early    = split > metadata ? split - metadata : 0;
                twfRequire(f.length == early && f.deliveries == (early != 0),
                           "decoder retained available application bytes or exposed OPEN metadata");
                fixtureSubmit(&f, fixtureBytes(&f, bytes, 0, false));
                fixtureSubmit(&f, fixtureBytes(&f, bytes + split, n - split, WW_HAVE_SPLICE && ! (split % 2)));
                twfRequire(f.length == 100 && f.deliveries == 1 + (early != 0), "split header/OPEN lost bytes");
                for (unsigned i = 0; i < 100; ++i)
                    twfRequire(f.bytes[i] == pattern(i), "split OPEN bytes changed");
                fixtureEnd(&f);
            }
        }
    for (unsigned client = 0; client < 2; ++client)
    {
        bgp_fixture_t f;
        fixtureBegin(&f, client, false, 8192);
        uint32_t n = makeWire(bytes, kBgpMaxApplication - (client ? 0 : 265), ! client, 255);
        for (uint32_t i = 0; i < n; ++i)
            fixtureSubmit(&f, fixtureBytes(&f, bytes + i, 1, false));
        const uint32_t application = kBgpMaxApplication - (client ? 0 : 265);
        twfRequire(f.length == application && f.deliveries == application,
                   "byte-at-a-time maximum frame did not deliver each available application byte");
        fixtureEnd(&f);
        for (unsigned body = 0; body < 3; ++body)
        {
            twfSetCase("BGP EOF during header or after incremental body delivery");
            fixtureBegin(&f, client, false, 8192);
            n = makeWire(bytes, 100, ! client, 0);
            const uint32_t length = body == 0 ? 1 : body == 1 ? n - 1 : n - 100;
            fixtureSubmit(&f, fixtureBytes(&f, bytes, length, false));
            twfRequire(f.length == (body == 1 ? 99U : 0U), "partial fixture did not establish the expected prefix");
            tunnelCloseFrom(client ? f.next : f.prev, f.line);
            twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! f.finishes && ! f.trace.next_finish,
                       "truncated BGP input reached graceful completion");
            fixtureEnd(&f);
        }
    }
}
static void testDecodeAdvisoryAndFallback(void)
{
    uint8_t bytes[70000];
    for (unsigned client = 0; client < 2; ++client)
        for (unsigned mode = 0; mode < 4; ++mode)
        {
            bgp_fixture_t f;
            fixtureBegin(&f, client, false, 8192);
            uint32_t n  = makeWire(bytes, 60000, ! client, 255);
            uint32_t n2 = makeWire(bytes + n, 99, false, 0);
            memcpy(bytes + n + n2, bytes + n, 7);
            f.action = mode == 3 ? 4 : mode == 2 ? 2 : 1;
            fixtureSignal(&f, true);
            test_splice_inventory_hold_t held = {0};
            if (mode == 0)
                held = testSpliceInventoryHoldAvailable(getCurrentWorkerBufferPool());
            pipe_pressure = mode == 1;
            pipe_moves    = 0;
            for (uint32_t i = 0; i < n + n2 + 7 && lineIsAlive(f.line);)
            {
                uint32_t chunk = min(4096U, n + n2 + 7 - i);
                fixtureSubmit(&f, fixtureBytes(&f, bytes + i, chunk, WW_HAVE_SPLICE && (i / 4096) % 2 == 0));
                i += chunk;
            }
            pipe_pressure = false;
            testSpliceInventoryReleaseHeld(&held);
            if (mode == 3)
                twfRequire(! lineIsAlive(f.line) && f.deliveries == 1, "decoder continued after Finish");
            else
            {
                if (mode < 2)
                {
                    twfRequire(f.ordinary_deliveries != 0,
                               "decoder did not preserve ordinary delivery during fragmented input");
#if WW_HAVE_SPLICE
                    if (mode == 1)
                        twfRequire(pipe_moves >= 2, "fallback did not follow partial pipe progress");
#endif
                }
                twfRequire(f.length == 60099 && f.deliveries == 16 && producerPaused(&f) == (mode != 2),
                           "decoder stranded available chunks or suppressed advisory Pause");
                fixtureSignal(&f, false);
                fixtureSignal(&f, false);
                twfRequire(! producerPaused(&f) && f.deliveries == 16, "duplicate release changed retained output");
                for (unsigned i = 0; i < 60000; ++i)
                    twfRequire(f.bytes[i] == pattern(i), "mixed fallback changed bytes");
                for (unsigned i = 0; i < 99; ++i)
                    twfRequire(f.bytes[60000 + i] == pattern(i), "second frame reordered");
            }
            fixtureEnd(&f);
        }
}
static void testDecoderReentry(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        bgp_fixture_t f;
        fixtureBegin(&f, client, false, 8192);
        uint8_t  wire_bytes[256];
        uint32_t n = makeWire(wire_bytes, 100, ! client, 3);
        n += makeWire(wire_bytes + n, 99, false, 0);
        f.action = 6;
        fixtureSubmit(&f, fixtureBytes(&f, wire_bytes, n, false));
        twfRequire(f.length == 200 && f.deliveries == 3 && f.bytes[199] == 0xee && producerPaused(&f),
                   "reentrant decode overtook older frames");
        for (unsigned i = 0; i < 99; ++i)
            twfRequire(f.bytes[100 + i] == pattern(i), "older frame reordered");
        fixtureEnd(&f);
    }
}

static void testPartialDecoderReentry(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        bgp_fixture_t f;
        fixtureBegin(&f, client, false, 8192);
        uint8_t  wire_bytes[256];
        uint32_t length = makeWire(wire_bytes, 100, ! client, 3);
        length += makeWire(wire_bytes + length, 3, false, 0);
        const uint32_t first = kBgpFramePrefix + (client ? 0 : 13) + 7;
        f.action             = 14;
        f.reentry_bytes      = wire_bytes + first;
        f.reentry_length     = length - first;
        fixtureSubmit(&f, fixtureBytes(&f, wire_bytes, first, false));
        twfRequire(lineIsAlive(f.line) && f.deliveries == 3 && f.length == 103,
                   "partial-frame reentry lost the original OPEN, continuation or next frame");
        for (unsigned i = 0; i < 100; ++i)
            twfRequire(f.bytes[i] == pattern(i), "reentrant continuation changed byte order");
        for (unsigned i = 0; i < 3; ++i)
            twfRequire(f.bytes[100 + i] == pattern(i), "next frame overtook the partial frame");
        const bgp_stream_t *s = lineGetState(f.line, f.t);
        twfRequire(s->remaining == 0 && ! tunnelInputHasItem(f.t, f.line, ! client) &&
                       lineInputCost(f.line, ! client).charge == 0,
                   "reentrant continuation retained a completed frame");
        fixtureEnd(&f);
    }
}

static void testDecodeLargeBatch(void)
{
    enum
    {
        kFrames = 40,
        kBody   = 60000
    };
    uint8_t *bytes = memoryAllocate(kFrames * (kBody + kBgpFramePrefix) + 13);
    for (unsigned client = 0; client < 2; ++client)
    {
        bgp_fixture_t f;
        fixtureBegin(&f, client, false, 8192);
        uint32_t length = 0;
        for (unsigned frame = 0; frame < kFrames; ++frame)
        {
            const uint32_t start = length;
            length += makeWire(bytes + length, kBody, ! client && frame == 0, 3);
            bytes[start + kBgpFramePrefix + (! client && frame == 0 ? 13 : 0)] = (uint8_t) frame;
        }
        twfRequire(length > kBgpPendingBytes, "large decode batch must exceed the encoded-output limit");
        f.action = 1;
        fixtureSubmit(&f, fixtureBytes(&f, bytes, length, false));
        twfRequire(lineIsAlive(f.line) && f.deliveries == kFrames && f.length == kFrames * kBody && producerPaused(&f),
                   "large complete batch was refused or stopped on advisory Pause");
        for (unsigned frame = 0; frame < kFrames; ++frame)
            for (unsigned i = 0; i < kBody; ++i)
                twfRequire(f.bytes[frame * kBody + i] == (i == 0 ? (uint8_t) frame : pattern(i)),
                           "large complete batch changed frame bytes or order");
        const bgp_stream_t *s = lineGetState(f.line, f.t);
        twfRequire(s->remaining == 0 && lineInputCost(f.line, ! client).charge == 0,
                   "large complete batch retained input after delivery");
        fixtureEnd(&f);
    }
    memoryFree(bytes);
}

/* Queue two complete frames while an earlier input still has a frame to deliver.
 * The active receiver must see its current suffix only. */
static void fixtureQueuedStorage(bgp_fixture_t *f)
{
    sbuf_t  *input  = twfTrackAcquired(sbufCreateWithPadding(kLinePayloadLimit / 2 + 4096, 128));
    uint32_t length = makeWire(sbufGetMutablePtr(input), 50000, false, 0);
    length += makeWire(sbufGetMutablePtr(input) + length, 50000, false, 0);
    sbufSetLength(input, length);
    twfRequire(sbufGetQueueCharge(input) > kLinePayloadLimit / 2, "queued buffer must exceed high water");
    fixtureSubmit(f, input);
    twfRequire(lineIsAlive(f->line) && f->deliveries == 1 && lineRunnableEventCount(f->line) == 1 &&
                   tunnelInputBytes(f->t, f->line, ! f->client) == 99 + kBgpFramePrefix,
               "queued input entered the active BGP reader");
}

static void testDecodeStorage(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        bgp_fixture_t f;
        fixtureBegin(&f, client, false, 8192);
        uint8_t  bytes[256];
        uint32_t length = makeWire(bytes, 100, ! client, 3);
        length += makeWire(bytes + length, 99, false, 0);
        f.action = 11;
        fixtureSubmit(&f, fixtureBytes(&f, bytes, length, false));
        twfRequire(lineIsAlive(f.line) && f.deliveries == 4 && f.length == 100199,
                   "queued complete frames were refused or lost");
        for (unsigned i = 0; i < 100; ++i)
            twfRequire(f.bytes[i] == pattern(i), "first frame changed");
        for (unsigned i = 0; i < 99; ++i)
            twfRequire(f.bytes[100 + i] == pattern(i), "queued input overtook the older frame");
        for (unsigned i = 0; i < 50000; ++i)
            twfRequire(f.bytes[199 + i] == pattern(i) && f.bytes[50199 + i] == pattern(i),
                       "queued input changed application bytes");
        fixtureEnd(&f);
    }
    for (unsigned client = 0; client < 2; ++client)
    {
        bgp_fixture_t f;
        fixtureBegin(&f, client, false, 8192);
        uint8_t        bytes[256];
        const uint32_t length = makeWire(bytes, 100, ! client, 3);
        sbuf_t        *input  = twfTrackAcquired(sbufCreateWithPadding(kLinePayloadLimit + 4096, 128));
        sbufWrite(input, bytes, 20);
        sbufSetLength(input, 20);
        twfRequire(sbufGetQueueCharge(input) > kLinePayloadLimit,
                   "incomplete storage case did not exceed the charge limit");
        fixtureSubmit(&f, input);
        twfRequire(lineIsAlive(f.line) && f.deliveries == client && f.length == client,
                   "incomplete input did not deliver available application bytes or exposed OPEN metadata");
        const bgp_stream_t *s = lineGetState(f.line, f.t);
        const buffer_budget_cost_t retained = lineInputCost(f.line, ! client);
        twfRequire(retained.charge <= kLinePayloadLimit && retained.bytes == (client ? 0U : 20U),
                   "incomplete top-level input returned without settling retained storage");
        if (client)
            twfRequire(retained.charge == 0 && s->remaining == 99,
                       "delivered partial body still retained its oversized source allocation");
        fixtureSubmit(&f, fixtureBytes(&f, bytes + 20, length - 20, false));
        twfRequire(lineIsAlive(f.line) && f.deliveries == 1 + client && f.length == 100,
                   "compacted incomplete frame did not complete");
        for (unsigned i = 0; i < 100; ++i)
            twfRequire(f.bytes[i] == pattern(i), "incomplete compaction changed application bytes");
        fixtureEnd(&f);
    }
}

static void testNestedMalformed(void)
{
    for (unsigned client = 0; client < 2; ++client)
        for (unsigned mode = 0; mode < 3; ++mode)
            for (unsigned kind = 0; kind < 4; ++kind)
            {
                bgp_fixture_t f;
                fixtureBegin(&f, client, false, 8192);
                uint8_t  bytes[64];
                uint32_t first  = makeWire(bytes, 1, ! client, 3);
                uint32_t length = first + makeWire(bytes + first, 1, false, 0);
                if (kind == 0)
                    bytes[first] = 0;
                else if (kind == 1)
                    bytes[first + 17] = 1;
                else
                    bytes[first + 18] = kind == 2 ? 6 : 1;
                f.action         = 13;
                f.admission_mode = mode == 1 ? 0 : 1;
                // In the third case the queued input completes the invalid header at delivery.
                fixtureSubmit(&f, fixtureBytes(&f, bytes, mode == 2 ? first + 18 : length, false));
                twfRequire(! lineIsAlive(f.line) && f.deliveries == 1 && f.line->aborting && f.finishes == 0 &&
                               f.trace.next_finish == 0,
                           "nested malformed head escaped or closed more than once");
                fixtureEnd(&f);
            }
}

static void testEncoderPipeFallback(void)
{
#if WW_HAVE_SPLICE
    for (unsigned client = 0; client < 2; ++client)
        for (unsigned mode = 0; mode < 3; ++mode)
        {
            bgp_fixture_t f;
            fixtureBegin(&f, client, true, 8192);
            /* The resident prefix crosses the first frame boundary with a
             * private body, so refusal must preserve both representations. */
            const uint32_t prefix = 65504 - 39, body = 4096;
            sbuf_t        *input = twfTrackAcquired(testSpliceSourceBuffer(65504, body));
            uint8_t        bytes[4096];
            for (uint32_t i = 0; i < body; ++i)
                bytes[i] = pattern(prefix + i);
            twfRequire(write(sbufSpliceMetadata(input).pipefd[1], bytes, body) == body, "source pipe fill failed");
            input->capacity = input->initial_headroom + body;
            sbufSetLength(input, body);
            sbufShiftLeft(input, prefix);
            for (uint32_t i = 0; i < prefix; ++i)
                sbufGetMutablePtr(input)[i] = pattern(i);
            test_splice_inventory_hold_t held = {0};
            if (mode == 0)
                held = testSpliceInventoryHoldAvailable(getCurrentWorkerBufferPool());
            pipe_refusal          = mode == 1;
            pipe_pressure         = mode == 2;
            first_pipe_move_limit = 1;
            pipe_moves            = 0;
            fixtureSubmit(&f, input);
            pipe_refusal = pipe_pressure = false;
            first_pipe_move_limit        = 257;
            testSpliceInventoryReleaseHeld(&held);
            twfRequire(f.deliveries == 2 && f.ordinary_deliveries != 0,
                       "split encoder did not use complete ordinary fallback");
            twfRequire(mode == 0 ? pipe_moves == 0 : pipe_moves >= mode,
                       "encoder did not exercise exhausted, refused, or partial pipe progress");
            checkEncoded(&f, prefix + body, false);
            fixtureEnd(&f);
        }
#endif
}

static void testNotificationReentry(void)
{
    for (unsigned client = 0; client < 2; ++client)
        for (unsigned encode = 0; encode < 2; ++encode)
            for (unsigned action = 7; action <= 9; ++action)
            {
                bgp_fixture_t f;
                fixtureBegin(&f, client, encode, 8192);
                const bool up     = f.encode == f.client;
                tunnel_t  *source = up ? f.prev : f.next;
                fixtureSignal(&f, true);
                twfRequire(tunnelProduce(source, f.line, up) == kTunnelFlowWaiting && ! f.retries,
                           "blocked producer did not wait");
                f.action = action;
                if (action == 7)
                    tunnelCloseFrom(source, f.line);
                else
                    fixtureSignal(&f, false);
                if (action == 8)
                {
                    twfRequire(lineIsAlive(f.line) && producerPaused(&f) && f.retries == 1,
                               "new hold during producer retry lost final permission");
                    fixtureSignal(&f, false);
                    twfRequire(f.retries == 2 && ! producerPaused(&f), "producer stranded after reentrant Pause");
                }
                else
                    twfRequire(! lineIsAlive(f.line) && f.finishes + f.trace.next_finish == 1,
                               "notification reflected Finish or leaked the line");
                fixtureEnd(&f);
            }
    for (unsigned client = 0; client < 2; ++client)
    {
        bgp_fixture_t f;
        fixtureBegin(&f, client, false, 8192);
        sbuf_t *input = fixtureBytes(&f, "x", 1, false);
        twfRequire(lineTryRebindBudget(f.t, f.line, ! client, NULL, 1), "could not inject a retained input refusal");
        fixtureSubmit(&f, input);
        twfRequire(! lineIsAlive(f.line) && f.line->aborting && f.finishes == 0 && f.trace.next_finish == 0,
                   "receive admission failure did not close locally");
        fixtureEnd(&f);
    }
}

static void testMalformed(void)
{
    for (unsigned client = 0; client < 2; ++client)
        for (unsigned kind = 0; kind < (client ? 4U : 8U); ++kind)
        {
            bgp_fixture_t f;
            fixtureBegin(&f, client, false, 8192);
            uint8_t  bytes[64];
            uint32_t n = makeWire(bytes, 2, ! client, 3);
            if (kind == 0)
                bytes[0] = 0;
            if (kind == 1)
                bytes[18] = client ? 1 : 2;
            if (kind == 2)
            {
                bytes[16] = 0;
                bytes[17] = 1;
            }
            if (kind == 3)
                bytes[18] = 6;
            if (kind == 4)
                bytes[19] = 3;
            if (kind == 5)
                bytes[28] = 255;
            if (kind == 6)
            {
                bytes[17] = 14;
                n -= 2;
            }
            if (kind == 7)
            {
                bytes[17] = 11;
                n         = 29;
            }
            if (kind >= 4 && kind <= 6)
                n = 29; // Reject invalid OPEN fields before receiving optional/application bytes.
            fixtureSubmit(&f, fixtureBytes(&f, bytes, n, WW_HAVE_SPLICE));
            twfRequire(! lineIsAlive(f.line) && f.line->aborting && f.finishes == 0 && f.trace.next_finish == 0 &&
                           f.deliveries == 0,
                       "malformed input escaped validation");
            fixtureEnd(&f);
        }
}
/* OPEN, when needed, belongs to the direct frame already delivered.
 * The following multi-frame write has a separate byte and charge limit.
 * A later one-byte write cannot change its admission decision. */
static void fixtureOutputLimit(bgp_fixture_t *f)
{
    const bool charge = f->admission_mode >= 3;
    const int  step   = (int) (f->admission_mode % 3) - 1;
    sbuf_t    *pending;
    if (charge)
    {
        /* The first frame gets a fresh allocation. The second keeps the
         * entire original input allocation for one remaining byte. */
        buffer_pool_fit_t fit;
        twfRequire(
            bufferpoolQueryBestFit(f->env.pool, kBgpMaxApplication, bufferpoolGetLargeBufferPadding(f->env.pool), &fit),
            "failed to determine the first frame allocation");
        const size_t capacity = kBgpOutputChargeLimit - fit.allocation_charge - sizeof(sbuf_t) -
                                kSbufAllocationAlignment - kCpuLineCacheSize;
        pending = twfTrackAcquired(sbufCreateWithPadding(capacity, (uint16_t) (kCpuLineCacheSize + step * 32)));
        sbufSetLength(pending, kBgpMaxApplication + 1U);
        twfRequire(sbufGetQueueCharge(pending) + fit.allocation_charge == (size_t) (kBgpOutputChargeLimit + step * 32),
                   "encoded charge fixture geometry changed");
    }
    else
    {
        const size_t bytes = kBgpPendingBytes - 33 * kBgpFramePrefix + step;
        pending            = bufferpoolGetBestFit(f->env.pool, bytes, 128);
        sbufSetLength(pending, bytes);
    }
    const uint32_t length = sbufGetLength(pending);
    for (uint32_t i = 0; i < length; ++i)
        sbufGetMutablePtr(pending)[i] = pattern(i + 1);
    fixtureSubmit(f, pending);
    if (! charge && step > 0)
        return;
    const uint8_t tail = pattern(length + 1);
    fixtureSubmit(f, fixtureBytes(f, &tail, 1, false));
    if (! charge)
        return;
    twfRequire(lineCanStartWork(f->line, f->t) && f->deliveries == 1 && lineRunnableEventCount(f->line) == 2 &&
                   lineQueuedPayloadCount(f->line, f->client) == 2,
               "BGP encoded or rejected a queued write before delivery");
}

static void testOutputLimits(void)
{
    twfSetCase("BGP bounds each encoded batch at delivery, including wire headers and retained capacity");
    for (unsigned client = 0; client < 2; ++client)
        for (unsigned mode = 0; mode < 6; ++mode)
        {
            bgp_fixture_t f;
            fixtureBegin(&f, client, true, 8192);
            /* The nearly 8 MiB input allocation and the queued tail must
             * reach the encoder together. Bind only this direction so the
             * default WW Payload ceiling cannot reject the fixture first. */
            buffer_budget_t fifo;
            if (mode >= 3)
            {
                bufferbudgetInit(&fifo, (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = kBgpOutputChargeLimit});
                twfRequire(lineTryRebindBudget(f.t, f.line, f.client, &fifo, kBgpOutputChargeLimit),
                           "could not bind the encoded batch input budget");
            }
            f.action            = mode >= 3 ? 15 : 0;
            f.admission_mode    = mode;
            const uint8_t first = pattern(0);
            fixtureSubmit(&f, fixtureBytes(&f, &first, 1, false));
            /* Exercise the independent protocol byte limit inline. */
            if (mode < 3)
                fixtureOutputLimit(&f);
            if (mode % 3 == 2)
                twfRequire(! lineIsAlive(f.line) && f.deliveries == 1 && f.line->aborting && f.finishes == 0 &&
                               f.trace.next_finish == 0,
                           "over-limit encoded batch was delivered or did not close both neighbors");
            else
            {
                const uint32_t application =
                    mode >= 3 ? kBgpMaxApplication + 3U : kBgpPendingBytes - 33U * kBgpFramePrefix + mode + 1U;
                twfRequire(lineIsAlive(f.line) && f.finishes == 0, "eligible encoded output closed its sender");
                checkEncoded(&f, application, false);
            }
            fixtureEnd(&f);
            if (mode >= 3)
                twfRequire(! fifo.used.bytes && ! fifo.used.charge, "BGP teardown left charged input");
        }
}

static void testAdmission(void)
{
    twfRequire(kBgpPendingBytes == 2162705 && kBgpMaxWireFrame == 65553 && kBgpOutputChargeLimit == 8U * 1024U * 1024U,
               "fixed BGP bounds changed");
    for (unsigned client = 0; client < 2; ++client)
    {
        bgp_fixture_t f;
        fixtureBegin(&f, client, true, 8192);
        sbuf_t *input = bufferpoolGetBestFit(f.env.pool, kBgpMaxApplication + 1U, 128);
        sbufSetLength(input, kBgpMaxApplication + 1U);
        memoryZero(sbufGetMutablePtr(input), sbufGetLength(input));
        fail_queue = true;
        fixtureSubmit(&f, input);
        twfRequire(! lineIsAlive(f.line) && f.deliveries == 0 && f.line->aborting && f.finishes == 0 &&
                       f.trace.next_finish == 0,
                   "BGP leaked a partial batch on an output queue refusal");
        fixtureEnd(&f);
    }
#if WW_HAVE_SPLICE
    bgp_fixture_t f;
    fixtureBegin(&f, true, false, 8192);
    fixtureSignal(&f, true);
    uint8_t  bytes[2048];
    uint32_t n = makeWire(bytes, 1500, false, 0);
    for (uint32_t i = 0; i < n; ++i)
        fixtureSubmit(&f, fixtureBytes(&f, bytes + i, 1, true));
    twfRequire(lineIsAlive(f.line) && f.length == 1500 && producerPaused(&f),
               "incoming fragments hit output entry cap or waited for Resume");
    fixtureEnd(&f);
#endif
}

int main(void)
{
    twfRequire(globalstateInitializeSecureRandom(), "secure random initialization failed");
    twfRequire(frandGlobalInit(), "random initialization failed");
    twfSetCase("BGP framing and lifecycle");
    const uint32_t lengths[] = {65533, 65534, 65535, 128 * 1024, SPLICE_PAYLOAD_LIMIT};
    for (unsigned direction = 0; direction < 2; ++direction)
        for (unsigned i = 0; i < ARRAY_SIZE(lengths); ++i)
        {
            runCase(direction != 0, lengths[i], 0);
            runCase(direction != 0, lengths[i], 65521);
        }
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        runCase(direction != 0, 128, 1);
        for (interruption = 1; interruption <= 2; ++interruption)
            runCase(direction != 0, SPLICE_PAYLOAD_LIMIT, 0);
        interruption = 0;
    }
    pool_size = 32768;
    runCase(false, SPLICE_PAYLOAD_LIMIT, 65521);
    runCase(true, SPLICE_PAYLOAD_LIMIT, 65521);
    for (unsigned client = 0; client < 2; ++client)
    {
        bgp_fixture_t f;
        fixtureBegin(&f, client, true, 8192);
        sbuf_t *short_input = twfTrackAcquired(sbufCreate(1));
        sbufSetLength(short_input, 1);
        sbufWriteUI8(short_input, pattern(0));
        fixtureSubmit(&f, short_input);
        twfRequire(f.deliveries == 1, "short-headroom input was lost");
        checkEncoded(&f, 1, false);
        fixtureEnd(&f);
    }
    testDirectRepresentations();
    testDirectHandoffCharge();
    testDecodeIdentity();
    testEncodeAdvisory();
    testDecodeFragments();
    testDecodeAdvisoryAndFallback();
    testDecoderReentry();
    testPartialDecoderReentry();
    testDecodeLargeBatch();
    testDecodeStorage();
    testNestedMalformed();
    testEncoderPipeFallback();
    testNotificationReentry();
    testMalformed();
    testAdmission();
    testOutputLimits();
    frandThreadCleanup();
    frandGlobalCleanup();
    return 0;
}
