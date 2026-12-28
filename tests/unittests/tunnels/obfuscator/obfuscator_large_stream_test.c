/*
 * Covers: obfuscator large stream.
 * Cases: runCase, testFixedRetention, testRetainedSuffix, testDatagrams, testPacketClonePadding
 * CTest: waterwall.obfuscator_large_stream_unit
 */
#include "ObfuscatorCommon/codec.h"
#include "tunnel_flow_advanced.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"

#include "ObfuscatorClient/interface.h"
#include "ObfuscatorServer/interface.h"
#include "fixtures/managed_lines.h"

static node_t makeNode(bool server, cJSON *settings)
{
    node_t node = server ? nodeObfuscatorServerGet() : nodeObfuscatorClientGet();
    twfRequire((node.flags & kNodeFlagBlocksSplice) != 0 &&
                   node.required_padding_left == kObfuscatorTlsRecordHeaderSize,
               "incorrect Obfuscator framing metadata");
    node.node_settings_json = settings;
    return node;
}

static unsigned  interruption;
static uint32_t  pool_size = SPLICE_PAYLOAD_LIMIT;
static tunnel_t *decoder;
static tunnel_t *encoder;
static bool      decoder_receives_upstream;
static void      recordFinish(tunnel_t *t, line_t *l)
{
    twfRequire(lineIsAlive(l), "Finish arrived after owner destroyed the line");
    if (t->prev == NULL)
        twfPrevFinish(t, l);
    else
        twfNextFinish(t, l);
}
static sbuf_t  *wire;
static uint32_t received;
static uint32_t calls;
static bool     pause_on_delivery;
static uint8_t  pattern(uint32_t i)
{
    const uint32_t at = i % 65535;
    if (at == 0)
        return 0x45;
    if (at == 9)
        return 6;
    if (at == 32)
        return 0x50;
    return (uint8_t) (i * 31 + 7);
}

static void captureWire(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    discard l;
    twfRequire(wire == NULL, "encoder emitted more than one callback");
    if (! tunnelchainIsWorkerPacketLine(tunnelGetChain(encoder), l))
        twfRequire(! sbufGetRecalculateChecksum(buf), "stream transform acquired a packet checksum request");
    wire = buf;
}
static void receive(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRequire(! sbufGetRecalculateChecksum(buf), "stream decoder acquired a packet checksum request");
    const uint8_t *p = sbufGetRawPtr(buf);
    for (uint32_t i = 0; i < sbufGetLength(buf); ++i)
        twfRequire(p[i] == pattern(received + i), "roundtrip changed stream bytes");
    received += sbufGetLength(buf);
    ++calls;
    lineReuseBuffer(l, buf);
    if (interruption == 5 && calls == 1)
    {
        const uint8_t nested_record[] = {23, 3, 3, 0, 1, (uint8_t) (pattern(received) ^ 90)};
        sbuf_t       *nested          = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
        sbufSetLength(nested, sizeof(nested_record));
        sbufWrite(nested, nested_record, sizeof(nested_record));
        if (decoder_receives_upstream)
            tunnelUpstreamPayload(decoder, l, nested);
        else
            tunnelDownstreamPayload(decoder, l, nested);
    }
    if (interruption == 1)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    if (pause_on_delivery)
    {
        tunnelHoldPressure(t, l, t->prev != NULL);
    }
}

static void runCase(bool reverse, uint32_t length, uint32_t fragment, uint32_t headroom)
{
    twf_worker_env_t env;
    twfWorkerEnvSetupWithBufferSizes(
        &env, min(pool_size, (uint32_t) LARGE_BUFFER_SIZE_RAM_HIGH), 4096, 128, pool_size, pool_size);
    cJSON *settings =
        cJSON_Parse("{\"method\":\"xor\",\"xor_key\":90,\"skip\":\"transport\",\"tls_record_header\":true}");
    node_t    client_node = makeNode(false, settings), server_node = makeNode(true, settings);
    tunnel_t *client = client_node.createHandle(&client_node);
    tunnel_t *server = server_node.createHandle(&server_node);
    twfRequire(client != NULL && server != NULL, "Obfuscator construction");
    twf_trace_t trace  = {0};
    tunnel_t   *cp = twfCreatePrevTunnel(&trace), *cn = twfCreateNextTunnel(&trace);
    tunnel_t   *sp = twfCreatePrevTunnel(&trace), *sn = twfCreateNextTunnel(&trace);
    tunnelBind(cp, client);
    tunnelBind(client, cn);
    tunnelBind(sp, server);
    tunnelBind(server, sn);
    tunnel_t       *client_path[] = {cp, client, cn}, *server_path[] = {sp, server, sn};
    tunnel_chain_t *cc = twfChainCreate(client_path, ARRAY_SIZE(client_path), false);
    tunnel_chain_t *sc = twfChainCreate(server_path, ARRAY_SIZE(server_path), false);
    line_t         *cl = twfObservedLine(cp), *sl = twfObservedLine(sp);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(cl), kAddressContextTransportBoth);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(sl), kAddressContextTransportBoth);
    decoder                   = reverse ? client : server;
    decoder_receives_upstream = ! reverse;
    encoder                   = reverse ? server : client;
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
        twfRequire(headroom <= sbufGetHeadroom(input), "fixture headroom exceeds allocation");
        input->data = input->head + headroom;
        sbufSetLength(input, length);
        for (uint32_t i = 0; i < length; ++i)
            sbufGetMutablePtr(input)[i] = pattern(i);
        const uintptr_t input_identity = (uintptr_t) input;
        if (reverse)
            tunnelDownstreamPayload(server, sl, input);
        else
            tunnelUpstreamPayload(client, cl, input);
        twfRequire(wire != NULL, "encoder dropped input");
        if (length <= UINT16_MAX && headroom >= 5)
            twfRequire((uintptr_t) wire == input_identity, "single record copied despite sufficient headroom");
        else
            twfRequire((uintptr_t) wire != input_identity, "encoder reused input without room for every record header");
        uint32_t       offset           = 0;
        uint32_t       plaintext_offset = 0;
        const uint8_t *p                = sbufGetRawPtr(wire);
        while (offset < sbufGetLength(wire))
        {
            twfRequire(sbufGetLength(wire) - offset >= 5, "truncated record header");
            twfRequire(p[offset] == 23 && p[offset + 1] == 3 && p[offset + 2] == 3, "invalid TLS-like header");
            uint32_t body = ((uint32_t) p[offset + 3] << 8) | p[offset + 4];
            twfRequire(body <= sbufGetLength(wire) - offset - 5, "invalid record length");
            const uint32_t skip = body >= 40 ? 40 : body >= 20 ? 20 : 0;
            for (uint32_t i = 0; i < body; ++i)
                twfRequire(p[offset + 5 + i] == (uint8_t) (pattern(plaintext_offset + i) ^ (i < skip ? 0 : 90)),
                           "record changed XOR skip semantics");
            plaintext_offset += body;
            offset += 5 + body;
        }
        received = calls  = 0;
        pause_on_delivery = fragment == 0;
        sbuf_t *encoded   = wire;
        wire              = NULL;
        if (interruption == 4)
        {
            uint8_t empty_records[] = {23, 3, 3, 0, 0, 23, 3, 3, 0, 0, 23, 3, 3, 0, 1, 0};
            empty_records[15]       = pattern(0) ^ 90;
            sbufWrite(encoded, empty_records, sizeof(empty_records));
            sbufSetLength(encoded, sizeof(empty_records));
        }
        if (interruption == 2)
            sbufGetMutablePtr(encoded)[0] = 0;
        if (fragment == 0)
        {
            if (interruption == 3)
            {
                line_t *line = reverse ? cl : sl;
                trace        = (twf_trace_t) {0};
                for (unsigned i = 0; i < 2; ++i)
                {
                    tunnelHoldPressure(decoder->prev, line, false);
                    tunnelHoldPressure(decoder->next, line, true);
                    twfRequire(tunnelConsumerPaused(decoder, line, true) && tunnelConsumerPaused(decoder, line, false),
                               "wrong bidirectional consumer state");
                }

                sbuf_t *partial = sbufCreateWithPadding(6, 128);
                sbufMoveTo(partial, encoded, 6);
                if (decoder_receives_upstream)
                    tunnelUpstreamPayload(decoder, line, partial);
                else
                    tunnelDownstreamPayload(decoder, line, partial);
                twfRequire(calls == 0, "decoder forwarded an incomplete record");
                for (unsigned i = 0; i < 2; ++i)
                {
                    tunnelReleaseInput(decoder->prev, line, false);
                    tunnelReleaseInput(decoder->next, line, true);
                    twfRequire(! tunnelConsumerPaused(decoder, line, true) &&
                                   ! tunnelConsumerPaused(decoder, line, false),
                               "wrong bidirectional consumer state");
                }
                twfRequire(calls == 0, "Resume forwarded an incomplete record");
                for (unsigned i = 0; i < 2; ++i)
                {
                    tunnelHoldPressure(decoder->prev, line, false);
                    tunnelHoldPressure(decoder->next, line, true);
                    twfRequire(tunnelConsumerPaused(decoder, line, true) && tunnelConsumerPaused(decoder, line, false),
                               "wrong bidirectional consumer state");
                }
            }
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
            if (interruption == 5)
            {
                twfRequire(calls == 2 && received == length + 1,
                           "nested decoder input lost FIFO or retained stale state");
                break;
            }
            if (interruption == 3)
            {
                twfRequire(calls == 1 && received == length, "Pause delayed complete decoded output until Resume");
                line_t *line = reverse ? cl : sl;
                for (unsigned i = 0; i < 2; ++i)
                {
                    tunnelReleaseInput(decoder->prev, line, false);
                    tunnelReleaseInput(decoder->next, line, true);
                    twfRequire(! tunnelConsumerPaused(decoder, line, true) &&
                                   ! tunnelConsumerPaused(decoder, line, false),
                               "wrong bidirectional consumer state");
                }
            }
            twfRequire(calls == 1, "decoder did not deliver one complete batch through Pause");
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
        if (interruption == 4)
        {
            twfRequire(received == 1, "empty records lost payload bytes");
            break;
        }
        twfRequire(received == length, "decoder lost stream bytes");
    }
    if (lineIsAlive(cl))
        tunnelCloseFrom(cp, cl);
    if (lineIsAlive(sl))
        tunnelCloseFrom(sp, sl);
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
    cJSON_Delete(settings);
    twfRequireNoLeakedBuffers();
    twfWorkerEnvTeardown(&env);
}
static uint32_t fillRecords(sbuf_t *input, uint32_t offset)
{
    const size_t   length = sbufGetLength(input);
    uint8_t       *bytes  = sbufGetMutablePtr(input);
    memoryZero(bytes, length);
    uint32_t records = 0;
    for (; offset < length; ++records)
    {
        twfRequire(length - offset >= 5, "fixture leaves an incomplete header");
        const uint32_t body = min(65535U, length - offset - 5U);
        bytes[offset]       = 23;
        bytes[offset + 1] = bytes[offset + 2] = 3;
        bytes[offset + 3]                     = (uint8_t) (body >> 8);
        bytes[offset + 4]                     = (uint8_t) body;
        offset += 5U + body;
    }
    return records;
}

static void receiveCompletedSuffix(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard t;
    twfRequire(sbufGetLength(buf) == 65530 && sbufGetHeadroom(buf) >= 128,
               "completed record lost its length or onward padding");
    for (size_t i = 0; i < sbufGetLength(buf); ++i)
        twfRequire(sbufGetRawPtr(buf)[i] == (uint8_t) ((i + 11) ^ 90), "compaction changed record bytes");
    ++calls;
    lineReuseBuffer(line, buf);
}

static void testRetainedSuffix(bool server, size_t step, size_t capacity)
{
    twfSetCase(server ? "ObfuscatorServer incomplete record storage" : "ObfuscatorClient incomplete record storage");
    twf_worker_env_t env;
    twfWorkerEnvSetupWithSmallBuffers(&env, 128 * 1024, 4096, 128);
    cJSON    *settings = cJSON_Parse("{\"method\":\"xor\",\"xor_key\":90,\"tls_record_header\":true}");
    node_t    node     = makeNode(server, settings);
    tunnel_t *t        = node.createHandle(&node);
    twfRequire(t != NULL, "Obfuscator construction");
    twf_trace_t trace = {0};
    tunnel_t   *prev = twfCreatePrevTunnel(&trace), *next = twfCreateNextTunnel(&trace);
    tunnelBind(prev, t);
    tunnelBind(t, next);
    tunnel_t       *path[] = {prev, t, next};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);
    line_t         *line   = twfObservedLine(prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(prev, line);

    /* A complete one-byte record followed by all but five bytes of the next record. */
    const obfuscator_stream_t *state    = lineGetState(line, t);
    const buffer_stream_t     *stream   = &state->read_stream;
    const uint8_t              prefix[] = {23, 3, 3, 0, 1, 90, 23, 3, 3, 0xff, 0xfa};
    enum
    {
        kBytes = 65536
    };
    twfRequire(kBytes % step == 0 && step >= sizeof(prefix) && capacity >= step, "invalid retention fixture");
    for (size_t offset = 0; offset < kBytes; offset += step)
    {
        sbuf_t *part = bufferpoolGetBestFit(env.pool, capacity, 128);
        for (size_t i = 0; i < step; ++i)
            sbufGetMutablePtr(part)[i] = (uint8_t) (offset + i);
        if (offset == 0)
            sbufWrite(part, prefix, sizeof(prefix));
        sbufSetLength(part, step);
        if (server)
            tunnelUpstreamPayload(t, line, part);
        else
            tunnelDownstreamPayload(t, line, part);
    }
    const size_t charge  = bufferstreamGetCharge(stream);
    const size_t entries = bufferstreamGetEntryCount(stream);
    twfRequire(lineIsAlive(line) && bufferstreamGetLength(stream) == kBytes - 6 &&
                   (server ? trace.next_payload_bytes : trace.prev_payload_bytes) == 1,
               "decoder failed to drain only the complete record");
    twfRequire(charge <= 512 * 1024 && state->retained_charge == charge, "excess or stale incomplete record charge");
    if (step < kBytes || capacity > 512 * 1024)
    {
        twfRequire(entries == 1, "oversized retained storage was not compacted");
        prev->fnPayloadD = next->fnPayloadU = receiveCompletedSuffix;
        calls                               = 0;
        const uint8_t tail[]                = {0, 1, 2, 3, 4};
        sbuf_t       *last                  = bufferpoolGetSmallBuffer(env.pool);
        sbufAppendBytesInPlace(last, tail, sizeof(tail));
        if (server)
            tunnelUpstreamPayload(t, line, last);
        else
            tunnelDownstreamPayload(t, line, last);
        twfRequire(calls == 1 && bufferstreamGetEntryCount(stream) == 0 && state->retained_charge == 0,
                   "completed record retained storage or delivered more than once");
    }
    else
    {
        buffer_pool_fit_t fit;
        twfRequire(bufferpoolQueryBestFit(env.pool, capacity, 128, &fit) && entries == 1 &&
                       charge == fit.allocation_charge,
                   "normal input was unnecessarily compacted");
    }
    const bool incomplete = bufferstreamGetLength(stream) != 0;
    tunnelCloseFrom(server ? prev : next, line);
    twfRequire(! lineIsAlive(line) && line->aborting == incomplete &&
                   trace.prev_finish + trace.next_finish == (unsigned) ! incomplete,
               "a truncated record and a completed record had the same terminal outcome");
    twfRequireLineStateZeroed(line, t, "Finish kept an incomplete record");
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    tunnelDestroy(t);
    memoryFree(node.type);
    cJSON_Delete(settings);
    twfWorkerEnvTeardown(&env);
}

static void testFixedRetention(bool server, uint32_t ordinary_size, uint32_t splice_limit, bool repeat_est)
{
    twf_worker_env_t env;
    twfWorkerEnvSetupWithBufferSizes(&env, ordinary_size, 4096, 128, splice_limit, ordinary_size);
    cJSON *settings =
        cJSON_Parse("{\"method\":\"xor\",\"xor_key\":90,\"skip\":\"transport\",\"tls_record_header\":true}");
    node_t    node = makeNode(server, settings);
    tunnel_t *t    = node.createHandle(&node);
    twfRequire(t != NULL, "Obfuscator construction");
    twf_trace_t trace = {0};
    tunnel_t   *prev = twfCreatePrevTunnel(&trace), *next = twfCreateNextTunnel(&trace);
    tunnelBind(prev, t);
    tunnelBind(t, next);
    prev->fnFinishD = next->fnFinishU = recordFinish;
    tunnel_t       *path[]      = {prev, t, next};
    tunnel_chain_t *chain       = twfChainCreate(path, ARRAY_SIZE(path), false);
    line_t         *line        = twfObservedLine(prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(prev, line);
    tunnelHoldPressure(prev, line, false);

    // The fixed decoder bound is 2 MiB plus one maximum five-byte-header record.
    const uint32_t limit = 2U * 1024U * 1024U + 65540U;
    sbuf_t        *input = bufferpoolGetBestFit(env.pool, limit, 128);
    sbufSetLength(input, limit);
    const uint32_t records = fillRecords(input, 0);
    if (server)
        tunnelUpstreamPayload(t, line, input);
    else
        tunnelDownstreamPayload(t, line, input);
    twfRequire(lineIsAlive(line) && (server ? trace.next_payload : trace.prev_payload) == 1 &&
                   (server ? trace.next_payload_bytes : trace.prev_payload_bytes) == limit - 5U * records,
               "Obfuscator refused its exact fixed retention boundary or waited for Resume");
    // An incomplete header remains part of the same fixed admission budget.
    input                          = bufferpoolGetSmallBuffer(env.pool);
    const uint8_t partial_header[] = {23, 3, 3, 0};
    sbufSetLength(input, sizeof(partial_header));
    sbufWrite(input, partial_header, sizeof(partial_header));
    if (server)
        tunnelUpstreamPayload(t, line, input);
    else
        tunnelDownstreamPayload(t, line, input);
    twfRequire(lineIsAlive(line) && (server ? trace.next_payload : trace.prev_payload) == 1,
               "incomplete record was not retained");
    if (repeat_est)
    {
        tunnelPrevDownstreamEst(next, line);
        tunnelPrevDownstreamEst(next, line);
    }
    input = bufferpoolGetBestFit(env.pool, limit - sizeof(partial_header) + 1U, 128);
    sbufSetLength(input, limit - sizeof(partial_header) + 1U);
    // Complete that empty record and fill the rest with valid frames: only the admission limit should refuse it.
    fillRecords(input, 1);
    if (server)
        tunnelUpstreamPayload(t, line, input);
    else
        tunnelDownstreamPayload(t, line, input);
    twfRequire(! lineIsAlive(line), "Obfuscator retention limit grew with pool geometry");
    twfRequire(line->aborting && trace.prev_finish == 0 && trace.next_finish == 0 &&
                   strcmp(trace.seq, server ? (repeat_est ? "IPee" : "IP") : (repeat_est ? "Ipee" : "Ip")) == 0,
               "Obfuscator lost Est or allowed a successful close after stream refusal");
    twfRequireLineStateZeroed(line, t, "Obfuscator overflow retained stream state");
    twfRequire(twfLineRefCount(line) == 1, "Obfuscator overflow did not settle its line references");
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    tunnelDestroy(t);
    memoryFree(node.type);
    cJSON_Delete(settings);
    twfRequireNoLeakedBuffers();
    twfWorkerEnvTeardown(&env);
}

static void testPacketClonePadding(bool server)
{
    twfSetCase(server ? "ObfuscatorServer packet clone preserves onward padding"
                      : "ObfuscatorClient packet clone preserves onward padding");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 128);
    cJSON *settings = cJSON_Parse("{\"method\":\"xor\",\"xor_key\":90,\"skip\":\"none\",\"tls_record_header\":true}");
    node_t    node     = makeNode(server, settings);
    tunnel_t *t        = node.createHandle(&node);
    twfRequire(t != NULL, "Obfuscator construction");
    twf_trace_t trace = {0};
    tunnel_t   *next  = twfCreateNextTunnel(&trace);
    tunnel_t   *prev  = twfCreatePrevTunnel(&trace);
    tunnelBind(prev, t);
    tunnelBind(t, next);
    next->fnPayloadU       = captureWire;
    prev->fnPayloadD       = captureWire;
    encoder                = t;
    tunnel_t       *path[] = {prev, t, next};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), true);
    line_t         *line   = tunnelchainGetWorkerPacketLine(chain, 0);
    twfRequire(tunnelchainIsWorkerPacketLine(chain, line), "fixture did not create the exact worker packet line");
    tunnelNextUpstreamInit(prev, line);
    tunnelPrevDownstreamInit(next, line);
    tunnelNextUpstreamEst(prev, line);
    tunnelPrevDownstreamEst(next, line);

    const uint32_t length = bufferpoolGetLargeBufferSize(env.pool) + 1;
    sbuf_t        *input  = twfTrackAcquired(sbufCreateWithPadding(length, 0));
    sbufSetLength(input, length);
    for (uint32_t i = 0; i < length; ++i)
        sbufGetMutablePtr(input)[i] = pattern(i);
    wire = NULL;
    if (server)
        tunnelDownstreamPayload(t, line, input);
    else
        tunnelUpstreamPayload(t, line, input);
    twfRequire(wire != NULL && sbufGetLength(wire) == length + 5, "packet record framing changed");
    twfRequire(sbufGetHeadroom(wire) >= 123, "packet clone discarded onward padding");
    const uint8_t *bytes = sbufGetRawPtr(wire);
    twfRequire(bytes[0] == 23 && bytes[1] == 3 && bytes[2] == 3 && (((uint32_t) bytes[3] << 8) | bytes[4]) == length,
               "packet record header changed");
    for (uint32_t i = 0; i < length; ++i)
        twfRequire(bytes[i + 5] == (uint8_t) (pattern(i) ^ 90), "packet clone changed transformed bytes");
    twfRequire(lineIsAlive(line) && sbufGetRecalculateChecksum(wire),
               "packet transform changed lifecycle/checksum request");
    sbuf_t *encoded = wire;
    wire            = NULL;
    if (server)
        tunnelUpstreamPayload(t, line, encoded);
    else
        tunnelDownstreamPayload(t, line, encoded);
    twfRequire(wire != NULL && sbufGetLength(wire) == length, "packet decoder did not remove the wire header");
    bytes = sbufGetRawPtr(wire);
    for (uint32_t i = 0; i < length; ++i)
        twfRequire(bytes[i] == pattern(i), "packet roundtrip changed plaintext");
    twfRequire(sbufGetRecalculateChecksum(wire), "packet decode lost the checksum request");
    lineReuseBuffer(line, wire);
    wire                               = NULL;
    const uint8_t invalid_records[][6] = {
        {22, 3, 3, 0, 1, 0}, /* Wrong record type. */
        {23, 3, 3, 0, 2, 0}, /* Incomplete body. */
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid_records); ++i)
    {
        sbuf_t *invalid = bufferpoolGetSmallBuffer(env.pool);
        sbufSetLength(invalid, sizeof(invalid_records[i]));
        sbufWrite(invalid, invalid_records[i], sizeof(invalid_records[i]));
        if (server)
            tunnelUpstreamPayload(t, line, invalid);
        else
            tunnelDownstreamPayload(t, line, invalid);
        twfRequire(wire == NULL && lineIsAlive(line), "malformed packet escaped or destroyed its packet line");
    }
    sbuf_t *oversized = bufferpoolGetBestFit(env.pool, UINT16_MAX + 1U, 128);
    sbufSetLength(oversized, UINT16_MAX + 1U);
    memoryZero(sbufGetMutablePtr(oversized), UINT16_MAX + 1U);
    if (server)
        tunnelDownstreamPayload(t, line, oversized);
    else
        tunnelUpstreamPayload(t, line, oversized);
    twfRequire(wire == NULL && lineIsAlive(line), "oversized packet escaped or destroyed its packet line");
    tunnelUpstreamFinish(t, line);
    tunnelDownstreamFinish(t, line);
    twfRequire(lineIsAlive(line) && strcmp(trace.seq, "IiEeFf") == 0 && twfLineRefCount(line) == 1,
               "packet lifecycle was not forwarded without destroying its line");
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    tunnelDestroy(t);
    memoryFree(node.type);
    cJSON_Delete(settings);
    twfWorkerEnvTeardown(&env);
}

static void testDatagrams(bool server, bool framed)
{
    twfSetCase(framed ? "framed Obfuscator refuses UDP before opening" : "raw Obfuscator borrowed datagrams");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 128);
    cJSON *settings = cJSON_Parse("{\"method\":\"xor\",\"xor_key\":90}");
    cJSON_AddBoolToObject(settings, "tls_record_header", framed);
    node_t    node = makeNode(server, settings);
    tunnel_t *t    = node.createHandle(&node);
    twfRequire(t != NULL && (t->lstate_size != 0) == framed, "wrong datagram state reservation");
    twf_trace_t trace = {0};
    tunnel_t   *prev = twfCreatePrevTunnel(&trace), *next = twfCreateNextTunnel(&trace);
    tunnelBind(prev, t);
    tunnelBind(t, next);
    tunnel_t       *path[] = {prev, t, next};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), true);
    line_t         *packet = tunnelchainGetWorkerPacketLine(chain, 0);
    line_t         *line   = twfObservedLine(prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportUdp);
    tunnelNextUpstreamInit(prev, line);
    if (framed)
    {
        twfRequire(strcmp(trace.seq, "f") == 0, "UDP refusal initialized an unvisited receiver");
    }
    else
    {
        encoder          = t;
        next->fnPayloadU = prev->fnPayloadD = captureWire;
        wire                                = NULL;
        for (unsigned i = 0; i < 2; ++i)
        {
            line_t *active = i == 0 ? line : packet;
            if (i != 0)
                tunnelPrevDownstreamInit(next, active);
            for (unsigned size = 0; size <= 1; ++size)
            {
                const uint8_t value = 37;
                sbuf_t       *buf   = bufferpoolGetSmallBuffer(env.pool);
                sbufAppendBytesInPlace(buf, &value, size);
                tunnelNextUpstreamPayload(prev, active, buf);
                twfRequire(wire == buf && sbufGetLength(wire) == size &&
                               (size == 0 || sbufGetRawPtr(wire)[0] == (value ^ 90)) &&
                               sbufGetRecalculateChecksum(wire) == (active == packet),
                           "raw XOR length, bytes or checksum");
                wire = NULL;
                tunnelPrevDownstreamPayload(next, active, buf);
                twfRequire(wire == buf && sbufGetLength(wire) == size && (size == 0 || sbufGetRawPtr(wire)[0] == value),
                           "raw datagram failed round trip");
                lineReuseBuffer(active, wire);
                wire = NULL;
            }
        }
        tunnelCloseFrom(prev, line);
        tunnelPrevDownstreamFinish(next, packet);
        twfRequire(strcmp(trace.seq, "IiFf") == 0, "wrong raw lifecycle or packet identity");
    }
    twfRequire(lineIsAlive(packet) && twfLineRefCount(packet) == 1, "datagram teardown retired a worker packet line");
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    tunnelDestroy(t);
    memoryFree(node.type);
    cJSON_Delete(settings);
    twfRequireNoLeakedBuffers();
    twfWorkerEnvTeardown(&env);
}

int main(void)
{
    twfRequire(globalstateInitializeSecureRandom(), "secure random initialization failed");
    twfRequire(frandGlobalInit(), "random initialization failed");
    testPacketClonePadding(false);
    testPacketClonePadding(true);
    const uint32_t lengths[] = {65534, 65535, 65536, SPLICE_PAYLOAD_LIMIT};
    for (unsigned direction = 0; direction < 2; ++direction)
        for (unsigned i = 0; i < 4; ++i)
        {
            runCase(direction != 0, lengths[i], 0, 128);
            runCase(direction != 0, lengths[i], 65521, 128);
        }
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        const uint32_t short_lengths[] = {0, 1, 39, 40, 128, UINT16_MAX};
        for (unsigned i = 0; i < ARRAY_SIZE(short_lengths); ++i)
        {
            runCase(direction != 0, short_lengths[i], 0, 5);
            runCase(direction != 0, short_lengths[i], 0, 4);
        }
        runCase(direction != 0, 128, 1, 128);
        for (interruption = 1; interruption <= 5; ++interruption)
            runCase(direction != 0, SPLICE_PAYLOAD_LIMIT, 0, 128);
        interruption = 0;
    }
    pool_size = 32768;
    runCase(false, SPLICE_PAYLOAD_LIMIT, 65521, 128);
    runCase(true, SPLICE_PAYLOAD_LIMIT, 65521, 128);
    for (unsigned server = 0; server < 2; ++server)
    {
        testDatagrams(server != 0, false);
        testDatagrams(server != 0, true);
        testRetainedSuffix(server != 0, 65536, 128 * 1024);
        testRetainedSuffix(server != 0, 8192, 128 * 1024);
        testRetainedSuffix(server != 0, 65536, 1024 * 1024);
        testFixedRetention(server != 0, 8192, 4096, false);
        testFixedRetention(server != 0, 65536, 4U * 1024U * 1024U, false);
        testFixedRetention(server != 0, 131072, 1024U * 1024U, true);
    }
    frandThreadCleanup();
    frandGlobalCleanup();
    return 0;
}
