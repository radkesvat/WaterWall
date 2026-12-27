/*
 * Covers: EncryptionClient/Server retain explicit direction and borrowed-line lifetime.
 * Setup: real pooled line, worker pool and AEAD. A receiving endpoint requests local
 * close at the first output. Dispatch retires the participants through Finish.
 * Cases: queued stream input order and close during encoding or coalesced decryption; empty stream input
 * discard; datagram boundaries, limits, malformed records and per-line selection on mixed input.
 * Checks: correctly directed output, exact plaintext, no output after close, zero
 * state and complete release of the original input and remaining buffered records.
 * CTest: waterwall.encryptionclient_reentrant_output_unit;
 * waterwall.encryptionserver_reentrant_output_unit
 */
#if defined(TEST_ENCRYPTION_CLIENT)
#include "EncryptionClient/interface.h"
#include "EncryptionClient/structure.h"
#define nodeGet             nodeEncryptionClientGet
#define encryption_tstate_t encryptionclient_tstate_t
#define encryption_lstate_t encryptionclient_lstate_t
#define encodePayload       tunnelUpstreamPayload
#define decodePayload       tunnelDownstreamPayload
#define ENCODE_UPSTREAM     true
#elif defined(TEST_ENCRYPTION_SERVER)
#include "EncryptionServer/interface.h"
#include "EncryptionServer/structure.h"
#define nodeGet             nodeEncryptionServerGet
#define encryption_tstate_t encryptionserver_tstate_t
#define encryption_lstate_t encryptionserver_lstate_t
#define encodePayload       tunnelDownstreamPayload
#define decodePayload       tunnelUpstreamPayload
#define ENCODE_UPSTREAM     false
#else
#error "select an Encryption tunnel test role"
#endif

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "net/datagram_peer.h"

static twf_worker_env_t env;
static tunnel_t        *prev, *encryption, *next;
static bool             encoding, close_on_output;
static unsigned         outputs, finishes;
static unsigned         pauses;
static unsigned         resumes;
static sbuf_t          *reentrant_input;
static uint32_t         expected_length;
static uint8_t          datagram_bytes[kEncryptionHardMaxFramePayload + 1];

static void ownerFinish(tunnel_t *t, line_t *line)
{
    twfRequire(t == prev, "Finish reached the wrong owner");
    ++finishes;
    twfRequire(lineIsAlive(line), "retired owner received Finish");
}

static void tailFinish(tunnel_t *t, line_t *line)
{
    discard line;
    twfRequire(t == next, "Finish reached the wrong tail");
    ++finishes;
}

static void closeFromOutput(tunnel_t *t, line_t *line)
{
    tunnelCloseFrom(t, line);
    twfRequire(lineIsAlive(line) && ! lineCanStartWork(line, t), "close did not retire the receiver");
}

static void capture(tunnel_t *t, line_t *line, sbuf_t *buffer)
{
    const bool expect_upstream = encoding ? ENCODE_UPSTREAM : ! ENCODE_UPSTREAM;
    twfRequire(t == (expect_upstream ? next : prev), "Encryption reversed its output direction");
    ++outputs;
    twfRequire(outputs == 1, "Encryption emitted another record after synchronous close");
    if (encoding)
    {
        encryption_tstate_t *ts = tunnelGetState(encryption);
        twfRequire(encryptionDecodeFrame(ts->algorithm, ts->key, buffer) == kWCryptoOk,
                   "chunked output did not authenticate");
        twfRequire(sbufGetLength(buffer) == 16 && memoryEqual(sbufGetRawPtr(buffer), "0123456789abcdef", 16),
                   "first encrypted chunk changed plaintext");
    }
    else
        twfRequire(sbufGetLength(buffer) == 3 && memoryEqual(sbufGetRawPtr(buffer), "ABC", 3),
                   "first decrypted record changed plaintext");
    lineReuseBuffer(line, buffer);
    if (close_on_output)
        closeFromOutput(t, line);
}

static void capturePause(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    ++pauses;
}

static void captureResume(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    ++resumes;
}

static void captureDatagram(tunnel_t *t, line_t *line, sbuf_t *buffer)
{
    const bool expect_upstream = encoding ? ENCODE_UPSTREAM : ! ENCODE_UPSTREAM;
    twfRequire(t == (expect_upstream ? next : prev), "Encryption reversed its datagram direction");
    ++outputs;
    if (encoding)
    {
        const encryption_tstate_t *ts = tunnelGetState(encryption);
        twfRequire(sbufGetLength(buffer) == kEncryptionFrameOverhead + expected_length &&
                       encryptionDatagramHasFrame(buffer, ts->max_frame_payload),
                   "datagram output is not exactly one record");
        twfRequire(encryptionDecodeFrame(ts->algorithm, ts->key, buffer) == kWCryptoOk,
                   "datagram output did not authenticate");
    }
    twfRequire(sbufGetLength(buffer) == expected_length &&
                   memoryEqual(sbufGetRawPtr(buffer), datagram_bytes, expected_length),
               "datagram output changed plaintext bytes or length");
    lineReuseBuffer(line, buffer);

    if (reentrant_input != NULL)
    {
        sbuf_t *nested  = reentrant_input;
        reentrant_input = NULL;
        if (expect_upstream)
            tunnelPrevDownstreamPause(t, line);
        else
            tunnelNextUpstreamPause(t, line);

        if (encoding)
            encodePayload(encryption, line, nested);
        else
            decodePayload(encryption, line, nested);
    }
    if (close_on_output)
        closeFromOutput(t, line);
}

static void tailInit(tunnel_t *t, line_t *line)
{
    discard       t;
    const uint8_t transport = addresscontextGetTransportOffer(lineGetDestinationAddressContext(line));
    twfRequire(transport == kAddressContextTransportTcp || transport == kAddressContextTransportUdp,
               "Encryption forwarded Init before selecting an exact protocol");
}

static line_t *newLine(uint8_t source_protocol, uint8_t destination_protocol)
{
    line_t *line = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), source_protocol);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), destination_protocol);
    tunnelNextUpstreamInit(prev, line);
    return line;
}

static line_t *begin(bool encode)
{
    encoding = encode;
    outputs = finishes = 0;
    close_on_output    = true;
    return newLine(IP_PROTO_TCP, kAddressContextTransportTcp);
}

static void retire(line_t *line)
{
    tunnelCloseFrom(prev, line);
    twfRequireLineStateZeroed(line, encryption, "Finish retained Encryption line state");
    twfReleaseObservedLine(line);
    twfRequireNoLeakedBuffers();
}

static void endClosed(line_t *line)
{
    twfRequire(! lineIsAlive(line) && outputs == 1 && finishes == 1,
               "output close did not stop after one record and one Finish");
    twfRequireLineStateZeroed(line, encryption, "output close retained Encryption line state");
    twfRequireEqualU32(twfLineRefCount(line), 1, "output close leaked a temporary line reference");
    twfReleaseObservedLine(line);
    twfRequireNoLeakedBuffers();
}

static void testEncodeClose(void)
{
    twfSetCase("Encryption stops chunked output when the first callback closes the borrowed line");
    line_t    *line        = begin(true);
    sbuf_t    *buffer      = bufferpoolGetSmallBuffer(env.pool);
    const char plaintext[] = "0123456789abcdef0123456789abcdefTAIL";
    sbufSetLength(buffer, sizeof(plaintext));
    sbufWrite(buffer, plaintext, sizeof(plaintext));
    encodePayload(encryption, line, buffer);
    endClosed(line);
}

static void testDecodeClose(void)
{
    twfSetCase("Encryption buffers split stream records and discards later coalesced records on close");
    line_t              *line       = begin(false);
    encryption_tstate_t *ts         = tunnelGetState(encryption);
    sbuf_t              *combined   = bufferpoolGetSmallBuffer(env.pool);
    const char          *payloads[] = {"ABC", "DEF"};
    for (size_t i = 0; i < 2; ++i)
    {
        sbuf_t *frame = bufferpoolGetSmallBuffer(env.pool);
        sbufSetLength(frame, 3);
        sbufWrite(frame, payloads[i], 3);
        twfRequire(encryptionEncodeFrame(ts->algorithm, ts->key, &frame) == kWCryptoOk,
                   "coalesced fixture encoding failed");
        sbufConcatNoCheck(combined, frame);
        bufferpoolReuseBuffer(env.pool, frame);
    }
    sbuf_t *prefix = bufferpoolGetSmallBuffer(env.pool);
    sbufSetLength(prefix, 3);
    sbufWrite(prefix, sbufGetRawPtr(combined), 3);
    sbufShiftRight(combined, 3);
    decodePayload(encryption, line, prefix);
    twfRequire(outputs == 0 && finishes == 0 && lineIsAlive(line), "split stream header closed or emitted output");
    decodePayload(encryption, line, combined);
    endClosed(line);
}

static void testEmptyInput(void)
{
    twfSetCase("Encryption drops empty application input before record encoding");
    encoding = true;
    outputs = finishes = 0;
    line_t *line       = newLine(IP_PROTO_TCP, kAddressContextTransportTcp);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), IP_PROTO_UDP);
    encodePayload(encryption, line, bufferpoolGetSmallBuffer(env.pool));
    decodePayload(encryption, line, bufferpoolGetSmallBuffer(env.pool));
    encryption_lstate_t *ls = lineGetState(line, encryption);
    twfRequire(bufferstreamGetEntryCount(&ls->read_stream) == 0, "empty stream delivery retained a buffer");
    twfRequire(lineIsAlive(line) && outputs == 0 && finishes == 0,
               "empty application input emitted a record or closed the line");
    retire(line);
}

static char   stream_output[32];
static size_t stream_length;

static sbuf_t *streamBytes(const char *text)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(env.pool);
    sbufSetLength(buf, strlen(text));
    sbufWrite(buf, text, strlen(text));
    return buf;
}

static void answerReply(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    twfRequire(t == (ENCODE_UPSTREAM ? prev : next) && sbufGetLength(buf) == 1 && sbufGetRawPtr(buf)[0] == 'R',
               "stream reply did not reach the plaintext side");
    lineReuseBuffer(line, buf);
    encodePayload(encryption, line, streamBytes("xy"));
}

static void captureStream(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    const encryption_tstate_t *ts = tunnelGetState(encryption);
    twfRequire(t == (ENCODE_UPSTREAM ? next : prev), "stream output reversed direction");
    twfRequire(encryptionDecodeFrame(ts->algorithm, ts->key, buf) == kWCryptoOk, "stream output did not authenticate");
    size_t length = sbufGetLength(buf);
    twfRequire(length > 0 && length <= 4 && stream_length + length < sizeof(stream_output), "invalid stream record");
    memoryCopy(stream_output + stream_length, sbufGetRawPtr(buf), length);
    stream_length += length;
    stream_output[stream_length] = '\0';
    lineReuseBuffer(line, buf);
    if (++outputs == 1)
    {
        /* The reply reverses direction and waits for this traversal to finish. */
        sbuf_t *reply = streamBytes("R");
        twfRequire(encryptionEncodeFrame(ts->algorithm, ts->key, &reply) == kWCryptoOk, "could not encode reply");
        decodePayload(encryption, line, reply);
        twfRequire(outputs == 1 && stream_length == 4, "reverse reply interrupted the first record");
        if (close_on_output)
            closeFromOutput(t, line);
    }
}

static void testStreamReentry(bool close)
{
    twfSetCase(close ? "Encryption cancels the unsent suffix and nested input on Finish"
                     : "Encryption keeps nested plaintext behind every record of the original input");
    line_t *line     = begin(true);
    close_on_output  = close;
    stream_length    = 0;
    prev->fnPayloadD = ENCODE_UPSTREAM ? answerReply : captureStream;
    next->fnPayloadU = ENCODE_UPSTREAM ? captureStream : answerReply;
    encodePayload(encryption, line, streamBytes("ABCDEFGH"));
    if (close)
    {
        twfRequireEqualText(stream_output, "ABCD", "Finish allowed another stream record");
        endClosed(line);
        return;
    }
    twfRequireEqualText(stream_output, "ABCDEFGHxy", "nested plaintext overtook the original suffix");
    twfRequire(lineIsAlive(line) && outputs == 3 && finishes == 0, "nested encoding closed or stranded a record");
    encodePayload(encryption, line, streamBytes("Z"));
    twfRequireEqualText(stream_output, "ABCDEFGHxyZ", "stream encoder stayed busy after the nested drain");
    retire(line);
}

static sbuf_t *wireRecord(const char *text)
{
    const encryption_tstate_t *ts  = tunnelGetState(encryption);
    sbuf_t                    *buf = streamBytes(text);
    twfRequire(encryptionEncodeFrame(ts->algorithm, ts->key, &buf) == kWCryptoOk, "fixture record failed");
    return buf;
}

static void nestedStream(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    const bool upstream = encoding == ENCODE_UPSTREAM;
    twfRequire(t == (upstream ? next : prev), "nested stream changed direction");
    const encryption_tstate_t *ts = tunnelGetState(encryption);
    if (encoding)
        twfRequire(encryptionDecodeFrame(ts->algorithm, ts->key, buf) == kWCryptoOk, "invalid nested ciphertext");
    twfRequire(stream_length + sbufGetLength(buf) < sizeof(stream_output), "nested output overflow");
    memoryCopy(stream_output + stream_length, sbufGetRawPtr(buf), sbufGetLength(buf));
    stream_length += sbufGetLength(buf);
    stream_output[stream_length] = '\0';
    ++outputs;
    lineReuseBuffer(line, buf);
    if (reentrant_input != NULL)
    {
        sbuf_t *nested  = reentrant_input;
        reentrant_input = NULL;
        if (encoding)
            encodePayload(encryption, line, nested);
        else
            decodePayload(encryption, line, nested);
        twfRequire(outputs == 1 && finishes == 0 && lineRunnableEventCount(line) == 1,
                   "nested input reentered the active record drain or skipped its FIFO position");
    }
}

static void testNestedStream(bool encode, bool invalid)
{
    twfSetCase("Encryption serializes nested input behind complete older records");
    line_t *line     = begin(encode);
    prev->fnPayloadD = next->fnPayloadU = nestedStream;
    stream_length                       = 0;
    reentrant_input                     = encode ? streamBytes("xy") : wireRecord("N");
    if (invalid)
        sbufGetMutablePtr(reentrant_input)[sbufGetLength(reentrant_input) - 1] ^= 1;
    if (encode)
        encodePayload(encryption, line, streamBytes("ABCDEFGH"));
    else
    {
        sbuf_t *first  = wireRecord("ABCD");
        sbuf_t *second = wireRecord("EF");
        sbufConcatNoCheck(first, second);
        lineReuseBuffer(line, second);
        decodePayload(encryption, line, first);
    }
    twfRequireEqualText(stream_output,
                        encode    ? "ABCDEFGHxy"
                        : invalid ? "ABCDEF"
                                  : "ABCDEFN",
                        "nested stream FIFO or refusal");
    if (invalid)
    {
        twfRequire(line->aborting && outputs == 2 && finishes == 0, "bad nested record allowed graceful completion");
        twfReleaseObservedLine(line);
        twfRequireNoLeakedBuffers();
    }
    else
    {
        twfRequire(outputs == 3 && finishes == 0, "nested stream stalled or closed");
        retire(line);
    }
}

static void testStreamTail(void)
{
    twfSetCase("Encryption aborts if a stream ends inside an encrypted record");
    line_t *line  = begin(false);
    sbuf_t *wire  = wireRecord("AB");
    sbuf_t *large = bufferpoolGetBestFit(env.pool, 1024U * 1024U, kEncryptionFramePrefixSize);
    sbufMoveTo(large, wire, 6);
    decodePayload(encryption, line, large);
    const encryption_lstate_t *ls = lineGetState(line, encryption);
    twfRequire(bufferstreamGetLength(&ls->read_stream) == 6 &&
                   bufferstreamGetCharge(&ls->read_stream) < 1024U * 1024U && outputs == 0,
               "partial record pinned the full input allocation");
    lineReuseBuffer(line, wire);
    tunnelCloseFrom(ENCODE_UPSTREAM ? next : prev, line);
    twfRequire(line->aborting && finishes == 0, "partial record reached graceful completion");
    twfRequireLineStateZeroed(line, encryption, "partial record escaped cleanup");
    twfReleaseObservedLine(line);
    twfRequireNoLeakedBuffers();
}

enum
{
    kQueuedPlaintextBytes = kTunnelPayloadHandoffBytes
};

static size_t delivered_bytes;

static void measureStream(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    const encryption_tstate_t *ts = tunnelGetState(encryption);
    twfRequire(t == (ENCODE_UPSTREAM ? next : prev), "encoder reversed large output");
    twfRequire(encryptionDecodeFrame(ts->algorithm, ts->key, buf) == kWCryptoOk, "large record failed authentication");
    twfRequire(sbufGetLength(buf) > 0 && sbufGetLength(buf) <= ts->max_frame_payload,
               "large write violated the record size limit");
    delivered_bytes += sbufGetLength(buf);
    lineReuseBuffer(line, buf);
    if (++outputs != 1)
        return;

    sbuf_t *pending = bufferpoolGetBestFit(env.pool, 7U << 20, kEncryptionFramePrefixSize);
    sbufSetLength(pending, kQueuedPlaintextBytes);
    memoryZero(sbufGetMutablePtr(pending), kQueuedPlaintextBytes);
    encodePayload(encryption, line, pending);
    twfRequire(outputs == 1 && ! finishes && lineRunnableEventCount(line) == 1,
               "large input interrupted the current encoder");
}

static void testQueuedStream(void)
{
    twfSetCase("Encryption applies the record size limit when queued plaintext reaches the encoder");
    encryption_tstate_t *ts = tunnelGetState(encryption);
    ts->max_frame_payload   = kEncryptionHardMaxFramePayload;
    line_t *line            = begin(true);
    delivered_bytes         = 0;
    prev->fnPayloadD = next->fnPayloadU = measureStream;
    /* A large inline input exercises the encoder independently of the
     * dispatcher budget. The nested write fits both directional limits. */
    const size_t bytes = 3U << 20;
    sbuf_t      *input = bufferpoolGetBestFit(env.pool, 9U << 20, kEncryptionFramePrefixSize);
    sbufSetLength(input, bytes);
    memoryZero(sbufGetMutablePtr(input), bytes);
    encodePayload(encryption, line, input);
    twfRequire(lineIsAlive(line) && ! finishes && delivered_bytes == bytes + kQueuedPlaintextBytes,
               "large queued input was refused or truncated");
    retire(line);
}

static sbuf_t *makeDatagram(uint32_t length, bool wire)
{
    sbuf_t *buffer = bufferpoolGetLargeBuffer(env.pool);
    sbufSetLength(buffer, length);
    sbufWrite(buffer, datagram_bytes, length);
    if (wire)
    {
        const encryption_tstate_t *ts = tunnelGetState(encryption);
        twfRequire(encryptionEncodeFrame(ts->algorithm, ts->key, &buffer) == kWCryptoOk,
                   "failed to encode datagram fixture");
    }
    return buffer;
}

static void deliverDatagram(line_t *line, uint32_t length)
{
    expected_length = length;
    if (encoding)
        encodePayload(encryption, line, makeDatagram(length, false));
    else
        decodePayload(encryption, line, makeDatagram(length, true));
}

static void testMixedDestinationMode(void)
{
    twfSetCase("Mixed Encryption lines sharing a TCP source select the mode from their destination offers");
    line_t *stream   = newLine(IP_PROTO_TCP, kAddressContextTransportBoth);
    line_t *datagram = newLine(IP_PROTO_TCP, kAddressContextTransportUdp);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(stream), IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(datagram), IP_PROTO_TCP);

    encoding = true;
    outputs = finishes = 0;
    encodePayload(encryption, stream, makeDatagram(0, false));
    twfRequire(outputs == 0, "stream line encoded an empty delivery after a destination rewrite");
    deliverDatagram(datagram, 0);
    twfRequire(outputs == 1, "datagram line lost an empty delivery after a destination rewrite");
    retire(datagram);
    retire(stream);
}

static const char *const peers[] = {"192.0.2.7", "2001:db8::8", "192.0.2.9"};

static void captureReply(tunnel_t *owner, line_t *line, sbuf_t *buf)
{
    address_context_t sender = {0}, expected = {0};
    twfRequire(outputs < ARRAY_SIZE(peers) && addresscontextSetIpAddressPort(&expected, peers[outputs], 8010 + outputs),
               "invalid or duplicated reply");
    twfRequire(datagramPeerTake(buf, &sender) && sender.port == expected.port &&
                   ipAddrEqualsExact(&sender.ip_address, &expected.ip_address) && ! datagramPeerTake(buf, &sender),
               "Encryption lost or corrupted a UDP reply sender");
    captureDatagram(owner, line, buf);
}

static void testReplySender(void)
{
    twfSetCase("Encryption preserves UDP sender through tag growth, in-place delivery and short headroom");
    encoding = ! ENCODE_UPSTREAM;
    outputs = finishes             = 0;
    prev->fnPayloadD               = captureReply;
    line_t *line                   = twfObservedLine(prev);
    line->wants_datagram_peer      = true;
    address_context_t *destination = lineGetDestinationAddressContext(line);
    twfRequire(addresscontextSetIpAddressPortProtocol(destination, "192.0.2.1", 53, IP_PROTO_UDP), "invalid route");
    tunnelNextUpstreamInit(prev, line);
    for (unsigned i = 0; i < ARRAY_SIZE(peers); ++i)
    {
        sbuf_t *buf;
        if (encoding)
        {
            buf = bufferpoolGetSmallBuffer(env.pool);
            if (i == 2)
                buf->data = buf->head + sizeof(datagram_peer_t);
            expected_length = i == 0 ? sbufGetWritableCapacity(buf) : i == 1 ? 17 : 0;
            twfRequire(expected_length <= kEncryptionHardMaxFramePayload, "unexpected small buffer geometry");
            sbufSetLength(buf, expected_length);
            sbufWrite(buf, datagram_bytes, expected_length);
        }
        else
        {
            expected_length = i == 2 ? 0 : 17;
            buf             = makeDatagram(expected_length, true);
        }
        sockaddr_u sender = {0};
        sockaddrSetIpAddressPort(&sender, peers[i], 8010 + i);
        datagramPeerStore(buf, &sender);
        tunnelPrevDownstreamPayload(next, line, buf);
        twfRequire(outputs == i + 1 && destination->port == 53, "encrypted reply delivery or route changed");
    }
    retire(line);
    prev->fnPayloadD = captureDatagram;
}

static void testDatagramBoundaries(bool encode)
{
    twfSetCase("Encryption transfers one record per datagram, including empty and max-size datagrams");
    encoding = encode;
    outputs = finishes       = 0;
    line_t        *line      = newLine(IP_PROTO_TCP, kAddressContextTransportUdp);
    const uint32_t lengths[] = {0, 13, kEncryptionHardMaxFramePayload};
    for (unsigned i = 0; i < ARRAY_SIZE(lengths); ++i)
    {
        deliverDatagram(line, lengths[i]);
        twfRequireEqualU32(outputs, i + 1, "datagram delivery emitted the wrong callback count");
    }
    if (encode)
    {
        encodePayload(encryption, line, makeDatagram(kEncryptionHardMaxFramePayload + 1, false));
        twfRequire(outputs == 3 && lineIsAlive(line) && finishes == 0, "oversized datagram was not dropped whole");
        deliverDatagram(line, 29);
        twfRequireEqualU32(outputs, 4, "valid datagram after oversized input was lost");
        sbuf_t *short_prefix = makeDatagram(29, false);
        short_prefix->data   = short_prefix->head;
        sbufWrite(short_prefix, datagram_bytes, 29);
        encodePayload(encryption, line, short_prefix);
        twfRequireEqualU32(outputs, 5, "short datagram headroom lost a record");
    }
    retire(line);
}

static void testDatagramReentry(bool encode)
{
    twfSetCase("Encryption preserves datagram delivery through reentrant Pause, input and Finish");
    encoding = encode;
    outputs = finishes = pauses = resumes = 0;
    line_t *line                = newLine(0, kAddressContextTransportUdp);
    reentrant_input             = makeDatagram(19, ! encode);
    deliverDatagram(line, 19);
    twfRequire(outputs == 2 && pauses == 1 && lineIsAlive(line), "reentrant datagram duplicated, lost or paused");

    outputs         = 0;
    close_on_output = true;
    deliverDatagram(line, 7);
    twfRequire(resumes == 1, "closing the paused edge did not release its producer exactly once");
    endClosed(line);
    close_on_output = false;
}

static void testMalformedDatagrams(void)
{
    twfSetCase("Encryption closes only the line receiving an invalid datagram and forwards no plaintext");
    encoding        = false;
    line_t *healthy = newLine(IP_PROTO_UDP, kAddressContextTransportUdp);
    enum
    {
        kTruncatedHeader,
        kTruncatedTag,
        kTrailingByte,
        kTwoRecords,
        kInvalidTag
    };
    for (unsigned bad = kTruncatedHeader; bad <= kInvalidTag; ++bad)
    {
        outputs = finishes = 0;
        line_t *line       = newLine(0, kAddressContextTransportUdp);
        sbuf_t *wire       = makeDatagram(10, true);
        switch (bad)
        {
        case kTruncatedHeader:
            sbufSetLength(wire, kEncryptionTlsHeaderSize - 1);
            break;
        case kTruncatedTag:
            sbufReduceLength(wire, 1);
            break;
        case kTrailingByte: {
            const uint8_t extra = 0;
            twfRequire(sbufTryAppendBytesInPlace(wire, &extra, sizeof(extra)), "failed to append a trailing byte");
            break;
        }
        case kTwoRecords: {
            sbuf_t *second = makeDatagram(4, true);
            sbufConcatNoCheck(wire, second);
            lineReuseBuffer(line, second);
            break;
        }
        case kInvalidTag:
            sbufGetMutablePtr(wire)[sbufGetLength(wire) - 1] ^= 0x20;
            break;
        }
        decodePayload(encryption, line, wire);
        twfRequire(outputs == 0 && finishes == 2 && ! lineIsAlive(line) && lineIsAlive(healthy),
                   "malformed record escaped, failed to close, or disrupted an independent line");
        twfRequireLineStateZeroed(line, encryption, "malformed record retained line state");
        twfReleaseObservedLine(line);
        deliverDatagram(healthy, 6);
        twfRequireEqualU32(outputs, 1, "independent line failed after malformed record");
    }
    retire(healthy);
}

int main(void)
{
    twfRequire(globalstateInitializeSecureRandom(), "secure random initialization failed");
    twfRequire(frandGlobalInit(), "random initialization failed");
    twfRequire(wCryptoGlobalInit() == kWCryptoOk, "crypto initialization failed");
    twfWorkerEnvSetup(&env, 65536, kEncryptionFramePrefixSize + sizeof(datagram_peer_t));
    node_t descriptor             = nodeGet();
    node_t source                 = {.type = (char *) "Source", .required_padding_left = sizeof(datagram_peer_t)};
    descriptor.node_settings_json = cJSON_Parse("{\"password\":\"fixture\",\"kdf-iterations\":1}");
    prev                          = tunnelCreate(&source, 0, 0);
    encryption                    = descriptor.createHandle(&descriptor);
    next                          = tunnelCreate(NULL, 0, 0);
    twfRequire(prev != NULL && encryption != NULL && next != NULL, "failed to create Encryption fixture");
    tunnelBind(prev, encryption);
    tunnelBind(encryption, next);
    prev->fnPayloadD        = capture;
    prev->fnFinishD         = ownerFinish;
    prev->fnPauseD          = capturePause;
    prev->fnResumeD         = captureResume;
    next->fnInitU           = tailInit;
    next->fnPayloadU        = capture;
    next->fnFinishU         = tailFinish;
    next->fnPauseU          = capturePause;
    next->fnResumeU         = captureResume;
    encryption_tstate_t *ts = tunnelGetState(encryption);
    ts->algorithm           = kEncryptionAlgorithmChaCha20Poly1305;
    ts->max_frame_payload   = 16;
    tunnel_t       *path[]  = {prev, encryption, next};
    tunnel_chain_t *chain   = twfChainCreate(path, ARRAY_SIZE(path), false);
    line_t         *invalid = twfObservedLine(prev);
    tunnelNextUpstreamInit(prev, invalid);
    twfRequire(finishes == 1, "invalid offer reached next or did not close its owner");
    twfReleaseObservedLine(invalid);
    testEncodeClose();
    testDecodeClose();
    testEmptyInput();

    ts->max_frame_payload = 4;
    testStreamReentry(false);
    testStreamReentry(true);
    testNestedStream(true, false);
    testNestedStream(false, false);
    testNestedStream(false, true);
    testStreamTail();
    testQueuedStream();

    prev->fnPayloadD      = captureDatagram;
    next->fnPayloadU      = captureDatagram;
    ts->max_frame_payload = kEncryptionHardMaxFramePayload;
    close_on_output       = false;
    for (size_t i = 0; i < sizeof(datagram_bytes); ++i)
        datagram_bytes[i] = (uint8_t) (i ^ (i >> 8));
    testMixedDestinationMode();
    testReplySender();
    testDatagramBoundaries(true);
    testDatagramBoundaries(false);
    testDatagramReentry(true);
    testDatagramReentry(false);
    testMalformedDatagrams();
    twfChainDestroy(chain);
    tunnelDestroy(next);
    encryption->onDestroy(encryption, wwLifecycleProcessShutdown());
    cJSON_Delete(descriptor.node_settings_json);
    memoryFree(descriptor.type);
    tunnelDestroy(prev);
    twfWorkerEnvTeardown(&env);
    wCryptoGlobalCleanup();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    return 0;
}
