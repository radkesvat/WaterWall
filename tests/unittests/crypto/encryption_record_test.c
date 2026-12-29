/*
 * Covers: shared Encryption record wire format, authentication and stream extraction.
 * Setup: real AEAD backends and worker pool, with a normal line and in-memory endpoints.
 * Cases: both algorithms, every split point, coalescing, empty plaintext, configured
 * and hard limits, tail growth, malformed headers and authenticated-data tampering.
 * Checks: exact plaintext/header bytes, consume-nothing incomplete/invalid results,
 * authentication failures and complete buffer settlement.
 * Limits: AES-GCM cases require backend availability; callbacks belong to the node suites.
 * CTest: waterwall.encryption_record_unit
 */
#include "EncryptionCommon/record.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"

static twf_worker_env_t env;
static const uint8_t    key[32] = {1, 2, 3, 4, 5};

static tunnel_t                 *owner, *reader;
static uint32_t                  limit;
static sbuf_t                   *frames[3];
static size_t                    count;
static encryption_frame_result_t result;

static void startReader(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    count  = 0;
    result = kEncryptionFrameNeedMore;
}

static input_result_t readRecords(tunnel_t *t, line_t *line, input_t *input)
{
    discard         t;
    discard         line;
    stream_input_t *stream = inputStream(input);
    twfRequire(stream != NULL, "record fixture did not establish a stream");
    streamDiscardEmpty(stream);
    while (streamAvailable(stream) != 0)
    {
        const size_t before = streamAvailable(stream);
        sbuf_t      *frame  = NULL;
        result              = encryptionReadFrame(stream, limit, &frame);
        if (result != kEncryptionFrameReady)
        {
            twfRequire(frame == NULL && streamAvailable(stream) == before,
                       "unfinished or invalid header consumed bytes or published a frame");
            break;
        }
        twfRequire(count < ARRAY_SIZE(frames) && sbufGetLength(frame) == before - streamAvailable(stream),
                   "record extraction consumed the wrong number of bytes");
        frames[count++] = frame;
    }
    return kInputReady;
}

static line_t *openStream(uint32_t maximum)
{
    limit        = maximum;
    line_t *line = twfObservedLine(owner);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(owner, line);
    return line;
}

static void closeStream(line_t *line)
{
    if (result == kEncryptionFrameInvalid)
        tunnelFailLine(reader, line);
    else
    {
        twfRequire(! tunnelInputHasItem(reader, line, true), "record reader retained a complete frame");
        tunnelCloseFrom(owner, line);
    }
    twfRequire(! lineInputCost(line, true).charge, "record reader retained input after close");
    twfReleaseObservedLine(line);
}

static sbuf_t *bytes(const void *data, uint32_t length)
{
    sbuf_t *buffer = twfTrackAcquired(sbufCreateWithPadding(length, kEncryptionFramePrefixSize));
    sbufSetLength(buffer, length);
    if (length != 0)
        sbufWrite(buffer, data, length);
    return buffer;
}

static sbuf_t *record(uint32_t algorithm, const void *data, uint32_t length)
{
    sbuf_t *buffer = twfTrackAcquired(sbufCreateWithPadding(length + kEncryptionTagSize, kEncryptionFramePrefixSize));
    sbufSetLength(buffer, length);
    if (length != 0)
        sbufWrite(buffer, data, length);
    twfRequire(encryptionEncodeFrame(algorithm, key, &buffer) == kWCryptoOk, "record encoding failed");
    const uint8_t *wire = sbufGetRawPtr(buffer);
    const uint32_t body = length + kEncryptionNonceSize + kEncryptionTagSize;
    twfRequire(sbufGetLength(buffer) == kEncryptionTlsHeaderSize + body && wire[0] == 0x17 && wire[1] == 3 &&
                   wire[2] == 3 && wire[3] == (uint8_t) (body >> 8) && wire[4] == (uint8_t) body,
               "encoded record changed the wire header or length");
    return buffer;
}

static void expectPlaintext(uint32_t algorithm, sbuf_t *frame, const void *expected, uint32_t length)
{
    twfRequire(encryptionDecodeFrame(algorithm, key, frame) == kWCryptoOk, "valid record did not authenticate");
    twfRequire(sbufGetLength(frame) == length && (length == 0 || memoryEqual(sbufGetRawPtr(frame), expected, length)),
               "decoded record changed plaintext");
    bufferpoolReuseBuffer(env.pool, frame);
}

static void testFragmented(uint32_t algorithm)
{
    twfSetCase("Encryption authenticates records split at every header, nonce, body and tag position");
    const char     payload[] = "fragmented authenticated record";
    sbuf_t        *wire      = record(algorithm, payload, sizeof(payload));
    const uint32_t length    = sbufGetLength(wire);
    for (uint32_t split = 1; split < length; ++split)
    {
        line_t *line = openStream(kEncryptionHardMaxFramePayload);
        tunnelNextUpstreamPayload(owner, line, bytes(sbufGetRawPtr(wire), split));
        twfRequire(result == kEncryptionFrameNeedMore && count == 0 && tunnelInputBytes(reader, line, true) == split,
                   "incomplete record consumed bytes or published a frame");
        tunnelNextUpstreamPayload(owner, line, bytes("", 0));
        tunnelNextUpstreamPayload(owner, line, bytes(sbufGetRawPtr(wire) + split, length - split));
        twfRequire(result == kEncryptionFrameReady && count == 1,
                   "completed fragmented record was not extracted exactly");
        expectPlaintext(algorithm, frames[0], payload, sizeof(payload));
        closeStream(line);
    }
    bufferpoolReuseBuffer(env.pool, wire);
}

static void testCoalesced(uint32_t algorithm)
{
    twfSetCase("Encryption extracts coalesced records and preserves an authenticated empty plaintext");
    const char *payloads[] = {"first", "", "last"};
    sbuf_t     *combined   = bufferpoolGetSmallBuffer(env.pool);
    for (size_t i = 0; i < 3; ++i)
    {
        sbuf_t *frame = record(algorithm, payloads[i], (uint32_t) strlen(payloads[i]));
        sbufConcatNoCheck(combined, frame);
        bufferpoolReuseBuffer(env.pool, frame);
    }
    line_t *line = openStream(kEncryptionHardMaxFramePayload);
    tunnelNextUpstreamPayload(owner, line, combined);
    twfRequire(result == kEncryptionFrameReady && count == ARRAY_SIZE(payloads), "coalesced record boundary was lost");
    for (size_t i = 0; i < count; ++i)
        expectPlaintext(algorithm, frames[i], payloads[i], (uint32_t) strlen(payloads[i]));
    closeStream(line);
}

static void testLimitsAndGrowth(uint32_t algorithm)
{
    twfSetCase("Encryption accepts exact configured/hard limits and grows a full plaintext allocation");
    uint8_t payload[kEncryptionHardMaxFramePayload];
    for (size_t i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t) i;
    const uint32_t limits[] = {1, 32, kEncryptionHardMaxFramePayload};
    for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); ++i)
    {
        line_t *line = openStream(limits[i]);
        tunnelNextUpstreamPayload(owner, line, record(algorithm, payload, limits[i]));
        twfRequire(result == kEncryptionFrameReady && count == 1, "exact configured limit was rejected");
        expectPlaintext(algorithm, frames[0], payload, limits[i]);
        closeStream(line);
    }

    for (unsigned shifted = 0; shifted < 2; ++shifted)
    {
        sbuf_t *buffer = twfTrackAcquired(sbufCreateWithPadding(64, shifted ? 0 : kEncryptionFramePrefixSize));
        if (shifted)
        {
            /* The previous transform consumed a prefix. Growth resets the
             * cursor to the original zero padding on this allocation. */
            sbufWriteZeros(buffer, kEncryptionFramePrefixSize);
            sbufSetLength(buffer, kEncryptionFramePrefixSize);
            sbufShiftRight(buffer, kEncryptionFramePrefixSize);
        }
        const uint32_t full_length = sbufGetWritableCapacity(buffer);
        twfRequire(full_length <= sizeof(payload), "growth fixture exceeds the record limit");
        sbufSetLength(buffer, full_length);
        sbufWrite(buffer, payload, full_length);
        twfRequire(encryptionEncodeFrame(algorithm, key, &buffer) == kWCryptoOk,
                   "full plaintext allocation did not grow for its authentication tag");
        twfTrackAcquired(buffer);
        expectPlaintext(algorithm, buffer, payload, full_length);
    }
}

static void testInvalidHeaders(void)
{
    twfSetCase("Encryption rejects malformed headers and over-limit lengths without waiting for a body");
    uint8_t headers[][5] = {
        {0x16, 3, 3, 0, 28},
        {0x17, 2, 3, 0, 28},
        {0x17, 3, 2, 0, 28},
        {0x17, 3, 3, 0, 27},
        {0x17, 3, 3, 0, 61},
        {0x17, 3, 3, 0x40, 1},
    };
    for (size_t i = 0; i < sizeof(headers) / sizeof(headers[0]); ++i)
    {
        line_t *line = openStream(i == 5 ? kEncryptionHardMaxFramePayload : 32);
        tunnelNextUpstreamPayload(owner, line, bytes(headers[i], sizeof(headers[i])));
        twfRequire(result == kEncryptionFrameInvalid && count == 0 &&
                       tunnelInputBytes(reader, line, true) == sizeof(headers[i]),
                   "invalid header consumed bytes, changed output, or waited for its body");
        closeStream(line);
    }
}

static void testAuthentication(uint32_t algorithm)
{
    twfSetCase("Encryption authenticates nonce, ciphertext, tag and record length");
    const char     payload[] = "authenticated";
    const uint32_t offsets[] = {
        kEncryptionTlsHeaderSize, kEncryptionFramePrefixSize, kEncryptionFramePrefixSize + sizeof(payload)};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i)
    {
        sbuf_t *frame = record(algorithm, payload, sizeof(payload));
        sbufGetMutablePtr(frame)[offsets[i]] ^= 1;
        twfRequire(encryptionDecodeFrame(algorithm, key, frame) != kWCryptoOk, "tampered record was accepted");
        bufferpoolReuseBuffer(env.pool, frame);
    }

    sbuf_t  *frame    = record(algorithm, payload, sizeof(payload));
    uint32_t length   = sbufGetLength(frame);
    sbuf_t  *original = frame;
    frame             = sbufReserveSpace(frame, length + 1);
    if (frame != original)
        twfTrackAcquired(frame);
    sbufSetLength(frame, length + 1);
    sbufGetMutablePtr(frame)[4] += 1;
    sbufGetMutablePtr(frame)[length] = 0;
    line_t *line                     = openStream(kEncryptionHardMaxFramePayload);
    tunnelNextUpstreamPayload(owner, line, frame);
    twfRequire(result == kEncryptionFrameReady && count == 1, "authenticated-header fixture is not structurally valid");
    twfRequire(encryptionDecodeFrame(algorithm, key, frames[0]) != kWCryptoOk,
               "changed authenticated record length was accepted");
    bufferpoolReuseBuffer(env.pool, frames[0]);
    closeStream(line);
}

int main(void)
{
    twfRequire(globalstateInitializeSecureRandom(), "secure random initialization failed");
    twfRequire(frandGlobalInit(), "random initialization failed");
    twfRequire(wCryptoGlobalInit() == kWCryptoOk, "crypto initialization failed");
    twfWorkerEnvSetup(&env, 65536, kEncryptionFramePrefixSize);
    owner  = tunnelCreate(NULL, 0, 0);
    reader = tunnelCreate(NULL, 0, 0);
    twfRequire(owner != NULL && reader != NULL, "failed to create record fixture");
    tunnelBind(owner, reader);
    reader->fnInitU       = startReader;
    reader->fnPayloadU    = readRecords;
    tunnel_chain_t *chain = twfChainCreate((tunnel_t *[]) {owner, reader}, 2, false);
    testInvalidHeaders();
    const uint32_t algorithms[] = {kEncryptionAlgorithmChaCha20Poly1305, kEncryptionAlgorithmAes256Gcm};
    for (size_t i = 0; i < sizeof(algorithms) / sizeof(algorithms[0]); ++i)
    {
        if (algorithms[i] == kEncryptionAlgorithmAes256Gcm && ! wCryptoAes256GcmIsAvailable())
            continue;
        testFragmented(algorithms[i]);
        testCoalesced(algorithms[i]);
        testLimitsAndGrowth(algorithms[i]);
        testAuthentication(algorithms[i]);
    }
    twfChainDestroy(chain);
    tunnelDestroy(owner);
    tunnelDestroy(reader);
    twfRequireNoLeakedBuffers();
    twfWorkerEnvTeardown(&env);
    wCryptoGlobalCleanup();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    return 0;
}
