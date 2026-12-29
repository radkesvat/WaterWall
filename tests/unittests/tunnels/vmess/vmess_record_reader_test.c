/*
 * Covers: common VMess record decoding from a borrowed stream cursor.
 * Setup: one managed TCP line and real codecs. The decoder takes one
 * record per call so the test can inspect an unconsumed suffix.
 * Cases: fragmented and coalesced frames, charge refusal, partial
 * cleanup, full output padding, terminal records and invalid input.
 * CTest: waterwall.vmess_record_reader_unit in Debug and Release.
 */
#include "VmessCommon/record_reader.h"
#include "fixtures/managed_lines.h"
#include "fixtures/process_guard.h"
#include "fixtures/worker_lines.h"
#include "test_assert.h"
#include "tunnel_admission.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

typedef struct reader_fixture_s
{
    twf_worker_env_t      env;
    tunnel_t             *owner, *decoder;
    tunnel_chain_t       *chain;
    line_t               *line;
    buffer_budget_t       budget;
    vmess_body_ctx_t      rx, tx;
    vmess_record_result_t result;
} reader_fixture_t;

static buffer_pool_t *pool;
static const uint8_t  key[16]   = {1, 2, 3, 4};
static const uint8_t  iv[16]    = {5, 6, 7, 8};
static const uint8_t  message[] = "record reader payload";

static void startDecoder(tunnel_t *t, line_t *line)
{
    reader_fixture_t *fixture = *(reader_fixture_t **) tunnelGetState(t);
    require(lineTryRebindBudget(t, line, true, &fixture->budget, SIZE_MAX), "bind decoder allowance");
}

static input_result_t decode(tunnel_t *t, line_t *line, input_t *input)
{
    reader_fixture_t *fixture = *(reader_fixture_t **) tunnelGetState(t);
    stream_input_t   *stream  = inputStream(input);
    streamDiscardEmpty(stream);
    const vmess_record_status_t status = vmessRecordPrepare(&fixture->rx, stream);
    if (status != kVmessRecordReady)
        fixture->result = (vmess_record_result_t) {.status = status};
    else
    {
        const size_t body = streamAvailable(stream);
        require(vmessRecordPrepare(&fixture->rx, stream) == kVmessRecordReady && streamAvailable(stream) == body,
                "rechecking a prepared record advanced the stream twice");
        fixture->result = vmessRecordTake(&fixture->rx, stream, lineGetBufferPool(line));
    }
    return kInputReady;
}

static void begin(reader_fixture_t *fixture, size_t bytes, size_t charge, uint8_t security, uint8_t options)
{
    *fixture = (reader_fixture_t) {0};
    twfWorkerEnvSetup(&fixture->env, 4096, 96);
    pool = fixture->env.pool;
    bufferbudgetInit(&fixture->budget, (buffer_budget_cost_t) {.bytes = bytes, .charge = charge});
    fixture->owner   = tunnelCreate(NULL, 0, 0);
    fixture->decoder = tunnelCreate(NULL, sizeof(reader_fixture_t *), 0);
    require(fixture->owner && fixture->decoder, "allocate decoder fixture");
    *(reader_fixture_t **) tunnelGetState(fixture->decoder) = fixture;
    fixture->decoder->fnInitU                               = startDecoder;
    fixture->decoder->fnPayloadU                            = decode;
    fixture->decoder->required_input_upstream               = VMESS_MAX_BODY_WIRE_SIZE;
    tunnelBind(fixture->owner, fixture->decoder);
    tunnel_t *path[] = {fixture->owner, fixture->decoder};
    fixture->chain   = twfChainCreate(path, ARRAY_SIZE(path), false);
    fixture->line    = twfObservedLine(fixture->owner);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture->owner, fixture->line);
    require(vmessBodyInit(&fixture->rx, key, iv, security, options, 1, false, kVmessCounterWrap) == kWCryptoOk &&
                vmessBodyInit(&fixture->tx, key, iv, security, options, 1, true, kVmessCounterWrap) == kWCryptoOk,
            "record codecs did not initialize");
}

static void end(reader_fixture_t *fixture)
{
    if (lineIsAlive(fixture->line))
        tunnelFailLine(fixture->owner, fixture->line);
    require(! fixture->budget.used.bytes && ! fixture->budget.used.charge, "decoder retained input after cleanup");
    vmessBodyDestroy(&fixture->rx);
    vmessBodyDestroy(&fixture->tx);
    twfReleaseObservedLine(fixture->line);
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->owner);
    tunnelDestroy(fixture->decoder);
    twfWorkerEnvTeardown(&fixture->env);
}

static vmess_record_result_t append(reader_fixture_t *fixture, const uint8_t *bytes, size_t length)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(pool);
    require(length <= sbufGetWritableCapacity(buf), "test input exceeded small pool capacity");
    sbufSetLength(buf, (uint32_t) length);
    if (length)
        sbufWrite(buf, bytes, length);
    tunnelNextUpstreamPayload(fixture->owner, fixture->line, buf);
    return fixture->result;
}

static size_t seal(reader_fixture_t *fixture, uint8_t wire[256], bool eof)
{
    size_t length = 0;
    require(vmessBodySeal(&fixture->tx, eof ? NULL : message, eof ? 0 : sizeof(message) - 1, eof, wire, 256, &length) ==
                kWCryptoOk,
            "fixture record did not seal");
    return length;
}

static void checkOutput(vmess_record_result_t result)
{
    require(result.status == kVmessRecordPayload && result.payload != NULL, "record did not return plaintext");
    require(! sbufIsSplice(result.payload) && sbufGetLength(result.payload) == sizeof(message) - 1 &&
                memoryEqual(sbufGetRawPtr(result.payload), message, sizeof(message) - 1),
            "plaintext bytes differ");
    uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
    require(sbufGetHeadroom(result.payload) >= padding && sbufGetInitialHeadroom(result.payload) >= padding,
            "plaintext lost full onward padding");
    sbufShiftLeft(result.payload, padding);
    memset(sbufGetMutablePtr(result.payload), 0x5a, padding);
    bufferpoolReuseBuffer(pool, result.payload);
}

static void testFragmentedRecord(void)
{
    reader_fixture_t fixture;
    begin(&fixture, 4096, 16384, VMESS_SECURITY_AES128_GCM, VMESS_OPTION_CHUNK | VMESS_OPTION_AUTH_LENGTH);
    uint8_t wire[256];
    const size_t length = seal(&fixture, wire, false);
    require(vmessBodyLengthSize(&fixture.rx) == 18, "fixture expected authenticated length");
    vmess_record_result_t result = append(&fixture, wire, 1);
    require(result.status == kVmessRecordNeedMore && ! result.payload && fixture.budget.used.bytes == 1 &&
                fixture.budget.used.charge && ! fixture.rx.pending,
            "partial prefix escaped the line budget");
    result = append(&fixture, NULL, 0);
    require(result.status == kVmessRecordNeedMore && fixture.budget.used.bytes == 1, "empty input lost prefix");
    result = append(&fixture, wire + 1, 17);
    require(result.status == kVmessRecordNeedMore && fixture.rx.pending &&
                fixture.rx.pending_wire_length == length - 18 && ! fixture.budget.used.bytes &&
                ! fixture.budget.used.charge,
            "announced length reserved missing bytes or lost its pending body");
    result = append(&fixture, wire + 18, 1);
    require(result.status == kVmessRecordNeedMore && fixture.rx.pending && fixture.budget.used.bytes == 1 &&
                fixture.budget.used.charge,
            "partial body was not retained exactly once");
    result = append(&fixture, wire + 19, length - 19);
    require(! fixture.budget.used.bytes && ! fixture.budget.used.charge && ! fixture.rx.pending &&
                fixture.rx.counter == 1,
            "completed record retained reservations or advanced codec incorrectly");
    checkOutput(result);
    end(&fixture);
}

static void testPartialCleanup(void)
{
    for (unsigned body = 0; body < 2; ++body)
    {
        reader_fixture_t fixture;
        begin(&fixture, body ? 19 : 1, 16384, VMESS_SECURITY_AES128_GCM, VMESS_OPTION_CHUNK | VMESS_OPTION_AUTH_LENGTH);
        uint8_t wire[256];
        size_t                length = seal(&fixture, wire, false);
        vmess_record_result_t result = append(&fixture, wire, body ? 19 : 1);
        require(result.status == kVmessRecordNeedMore && fixture.budget.used.bytes == 1 && fixture.rx.pending == body,
                "partial record did not charge only received bytes");
        if (body)
            require(fixture.rx.pending_wire_length == length - 18 && length - 18 > fixture.budget.limits.bytes,
                    "fixture did not exceed announced-body allowance");
        end(&fixture);
    }
}

static void testAllocationLimit(void)
{
    reader_fixture_t fixture;
    begin(&fixture, 4096, 0, VMESS_SECURITY_AES128_GCM, VMESS_OPTION_CHUNK | VMESS_OPTION_AUTH_LENGTH);
    uint8_t wire[256];
    size_t  length = seal(&fixture, wire, false);
    /* One extra byte forces a split. The line cannot reserve its output. */
    wire[length]                 = 0;
    vmess_record_result_t result = append(&fixture, wire, length + 1);
    require(result.status == kVmessRecordLimitError && ! result.payload && ! lineIsAlive(fixture.line) &&
                fixture.line->aborting && fixture.rx.counter == 0,
            "failed split transferred a body or advanced the codec");
    end(&fixture);
}

static void testCoalescedRecords(void)
{
    reader_fixture_t fixture;
    begin(&fixture, 4096, 16384, VMESS_SECURITY_AES128_GCM, VMESS_OPTION_CHUNK);
    uint8_t first[256], second[256], combined[256];
    size_t  first_length  = seal(&fixture, first, false);
    size_t  second_length = seal(&fixture, second, false);
    memoryCopy(combined, first, first_length);
    memoryCopy(combined + first_length, second, second_length);
    vmess_record_result_t result = append(&fixture, combined, first_length + second_length);
    require(fixture.budget.used.bytes == second_length && fixture.budget.used.charge && fixture.rx.counter == 1,
            "first output lost the coalesced suffix");
    checkOutput(result);
    result = append(&fixture, (const uint8_t *) "unread", 6);
    require(fixture.budget.used.bytes == 6 && fixture.budget.used.charge && fixture.rx.counter == 2,
            "second output consumed later input or retained its own charge");
    checkOutput(result);
    end(&fixture);
}

static void testTerminalRecords(void)
{
    for (unsigned kind = 0; kind < 4; ++kind)
    {
        reader_fixture_t fixture;
        begin(&fixture, 4096, 16384, VMESS_SECURITY_AES128_GCM, VMESS_OPTION_CHUNK | VMESS_OPTION_AUTH_LENGTH);
        uint8_t wire[256];
        size_t  length = seal(&fixture, wire, kind >= 2);
        if (kind == 0)
            wire[17] ^= 1;
        else if (kind == 1 || kind == 2)
            wire[length - 1] ^= 1;
        vmess_record_result_t result   = append(&fixture, wire, length);
        vmess_record_status_t expected = kind == 0   ? kVmessRecordLengthError
                                         : kind == 3 ? kVmessRecordEof
                                                     : kVmessRecordBodyError;
        require(result.status == expected && result.payload == NULL,
                "terminal record returned wrong status, plaintext or consumption");
        if (kind != 0)
            require(fixture.budget.used.bytes == 0 && fixture.budget.used.charge == 0,
                    "body authentication/EOF result retained completed storage");
        require(fixture.rx.ended == (kind == 3), "unauthenticated empty record became EOF");
        end(&fixture);
    }
    reader_fixture_t fixture;
    begin(&fixture, 4096, 16384, VMESS_SECURITY_NONE, VMESS_OPTION_CHUNK);
    uint8_t wire[256];
    size_t  length = seal(&fixture, wire, true);
    vmess_record_result_t result = append(&fixture, wire, length);
    require(result.status == kVmessRecordEof && result.payload == NULL && fixture.budget.used.bytes == 0 &&
                fixture.budget.used.charge == 0,
            "zero-body framed NONE termination did not finish in the prefix call");
    end(&fixture);
}

int main(void)
{
    testCaseSet("vmess_record_reader_test");
    require(wCryptoGlobalInit() == kWCryptoOk, "crypto initialization failed");
    TEST_RUN_CASE(testFragmentedRecord);
    TEST_RUN_CASE(testPartialCleanup);
    TEST_RUN_CASE(testAllocationLimit);
    TEST_RUN_CASE(testCoalescedRecords);
    TEST_RUN_CASE(testTerminalRecords);
    wCryptoGlobalCleanup();
    return 0;
}
