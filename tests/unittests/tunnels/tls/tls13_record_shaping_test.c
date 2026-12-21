/*
 * Covers: tls13 record shaping.
 * Cases: testAbsentAndNormalization, testDeterministicBoundariesAndScope, testInvalidConfigurations,
 * testOutputFramingAndDeadlines, testOutputQueueReuse, testOutputStorage, testOutputMetadataMismatch
 * CTest: waterwall.tls13_record_shaping_unit
 */
#include "TlsRecordShapingCommon/record_shaping.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "wwapi.h"


static cJSON *parseObject(const char *text)
{
    cJSON *object = cJSON_Parse(text);
    require(object != NULL && cJSON_IsObject(object), "test JSON did not parse as an object");
    return object;
}

static tlsrecordshaping_config_t parseValid(const char *text)
{
    cJSON                    *settings = parseObject(text);
    tlsrecordshaping_config_t config   = {0};
    char                      error[kTlsRecordShapingErrorSize];
    require(tlsrecordshapingParse(settings, kTlsRecordShapingSenderClient, &config, error), error);
    cJSON_Delete(settings);
    return config;
}

static void requireInvalid(const char *text)
{
    cJSON                    *settings = parseObject(text);
    tlsrecordshaping_config_t config   = {0};
    char                      error[kTlsRecordShapingErrorSize];
    require(! tlsrecordshapingParse(settings, kTlsRecordShapingSenderServer, &config, error),
            "invalid shaping configuration was accepted");
    require(error[0] != '\0', "invalid shaping configuration returned no diagnostic");
    cJSON_Delete(settings);
}

static const char kCustom[] = "{\"tls13-record-shaping\":{"
                              "\"scope\":{\"first-application-records\":8},"
                              "\"outcomes\":["
                              "{\"probability\":50,\"padding-bytes\":[100,200],"
                              "\"delay\":{\"probability\":75,\"ms\":[10,20]}},"
                              "{\"probability\":10,\"padding-bytes\":500}]}}";

static void testAbsentAndNormalization(void)
{
    tlsrecordshaping_config_t disabled = parseValid("{}");
    require(! disabled.enabled, "absent shaping setting was not disabled");

    tlsrecordshaping_config_t config = parseValid(kCustom);
    require(config.enabled, "custom configuration mode was not preserved");
    require(config.first_application_records == 8 && config.outcome_count == 2,
            "custom scope or outcome count changed");
    require(config.outcomes[0].padding_bytes.minimum == 100 && config.outcomes[0].padding_bytes.maximum == 200,
            "padding range did not normalize");
    require(config.outcomes[1].padding_bytes.minimum == 500 && config.outcomes[1].padding_bytes.maximum == 500,
            "scalar padding did not normalize to an inclusive fixed range");
    require(config.outcomes[0].delay_ms.minimum == 10 && config.outcomes[0].delay_ms.maximum == 20,
            "delay range did not normalize");
}

static void testDeterministicBoundariesAndScope(void)
{
    tlsrecordshaping_config_t   config = parseValid(kCustom);
    tlsrecordshaping_state_t    state  = {0};
    tlsrecordshaping_decision_t decision;

    require(! tlsrecordshapingScopeIsExhausted(&config, &state),
            "record shaping scope began exhausted");

    require(tlsrecordshapingSelectDeterministic(&config, &state, 1, 100, 1, 10, &decision),
            "inclusive minimum selection failed");
    require(decision.outcome_selected && decision.selected_outcome == 0 && decision.requested_padding_bytes == 100 &&
                decision.delay_ms == 10,
            "inclusive minimum draw selected the wrong values");

    require(tlsrecordshapingSelectDeterministic(&config, &state, 50, 200, 75, 20, &decision),
            "first probability upper boundary failed");
    require(decision.selected_outcome == 0 && decision.requested_padding_bytes == 200 && decision.delay_ms == 20,
            "inclusive maximum draw selected the wrong values");

    require(tlsrecordshapingSelectDeterministic(&config, &state, 51, 500, 1, 0, &decision),
            "second outcome lower boundary failed");
    require(decision.selected_outcome == 1 && decision.requested_padding_bytes == 500,
            "roll 51 did not select the second outcome");

    require(tlsrecordshapingSelectDeterministic(&config, &state, 60, 500, 1, 0, &decision),
            "second outcome upper boundary failed");
    require(decision.selected_outcome == 1, "roll 60 did not select the second outcome");

    require(tlsrecordshapingSelectDeterministic(&config, &state, 61, 0, 1, 0, &decision),
            "unassigned probability selection failed");
    require(decision.considered && ! decision.outcome_selected,
            "unassigned probability did not produce an eligible no-op");

    require(tlsrecordshapingSelectDeterministic(&config, &state, 1, 150, 76, 15, &decision),
            "conditional delay selection failed");
    require(decision.requested_padding_bytes == 150 && decision.delay_ms == 0,
            "delay probability was not evaluated conditionally");

    while (state.application_records_seen < config.first_application_records)
    {
        require(tlsrecordshapingSelectDeterministic(&config, &state, 100, 0, 100, 0, &decision),
                "scope no-op selection failed");
        require(decision.considered && ! decision.outcome_selected, "scope no-op did not consume eligibility");
    }
    require(tlsrecordshapingScopeIsExhausted(&config, &state),
            "record shaping scope did not become exhausted at its exact limit");
    require(tlsrecordshapingSelectDeterministic(&config, &state, 1, 100, 1, 10, &decision),
            "scope exhaustion returned an internal error");
    require(! decision.considered && state.application_records_seen == config.first_application_records,
            "scope exhaustion still sampled an application record");
    require(tlsrecordshapingScopeIsExhausted(&config, &state),
            "record shaping scope stopped reporting exhaustion after a later sampler call");

    tlsrecordshaping_config_t disabled = {0};
    require(! tlsrecordshapingScopeIsExhausted(NULL, &state) &&
                ! tlsrecordshapingScopeIsExhausted(&config, NULL) &&
                ! tlsrecordshapingScopeIsExhausted(&disabled, &state),
            "null or disabled shaping configuration reported an exhausted active scope");
}

static void testInvalidConfigurations(void)
{
    static const char *const invalid[] = {
        "{\"tls13-record-shaping\":\"experimental-balanced-v1\"}",
        "{\"tls13-record-shaping\":{}}",
        "{\"tls13-record-shaping\":{\"profile\":\"experimental-balanced-v1\"}}",
        "{\"tls13-record-shaping\":{\"profile\":\"unknown\"}}",
        "{\"tls13-record-shaping\":{\"profile\":\"experimental-balanced-v1\",\"outcomes\":[]}}",
        "{\"tls13-record-shaping\":{\"typo\":1}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1,\"typo\":1},\"outcomes\":[{"
        "\"probability\":1,\"padding-bytes\":1}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":0},\"outcomes\":[{\"probability\":1,"
        "\"padding-bytes\":1}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1025},\"outcomes\":[{\"probability\":1,"
        "\"padding-bytes\":1}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1.5},\"outcomes\":[{\"probability\":1,"
        "\"padding-bytes\":1}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":0,"
        "\"padding-bytes\":1}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":101,"
        "\"padding-bytes\":1}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":60,"
        "\"padding-bytes\":1},{\"probability\":41,\"padding-bytes\":1}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1,"
        "\"padding-bytes\":0}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1,"
        "\"padding-bytes\":4097}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1,"
        "\"padding-bytes\":[2,1]}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1,"
        "\"padding-bytes\":[1]}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1,"
        "\"padding-bytes\":1.25}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1,"
        "\"padding-bytes\":-1}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1,"
        "\"padding-bytes\":1e100}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1,"
        "\"delay\":{\"probability\":50,\"ms\":0}}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1,"
        "\"padding-bytes\":1,\"typo\":1}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1,"
        "\"delay\":{\"probability\":101,\"ms\":1}}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1,"
        "\"delay\":{\"probability\":50,\"ms\":1001}}]}}",
        "{\"tls13-record-shaping\":{\"scope\":{\"first-application-records\":1},\"outcomes\":[{\"probability\":1,"
        "\"delay\":{\"probability\":50,\"ms\":1,\"typo\":1}}]}}",
    };

    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        requireInvalid(invalid[i]);
    }
}

typedef struct shaping_pool_s
{
    master_pool_t *large_master;
    master_pool_t *small_master;
    master_pool_t *medium_master;
    master_pool_t *splice_master;
    buffer_pool_t *pool;
} shaping_pool_t;

static shaping_pool_t createPool(void)
{
    shaping_pool_t result = {0};
    result.large_master   = masterpoolCreateWithCapacity(8);
    result.small_master   = masterpoolCreateWithCapacity(8);
    result.medium_master  = masterpoolCreateWithCapacity(8);
    result.splice_master  = masterpoolCreateWithCapacity(8);
    result.pool           = bufferpoolCreate(result.large_master,
                                   result.medium_master,
                                   result.small_master,
                                   4,
                                   32768,
                                   MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                   1024,
                                   32768,
                                   32768);
    require(result.large_master != NULL && result.small_master != NULL && result.pool != NULL,
            "failed to create shaping output test pool");
    bufferpoolUpdateAllocationPaddings(result.pool, 64, 64, 64, 64);
    return result;
}

static void destroyPool(shaping_pool_t *pool)
{
    bufferpoolDestroy(pool->pool);
    masterpoolMakeEmpty(pool->large_master);
    masterpoolMakeEmpty(pool->small_master);
    masterpoolMakeEmpty(pool->medium_master);
    masterpoolMakeEmpty(pool->splice_master);
    masterpoolDestroy(pool->large_master);
    masterpoolDestroy(pool->small_master);
    masterpoolDestroy(pool->medium_master);
    masterpoolDestroy(pool->splice_master);
}

static size_t appendRecord(uint8_t *destination, size_t body_length, uint8_t fill)
{
    destination[0] = 0x17;
    destination[1] = 0x03;
    destination[2] = 0x03;
    destination[3] = (uint8_t) (body_length >> 8U);
    destination[4] = (uint8_t) body_length;
    memorySet(destination + kTlsRecordShapingRecordHeaderSize, fill, body_length);
    return kTlsRecordShapingRecordHeaderSize + body_length;
}

static sbuf_t *makeBuffer(buffer_pool_t *pool, const uint8_t *bytes, size_t length)
{
    sbuf_t *buffer = bufferpoolGetLargeBuffer(pool);
    require(length <= sbufGetWritableCapacity(buffer), "shaping test buffer was too small");
    memoryCopy(sbufGetMutablePtr(buffer), bytes, length);
    sbufSetLength(buffer, (uint32_t) length);
    return buffer;
}

static void testOutputFramingAndDeadlines(void)
{
    shaping_pool_t                  pool = createPool();
    tlsrecordshaping_output_queue_t queue;
    tlsrecordshapingOutputQueueInitialize(&queue, pool.pool);

    uint8_t wire[64];
    size_t  first_length  = appendRecord(wire, 7, 0x11);
    size_t  second_length = appendRecord(wire + first_length, 9, 0x22);
    size_t  total_length  = first_length + second_length;

    require(tlsrecordshapingOutputQueuePushPendingMetadata(&queue, 20) &&
                tlsrecordshapingOutputQueueHasPendingMetadata(&queue) &&
                tlsrecordshapingOutputQueueCommitMetadata(&queue, 0) &&
                tlsrecordshapingOutputQueuePushMetadata(&queue, 5),
            "failed to enqueue deterministic shaping metadata");

    char error[kTlsRecordShapingErrorSize];
    require(tlsrecordshapingOutputQueueFeed(&queue, makeBuffer(pool.pool, wire, 3), 100, error), error);
    require(tlsrecordshapingOutputQueueCount(&queue) == 0, "partial TLS header was treated as a complete record");
    require(tlsrecordshapingOutputQueueFeed(&queue, makeBuffer(pool.pool, wire + 3, total_length - 3), 100, error),
            error);
    require(tlsrecordshapingOutputQueueFinishFeed(&queue, error), error);
    require(tlsrecordshapingOutputQueueCount(&queue) == 2 && tlsrecordshapingOutputQueueBytes(&queue) == total_length,
            "fragmented/coalesced records were not split into the FIFO");

    require(tlsrecordshapingOutputQueuePopReady(&queue, 119, false) == NULL,
            "first record was released before its deadline");
    sbuf_t *first  = tlsrecordshapingOutputQueuePopReady(&queue, 120, false);
    sbuf_t *second = tlsrecordshapingOutputQueuePopReady(&queue, 120, false);
    require(first != NULL && second != NULL && sbufGetLength(first) == first_length &&
                sbufGetLength(second) == second_length,
            "equalized FIFO deadlines did not drain both ready records in order");
    require(memoryEqual(sbufGetRawPtr(first), wire, first_length) &&
                memoryEqual(sbufGetRawPtr(second), wire + first_length, second_length),
            "FIFO output records changed ciphertext bytes");
    bufferpoolReuseBuffer(pool.pool, first);
    bufferpoolReuseBuffer(pool.pool, second);
    require(tlsrecordshapingOutputQueueIsEmpty(&queue), "drained output queue did not become empty");

    require(tlsrecordshapingOutputQueuePushMetadata(&queue, 20) && tlsrecordshapingOutputQueuePushMetadata(&queue, 40),
            "failed to enqueue distinct deadlines");
    require(tlsrecordshapingOutputQueueFeed(&queue, makeBuffer(pool.pool, wire, 3), 200, error), error);
    require(tlsrecordshapingOutputQueueCount(&queue) == 0, "partial feed emitted a record");
    require(tlsrecordshapingOutputQueueFeed(&queue, makeBuffer(pool.pool, wire + 3, total_length - 3), 200, error),
            error);
    require(tlsrecordshapingOutputQueueFinishFeed(&queue, error), error);
    require(tlsrecordshapingOutputQueueCount(&queue) == 2, "distinct deadlines lost a record");
    require(tlsrecordshapingOutputQueuePopReady(&queue, 219, false) == NULL, "early first deadline release");
    first = tlsrecordshapingOutputQueuePopReady(&queue, 220, false);
    require(first != NULL && sbufGetLength(first) == first_length &&
                memoryEqual(sbufGetRawPtr(first), wire, first_length),
            "first deadline changed ciphertext");
    bufferpoolReuseBuffer(pool.pool, first);
    require(tlsrecordshapingOutputQueuePopReady(&queue, 220, false) == NULL &&
                tlsrecordshapingOutputQueuePopReady(&queue, 239, false) == NULL &&
                tlsrecordshapingOutputQueueCount(&queue) == 1 &&
                tlsrecordshapingOutputQueueBytes(&queue) == second_length,
            "second record did not remain pending until its own deadline");
    second = tlsrecordshapingOutputQueuePopReady(&queue, 240, false);
    require(second != NULL && sbufGetLength(second) == second_length &&
                memoryEqual(sbufGetRawPtr(second), wire + first_length, second_length),
            "second deadline changed ciphertext");
    bufferpoolReuseBuffer(pool.pool, second);
    require(tlsrecordshapingOutputQueueIsEmpty(&queue), "distinct deadlines did not drain");

    tlsrecordshapingOutputQueueDestroy(&queue);
    destroyPool(&pool);
}

static void testOutputQueueReuse(void)
{
    shaping_pool_t                  pool = createPool();
    tlsrecordshaping_output_queue_t queue;
    tlsrecordshapingOutputQueueInitialize(&queue, pool.pool);
    char    error[kTlsRecordShapingErrorSize];
    uint8_t wire[64];
    size_t  length = 0;
    for (uint8_t marker = 1; marker <= 3; ++marker)
        length += appendRecord(wire + length, 4, marker);

    /* Two padding decisions and a header with no preceding padding callback. */
    require(tlsrecordshapingOutputQueuePushPendingMetadata(&queue, 10) &&
                tlsrecordshapingOutputQueuePushPendingMetadata(&queue, 20) &&
                ! tlsrecordshapingOutputQueueCommitMetadata(&queue, kTlsRecordShapingMaxDelayMs + 1) &&
                tlsrecordshapingOutputQueueCommitMetadata(&queue, 0) &&
                tlsrecordshapingOutputQueueCommitMetadata(&queue, 0) &&
                tlsrecordshapingOutputQueueCommitMetadata(&queue, 30),
            "header callbacks did not preserve the pending decisions");
    require(tlsrecordshapingOutputQueueFeed(&queue, makeBuffer(pool.pool, wire, length), 100, error), error);
    require(tlsrecordshapingOutputQueueFinishFeed(&queue, error), error);
    uint32_t delay;
    for (uint8_t marker = 1; marker <= 2; ++marker)
    {
        require(tlsrecordshapingOutputQueueNextDelay(&queue, 100, &delay) && delay == 10U * marker,
                "pending decisions were committed out of order");
        sbuf_t *record = tlsrecordshapingOutputQueuePopReady(&queue, 100 + delay, false);
        require(record != NULL && sbufGetRawPtr(record)[5] == marker, "header decision matched the wrong record");
        bufferpoolReuseBuffer(pool.pool, record);
    }
    require(tlsrecordshapingOutputQueueNextDelay(&queue, 120, &delay) && delay == 10,
            "missing padding callback lost its fallback delay");

    /* Refill a partially drained ring. Timer refusal clears this wrapped
     * suffix, but the next write must still wait for its own deadline. */
    for (uint8_t marker = 4; marker <= 6; ++marker)
    {
        if (marker == 6)
            tlsrecordshapingOutputQueueClearDelays(&queue);
        length = appendRecord(wire, 4, marker);
        require(tlsrecordshapingOutputQueuePushMetadata(&queue, 5), "missing delay on refill");
        require(tlsrecordshapingOutputQueueFeed(&queue, makeBuffer(pool.pool, wire, length), 120, error), error);
    }
    for (uint8_t marker = 3; marker <= 5; ++marker)
    {
        sbuf_t *record = tlsrecordshapingOutputQueuePopReady(&queue, 120, false);
        require(record != NULL && sbufGetRawPtr(record)[5] == marker, "timer refusal lost or reordered a record");
        bufferpoolReuseBuffer(pool.pool, record);
    }
    require(tlsrecordshapingOutputQueuePeekReady(&queue, 124) == NULL &&
                tlsrecordshapingOutputQueuePeekReady(&queue, 125) != NULL,
            "a later write inherited the canceled deadline");
    sbuf_t *last = tlsrecordshapingOutputQueuePopReady(&queue, 120, true);
    require(last != NULL && sbufGetRawPtr(last)[5] == 6, "forced drain lost the last record");
    require(tlsrecordshapingOutputQueuePushMetadata(&queue, 0), "missing delay after drain");
    require(tlsrecordshapingOutputQueueFeed(&queue, last, 120, error), error);
    require(tlsrecordshapingOutputQueuePeekReady(&queue, 120) != NULL, "empty queue retained a deadline");
    tlsrecordshapingOutputQueueDestroy(&queue);
    destroyPool(&pool);
}

static void testOutputStorage(void)
{
    shaping_pool_t                  pool = createPool();
    tlsrecordshaping_output_queue_t queue;
    tlsrecordshapingOutputQueueInitialize(&queue, pool.pool);
    uint8_t wire[2048];
    char    error[kTlsRecordShapingErrorSize];

    const size_t small = appendRecord(wire, 100, 0x11);
    require(tlsrecordshapingOutputQueuePushMetadata(&queue, 10), "missing delay");
    require(tlsrecordshapingOutputQueueFeed(&queue, makeBuffer(pool.pool, wire, small), 0, error), error);
    sbuf_t *record = tlsrecordshapingOutputQueuePopReady(&queue, 10, false);
    require(record != NULL && sbufGetTotalCapacityNoPadding(record) == bufferpoolGetSmallBufferSize(pool.pool) &&
                sbufGetHeadroom(record) >= bufferpoolGetLargeBufferPadding(pool.pool) &&
                memoryEqual(wire, sbufGetRawPtr(record), small),
            "delayed record did not retain compact padded storage");
    bufferpoolReuseBuffer(pool.pool, record);

    /* A record larger than the small tier uses 32 KiB here. Its allocation
     * reaches the charge watermark well before the logical byte watermark. */
    const size_t length = appendRecord(wire, 1500, 0x22);
    bool         paused = false;
    for (size_t i = 0; i < kTlsRecordShapingMaxApplicationRecords; ++i)
    {
        require(tlsrecordshapingOutputQueuePushMetadata(&queue, 20), "missing storage-test delay");
        if (! tlsrecordshapingOutputQueueFeed(&queue, makeBuffer(pool.pool, wire, length), 0, error))
        {
            require(strstr(error, "storage limit") != NULL && tlsrecordshapingOutputQueueCount(&queue) == i,
                    "refusal published an extra record");
            break;
        }
        const buffer_budget_cost_t used = bufferbudgetGetUsage(&queue.budget);
        paused                          = tlsrecordshapingOutputQueueShouldPause(&queue, paused);
        require(used.bytes < kTlsRecordShapingQueueHighWatermark &&
                    paused == (used.charge >= kTlsRecordShapingChargeHighWatermark),
                "incorrect storage pressure");
    }
    require(paused && tlsrecordshapingOutputQueueCount(&queue) < kTlsRecordShapingMaxApplicationRecords &&
                bufferbudgetGetUsage(&queue.budget).charge <= kTlsRecordShapingChargeHardLimit,
            "shaping storage limit was not enforced");
    require(tlsrecordshapingOutputQueuePopReady(&queue, 19, false) == NULL, "storage pressure bypassed the delay");
    while ((record = tlsrecordshapingOutputQueuePopReady(&queue, 20, false)) != NULL)
    {
        bufferpoolReuseBuffer(pool.pool, record);
        paused = tlsrecordshapingOutputQueueShouldPause(&queue, paused);
        require(paused == (bufferbudgetGetUsage(&queue.budget).charge > kTlsRecordShapingChargeLowWatermark),
                "incorrect storage release watermark");
    }
    bufferbudgetAssertEmpty(&queue.budget);
    tlsrecordshapingOutputQueueDestroy(&queue);
    destroyPool(&pool);
}

static void testOutputMetadataMismatch(void)
{
    shaping_pool_t                  pool = createPool();
    tlsrecordshaping_output_queue_t queue;
    tlsrecordshapingOutputQueueInitialize(&queue, pool.pool);

    uint8_t wire[16];
    size_t  length = appendRecord(wire, 4, 0x33);
    char    error[kTlsRecordShapingErrorSize];
    require(! tlsrecordshapingOutputQueueFeed(&queue, makeBuffer(pool.pool, wire, length), 0, error),
            "complete TLS record without metadata was accepted");
    require(strstr(error, "no matching shaping decision") != NULL, "metadata mismatch returned an unstable diagnostic");

    tlsrecordshapingOutputQueueDestroy(&queue);
    destroyPool(&pool);
}

int main(void)
{
    testCaseSet("tls13_record_shaping_test");
    testAbsentAndNormalization();
    testDeterministicBoundariesAndScope();
    testInvalidConfigurations();
    testOutputFramingAndDeadlines();
    testOutputQueueReuse();
    testOutputStorage();
    testOutputMetadataMismatch();
    return 0;
}
