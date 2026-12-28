/*
 * Covers: tls13 record delay lifecycle; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: testClientImmediateRetirementAndDirectOutput, testClientDrainBarrierHoldsUntilRetirement,
 * testClientRetiresBeforeReentrantProducerResume, testClientRetirementSurvivesReentrantFinalPause,
 * testClientFinalDrainSuppressesReentrantCallbacks, testClientCombinesWireAndShapingPressure,
 * testClientDrainStopsAfterReentrantLineDeath, testClientReadyDrainStopsAtPause
 * CTest: waterwall.tls13_record_delay_lifecycle_unit
 */
#include "fixtures/controlled_clock.h"
#include "fixtures/payload_gate.h"
#include "fixtures/protocols/flow_probe.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_progress.h"
#include "tlsclient_managed_fixture.h"
#include "tunnel_flow_advanced.h"

#include "test_assert.h"

#define requireClient(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "fixtures/worker_registry_fixture.h"

/*
 * Fake worker table for the stubbed GSTATE below. Without it the identity
 * predicates correctly report "not an event worker" and the checked
 * current-worker accessors reject this test.
 */
static test_worker_registry_t g_test_worker_registry;

typedef struct client_delay_context_s
{
    tunnel_t *tls;
    uint32_t  prev_payload;
    uint32_t  prev_est;
    uint32_t  prev_pause;
    uint32_t  prev_resume;
    uint32_t  prev_finish;
    uint32_t  next_payload;
    uint32_t  next_finish;
    uint8_t   next_payload_markers[16];
    bool      reenter_finished_client;
    bool      pause_on_next_payload;
    bool      destroy_during_drain;
    bool      queue_pause;
    bool      write_direct_on_prev_resume;
    bool      direct_flush_ok;
} client_delay_context_t;

typedef struct client_delay_fixture_s
{
    master_pool_t         *large_master;
    master_pool_t         *small_master;
    master_pool_t         *medium_master;
    master_pool_t         *splice_master;
    buffer_pool_t         *pool;
    buffer_pool_t        **saved_buffer_pools;
    buffer_pool_t         *buffer_pools[1];
    wloop_t              **saved_loops;
    wloop_t               *loops[1];
    uint32_t               saved_workers_count;
    SSL_CTX               *ssl_ctx;
    tunnel_t              *prev;
    tunnel_t              *tls;
    tunnel_t              *next;
    line_t                *line;
    client_delay_context_t context;
} client_delay_fixture_t;

int  __wrap_WW_BSSL_SSL_version(const SSL *ssl);
void tls13RecordDelayClientCases(void);

int __wrap_WW_BSSL_SSL_version(const SSL *ssl)
{
    discard ssl;
    return TLS1_3_VERSION;
}


static client_delay_context_t *clientContext(tunnel_t *t)
{
    return *(client_delay_context_t **) tunnelGetState(t);
}

static sbuf_t *clientMakeBytes(line_t *l, const uint8_t *bytes, uint32_t length)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    sbuf_t        *buf =
        length <= bufferpoolGetSmallBufferSize(pool) ? bufferpoolGetSmallBuffer(pool) : bufferpoolGetLargeBuffer(pool);
    requireClient(length <= sbufGetWritableCapacity(buf), "client lifecycle buffer is too small");
    sbufSetLength(buf, length);
    if (length > 0)
    {
        memoryCopy(sbufGetMutablePtr(buf), bytes, length);
    }
    return buf;
}

static input_result_t clientPrevPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    ++clientContext(t)->prev_payload;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void clientPrevEst(tunnel_t *t, line_t *l)
{
    discard l;
    ++clientContext(t)->prev_est;
}

static void clientPrevPause(tunnel_t *t, line_t *l)
{
    discard l;
    ++clientContext(t)->prev_pause;
}

static void clientPrevResume(tunnel_t *t, line_t *l)
{
    client_delay_context_t *context = clientContext(t);
    ++context->prev_resume;

    if (context->write_direct_on_prev_resume)
    {
        static const uint8_t direct_bytes[]  = {0x7d, 0x01, 0x02, 0x03};
        context->write_direct_on_prev_resume = false;
        tlsclient_lstate_t *ls               = lineGetState(l, context->tls);
        context->direct_flush_ok =
            BIO_write(ls->wbio, direct_bytes, (int) sizeof(direct_bytes)) == (int) sizeof(direct_bytes) &&
            tlsclientFlushSslOutput(context->tls, l, ls, true);
    }
}

static void clientPrevFinish(tunnel_t *t, line_t *l)
{
    discard l;
    ++clientContext(t)->prev_finish;
}

static input_result_t clientNextPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                 *buf        = inputTake(input);
    static const uint8_t    incoming[] = {0xde, 0xad, 0xbe, 0xef};
    client_delay_context_t *context    = clientContext(t);
    if (context->next_payload < ARRAY_SIZE(context->next_payload_markers))
    {
        const uint8_t *bytes = sbufGetRawPtr(buf);
        context->next_payload_markers[context->next_payload] =
            bytes[sbufGetLength(buf) > kTlsRecordShapingRecordHeaderSize ? kTlsRecordShapingRecordHeaderSize : 0];
    }
    ++context->next_payload;
    lineReuseBuffer(l, buf);

    if (context->reenter_finished_client)
    {
        context->reenter_finished_client = false;
        tunnelDownstreamPayload(context->tls, l, clientMakeBytes(l, incoming, sizeof(incoming)));
        tunnelDownstreamEst(context->tls, l);
        tunnelHoldPressure(t, l, true);
        tunnelReleaseInput(t, l, true);
    }

    if (context->pause_on_next_payload)
    {
        context->pause_on_next_payload = false;
        tunnelHoldPressure(t, l, true);
    }

    if (context->queue_pause)
    {
        context->queue_pause = false;
        for (unsigned i = 0; i < kTunnelDispatchQuantum + 1U; ++i)
            tunnelPrevDownstreamEst(t, l);
        tunnelHoldPressure(t, l, true);
    }
    if (context->destroy_during_drain)
    {
        context->destroy_during_drain = false;
        tunnelCloseFrom(t, l);
    }
    return kInputReady;
}

static void clientNextFinish(tunnel_t *t, line_t *l)
{
    discard l;
    ++clientContext(t)->next_finish;
}

static tlsrecordshaping_config_t clientDelayConfig(void)
{
    tlsrecordshaping_config_t config = {
        .first_application_records = 1024,
        .outcome_count             = 1,
        .sender_role               = kTlsRecordShapingSenderClient,
        .enabled                   = true,
    };
    config.outcomes[0] = (tlsrecordshaping_outcome_t) {
        .delay_ms          = {.minimum = 1000, .maximum = 1000},
        .probability       = 100,
        .delay_probability = 100,
        .has_delay         = true,
    };
    return config;
}

static void clientFixtureSetup(client_delay_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));

    fixture->saved_workers_count = GSTATE.workers_count;
    fixture->saved_buffer_pools  = GSTATE.shortcut_buffer_pools;
    fixture->saved_loops         = GSTATE.shortcut_loops;
    GSTATE.workers_count         = 1;
    GSTATE.line_close_timeout_ms = 600000;
    testWorkerRegistryInstall(&g_test_worker_registry);
    testWorkerBindWID(0);

    fixture->large_master  = masterpoolCreateWithCapacity(64);
    fixture->small_master  = masterpoolCreateWithCapacity(8);
    fixture->medium_master = masterpoolCreateWithCapacity(8);
    fixture->splice_master = masterpoolCreateWithCapacity(8);
    fixture->pool          = bufferpoolCreate(fixture->large_master,
                                     fixture->medium_master,
                                     fixture->small_master,
                                     8,
                                     32768,
                                     MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                     1024,
                                     32768,
                                     32768);
    requireClient(fixture->large_master != NULL && fixture->small_master != NULL && fixture->pool != NULL,
                  "failed to create client lifecycle pools");
    bufferpoolUpdateAllocationPaddings(fixture->pool, 64, 64, 64, 64);

    fixture->buffer_pools[0]     = fixture->pool;
    GSTATE.shortcut_buffer_pools = fixture->buffer_pools;
    fixture->loops[0]            = wloopCreate(0, fixture->pool, 0);
    GSTATE.shortcut_loops        = fixture->loops;
    requireClient(fixture->loops[0] != NULL, "failed to create client lifecycle loop");

    fixture->prev = tunnelCreate(NULL, sizeof(client_delay_context_t *), 0);
    fixture->tls  = tunnelCreate(NULL, sizeof(tlsclient_tstate_t), sizeof(tlsclient_lstate_t));
    fixture->next = tunnelCreate(NULL, sizeof(client_delay_context_t *), 0);
    requireClient(fixture->prev != NULL && fixture->tls != NULL && fixture->next != NULL,
                  "failed to create client lifecycle tunnels");
    tunnelBind(fixture->prev, fixture->tls);
    tunnelBind(fixture->tls, fixture->next);

    fixture->context.tls                                       = fixture->tls;
    *(client_delay_context_t **) tunnelGetState(fixture->prev) = &fixture->context;
    *(client_delay_context_t **) tunnelGetState(fixture->next) = &fixture->context;
    fixture->prev->fnPayloadD                                  = clientPrevPayload;
    fixture->prev->fnEstD                                      = clientPrevEst;
    fixture->prev->fnFinishD                                   = clientPrevFinish;
    fixture->next->fnPayloadU                                  = clientNextPayload;
    fixture->next->fnFinishU                                   = clientNextFinish;

    tlsrecordshaping_config_t config                                      = clientDelayConfig();
    ((tlsclient_tstate_t *) tunnelGetState(fixture->tls))->record_shaping = config;

    fixture->ssl_ctx = SSL_CTX_new(TLS_client_method());
    requireClient(fixture->ssl_ctx != NULL, "failed to create client lifecycle SSL_CTX");

    GSTATE.workers[0].loop        = fixture->loops[0];
    GSTATE.workers[0].buffer_pool = fixture->pool;
    fixture->line                 = tlsFixtureOpen(fixture->prev, fixture->tls, fixture->next, &fixture->ssl_ctx);
    tlsclient_lstate_t *ls = lineGetState(fixture->line, fixture->tls);
    static twf_flow_probe_t source_probe;
    twfProbeFlow(&source_probe, fixture->prev, fixture->line, true, clientPrevPause, clientPrevResume);
    ls->handshake_completed = true;
    tunnelReleaseUpstreamInput(fixture->tls, fixture->line);
    requireClient(fixture->context.prev_pause == 1 && fixture->context.prev_resume == 1,
                  "TLS fixture failed to settle initial pressure");
    fixture->context.prev_pause = fixture->context.prev_resume = 0;
}

static bool clientStateIsZero(const client_delay_fixture_t *fixture)
{
    const uint8_t *state = lineGetState(fixture->line, fixture->tls);
    for (uint32_t i = 0; i < fixture->tls->lstate_size; ++i)
    {
        if (state[i] != 0)
        {
            return false;
        }
    }
    return true;
}

static void clientFixtureTeardown(client_delay_fixture_t *fixture)
{
    if (lineIsAlive(fixture->line))
        tunnelCloseFrom(fixture->next, fixture->line);
    requireClient(clientStateIsZero(fixture), "client lifecycle state was not zeroed");
    twfReleaseObservedLine(fixture->line);
    tunnelDispatchQuiesce(getCurrentWorker());
    tunnelDispatchDrain(getCurrentWorker());
    twfChainDestroy(fixture->tls->chain);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->tls);
    tunnelDestroy(fixture->next);
    SSL_CTX_free(fixture->ssl_ctx);
    wloopDestroy(&fixture->loops[0]);
    bufferpoolDestroy(fixture->pool);
    masterpoolMakeEmpty(fixture->large_master);
    masterpoolMakeEmpty(fixture->small_master);
    masterpoolMakeEmpty(fixture->medium_master);
    masterpoolMakeEmpty(fixture->splice_master);
    masterpoolDestroy(fixture->large_master);
    masterpoolDestroy(fixture->small_master);
    masterpoolDestroy(fixture->medium_master);
    masterpoolDestroy(fixture->splice_master);

    GSTATE.workers_count = fixture->saved_workers_count;
    testWorkerUnbindWID();
    testWorkerRegistryRestore(&g_test_worker_registry);
    GSTATE.shortcut_buffer_pools = fixture->saved_buffer_pools;
    GSTATE.shortcut_loops        = fixture->saved_loops;
}

static void clientQueueRecordWithDelayAndFill(client_delay_fixture_t *fixture, uint32_t body_length, uint32_t delay_ms,
                                              uint8_t fill)
{
    requireClient(body_length > 0 && body_length <= kTlsRecordShapingMaxRecordBody,
                  "invalid client lifecycle record length");
    tlsclient_lstate_t *ls  = lineGetState(fixture->line, fixture->tls);
    sbuf_t             *buf = bufferpoolGetLargeBuffer(fixture->pool);
    requireClient(body_length + kTlsRecordShapingRecordHeaderSize <= sbufGetWritableCapacity(buf),
                  "client lifecycle record exceeds its buffer");

    uint8_t *bytes = sbufGetMutablePtr(buf);
    bytes[0]       = SSL3_RT_APPLICATION_DATA;
    bytes[1]       = 0x03;
    bytes[2]       = 0x03;
    bytes[3]       = (uint8_t) (body_length >> 8U);
    bytes[4]       = (uint8_t) body_length;
    memorySet(bytes + kTlsRecordShapingRecordHeaderSize, fill, body_length);
    sbufSetLength(buf, body_length + kTlsRecordShapingRecordHeaderSize);

    char error[kTlsRecordShapingErrorSize];
    requireClient(
        tlsrecordshapingOutputQueuePushMetadata(&ls->shaping_output, delay_ms) &&
            tlsrecordshapingOutputQueueFeed(&ls->shaping_output, buf, wloopNowMonotonicMS(fixture->loops[0]), error),
        "failed to queue client lifecycle TLS record");
}

static void clientQueueRecordWithDelay(client_delay_fixture_t *fixture, uint32_t body_length, uint32_t delay_ms)
{
    clientQueueRecordWithDelayAndFill(fixture, body_length, delay_ms, 0x5a);
}

static void clientQueueRecord(client_delay_fixture_t *fixture, uint32_t body_length)
{
    clientQueueRecordWithDelay(fixture, body_length, 1000);
}

static void clientUseSingleRecordScope(client_delay_fixture_t *fixture)
{
    tlsclient_tstate_t *ts                       = tunnelGetState(fixture->tls);
    tlsclient_lstate_t *ls                       = lineGetState(fixture->line, fixture->tls);
    ts->record_shaping.first_application_records = 1;
    ls->shaping_state.application_records_seen   = 1;
}

static void clientWriteRecordToBio(client_delay_fixture_t *fixture, uint8_t fill)
{
    uint8_t record[kTlsRecordShapingRecordHeaderSize + 8];
    record[0] = SSL3_RT_APPLICATION_DATA;
    record[1] = 0x03;
    record[2] = 0x03;
    record[3] = 0;
    record[4] = 8;
    memorySet(record + kTlsRecordShapingRecordHeaderSize, fill, 8);

    tlsclient_lstate_t *ls = lineGetState(fixture->line, fixture->tls);
    requireClient(tlsrecordshapingOutputQueuePushMetadata(&ls->shaping_output, 0) &&
                      BIO_write(ls->wbio, record, (int) sizeof(record)) == (int) sizeof(record),
                  "failed to prepare client TLS BIO record");
}

static void testClientDelayedOutputAtLimit(void)
{
    client_delay_fixture_t fixture;
    clientFixtureSetup(&fixture);
    tlsclient_lstate_t *ls          = lineGetState(fixture.line, fixture.tls);
    const uint32_t      record_size = 16384;
    for (size_t i = 0; i < kTlsRecordShapingQueueHardLimit / record_size; ++i)
        clientQueueRecord(&fixture, record_size - kTlsRecordShapingRecordHeaderSize);

    requireClient(tlsclientFlushSslOutput(fixture.tls, fixture.line, ls, true) &&
                      tlsrecordshapingOutputQueueBytes(&ls->shaping_output) == kTlsRecordShapingQueueHardLimit &&
                      fixture.context.next_payload == 0 && ls->shaping_output_timer != NULL &&
                      ls->shaping_producer_paused,
                  "the exact ciphertext limit must preserve the delayed FIFO");

    char    error[kTlsRecordShapingErrorSize];
    sbuf_t *extra = bufferpoolGetSmallBuffer(fixture.pool);
    sbufSetLength(extra, 1);
    sbufWriteUI8(extra, 0x17);
    requireClient(! tlsrecordshapingOutputQueueFeed(&ls->shaping_output, extra, 0, error) &&
                      tlsrecordshapingOutputQueueBytes(&ls->shaping_output) == kTlsRecordShapingQueueHardLimit,
                  "the shaping queue exceeded its ciphertext limit");
    clientFixtureTeardown(&fixture);
}

static void testClientImmediateRetirementAndDirectOutput(void)
{
    client_delay_fixture_t fixture;
    clientFixtureSetup(&fixture);
    clientUseSingleRecordScope(&fixture);
    clientWriteRecordToBio(&fixture, 0x31);

    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    requireClient(tlsclientFlushSslOutput(fixture.tls, fixture.line, ls, true),
                  "client could not flush its final shaped record");
    ls = lineGetState(fixture.line, fixture.tls);
    requireClient(ls->shaping_retired && ! ls->shaping_output.initialized && ls->shaping_output_timer == NULL &&
                      fixture.context.next_payload == 1 && fixture.context.next_payload_markers[0] == 0x31,
                  "client did not retire immediately at its empty scoped boundary");

    static const uint8_t direct_bytes[] = {0x42, 0x43, 0x44};
    requireClient(BIO_write(ls->wbio, direct_bytes, (int) sizeof(direct_bytes)) == (int) sizeof(direct_bytes) &&
                      tlsclientFlushSslOutput(fixture.tls, fixture.line, ls, true),
                  "client post-retirement direct BIO flush failed");
    requireClient(fixture.context.next_payload == 2 && fixture.context.next_payload_markers[1] == direct_bytes[0] &&
                      ls->shaping_state.application_records_seen == 1 && ! ls->shaping_output.initialized,
                  "client post-retirement output re-entered the shaping queue");

    requireClient(tlsclientRecordPaddingCallback(
                      ls->ssl, SSL3_RT_APPLICATION_DATA, 32, kTlsRecordShapingMaxPaddingBytes, ls) == 0 &&
                      ! ls->shaping_metadata_error && ! ls->shaping_output.initialized,
                  "client padding callback touched its retired queue");

    clientFixtureTeardown(&fixture);
}

static void testClientDrainBarrierHoldsUntilRetirement(void)
{
    client_delay_fixture_t fixture;
    clientFixtureSetup(&fixture);
    clientUseSingleRecordScope(&fixture);
    clientQueueRecordWithDelayAndFill(&fixture, 32, 0, 0x11);
    clientQueueRecordWithDelayAndFill(&fixture, 32, 1000, 0x22);

    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    requireClient(tlsclientDrainShapedOutput(fixture.tls, fixture.line, ls, false, true) &&
                      ls->shaping_producer_paused && fixture.context.next_payload == 1 &&
                      fixture.context.prev_pause == 1 && fixture.context.prev_resume == 0,
                  "client draining scope did not establish its below-watermark barrier");
    requireClient(tlsclientScheduleShapedOutput(fixture.tls, fixture.line, ls, true) &&
                      ls->shaping_output_timer != NULL,
                  "client draining scope did not retain its final release timer");

    requireClient(tlsclientDrainShapedOutput(fixture.tls, fixture.line, ls, true, true),
                  "client draining scope could not release its final record");
    ls = lineGetState(fixture.line, fixture.tls);
    requireClient(ls->shaping_retired && ! ls->shaping_output.initialized && ls->shaping_output_timer == NULL &&
                      ! ls->shaping_producer_paused && fixture.context.next_payload == 2 &&
                      fixture.context.next_payload_markers[0] == 0x11 &&
                      fixture.context.next_payload_markers[1] == 0x22 && fixture.context.prev_pause == 1 &&
                      fixture.context.prev_resume == 1,
                  "client drain barrier resumed early or retired out of FIFO order");

    clientFixtureTeardown(&fixture);
}

static void testClientRetiresBeforeReentrantProducerResume(void)
{
    client_delay_fixture_t fixture;
    clientFixtureSetup(&fixture);
    clientUseSingleRecordScope(&fixture);
    clientQueueRecordWithDelayAndFill(&fixture, 32, 1000, 0x61);
    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    requireClient(tlsclientDrainShapedOutput(fixture.tls, fixture.line, ls, false, true) && ls->shaping_producer_paused,
                  "client delayed final record did not establish its local barrier");
    tunnelHoldPressure(fixture.next, fixture.line, true);
    fixture.context.write_direct_on_prev_resume = true;
    requireClient(tlsclientDrainShapedOutput(fixture.tls, fixture.line, ls, true, true), "client final drain failed");
    requireClient(ls->shaping_retired && fixture.context.prev_resume == 0 && ! fixture.context.direct_flush_ok,
                  "client retirement released source while wire pressure remained");
    tunnelReleaseInput(fixture.next, fixture.line, true);
    requireClient(ls->shaping_retired && fixture.context.direct_flush_ok && fixture.context.prev_resume == 1 &&
                      fixture.context.next_payload == 2 && fixture.context.next_payload_markers[0] == 0x61 &&
                      fixture.context.next_payload_markers[1] == 0x7d && ! ls->shaping_output.initialized,
                  "client local Resume ran before retirement became direct");
    clientFixtureTeardown(&fixture);
}

static void runClientOutput(client_delay_fixture_t *fixture)
{
    tlsclient_lstate_t *ls = lineGetState(fixture->line, fixture->tls);
    for (unsigned i = 0;
         i < 32 && (wloopDeferPending(&ls->output_wake) || tunnelInputReleasing(fixture->tls, fixture->line, true) ||
                    tunnelDispatchHasRunnableEntries(fixture->line));
         ++i)
        requireClient(wloopProcessEvents(fixture->loops[0], 0) >= 0, "TLS client output wake");
    requireClient(! (wloopDeferPending(&ls->output_wake) || tunnelInputReleasing(fixture->tls, fixture->line, true) ||
                     tunnelDispatchHasRunnableEntries(fixture->line)),
                  "TLS client output did not settle");
}

static void testClientRetirementSurvivesReentrantFinalPause(bool silent)
{
    client_delay_fixture_t fixture;
    clientFixtureSetup(&fixture);
    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    clientUseSingleRecordScope(&fixture);
    clientQueueRecordWithDelayAndFill(&fixture, 32, 0, 0x71);
    tunnelHoldPressure(fixture.next, fixture.line, true);
    fixture.context.pause_on_next_payload = ! silent;
    twf_payload_gate_t gate               = {0};
    if (silent)
        twfParkPayload(&gate, fixture.next, fixture.line, true);
    requireClient(tlsclientDrainShapedOutput(fixture.tls, fixture.line, ls, false, true) && ! ls->shaping_retired &&
                      fixture.context.next_payload == 0,
                  "paused client released shaping");
    tunnelReleaseInput(fixture.next, fixture.line, true);
    runClientOutput(&fixture);
    requireClient(ls->shaping_retired && ! ls->shaping_output.initialized &&
                      fixture.context.next_payload == (unsigned) ! silent && fixture.context.prev_pause == 1,
                  "client failed to retire after the final write paused the wire");
    requireClient(! fixture.context.prev_resume && tunnelInputHeld(fixture.tls, fixture.line, true),
                  "retiring the shaper reopened plaintext while the wire was still blocked");
    if (silent)
    {
        requireClient(tunnelRetryPending(fixture.tls, fixture.line, true) &&
                          tunnelReceiverPayloadPending(fixture.next, fixture.line, true) &&
                          ! tunnelConsumerPaused(fixture.tls, fixture.line, true),
                      "silent admission stall lost the final record or its wake");
        twfReleasePayload(&gate);
    }
    else
    {
        tunnelReleaseInput(fixture.next, fixture.line, true);
        tunnelReleaseInput(fixture.next, fixture.line, true);
    }
    requireClient(fixture.context.prev_resume == 1 && fixture.context.next_payload == 1,
                  "client retirement did not resume the held producer exactly once");
    clientFixtureTeardown(&fixture);
}

static void testClientFinalDrainSuppressesReentrantCallbacks(void)
{
    client_delay_fixture_t fixture;
    clientFixtureSetup(&fixture);
    clientQueueRecord(&fixture, 32);

    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    requireClient(tlsclientScheduleShapedOutput(fixture.tls, fixture.line, ls, true) &&
                      ls->shaping_output_timer != NULL,
                  "client final-drain fixture did not arm its timer");
    fixture.context.reenter_finished_client = true;

    tunnelCloseFrom(fixture.prev, fixture.line);

    requireClient(fixture.context.next_payload == 1 && fixture.context.next_finish == 1,
                  "client final drain did not send one record followed by Finish");
    requireClient(fixture.context.prev_payload == 0 && fixture.context.prev_est == 0 &&
                      fixture.context.prev_pause == 0 && fixture.context.prev_resume == 0 &&
                      fixture.context.prev_finish == 0,
                  "client final drain reflected a callback toward its finished owner");
    requireClient(clientStateIsZero(&fixture), "client final drain left timer or TLS state alive");
    clientFixtureTeardown(&fixture);
}

static void testClientCombinesWireAndShapingPressure(void)
{
    for (unsigned local_first = 0; local_first < 2; ++local_first)
    {
        client_delay_fixture_t fixture;
        clientFixtureSetup(&fixture);
        tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
        while (tlsrecordshapingOutputQueueBytes(&ls->shaping_output) < kTlsRecordShapingQueueHighWatermark)
        {
            clientQueueRecord(&fixture, 18000);
        }
        requireClient(tlsclientDrainShapedOutput(fixture.tls, fixture.line, ls, false, true) &&
                          ls->shaping_producer_paused && fixture.context.prev_pause == 1,
                      "client local high-water pressure did not pause the source");
        requireClient(tlsclientScheduleShapedOutput(fixture.tls, fixture.line, ls, true) &&
                          ls->shaping_output_timer != NULL,
                      "client pressure blocked the ciphertext delay timer");
        wtimer_t *timer = ls->shaping_output_timer;
        tunnelHoldPressure(fixture.next, fixture.line, true);
        tunnelHoldPressure(fixture.next, fixture.line, true);
        requireClient(tunnelConsumerPaused(fixture.tls, fixture.line, true) && ls->shaping_output_timer == timer,
                      "client Pause canceled the delay timer");
        if (! local_first)
        {
            tunnelReleaseInput(fixture.next, fixture.line, true);
            tunnelReleaseInput(fixture.next, fixture.line, true);
            requireClient(ls->shaping_producer_paused && ! tunnelConsumerPaused(fixture.tls, fixture.line, true) &&
                              fixture.context.prev_resume == 0,
                          "client wire Resume released local shaping pressure");
        }
        tlsclientCancelShapedOutputTimer(ls);
        requireClient(tlsclientDrainShapedOutput(fixture.tls, fixture.line, ls, true, true) &&
                          tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output) && ! ls->shaping_producer_paused,
                      "client pressure prevented the ciphertext drain");
        if (local_first)
        {
            requireClient(tunnelConsumerPaused(fixture.tls, fixture.line, true) && fixture.context.prev_resume == 0,
                          "client local release cleared wire pressure");
            tunnelReleaseInput(fixture.next, fixture.line, true);
            tunnelReleaseInput(fixture.next, fixture.line, true);
            requireClient(fixture.context.prev_resume == 1, "client forwarded an unmatched duplicate Resume");
        }
        else
        {
            requireClient(fixture.context.prev_resume == 1, "client final local release did not resume the source");
        }
        requireClient(! ls->shaping_producer_paused && ! tunnelConsumerPaused(fixture.tls, fixture.line, true),
                      "client aggregate pressure did not clear");
        clientFixtureTeardown(&fixture);
    }
}

static void testClientDrainStopsAfterReentrantLineDeath(void)
{
    client_delay_fixture_t fixture;
    clientFixtureSetup(&fixture);
    clientQueueRecord(&fixture, 32);
    fixture.context.destroy_during_drain = true;

    tunnelCloseFrom(fixture.prev, fixture.line);

    requireClient(! lineIsAlive(fixture.line) && fixture.context.next_payload == 1 &&
                      fixture.context.next_finish == 0 && clientStateIsZero(&fixture),
                  "client final drain touched destroyed state or forwarded Finish after line death");
    clientFixtureTeardown(&fixture);
}

static void testClientReadyDrainStopsAtPause(void)
{
    client_delay_fixture_t fixture;
    clientFixtureSetup(&fixture);
    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    clientQueueRecordWithDelay(&fixture, 32, 0);
    clientQueueRecordWithDelay(&fixture, 32, 0);
    tunnelHoldPressure(fixture.next, fixture.line, true);
    fixture.context.pause_on_next_payload = true;
    requireClient(tlsclientScheduleShapedOutput(fixture.tls, fixture.line, ls, true) &&
                      tlsrecordshapingOutputQueueCount(&ls->shaping_output) == 2 && fixture.context.next_payload == 0 &&
                      ! wloopDeferPending(&ls->output_wake),
                  "client started a delayed send while paused");
    tunnelReleaseInput(fixture.next, fixture.line, true);
    runClientOutput(&fixture);
    requireClient(tlsrecordshapingOutputQueueCount(&ls->shaping_output) == 1 && fixture.context.next_payload == 1 &&
                      fixture.context.prev_pause == 1 && fixture.context.prev_resume == 0,
                  "client did not stop after the wire paused the first record");
    tunnelReleaseInput(fixture.next, fixture.line, true);
    runClientOutput(&fixture);
    requireClient(tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output) && fixture.context.next_payload == 2 &&
                      fixture.context.prev_resume == 1,
                  "client lost delayed ciphertext on Resume");

    clientQueueRecordWithDelay(&fixture, 32, 0);
    clientQueueRecordWithDelay(&fixture, 32, 1000);
    requireClient(tlsclientScheduleShapedOutput(fixture.tls, fixture.line, ls, true) &&
                      fixture.context.next_payload == 3 && tlsrecordshapingOutputQueueCount(&ls->shaping_output) == 1 &&
                      ls->shaping_output_timer != NULL,
                  "ready prefix left its delayed suffix without a timer");
    clientFixtureTeardown(&fixture);
}

static void expireBeforeClientWake(void *userdata)
{
    line_t *line = userdata;
    requireClient(line->close_deadline_ms != 0, "client Finish did not start a deadline");
    twfSetTimeMS(line->close_deadline_ms);
}

static void testClientBoundedOutput(bool expire)
{
    client_delay_fixture_t fixture;
    clientFixtureSetup(&fixture);
    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    wloop_deferred_t    change = {0};
    if (expire)
        requireClient(wloopDefer(fixture.loops[0], &change, expireBeforeClientWake, fixture.line),
                      "failed to queue clock change before TLS output");
    for (unsigned i = 0; i <= kTlsRecordShapingTurnRecords; ++i)
        clientQueueRecordWithDelay(&fixture, 32, 0);
    requireClient(tlsclientScheduleShapedOutput(fixture.tls, fixture.line, ls, true) &&
                      fixture.context.next_payload == kTlsRecordShapingTurnRecords &&
                      tlsrecordshapingOutputQueueCount(&ls->shaping_output) == 1 &&
                      wloopDeferPending(&ls->output_wake) && ! fixture.context.prev_resume,
                  "ready TLS records exceeded one turn or failed to arrange another");
    if (expire)
    {
        // A wire Pause keeps the wake from attempting a send. The in-flight
        // plaintext keeps the client's slot active while Finish waits.
        tunnelHoldPressure(fixture.next, fixture.line, true);
        const uint8_t byte = 0x31;
        tunnelNextUpstreamPayload(fixture.prev, fixture.line, clientMakeBytes(fixture.line, &byte, 1));
        tunnelCloseFrom(fixture.prev, fixture.line);
        requireClient(lineCanStartWork(fixture.line, fixture.tls) &&
                          tunnelConsumerPaused(fixture.tls, fixture.line, true) &&
                          tunnelReceiverPayloadPending(fixture.tls, fixture.line, true),
                      "expected pending plaintext and a paused TLS wake");
    }
    requireClient(wloopProcessEvents(fixture.loops[0], 0) >= 0, "TLS output wake failed");
    twfSetTimeMS(0);
    if (expire)
        requireClient(! lineIsAlive(fixture.line) && fixture.line->aborting &&
                          fixture.context.next_payload == kTlsRecordShapingTurnRecords &&
                          fixture.context.next_finish == 0 && clientStateIsZero(&fixture),
                      "paused output survived the closing deadline or sent another record");
    else
        requireClient(fixture.context.next_payload == kTlsRecordShapingTurnRecords + 1 &&
                          tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output) && fixture.context.prev_resume == 1,
                      "final TLS record stalled without new input");
    clientFixtureTeardown(&fixture);
}

static void testClientWaitsForWireSpace(void)
{
    client_delay_fixture_t fixture;
    clientFixtureSetup(&fixture);
    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    tunnelHoldUpstreamInput(fixture.next, fixture.line);
    sbuf_t *earlier = bufferpoolGetBestFit(fixture.pool, 2U << 20, 0);
    sbufSetLength(earlier, 2U << 20);
    memorySet(sbufGetMutablePtr(earlier), 0x11, sbufGetLength(earlier));
    tunnelNextUpstreamPayload(fixture.tls, fixture.line, earlier);
    clientQueueRecordWithDelayAndFill(&fixture, 32, 0, 0x22);
    const size_t held = tlsrecordshapingOutputQueueBytes(&ls->shaping_output);
    requireClient(tlsclientScheduleShapedOutput(fixture.tls, fixture.line, ls, true) &&
                      tunnelRetryPending(fixture.tls, fixture.line, true) && ! wloopDeferPending(&ls->output_wake) &&
                      ! fixture.context.next_payload && ls->shaping_producer_paused &&
                      tlsrecordshapingOutputQueueBytes(&ls->shaping_output) == held,
                  "shaper handed off an unadmittable record or polled a blocked wire");
    tunnelReleaseUpstreamInput(fixture.next, fixture.line);
    requireClient(wloopProcessEvents(fixture.loops[0], 0) >= 0 && fixture.context.next_payload == 2 &&
                      fixture.context.next_payload_markers[0] == 0x11 &&
                      fixture.context.next_payload_markers[1] == 0x22 &&
                      tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output) && fixture.context.prev_resume == 1,
                  "shaper failed to deliver once in order after the wire reopened");
    clientFixtureTeardown(&fixture);
}

static void testClientLastWriteFeedback(void)
{
    client_delay_fixture_t fixture;
    clientFixtureSetup(&fixture);
    clientUseSingleRecordScope(&fixture);
    clientQueueRecordWithDelayAndFill(&fixture, 32, 1000, 0x62);
    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    requireClient(tlsclientDrainShapedOutput(fixture.tls, fixture.line, ls, false, true) && ls->shaping_producer_paused,
                  "client pressure before final write");
    fixture.context.queue_pause = true;
    requireClient(tlsclientDrainShapedOutput(fixture.tls, fixture.line, ls, true, true) && ls->shaping_retired &&
                      tunnelConsumerPaused(fixture.tls, fixture.line, true) && fixture.context.prev_resume == 0,
                  "client resumed before pending wire Pause");
    runClientOutput(&fixture);
    requireClient(! tunnelInputReleasing(fixture.tls, fixture.line, true) &&
                      tunnelConsumerPaused(fixture.tls, fixture.line, true) && fixture.context.prev_resume == 0 &&
                      fixture.context.next_payload == 1,
                  "client lost late Pause");
    tunnelReleaseInput(fixture.next, fixture.line, true);
    requireClient(fixture.context.prev_resume == 1 && ! tunnelConsumerPaused(fixture.tls, fixture.line, true),
                  "client missed final wire release");
    clientFixtureTeardown(&fixture);
}

void tls13RecordDelayClientCases(void)
{
    testClientBoundedOutput(false);
    testClientBoundedOutput(true);
    testClientWaitsForWireSpace();
    testClientLastWriteFeedback();
    testClientDelayedOutputAtLimit();
    testClientImmediateRetirementAndDirectOutput();
    testClientDrainBarrierHoldsUntilRetirement();
    testClientRetiresBeforeReentrantProducerResume();
    testClientRetirementSurvivesReentrantFinalPause(false);
    testClientRetirementSurvivesReentrantFinalPause(true);
    testClientFinalDrainSuppressesReentrantCallbacks();
    testClientCombinesWireAndShapingPressure();
    testClientDrainStopsAfterReentrantLineDeath();
    testClientReadyDrainStopsAtPause();
}

int main(void)
{
    testCaseSet("tls13_record_delay_lifecycle_test");
    tls13RecordDelayClientCases();
    printf("tls13_record_delay_lifecycle_test: all cases passed\n");
    return 0;
}
