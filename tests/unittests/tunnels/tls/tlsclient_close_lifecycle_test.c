/*
 * Covers: real TlsClient line state and managed neighbor dispatch. Ordinary Finish is directional.
 * Local close retires both attached sides after accepted handoffs. TLS takeover stays payload-free at Finish.
 * Cases: testUpstreamFinishIsDirectional, testDownstreamFinishIsDirectional,
 * testFatalCloseFinishesUpstreamThenDownstream, testFatalCloseKeepsOwnerThroughFirstFinish,
 * testHandshakeTakeoverFinishStaysPayloadFree, testRetainedDrainStateIsDestroyedOnFinish,
 * testPausedShapedFinishIsSynchronous, testTakeoverAccumulatorSplitsAndCoalescesRecords; the driver
 * lists the remaining cases
 * CTest: waterwall.tlsclient_close_lifecycle_unit
 * Organization: Directional close, real TLS record boundaries and pending-plaintext release share one
 * BoringSSL peer/context and reentrant neighbor fixture. BIO representation tests are already separate
 * suites.
 */
#include "fixtures/dispatch_timers.h"
#include "fixtures/payload_gate.h"
#include "fixtures/protocols/flow_probe.h"
#include "loggers/network_logger.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_progress.h"
#include "tlsclient_managed_fixture.h"
#include "tunnel_flow_advanced.h"
#include "wevent.h"

#include "test_assert.h"

#define requireTlsClient(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

typedef struct tlsclient_lifecycle_context_s
{
    char      events[16];
    size_t    events_len;
    bool      check_owner_on_next_finish;
    bool      saw_payload;
    bool      pause_on_upstream_payload;
    unsigned  pending_drain_mode;
    bool      finish_on_est;
    bool      enqueue_on_source_pause;
    bool      finish_on_source_pause;
    bool      finish_on_source_resume;
    bool      repause_on_source_resume;
    uint32_t  source_pause_count;
    uint32_t  source_resume_count;
    bool      begin_takeover_on_ready;
    bool      reject_takeover_on_ready;
    bool      begin_takeover_succeeded;
    bool      finish_downstream_on_next_payload;
    bool      finish_source_on_next_payload;
    uint32_t  downstream_est_count;
    uint32_t  handshake_ready_count;
    uint32_t  upstream_payload_count;
    size_t    upstream_capture_bytes;
    BIO      *upstream_capture;
    sbuf_t   *pending_raw;
    tunnel_t *upstream_tunnel;
    tunnel_t *takeover_tls;
    SSL      *coalesced_ticket_server;
    uint32_t  coalesced_ticket_records;
    bool      append_coalesced_tickets;
} tlsclient_lifecycle_context_t;

typedef struct tlsclient_lifecycle_fixture_s
{
    wloop_t                     **saved_loops;
    master_pool_t                *large_master;
    master_pool_t                *small_master;
    master_pool_t                *medium_master;
    master_pool_t                *splice_master;
    buffer_pool_t                *pool;
    buffer_pool_t               **saved_shortcuts;
    buffer_pool_t                *shortcut[1];
    SSL_CTX                      *ssl_ctx;
    tunnel_t                     *prev;
    tunnel_t                     *tls;
    tunnel_t                     *next;
    line_t                       *line;
    worker_t                      worker;
    tlsclient_lifecycle_context_t context;
} tlsclient_lifecycle_fixture_t;


static sbuf_t *makeBytes(tlsclient_lifecycle_fixture_t *fixture, const uint8_t *bytes, uint32_t len);

static uint32_t countCompleteTlsRecords(const uint8_t *bytes, uint32_t len)
{
    uint32_t offset = 0;
    uint32_t count  = 0;
    while (offset < len)
    {
        requireTlsClient(len - offset >= kTlsClientRecordHeaderSize,
                         "TlsClient real flight ended in a partial record header");
        uint32_t body_len   = ((uint32_t) bytes[offset + 3] << 8U) | (uint32_t) bytes[offset + 4];
        uint32_t record_len = kTlsClientRecordHeaderSize + body_len;
        requireTlsClient(record_len <= len - offset, "TlsClient real flight ended in a partial record body");
        offset += record_len;
        ++count;
    }
    return count;
}

static void recordEvent(tlsclient_lifecycle_context_t *context, char event)
{
    requireTlsClient(context->events_len + 1 < sizeof(context->events), "TlsClient lifecycle event overflow");
    context->events[context->events_len++] = event;
    context->events[context->events_len]   = '\0';
}

static tlsclient_lifecycle_context_t *testContext(tunnel_t *t)
{
    return *(tlsclient_lifecycle_context_t **) tunnelGetState(t);
}

static void fakePrevFinish(tunnel_t *t, line_t *l)
{
    discard l;
    recordEvent(testContext(t), 'D');
}

static void fakeNextFinish(tunnel_t *t, line_t *l)
{
    tlsclient_lifecycle_context_t *context = testContext(t);
    recordEvent(context, 'U');
    if (context->check_owner_on_next_finish)
    {
        requireTlsClient(lineIsAlive(l) && ! lineTunnelIsAttached(l, t->prev) && lineTunnelIsAttached(l, t->prev->prev),
                         "wire Finish lost the owner before its downstream notification");
    }
}

static void fakePrevEst(tunnel_t *t, line_t *l)
{
    tlsclient_lifecycle_context_t *context = testContext(t);
    ++context->downstream_est_count;
    if (context->finish_on_est)
    {
        tunnelCloseFrom(t, l);
    }
}

static void fakeHandshakeReady(tunnel_t *t, line_t *l)
{
    tlsclient_lifecycle_context_t *context = testContext(t);
    ++context->handshake_ready_count;
    if (context->reject_takeover_on_ready)
    {
        tlsclientTunnelRejectTakeover(t->next, l);
        return;
    }
    if (context->begin_takeover_on_ready)
    {
        requireTlsClient(context->pending_raw == NULL, "TlsClient owner received duplicate completion");
        context->begin_takeover_succeeded = tlsclientTunnelBeginTakeoverDrain(t->next, l, &context->pending_raw);
    }
}

static input_result_t fakePayload(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t                        *buf     = inputTake(incoming);
    tlsclient_lifecycle_context_t *context = testContext(t);
    context->saw_payload                   = true;
    bool is_upstream                       = t == context->upstream_tunnel;
    if (! is_upstream && context->coalesced_ticket_server != NULL)
    {
        requireTlsClient(context->begin_takeover_succeeded && context->pending_raw == NULL,
                         "genuine tickets reached the owner before takeover or twice");
        context->pending_raw = buf;
        return kInputReady;
    }
    if (is_upstream)
    {
        requireTlsClient(strchr(context->events, 'U') == NULL, "TlsClient handed off ciphertext after wire Finish");
        ++context->upstream_payload_count;
        if (context->upstream_capture != NULL)
        {
            int len = (int) sbufGetLength(buf);
            requireTlsClient(BIO_write(context->upstream_capture, sbufGetRawPtr(buf), len) == len,
                             "TlsClient test could not capture upstream TLS bytes");
            context->upstream_capture_bytes += (size_t) len;
        }

        /* The client Finished reverses direction. Return the peer's genuine
         * ticket flight through dispatch after the handoff boundary. */
        if (context->append_coalesced_tickets)
        {
            context->append_coalesced_tickets = false;
            requireTlsClient(context->coalesced_ticket_server != NULL && context->takeover_tls != NULL &&
                                 SSL_accept(context->coalesced_ticket_server) == 1 &&
                                 SSL_write(context->coalesced_ticket_server, NULL, 0) == 0,
                             "TlsClient coalesced fixture could not complete and flush the server");

            BIO   *server_wbio = SSL_get_wbio(context->coalesced_ticket_server);
            size_t pending     = BIO_ctrl_pending(server_wbio);
            requireTlsClient(pending > 0 && pending <= UINT32_MAX,
                             "TlsClient coalesced fixture emitted no ticket flight");
            sbuf_t *tickets = pending <= bufferpoolGetSmallBufferSize(lineGetBufferPool(l))
                                  ? bufferpoolGetSmallBuffer(lineGetBufferPool(l))
                                  : bufferpoolGetLargeBuffer(lineGetBufferPool(l));
            requireTlsClient(pending <= sbufGetWritableCapacity(tickets),
                             "TlsClient coalesced ticket flight exceeds its pooled buffer");
            sbufSetLength(tickets, (uint32_t) pending);
            requireTlsClient(BIO_read(server_wbio, sbufGetMutablePtr(tickets), (int) pending) == (int) pending,
                             "TlsClient coalesced fixture could not drain tickets");
            context->coalesced_ticket_records = countCompleteTlsRecords(sbufGetRawPtr(tickets), (uint32_t) pending);
            tunnelPrevDownstreamPayload(t, l, tickets);
        }
    }
    lineReuseBuffer(l, buf);
    if (is_upstream && context->pause_on_upstream_payload)
    {
        context->pause_on_upstream_payload = false;
        tunnelHoldPressure(t, l, true);
    }
    tlsclient_lstate_t *ls = lineGetState(l, context->takeover_tls);
    if (is_upstream && context->finish_source_on_next_payload)
    {
        context->finish_source_on_next_payload = false;
        context->finish_on_est                 = true;
        tunnelPrevDownstreamEst(t, l);
        return kInputReady;
    }
    if (is_upstream && context->pending_drain_mode != 0 && context->upstream_payload_count == 2)
    {
        unsigned mode               = context->pending_drain_mode - 1;
        context->pending_drain_mode = 0;
        requireTlsClient(ls->handshake_completed && tunnelReceiverPayloadPending(context->takeover_tls, l, true),
                         "TLS application replay began before readiness or lost its waiting suffix");
        if (mode == 1)
        {
            tunnelCloseFrom(t, l);
            return kInputReady;
        }

        tunnelHoldPressure(t, l, true);
        tunnelHoldPressure(t, l, true);
        sbuf_t *nested = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
        sbufSetLength(nested, 1);
        sbufWriteUI8(nested, 'C');
        tunnelUpstreamPayload(t->prev, l, nested);
        requireTlsClient(tunnelReceiverPayloadPending(context->takeover_tls, l, true),
                         "TLS reentrant plaintext overtook the active input");

        if (mode >= 4)
        {
            /* B and C are charged independently of pressure reactions.
             * The next record must also include its WW dispatch entry. */
            size_t remaining = kLinePayloadLimit - lineQueuedCost(l, true).charge - lineQueuedCost(l, false).charge;
            const size_t overhead  = sizeof(sbuf_t) + kSbufAllocationAlignment + tunnelQueuedEventSize();
            const uint32_t capacity = (remaining - overhead) & ~(size_t) kCpuLineCacheSizeMin1;
            nested                  = sbufCreate(capacity);
            if (mode == 4)
            {
                sbufSetLength(nested, capacity);
                memorySet(sbufGetMutablePtr(nested), 'X', capacity);
            }
            tunnelUpstreamPayload(t->prev, l, nested);
            requireTlsClient(lineCanStartWork(l, t->prev), "fitting nested allowance was refused");
            nested = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
            sbufSetLength(nested, 1);
            sbufWriteUI8(nested, 'X');
            tunnelUpstreamPayload(t->prev, l, nested);
            requireTlsClient(! lineCanStartWork(l, t->prev), "overflow failed to close admission");
            return kInputReady;
        }
    }
    if (is_upstream && context->finish_downstream_on_next_payload)
    {
        context->finish_downstream_on_next_payload = false;
        tunnelCloseFrom(t, l);
    }
    return kInputReady;
}

static void fakeSourcePause(tunnel_t *t, line_t *l)
{
    tlsclient_lifecycle_context_t *context = testContext(t);
    ++context->source_pause_count;
    if (context->enqueue_on_source_pause)
    {
        context->enqueue_on_source_pause = false;
        sbuf_t *nested                   = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
        sbufSetLength(nested, 1);
        sbufWriteUI8(nested, 'B');
        tunnelUpstreamPayload(t->next, l, nested);
        tunnelHoldPressure(t->next->next, l, true);
        tunnelReleaseInput(t->next->next, l, true);
    }
    if (context->finish_on_source_pause)
    {
        tunnelCloseFrom(t, l);
    }
}

static void fakeSourceResume(tunnel_t *t, line_t *l)
{
    tlsclient_lifecycle_context_t *context = testContext(t);
    ++context->source_resume_count;
    if (context->repause_on_source_resume)
    {
        context->repause_on_source_resume = false;
        tunnelHoldPressure(t->next->next, l, true);
    }
    if (context->finish_on_source_resume)
    {
        tunnelCloseFrom(t, l);
    }
}

enum client_fixture_start
{
    kPrivateTakeover,
    kOrdinaryHandshake,
    kCloseOnHold,
};

static void fixtureStart(tlsclient_lifecycle_fixture_t *fixture, enum client_fixture_start start)
{
    memoryZero(fixture, sizeof(*fixture));

    GSTATE.flag_initialized      = true;
    GSTATE.workers_count         = 1;
    GSTATE.line_close_timeout_ms = 600000;
    fixture->large_master        = masterpoolCreateWithCapacity(8);
    fixture->small_master        = masterpoolCreateWithCapacity(8);
    fixture->medium_master       = masterpoolCreateWithCapacity(8);
    fixture->splice_master       = masterpoolCreateWithCapacity(8);
    fixture->pool                = bufferpoolCreate(fixture->large_master,
                                     fixture->medium_master,
                                     fixture->small_master,
                                     8,
                                     65536,
                                     MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                     1024,
                                     65536,
                                     65536);
    fixture->saved_shortcuts     = GSTATE.shortcut_buffer_pools;
    fixture->shortcut[0]         = fixture->pool;
    GSTATE.shortcut_buffer_pools = fixture->shortcut;

    fixture->worker = (worker_t) {.wid = 0, .buffer_pool = fixture->pool, .loop = wloopCreate(0, fixture->pool, 0)};
    requireTlsClient(fixture->worker.loop != NULL, "client lifecycle worker loop");
    fixture->saved_loops  = GSTATE.shortcut_loops;
    GSTATE.shortcut_loops = &fixture->worker.loop;
    GSTATE.workers  = &fixture->worker;
    testWorkerBindWID(0);

    fixture->ssl_ctx = SSL_CTX_new(TLS_client_method());
    requireTlsClient(fixture->ssl_ctx != NULL, "failed to create TlsClient test SSL_CTX");

    fixture->prev = tunnelCreate(NULL, sizeof(tlsclient_lifecycle_context_t *), 0);
    fixture->tls  = tunnelCreate(NULL, sizeof(tlsclient_tstate_t), sizeof(tlsclient_lstate_t));
    fixture->next = tunnelCreate(NULL, sizeof(tlsclient_lifecycle_context_t *), 0);
    requireTlsClient(fixture->prev != NULL && fixture->tls != NULL && fixture->next != NULL,
                     "failed to create TlsClient lifecycle tunnels");

    tunnelBind(fixture->prev, fixture->tls);
    tunnelBind(fixture->tls, fixture->next);

    *(tlsclient_lifecycle_context_t **) tunnelGetState(fixture->prev) = &fixture->context;
    *(tlsclient_lifecycle_context_t **) tunnelGetState(fixture->next) = &fixture->context;

    fixture->prev->fnFinishD         = fakePrevFinish;
    fixture->prev->fnEstD            = fakePrevEst;
    fixture->prev->fnPayloadD        = fakePayload;
    fixture->next->fnFinishU         = fakeNextFinish;
    fixture->next->fnPayloadU        = fakePayload;
    fixture->context.upstream_tunnel = fixture->next;
    fixture->context.takeover_tls    = fixture->tls;
    if (start == kPrivateTakeover)
        tlsclientTunnelEnableHandshakeTakeover(fixture->tls, fixture->prev, fakeHandshakeReady);
    if (start == kCloseOnHold)
    {
        fixture->context.finish_on_source_pause  = true;
        fixture->context.enqueue_on_source_pause = true;
    }

    fixture->line          = tlsFixtureOpen(fixture->prev, fixture->tls, fixture->next, &fixture->ssl_ctx);
    static twf_flow_probe_t source_probe;
    twfProbeFlow(&source_probe, fixture->prev, fixture->line, true, fakeSourcePause, fakeSourceResume);
    if (start == kCloseOnHold)
        return;
    tlsclient_lstate_t *ls = lineGetState(fixture->line, fixture->tls);
    requireTlsClient(tlsclientConfigureSslForConnect(ls->ssl, "example.com", NULL, 0),
                     "failed to configure TlsClient lifecycle SSL object");
}

static void fixtureInitialize(tlsclient_lifecycle_fixture_t *fixture)
{
    fixtureStart(fixture, kPrivateTakeover);
}

static void fixtureDestroy(tlsclient_lifecycle_fixture_t *fixture)
{
    tlsclient_lstate_t *ls    = lineGetState(fixture->line, fixture->tls);
    const uint8_t      *state = (const uint8_t *) ls;
    for (uint32_t i = 0; i < fixture->tls->lstate_size; ++i)
    {
        requireTlsClient(state[i] == 0, "TlsClient terminal path did not zero line state");
    }

    twfReleaseObservedLine(fixture->line);
    tunnelDispatchQuiesce(getCurrentWorker());
    tunnelDispatchDrain(getCurrentWorker());
    twfChainDestroy(fixture->tls->chain);
    wloopDestroy(&fixture->worker.loop);
    GSTATE.shortcut_loops = fixture->saved_loops;
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->tls);
    tunnelDestroy(fixture->next);
    SSL_CTX_free(fixture->ssl_ctx);

    testWorkerUnbindWID();
    GSTATE.flag_initialized      = false;
    GSTATE.workers               = NULL;
    GSTATE.shortcut_buffer_pools = fixture->saved_shortcuts;

    bufferpoolDestroy(fixture->pool);
    masterpoolMakeEmpty(fixture->large_master);
    masterpoolMakeEmpty(fixture->small_master);
    masterpoolMakeEmpty(fixture->medium_master);
    masterpoolMakeEmpty(fixture->splice_master);
    masterpoolDestroy(fixture->large_master);
    masterpoolDestroy(fixture->small_master);
    masterpoolDestroy(fixture->medium_master);
    masterpoolDestroy(fixture->splice_master);
}

static void runClientOutput(tlsclient_lifecycle_fixture_t *fixture)
{
    tlsclient_lstate_t *ls = lineGetState(fixture->line, fixture->tls);
    for (unsigned i = 0; i < 32 && tunnelWakePending(&ls->output_wake); ++i)
        requireTlsClient(wloopProcessEvents(fixture->worker.loop, 0) >= 0, "TLS output wake");
    requireTlsClient(! tunnelWakePending(&ls->output_wake), "TLS output wake did not settle");
}

static void requireScenario(tlsclient_lifecycle_fixture_t *fixture, const char *expected_events)
{
    if (strcmp(fixture->context.events, expected_events) != 0)
        fprintf(stderr, "expected terminal events %s, got %s\n", expected_events, fixture->context.events);
    requireTlsClient(strcmp(fixture->context.events, expected_events) == 0,
                     "TlsClient terminal callback ordering mismatch");
    requireTlsClient(! fixture->context.saw_payload, "TlsClient terminal path emitted payload");
}

static void testUpstreamFinishIsDirectional(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);
    tunnelCloseFrom(fixture.prev, fixture.line);
    requireScenario(&fixture, "U");
    fixtureDestroy(&fixture);
}

static void testDownstreamFinishIsDirectional(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);
    tunnelCloseFrom(fixture.next, fixture.line);
    requireScenario(&fixture, "D");
    fixtureDestroy(&fixture);
}

static void testFatalCloseFinishesUpstreamThenDownstream(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);
    tlsclientCloseLineBidirectional(fixture.tls, fixture.line);
    requireScenario(&fixture, "UD");
    fixtureDestroy(&fixture);
}

static void testFatalCloseKeepsOwnerThroughFirstFinish(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);
    fixture.context.check_owner_on_next_finish = true;
    tlsclientCloseLineBidirectional(fixture.tls, fixture.line);
    requireScenario(&fixture, "UD");
    requireTlsClient(! lineIsAlive(fixture.line), "TlsClient fatal close retained the owner");
    fixtureDestroy(&fixture);
}

static void testHandshakeTakeoverFinishStaysPayloadFree(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);

    tlsclient_lstate_t *ls  = lineGetState(fixture.line, fixture.tls);
    ls->handshake_completed = true;
    sbuf_t *pending_raw     = NULL;
    requireTlsClient(tlsclientTunnelDeinitAfterHandshake(fixture.tls, fixture.line, &pending_raw),
                     "TlsClient handshake takeover deinit failed");
    requireTlsClient(pending_raw == NULL, "TlsClient handshake takeover unexpectedly drained raw bytes");
    requireTlsClient(ls->resources_released && ls->takeover_phase == kTlsClientTakeoverPassthrough,
                     "TlsClient handshake takeover did not enter passthrough mode");

    tunnelCloseFrom(fixture.prev, fixture.line);
    requireScenario(&fixture, "U");
    fixtureDestroy(&fixture);
}

static void testRetainedDrainStateIsDestroyedOnFinish(void)
{
    static const uint8_t          partial_record[] = {SSL3_RT_APPLICATION_DATA, 0x03, 0x03};
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);

    tunnelDownstreamPayload(fixture.tls, fixture.line, makeBytes(&fixture, partial_record, sizeof(partial_record)));
    requireTlsClient(tunnelInputBytes(fixture.tls, fixture.line, false) == sizeof(partial_record),
                     "TlsClient did not retain an incomplete takeover record");
    tunnelCloseFrom(fixture.prev, fixture.line);
    requireScenario(&fixture, "U");
    fixtureDestroy(&fixture);

    fixtureInitialize(&fixture);
    tunnelDownstreamPayload(fixture.tls, fixture.line, makeBytes(&fixture, partial_record, sizeof(partial_record)));
    tunnelCloseFrom(fixture.next, fixture.line);
    requireTlsClient(fixture.line->aborting && ! fixture.context.events_len &&
                         ! tunnelInputHasItem(fixture.tls, fixture.line, false),
                     "TlsClient accepted or leaked a truncated takeover record at wire EOF");
    fixtureDestroy(&fixture);
}

static void testPausedShapedFinishIsSynchronous(void)
{
    static const uint8_t          wire_record[] = {SSL3_RT_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x01, 0x5a};
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);

    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    ls->tunnel             = fixture.tls;
    ls->line               = fixture.line;
    tlsrecordshapingOutputQueueInitialize(&ls->shaping_output, fixture.pool);
    requireTlsClient(tlsrecordshapingOutputQueuePushMetadata(&ls->shaping_output, 1000),
                     "TlsClient paused Finish fixture could not queue shaping metadata");

    char queue_error[kTlsRecordShapingErrorSize];
    requireTlsClient(tlsrecordshapingOutputQueueFeed(
                         &ls->shaping_output, makeBytes(&fixture, wire_record, sizeof(wire_record)), 0, queue_error) &&
                         tlsrecordshapingOutputQueueFinishFeed(&ls->shaping_output, queue_error) &&
                         ! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output),
                     "TlsClient paused Finish fixture could not queue shaped ciphertext");

    tunnelHoldPressure(fixture.next, fixture.line, true);
    fixture.context.pause_on_upstream_payload = true;
    tunnelCloseFrom(fixture.prev, fixture.line);

    requireTlsClient(strcmp(fixture.context.events, "U") == 0 && fixture.context.upstream_payload_count == 1 &&
                         fixture.context.source_pause_count == 1 && fixture.context.source_resume_count == 0,
                     "TlsClient final shaped drain stalled on Pause, duplicated Finish or reflected toward its sender");
    fixtureDestroy(&fixture);
}

static sbuf_t *makeBytes(tlsclient_lifecycle_fixture_t *fixture, const uint8_t *bytes, uint32_t len)
{
    sbuf_t *buf = len <= bufferpoolGetSmallBufferSize(fixture->pool) ? bufferpoolGetSmallBuffer(fixture->pool)
                                                                     : bufferpoolGetLargeBuffer(fixture->pool);
    requireTlsClient(len <= sbufGetWritableCapacity(buf), "TlsClient test buffer is too small");
    sbufSetLength(buf, len);
    if (len > 0)
    {
        memoryCopy(sbufGetMutablePtr(buf), bytes, len);
    }
    return buf;
}

/* Drive the record parser through the real TLS input slot. Each synchronous
 * probe extracts at most one record and leaves the rest in WW. */
static struct
{
    sbuf_t *record;
    bool    complete;
    bool    invalid;
} takeover_probe;

static input_result_t probeTakeoverRecord(tunnel_t *t, line_t *l, input_t *input)
{
    discard         t;
    discard         l;
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    takeover_probe.complete = tlsclientTakeoverTryReadRecord(stream, &takeover_probe.record, &takeover_probe.invalid);
    return kInputReady;
}

static bool extractRecord(tlsclient_lifecycle_fixture_t *fixture, sbuf_t *arrival, sbuf_t **record, bool *invalid)
{
    memoryZero(&takeover_probe, sizeof(takeover_probe));
    fixture->tls->fnPayloadD = probeTakeoverRecord;
    tunnelDownstreamPayload(fixture->tls, fixture->line, arrival ? arrival : makeBytes(fixture, NULL, 0));
    fixture->tls->fnPayloadD = tlsclientTunnelDownstreamPayload;
    *record                  = takeover_probe.record;
    *invalid                 = takeover_probe.invalid;
    return takeover_probe.complete;
}

static void testTakeoverAccumulatorSplitsAndCoalescesRecords(void)
{
    static const uint8_t records[] = {
        SSL3_RT_HANDSHAKE,
        0x03,
        0x03,
        0x00,
        0x03,
        0xaa,
        0xbb,
        0xcc,
        SSL3_RT_APPLICATION_DATA,
        0x03,
        0x03,
        0x00,
        0x02,
        0x11,
        0x22,
    };

    for (uint32_t split = 1; split < 8; ++split)
    {
        tlsclient_lifecycle_fixture_t fixture;
        fixtureInitialize(&fixture);
        sbuf_t *record  = NULL;
        bool    invalid = false;
        requireTlsClient(! extractRecord(&fixture, makeBytes(&fixture, records, split), &record, &invalid) &&
                             record == NULL && ! invalid,
                         "TlsClient extracted a partial takeover record");

        requireTlsClient(extractRecord(&fixture, makeBytes(&fixture, records + split, 8U - split), &record, &invalid) &&
                             ! invalid && record != NULL,
                         "TlsClient did not extract a complete fragmented takeover record");
        requireTlsClient(sbufGetLength(record) == 8 && memcmp(sbufGetRawPtr(record), records, 8) == 0,
                         "TlsClient changed fragmented takeover record bytes");
        lineReuseBuffer(fixture.line, record);

        tunnelCloseFrom(fixture.next, fixture.line);
        fixtureDestroy(&fixture);
    }

    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);

    sbuf_t *first   = NULL;
    sbuf_t *second  = NULL;
    bool    invalid = false;
    requireTlsClient(extractRecord(&fixture, makeBytes(&fixture, records, sizeof(records)), &first, &invalid) &&
                         ! invalid,
                     "TlsClient did not extract first coalesced record");
    requireTlsClient(tunnelInputBytes(fixture.tls, fixture.line, false) == 7,
                     "TlsClient consumed beyond first coalesced record boundary");
    requireTlsClient(extractRecord(&fixture, NULL, &second, &invalid) && ! invalid,
                     "TlsClient did not extract second coalesced record");
    requireTlsClient(sbufGetLength(first) == 8 && sbufGetLength(second) == 7 &&
                         memcmp(sbufGetRawPtr(first), records, 8) == 0 &&
                         memcmp(sbufGetRawPtr(second), records + 8, 7) == 0,
                     "TlsClient coalesced record extraction changed bytes or lengths");
    requireTlsClient(! tunnelInputHasItem(fixture.tls, fixture.line, false),
                     "TlsClient left bytes after complete coalesced records");
    lineReuseBuffer(fixture.line, first);
    lineReuseBuffer(fixture.line, second);
    tunnelCloseFrom(fixture.next, fixture.line);
    fixtureDestroy(&fixture);
}

static struct
{
    int  level;
    char message[512];
} tlsLogs[8];
static unsigned tlsLogCount;

static void captureTlsLog(int level, const char *message, int length)
{
    requireTlsClient(tlsLogCount < ARRAY_SIZE(tlsLogs), "too many TLS diagnostics");
    requireTlsClient(length > 0 && (size_t) length < sizeof(tlsLogs[0].message), "unexpected TLS diagnostic length");
    tlsLogs[tlsLogCount].level = level;
    memoryCopy(tlsLogs[tlsLogCount].message, message, (size_t) length);
    tlsLogs[tlsLogCount].message[length] = '\0';
    ++tlsLogCount;
}

static void startTlsLogCapture(void)
{
    logger_t *logger = createNetworkLogger(NULL, false);
    requireTlsClient(logger != NULL, "failed to create TLS diagnostic logger");
    loggerSetHandler(logger, captureTlsLog);
    loggerSetLevel(logger, LOG_LEVEL_DEBUG);
    loggerSetFormat(logger, "%s");
    tlsLogCount = 0;
}

static void requireTlsLog(int level, const char *text)
{
    for (unsigned i = 0; i < tlsLogCount; ++i)
        if (tlsLogs[i].level == level && strstr(tlsLogs[i].message, text) != NULL)
            return;
    requireTlsClient(false, text);
}

static void testTakeoverAccumulatorRejectsInvalidHeader(void)
{
    static const uint8_t          invalid_record[] = {0x19, 0x03, 0x03, 0x00, 0x01, 0x00};
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);

    sbuf_t *record  = NULL;
    bool    invalid = false;
    requireTlsClient(
        ! extractRecord(&fixture, makeBytes(&fixture, invalid_record, sizeof(invalid_record)), &record, &invalid) &&
            invalid && record == NULL,
        "TlsClient accepted an invalid takeover record type");
    requireTlsClient(tunnelInputBytes(fixture.tls, fixture.line, false) == sizeof(invalid_record),
                     "TlsClient consumed invalid takeover bytes before failure cleanup");

    startTlsLogCapture();
    tunnelDownstreamPayload(fixture.tls, fixture.line, makeBytes(&fixture, NULL, 0));
    networkloggerDestroy();
    requireScenario(&fixture, "DU");
    requireTlsClient(tlsLogCount == 2, "invalid takeover header must emit one warning and one debug summary");
    requireTlsLog(LOG_LEVEL_WARN, "invalid TLS record header");
    requireTlsLog(LOG_LEVEL_DEBUG, "downstream TLS processing failed");
    fixtureDestroy(&fixture);
}

static void testDrainModeBypassesTlsInBothDirections(void)
{
    static const uint8_t raw[] = {0x17, 0x03, 0x03, 0x00, 0x00};

    tlsclient_lifecycle_fixture_t upstream;
    fixtureInitialize(&upstream);
    tlsclient_lstate_t *up_ls  = lineGetState(upstream.line, upstream.tls);
    up_ls->handshake_completed = true;
    up_ls->takeover_phase      = kTlsClientTakeoverDrain;
    tunnelUpstreamPayload(upstream.tls, upstream.line, makeBytes(&upstream, raw, sizeof(raw)));
    requireTlsClient(upstream.context.saw_payload, "TlsClient drain mode passed owner-formatted bytes to SSL_write");
    tunnelCloseFrom(upstream.next, upstream.line);
    fixtureDestroy(&upstream);

    tlsclient_lifecycle_fixture_t downstream;
    fixtureInitialize(&downstream);
    tlsclient_lstate_t *down_ls  = lineGetState(downstream.line, downstream.tls);
    down_ls->handshake_completed = true;
    down_ls->takeover_phase      = kTlsClientTakeoverDrain;
    tunnelDownstreamPayload(downstream.tls, downstream.line, makeBytes(&downstream, raw, sizeof(raw)));
    requireTlsClient(downstream.context.saw_payload,
                     "TlsClient drain mode did not forward raw cover bytes to its owner");
    tunnelCloseFrom(downstream.next, downstream.line);
    fixtureDestroy(&downstream);
}

static bool transferBio(BIO *source, BIO *destination)
{
    uint8_t bytes[4096];
    while (BIO_ctrl_pending(source) > 0)
    {
        int n = BIO_read(source, bytes, sizeof(bytes));
        if (n <= 0 || BIO_write(destination, bytes, n) != n)
        {
            return false;
        }
    }
    return true;
}

static bool driveTls13Handshake(SSL *client, SSL *server)
{
    bool client_done = false;
    bool server_done = false;

    for (uint32_t step = 0; step < 1000; ++step)
    {
        if (! client_done)
        {
            int n = SSL_connect(client);
            if (n == 1)
            {
                client_done = true;
            }
            else
            {
                int error = SSL_get_error(client, n);
                if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
                {
                    return false;
                }
            }
        }
        if (! transferBio(SSL_get_wbio(client), SSL_get_rbio(server)))
        {
            return false;
        }

        if (! server_done)
        {
            int n = SSL_accept(server);
            if (n == 1)
            {
                server_done = true;
            }
            else
            {
                int error = SSL_get_error(server, n);
                if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
                {
                    return false;
                }
            }
        }
        if (! transferBio(SSL_get_wbio(server), SSL_get_rbio(client)))
        {
            return false;
        }

        if (client_done && server_done)
        {
            return true;
        }
    }
    return false;
}

static sbuf_t *drainBioToBuffer(tlsclient_lifecycle_fixture_t *fixture, BIO *bio)
{
    size_t pending = BIO_ctrl_pending(bio);
    if (pending == 0 || pending > UINT32_MAX)
    {
        return NULL;
    }

    sbuf_t *buf = pending <= bufferpoolGetSmallBufferSize(fixture->pool) ? bufferpoolGetSmallBuffer(fixture->pool)
                                                                         : bufferpoolGetLargeBuffer(fixture->pool);
    requireTlsClient(pending <= sbufGetWritableCapacity(buf), "TlsClient test TLS flight exceeded the pooled buffer");
    sbufSetLength(buf, (uint32_t) pending);
    requireTlsClient(BIO_read(bio, sbufGetMutablePtr(buf), (int) pending) == (int) pending,
                     "TlsClient test could not drain a TLS flight");
    return buf;
}

static bool consumeRawFlight(tlsclient_lifecycle_fixture_t *fixture, sbuf_t *flight)
{
    if (flight == NULL)
    {
        return true;
    }

    while (flight || tunnelInputHasItem(fixture->tls, fixture->line, false))
    {
        sbuf_t *record  = NULL;
        bool    invalid = false;
        if (! extractRecord(fixture, flight, &record, &invalid) || invalid || record == NULL)
        {
            return false;
        }
        flight = NULL;
        if (tlsclientTunnelConsumePostHandshakeRecord(fixture->tls, fixture->line, record) !=
            kTlsClientPostHandshakeNeedMore)
        {
            return false;
        }
    }
    return true;
}

typedef struct tlsclient_real_flight_stats_s
{
    uint32_t records;
    uint32_t split_boundaries;
} tlsclient_real_flight_stats_t;

/*
 * Feed a real encrypted flight through the raw-record accumulator one byte at
 * a time. For a record of N bytes, this exercises all N-1 possible non-empty
 * transport split boundaries and proves no prefix is released early.
 */
static tlsclient_real_flight_stats_t consumeRealFlightAtEveryByteBoundary(tlsclient_lifecycle_fixture_t *fixture,
                                                                          sbuf_t                        *flight)
{
    tlsclient_real_flight_stats_t stats = {0};
    if (flight == NULL)
    {
        return stats;
    }

    const uint8_t      *bytes      = sbufGetRawPtr(flight);
    uint32_t            flight_len = sbufGetLength(flight);
    uint32_t            offset     = 0;

    while (offset < flight_len)
    {
        requireTlsClient(flight_len - offset >= kTlsClientRecordHeaderSize,
                         "TlsClient byte-split flight has a partial header");
        uint32_t body_len   = ((uint32_t) bytes[offset + 3] << 8U) | (uint32_t) bytes[offset + 4];
        uint32_t record_len = kTlsClientRecordHeaderSize + body_len;
        requireTlsClient(record_len <= flight_len - offset && bytes[offset] == SSL3_RT_APPLICATION_DATA,
                         "TlsClient byte-split fixture expected a complete protected TLS 1.3 record");

        for (uint32_t i = 0; i < record_len; ++i)
        {
            sbuf_t *record   = NULL;
            bool    invalid  = false;
            bool    complete = extractRecord(fixture, makeBytes(fixture, bytes + offset + i, 1), &record, &invalid);
            if (i + 1U < record_len)
            {
                requireTlsClient(! complete && ! invalid && record == NULL,
                                 "TlsClient released a real TLS 1.3 record before its final byte");
                ++stats.split_boundaries;
                continue;
            }

            requireTlsClient(complete && ! invalid && record != NULL && sbufGetLength(record) == record_len &&
                                 memcmp(sbufGetRawPtr(record), bytes + offset, record_len) == 0,
                             "TlsClient changed a byte-split real TLS 1.3 record");
            requireTlsClient(tlsclientTunnelConsumePostHandshakeRecord(fixture->tls, fixture->line, record) ==
                                 kTlsClientPostHandshakeNeedMore,
                             "TlsClient rejected a byte-split real post-handshake record");
        }

        offset += record_len;
        ++stats.records;
    }

    requireTlsClient(! tunnelInputHasItem(fixture->tls, fixture->line, false),
                     "TlsClient left bytes after byte-split real records");
    lineReuseBuffer(fixture->line, flight);
    return stats;
}

static SSL *createTls13Server(SSL_CTX **server_ctx_out, size_t tickets)
{
    SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
    requireTlsClient(server_ctx != NULL && SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION) == 1 &&
                         SSL_CTX_set_max_proto_version(server_ctx, TLS1_3_VERSION) == 1 &&
                         SSL_CTX_set_num_tickets(server_ctx, tickets) == 1 &&
                         SSL_CTX_use_certificate_chain_file(server_ctx, REALITY_TEST_CERT_FILE) == 1 &&
                         SSL_CTX_use_PrivateKey_file(server_ctx, REALITY_TEST_KEY_FILE, SSL_FILETYPE_PEM) == 1 &&
                         SSL_CTX_check_private_key(server_ctx) == 1,
                     "failed to configure TlsClient test TLS 1.3 server");

    SSL *server      = SSL_new(server_ctx);
    BIO *server_rbio = BIO_new(BIO_s_mem());
    BIO *server_wbio = BIO_new(BIO_s_mem());
    requireTlsClient(server != NULL && server_rbio != NULL && server_wbio != NULL,
                     "failed to allocate TlsClient test TLS 1.3 server state");
    BIO_set_mem_eof_return(server_rbio, -1);
    BIO_set_mem_eof_return(server_wbio, -1);
    SSL_set_bio(server, server_rbio, server_wbio);
    SSL_set_accept_state(server);
    *server_ctx_out = server_ctx;
    return server;
}

static bool completeServerHandshake(SSL *server)
{
    for (uint32_t step = 0; step < 16; ++step)
    {
        int n = SSL_accept(server);
        if (n == 1)
        {
            return true;
        }
        int error = SSL_get_error(server, n);
        if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
        {
            return false;
        }
        if (error == SSL_ERROR_WANT_READ && BIO_ctrl_pending(SSL_get_rbio(server)) == 0)
        {
            return false;
        }
    }
    return false;
}

static void testServerTicketsFollowQueuedClientFinished(void)
{
    static const size_t ticket_counts[] = {1, 3};
    for (size_t ticket_index = 0; ticket_index < sizeof(ticket_counts) / sizeof(ticket_counts[0]); ++ticket_index)
    {
        size_t                        ticket_count = ticket_counts[ticket_index];
        tlsclient_lifecycle_fixture_t fixture;
        fixtureInitialize(&fixture);
        SSL_CTX *server_ctx = NULL;
        SSL     *server     = createTls13Server(&server_ctx, ticket_count);
        requireTlsClient(SSL_set_max_send_fragment(server, 512) == 1,
                         "failed to bound coalesced TlsClient server records");
        tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
        BIO_set_mem_eof_return(ls->rbio, -1);
        BIO_set_mem_eof_return(ls->wbio, -1);
        requireTlsClient(SSL_set_min_proto_version(ls->ssl, TLS1_3_VERSION) == 1 &&
                             SSL_set_max_proto_version(ls->ssl, TLS1_3_VERSION) == 1,
                         "failed to restrict coalesced TlsClient fixture to TLS 1.3");

        int n = SSL_connect(ls->ssl);
        requireTlsClient(n < 0 && SSL_get_error(ls->ssl, n) == SSL_ERROR_WANT_READ &&
                             transferBio(ls->wbio, SSL_get_rbio(server)),
                         "coalesced TlsClient fixture did not produce ClientHello");
        n                = SSL_accept(server);
        int server_error = SSL_get_error(server, n);
        requireTlsClient(n < 0 && (server_error == SSL_ERROR_WANT_READ || server_error == SSL_ERROR_WANT_WRITE),
                         "coalesced TlsClient fixture did not produce the server Finished flight");
        sbuf_t *server_finished_flight = drainBioToBuffer(&fixture, SSL_get_wbio(server));
        requireTlsClient(server_finished_flight != NULL &&
                             countCompleteTlsRecords(sbufGetRawPtr(server_finished_flight),
                                                     sbufGetLength(server_finished_flight)) > 1,
                         "coalesced TlsClient fixture did not retain distinct handshake records");

        tunnelDownstreamEst(fixture.tls, fixture.line);
        tunnelDownstreamEst(fixture.tls, fixture.line);
        requireTlsClient(fixture.context.downstream_est_count == 2 && fixture.context.handshake_ready_count == 0,
                         "takeover did not forward both transport Est notifications before TLS completion");
        fixture.context.begin_takeover_on_ready  = true;
        fixture.context.upstream_capture         = SSL_get_rbio(server);
        fixture.context.coalesced_ticket_server  = server;
        fixture.context.append_coalesced_tickets = true;
        tunnelDownstreamPayload(fixture.tls, fixture.line, server_finished_flight);

        requireTlsClient(lineIsAlive(fixture.line) && fixture.context.handshake_ready_count == 1 &&
                             fixture.context.downstream_est_count == 2 && fixture.context.begin_takeover_succeeded &&
                             ! fixture.context.append_coalesced_tickets,
                         "TlsClient did not publish one takeover boundary for the coalesced callback");
        requireTlsClient(fixture.context.coalesced_ticket_records == (ticket_count == 1 ? 1U : 2U),
                         "TlsClient coalesced fixture did not generate the expected distinct ticket records");
        requireTlsClient(fixture.context.pending_raw != NULL &&
                             countCompleteTlsRecords(sbufGetRawPtr(fixture.context.pending_raw),
                                                     sbufGetLength(fixture.context.pending_raw)) ==
                                 fixture.context.coalesced_ticket_records &&
                             ! tunnelInputHasItem(fixture.tls, fixture.line, false),
                         "TlsClient did not stop at Finished and return all coalesced ticket records");

        tlsclient_real_flight_stats_t stats =
            consumeRealFlightAtEveryByteBoundary(&fixture, fixture.context.pending_raw);
        fixture.context.pending_raw = NULL;
        requireTlsClient(stats.records == fixture.context.coalesced_ticket_records &&
                             stats.split_boundaries >= stats.records,
                         "TlsClient did not consume every coalesced ticket as a distinct real record");
        requireTlsClient(tlsclientTunnelCompleteTakeover(fixture.tls, fixture.line) && ls->resources_released &&
                             ls->takeover_phase == kTlsClientTakeoverPassthrough,
                         "TlsClient did not complete the coalesced-ticket takeover");

        SSL_free(server);
        SSL_CTX_free(server_ctx);
        tunnelCloseFrom(fixture.next, fixture.line);
        fixtureDestroy(&fixture);
    }
}

static SSL *enterRealTls13Drain(tlsclient_lifecycle_fixture_t *fixture, SSL_CTX **server_ctx_out)
{
    SSL                *server = createTls13Server(server_ctx_out, 0);
    tlsclient_lstate_t *ls     = lineGetState(fixture->line, fixture->tls);
    BIO_set_mem_eof_return(ls->rbio, -1);
    BIO_set_mem_eof_return(ls->wbio, -1);
    requireTlsClient(SSL_set_min_proto_version(ls->ssl, TLS1_3_VERSION) == 1 &&
                         SSL_set_max_proto_version(ls->ssl, TLS1_3_VERSION) == 1 &&
                         driveTls13Handshake(ls->ssl, server),
                     "failed to establish TlsClient failure-path TLS 1.3 peer");

    sbuf_t *tail            = drainBioToBuffer(fixture, ls->rbio);
    ls->handshake_completed = true;

    sbuf_t *pending_raw = NULL;
    requireTlsClient(tlsclientTunnelBeginTakeoverDrain(fixture->tls, fixture->line, &pending_raw) && ! pending_raw &&
                         consumeRawFlight(fixture, tail),
                     "failed to enter TlsClient failure-path drain phase");
    fixture->context.upstream_capture       = SSL_get_rbio(server);
    fixture->context.saw_payload            = false;
    fixture->context.upstream_payload_count = 0;
    return server;
}

static tlsclient_post_handshake_result_t consumeSingleRealRecord(tlsclient_lifecycle_fixture_t *fixture, sbuf_t *record)
{
    requireTlsClient(record != NULL && sbufGetLength(record) >= kTlsClientRecordHeaderSize,
                     "TlsClient test peer did not emit a TLS record");
    const uint8_t *bytes        = (const uint8_t *) sbufGetRawPtr(record);
    uint32_t       declared_len = ((uint32_t) bytes[3] << 8U) | (uint32_t) bytes[4];
    requireTlsClient(sbufGetLength(record) == kTlsClientRecordHeaderSize + declared_len,
                     "TlsClient test expected one complete TLS record");
    tlsclient_post_handshake_result_t result =
        tlsclientTunnelConsumePostHandshakeRecord(fixture->tls, fixture->line, record);
    if (result != kTlsClientPostHandshakeNeedMore && lineCanStartWork(fixture->line, fixture->prev))
        tunnelCloseFrom(fixture->prev, fixture->line);
    return result;
}

static void testOrdinaryPeerCloseNotify(bool corrupt, bool verbose)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureStart(&fixture, kOrdinaryHandshake);
    tlsclient_lstate_t *ls         = lineGetState(fixture.line, fixture.tls);
    ls->verbose                    = verbose;
    SSL_CTX *server_ctx            = NULL;
    SSL     *server                = createTls13Server(&server_ctx, 0);
    requireTlsClient(driveTls13Handshake(ls->ssl, server), "ordinary TLS peer handshake failed");
    ls->handshake_completed = true;
    tunnelReleaseUpstreamInput(fixture.tls, fixture.line);
    requireTlsClient(SSL_shutdown(server) == 0, "ordinary TLS peer could not send close_notify");
    sbuf_t *alert = drainBioToBuffer(&fixture, SSL_get_wbio(server));
    requireTlsClient(alert != NULL, "ordinary peer close_notify is missing");
    if (corrupt)
        sbufGetMutablePtr(alert)[sbufGetLength(alert) - 1] ^= 1U;

    startTlsLogCapture();
    tunnelDownstreamPayload(fixture.tls, fixture.line, alert);
    networkloggerDestroy();

    requireScenario(&fixture, corrupt ? "" : "DU");
    requireTlsClient(fixture.line->aborting == corrupt, "TLS failure did not preserve the terminal outcome");
    requireTlsClient(! lineIsAlive(fixture.line), "peer close did not finish its owner synchronously");
    if (corrupt)
    {
        requireTlsLog(LOG_LEVEL_WARN, "TLS record read failed");
        requireTlsLog(LOG_LEVEL_DEBUG, "downstream TLS processing failed");
        if (verbose)
            requireTlsLog(LOG_LEVEL_DEBUG, "BoringSSL State");
        // The fresh worker also reports its first Abort after TLS cleanup.
        requireTlsLog(LOG_LEVEL_WARN, " abort=");
        requireTlsClient(tlsLogCount == (verbose ? 4U : 3U), "unexpected or duplicate TLS read diagnostics");
    }
    else
    {
        requireTlsClient(tlsLogCount == 0, "clean close_notify must remain quiet");
    }
    SSL_free(server);
    SSL_CTX_free(server_ctx);
    fixtureDestroy(&fixture);
}

static void testInputBioLimitWarning(bool handshake_completed)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureStart(&fixture, kOrdinaryHandshake);
    tlsclient_lstate_t *ls         = lineGetState(fixture.line, fixture.tls);
    ls->handshake_completed        = handshake_completed;
    if (handshake_completed)
        tunnelReleaseUpstreamInput(fixture.tls, fixture.line);
    sbuf_t *input                  = sbufCreate(kTlsBufferBioMaxBytes + 1);
    sbufSetLength(input, kTlsBufferBioMaxBytes + 1);

    startTlsLogCapture();
    tunnelDownstreamPayload(fixture.tls, fixture.line, input);
    networkloggerDestroy();

    /* Withdrawal at a sealed edge cannot wake the source. */
    requireScenario(&fixture, handshake_completed ? "" : "DU");
    requireTlsClient(fixture.context.source_pause_count == 1 &&
                         fixture.context.source_resume_count == handshake_completed,
                     "ordinary TLS did not settle the startup hold exactly once");
    requireTlsClient(fixture.line->aborting == handshake_completed,
                     "TLS failure did not preserve the terminal outcome");
    if (handshake_completed)
        requireTlsLog(LOG_LEVEL_WARN, " abort=");
    requireTlsClient(tlsLogCount == (handshake_completed ? 3U : 2U),
                     "input BIO limit must emit a TLS warning and debug summary plus a line report only on Abort");
    requireTlsLog(LOG_LEVEL_WARN, "TLS input BIO limit exceeded");
    requireTlsLog(LOG_LEVEL_DEBUG, "downstream TLS processing failed");
    fixtureDestroy(&fixture);
}

static sbuf_t *getServerHandshakeFlight(tlsclient_lifecycle_fixture_t *fixture, SSL *server)
{
    tlsclient_lstate_t *ls = lineGetState(fixture->line, fixture->tls);
    int                 n  = SSL_connect(ls->ssl);
    requireTlsClient(n < 0 && SSL_get_error(ls->ssl, n) == SSL_ERROR_WANT_READ &&
                         transferBio(ls->wbio, SSL_get_rbio(server)),
                     "TLS fixture did not send ClientHello");
    n = SSL_accept(server);
    requireTlsClient(n < 0 && SSL_get_error(server, n) == SSL_ERROR_WANT_READ,
                     "TLS server did not produce its handshake flight");
    sbuf_t *flight = drainBioToBuffer(fixture, SSL_get_wbio(server));
    requireTlsClient(flight != NULL, "TLS server flight missing");
    return flight;
}

static void testRejectedTakeoverClosesBothSides(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);
    SSL_CTX *server_ctx                      = NULL;
    SSL     *server                          = createTls13Server(&server_ctx, 0);
    fixture.context.reject_takeover_on_ready = true;
    fixture.context.upstream_capture         = SSL_get_rbio(server);
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, getServerHandshakeFlight(&fixture, server));
    requireTlsClient(! lineIsAlive(fixture.line) && fixture.context.handshake_ready_count == 1 &&
                         strcmp(fixture.context.events, "DU") == 0 && completeServerHandshake(server),
                     "rejected takeover lost the admitted Finished flight or a terminal direction");
    SSL_free(server);
    SSL_CTX_free(server_ctx);
    fixtureDestroy(&fixture);
}

static void testCertificateFailureLog(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureStart(&fixture, kOrdinaryHandshake);
    tlsclient_lstate_t *ls                    = lineGetState(fixture.line, fixture.tls);
    SSL_CTX *server_ctx            = NULL;
    SSL     *server                = createTls13Server(&server_ctx, 0);

    /* The fixture's empty trust store rejects the test server's certificate. */
    SSL_set_verify(ls->ssl, SSL_VERIFY_PEER, NULL);
    sbuf_t *flight = getServerHandshakeFlight(&fixture, server);

    startTlsLogCapture();
    tunnelDownstreamPayload(fixture.tls, fixture.line, flight);
    runClientOutput(&fixture);
    networkloggerDestroy();

    requireScenario(&fixture, "DU");
    requireTlsClient(fixture.context.source_pause_count == 1 && fixture.context.source_resume_count == 0,
                     "certificate refusal restarted a closed producer");
    requireTlsLog(LOG_LEVEL_ERROR, "certificate verification failed");
    requireTlsLog(LOG_LEVEL_DEBUG, "downstream TLS processing failed");
    SSL_free(server);
    SSL_CTX_free(server_ctx);
    fixtureDestroy(&fixture);
}

static void testPostHandshakeCloseNotifyClosesDirectly(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);
    SSL_CTX *server_ctx = NULL;
    SSL     *server     = enterRealTls13Drain(&fixture, &server_ctx);

    requireTlsClient(SSL_shutdown(server) == 0, "TlsClient test peer did not emit TLS 1.3 close_notify");
    startTlsLogCapture();
    tlsclient_post_handshake_result_t result =
        consumeSingleRealRecord(&fixture, drainBioToBuffer(&fixture, SSL_get_wbio(server)));
    networkloggerDestroy();
    requireTlsClient(tlsLogCount == 0, "takeover close_notify must remain quiet");
    requireTlsClient(result == kTlsClientPostHandshakeClose,
                     "TlsClient did not classify peer close_notify as a clean cover close");
    requireScenario(&fixture, "U");
    requireTlsClient(fixture.context.upstream_payload_count == 0,
                     "TlsClient answered peer close_notify during authenticated handoff");

    SSL_free(server);
    SSL_CTX_free(server_ctx);
    fixtureDestroy(&fixture);
}

static void testPostHandshakeCorruptionClosesFatally(void)
{
    static const uint8_t          cover_application[] = "corrupt this cover record";
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);
    SSL_CTX *server_ctx = NULL;
    SSL     *server     = enterRealTls13Drain(&fixture, &server_ctx);

    requireTlsClient(SSL_write(server, cover_application, sizeof(cover_application)) == (int) sizeof(cover_application),
                     "TlsClient test peer did not emit cover application data");
    sbuf_t *record = drainBioToBuffer(&fixture, SSL_get_wbio(server));
    requireTlsClient(record != NULL && sbufGetLength(record) > kTlsClientRecordHeaderSize,
                     "TlsClient test peer emitted an invalid cover application record");
    uint8_t *record_bytes = (uint8_t *) sbufGetMutablePtr(record);
    record_bytes[sbufGetLength(record) - 1] ^= 0x80U;

    startTlsLogCapture();
    requireTlsClient(consumeSingleRealRecord(&fixture, record) == kTlsClientPostHandshakeFatal,
                     "TlsClient did not classify corrupt cover ciphertext as fatal");
    networkloggerDestroy();
    requireTlsClient(tlsLogCount == 1, "expected one takeover read warning");
    requireTlsLog(LOG_LEVEL_WARN, "TLS record read failed");
    requireScenario(&fixture, "U");
    requireTlsClient(fixture.context.upstream_payload_count == 0,
                     "TlsClient emitted TLS output for corrupt cover ciphertext");

    SSL_free(server);
    SSL_CTX_free(server_ctx);
    fixtureDestroy(&fixture);
}

static void testPostHandshakeOutputReentryDestroysStateSafely(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);
    SSL_CTX *server_ctx = NULL;
    SSL     *server     = enterRealTls13Drain(&fixture, &server_ctx);

    requireTlsClient(SSL_key_update(server, SSL_KEY_UPDATE_REQUESTED) == 1 && SSL_write(server, NULL, 0) == 0,
                     "TlsClient test peer did not emit a requested KeyUpdate");
    fixture.context.finish_downstream_on_next_payload = true;
    tlsclient_post_handshake_result_t result =
        consumeSingleRealRecord(&fixture, drainBioToBuffer(&fixture, SSL_get_wbio(server)));
    requireTlsClient(! fixture.context.finish_downstream_on_next_payload,
                     "TlsClient did not emit protocol output for the requested KeyUpdate");
    requireTlsClient(result == kTlsClientPostHandshakeFatal,
                     "TlsClient did not stop after synchronous destruction during protocol output");
    requireTlsClient(strcmp(fixture.context.events, "D") == 0,
                     "TlsClient reflected Finish after re-entrant downstream destruction");
    requireTlsClient(fixture.context.saw_payload && fixture.context.upstream_payload_count == 1,
                     "TlsClient did not emit exactly one KeyUpdate response before re-entrant close");

    SSL_free(server);
    SSL_CTX_free(server_ctx);
    fixtureDestroy(&fixture);
}

static void testTakeoverDownstreamPathStopsAtRealTls13RecordBoundary(void)
{
    static const uint8_t trailing_owner_record[] = {
        SSL3_RT_APPLICATION_DATA,
        0x03,
        0x03,
        0x00,
        0x01,
        0x42,
    };

    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);
    SSL_CTX *server_ctx = NULL;
    SSL     *server     = createTls13Server(&server_ctx, 2);

    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    BIO_set_mem_eof_return(ls->rbio, -1);
    BIO_set_mem_eof_return(ls->wbio, -1);
    requireTlsClient(SSL_set_min_proto_version(ls->ssl, TLS1_3_VERSION) == 1 &&
                         SSL_set_max_proto_version(ls->ssl, TLS1_3_VERSION) == 1,
                     "failed to restrict TlsClient test client to TLS 1.3");

    int n = SSL_connect(ls->ssl);
    requireTlsClient(n < 0 && SSL_get_error(ls->ssl, n) == SSL_ERROR_WANT_READ &&
                         transferBio(ls->wbio, SSL_get_rbio(server)),
                     "TlsClient test client did not produce its initial ClientHello");

    n = SSL_accept(server);
    requireTlsClient(
        n < 0 && (SSL_get_error(server, n) == SSL_ERROR_WANT_READ || SSL_get_error(server, n) == SSL_ERROR_WANT_WRITE),
        "TlsClient test server did not produce its handshake flight");
    sbuf_t *server_flight = drainBioToBuffer(&fixture, SSL_get_wbio(server));
    requireTlsClient(server_flight != NULL && sbufGetLength(server_flight) > kTlsClientRecordHeaderSize,
                     "TlsClient test server handshake flight was empty");

    uint32_t flight_len   = sbufGetLength(server_flight);
    uint8_t *flight_bytes = malloc(flight_len);
    requireTlsClient(flight_bytes != NULL, "TlsClient test could not copy the server handshake flight");
    memoryCopy(flight_bytes, sbufGetRawPtr(server_flight), flight_len);
    lineReuseBuffer(fixture.line, server_flight);

    tunnelDownstreamEst(fixture.tls, fixture.line);
    requireTlsClient(fixture.context.downstream_est_count == 1 && fixture.context.handshake_ready_count == 0,
                     "takeover transport Est waited for TLS completion");
    fixture.context.begin_takeover_on_ready = true;
    fixture.context.upstream_capture        = SSL_get_rbio(server);

    /* Every byte boundary in the genuine server flight is also a transport
     * callback boundary. The final callback additionally contains the first
     * owner-formatted record, so completion must stop before consuming it. */
    for (uint32_t i = 0; i + 1 < flight_len; ++i)
    {
        tunnelDownstreamPayload(fixture.tls, fixture.line, makeBytes(&fixture, flight_bytes + i, 1));
        requireTlsClient(lineIsAlive(fixture.line), "TlsClient closed during byte-split real TLS 1.3 handshake");
    }

    uint8_t final_callback[1 + sizeof(trailing_owner_record)];
    final_callback[0] = flight_bytes[flight_len - 1];
    memoryCopy(final_callback + 1, trailing_owner_record, sizeof(trailing_owner_record));
    tunnelDownstreamPayload(fixture.tls, fixture.line, makeBytes(&fixture, final_callback, sizeof(final_callback)));
    free(flight_bytes);

    requireTlsClient(lineIsAlive(fixture.line) && fixture.context.handshake_ready_count == 1 &&
                         fixture.context.downstream_est_count == 1 && fixture.context.begin_takeover_succeeded &&
                         ls->handshake_completed && ls->takeover_phase == kTlsClientTakeoverDrain &&
                         tlsclientSslReadBoundaryIsClean(ls),
                     "TlsClient did not publish one clean callback-driven takeover boundary");
    requireTlsClient(fixture.context.pending_raw != NULL &&
                         sbufGetLength(fixture.context.pending_raw) == sizeof(trailing_owner_record) &&
                         memcmp(sbufGetRawPtr(fixture.context.pending_raw),
                                trailing_owner_record,
                                sizeof(trailing_owner_record)) == 0 &&
                         ! tunnelInputHasItem(fixture.tls, fixture.line, false),
                     "TlsClient fed or changed bytes after the handshake-completing TLS record");
    lineReuseBuffer(fixture.line, fixture.context.pending_raw);
    fixture.context.pending_raw = NULL;

    requireTlsClient(fixture.context.upstream_payload_count > 0 && completeServerHandshake(server),
                     "TlsClient callback-driven client Finished did not complete the server handshake");
    requireTlsClient(SSL_write(server, NULL, 0) == 0,
                     "TlsClient test server did not flush configured post-handshake tickets");
    sbuf_t *ticket_flight = drainBioToBuffer(&fixture, SSL_get_wbio(server));
    requireTlsClient(ticket_flight != NULL, "TlsClient test server did not emit configured post-handshake tickets");
    fixture.context.saw_payload = false;
    requireTlsClient(consumeRawFlight(&fixture, ticket_flight) && ! fixture.context.saw_payload,
                     "TlsClient exposed or rejected post-handshake tickets after callback takeover");

    requireTlsClient(tlsclientTunnelCompleteTakeover(fixture.tls, fixture.line) && ls->resources_released &&
                         ls->ssl == NULL && ls->rbio == NULL && ls->wbio == NULL &&
                         ! tunnelInputHasItem(fixture.tls, fixture.line, false) &&
                         ls->takeover_phase == kTlsClientTakeoverPassthrough,
                     "TlsClient did not completely release callback-driven TLS 1.3 state");

    SSL_free(server);
    SSL_CTX_free(server_ctx);
    tunnelCloseFrom(fixture.next, fixture.line);
    fixtureDestroy(&fixture);
}

static void testPhasedTakeoverApisWithRealTls13(void)
{
    static const uint8_t          cover_application[] = "cover application payload";
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);

    SSL_CTX *server_ctx = NULL;
    SSL     *server     = createTls13Server(&server_ctx, 2);

    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    BIO_set_mem_eof_return(ls->rbio, -1);
    BIO_set_mem_eof_return(ls->wbio, -1);
    requireTlsClient(SSL_set_min_proto_version(ls->ssl, TLS1_3_VERSION) == 1 &&
                         SSL_set_max_proto_version(ls->ssl, TLS1_3_VERSION) == 1 &&
                         driveTls13Handshake(ls->ssl, server),
                     "failed to complete TlsClient test TLS 1.3 handshake");

    /* The final server flight may contain post-handshake tickets. Keep those
     * bytes outside BoringSSL, exactly as the record-at-a-time path does. */
    sbuf_t *tail            = drainBioToBuffer(&fixture, ls->rbio);
    ls->handshake_completed = true;

    sbuf_t *pending_raw = NULL;
    requireTlsClient(tlsclientTunnelBeginTakeoverDrain(fixture.tls, fixture.line, &pending_raw) &&
                         ls->takeover_phase == kTlsClientTakeoverDrain && ! ls->resources_released,
                     "TlsClient BeginTakeoverDrain did not retain TLS 1.3 state");
    sbuf_t *duplicate_begin = (sbuf_t *) (uintptr_t) 1;
    requireTlsClient(! tlsclientTunnelBeginTakeoverDrain(fixture.tls, fixture.line, &duplicate_begin) &&
                         duplicate_begin == NULL,
                     "TlsClient BeginTakeoverDrain was not one-shot");
    requireTlsClient(! pending_raw && consumeRawFlight(&fixture, tail),
                     "TlsClient did not consume queued TLS 1.3 post-handshake records");
    requireTlsClient(SSL_write(server, NULL, 0) == 0,
                     "TlsClient test server did not flush configured NewSessionTickets");
    fixture.context.saw_payload = false;
    requireTlsClient(consumeRawFlight(&fixture, drainBioToBuffer(&fixture, SSL_get_wbio(server))) &&
                         ! fixture.context.saw_payload,
                     "TlsClient did not consume configured NewSessionTickets without plaintext");

    requireTlsClient(SSL_write(server, cover_application, sizeof(cover_application)) == (int) sizeof(cover_application),
                     "TlsClient test server did not write cover application data");
    requireTlsClient(consumeRawFlight(&fixture, drainBioToBuffer(&fixture, SSL_get_wbio(server))),
                     "TlsClient did not discard cover application plaintext during drain");
    requireTlsClient(! fixture.context.saw_payload, "TlsClient exposed cover application plaintext during drain");

    requireTlsClient(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED) == 1 && SSL_write(server, NULL, 0) == 0,
                     "TlsClient test server did not generate an unrequested KeyUpdate");
    fixture.context.saw_payload = false;
    requireTlsClient(consumeRawFlight(&fixture, drainBioToBuffer(&fixture, SSL_get_wbio(server))) &&
                         ! fixture.context.saw_payload,
                     "TlsClient emitted protocol output for an unrequested KeyUpdate");

    static const uint8_t application_after_key_update[] = "cover after key update";
    requireTlsClient(SSL_write(server, application_after_key_update, sizeof(application_after_key_update)) ==
                             (int) sizeof(application_after_key_update) &&
                         consumeRawFlight(&fixture, drainBioToBuffer(&fixture, SSL_get_wbio(server))),
                     "TlsClient did not advance read keys for an unrequested KeyUpdate");
    requireTlsClient(! fixture.context.saw_payload, "TlsClient exposed cover plaintext after an unrequested KeyUpdate");

    requireTlsClient(SSL_key_update(server, SSL_KEY_UPDATE_REQUESTED) == 1 && SSL_write(server, NULL, 0) == 0,
                     "TlsClient test server did not generate a requested KeyUpdate");
    fixture.context.upstream_capture = SSL_get_rbio(server);
    fixture.context.saw_payload      = false;
    requireTlsClient(consumeRawFlight(&fixture, drainBioToBuffer(&fixture, SSL_get_wbio(server))),
                     "TlsClient did not process a requested KeyUpdate");
    requireTlsClient(fixture.context.saw_payload, "TlsClient did not flush the requested KeyUpdate response upstream");
    uint8_t server_plaintext[1];
    int     server_read = SSL_read(server, server_plaintext, sizeof(server_plaintext));
    requireTlsClient(server_read < 0 && SSL_get_error(server, server_read) == SSL_ERROR_WANT_READ,
                     "TlsClient requested-KeyUpdate response was not valid for the TLS peer");

    ls->post_handshake_consume_in_progress = true;
    requireTlsClient(! tlsclientTunnelCompleteTakeover(fixture.tls, fixture.line) && ! ls->resources_released &&
                         ls->ssl != NULL,
                     "TlsClient completed takeover beneath an active cover-record consume");
    ls->post_handshake_consume_in_progress = false;
    requireTlsClient(tlsclientTunnelCompleteTakeover(fixture.tls, fixture.line) && ls->resources_released &&
                         ls->takeover_phase == kTlsClientTakeoverPassthrough,
                     "TlsClient CompleteTakeover did not release retained TLS state");
    requireTlsClient(! tlsclientTunnelCompleteTakeover(fixture.tls, fixture.line),
                     "TlsClient CompleteTakeover was not one-shot");

    static const uint8_t owner_raw[]     = {0x17, 0x03, 0x03, 0x00, 0x01, 0x7a};
    uint32_t             upstream_before = fixture.context.upstream_payload_count;
    fixture.context.saw_payload          = false;
    tunnelUpstreamPayload(fixture.tls, fixture.line, makeBytes(&fixture, owner_raw, sizeof(owner_raw)));
    requireTlsClient(fixture.context.saw_payload && fixture.context.upstream_payload_count == upstream_before + 1U,
                     "TlsClient did not pass owner bytes upstream after CompleteTakeover");
    fixture.context.saw_payload = false;
    tunnelDownstreamPayload(fixture.tls, fixture.line, makeBytes(&fixture, owner_raw, sizeof(owner_raw)));
    requireTlsClient(fixture.context.saw_payload && fixture.context.upstream_payload_count == upstream_before + 1U,
                     "TlsClient did not pass owner bytes downstream after CompleteTakeover");

    SSL_free(server);
    SSL_CTX_free(server_ctx);
    tunnelCloseFrom(fixture.next, fixture.line);
    fixtureDestroy(&fixture);
}

static void testRealTicketsAndKeyUpdatesAtEveryByteBoundary(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);
    SSL_CTX *server_ctx = NULL;
    SSL     *server     = createTls13Server(&server_ctx, 3);
    requireTlsClient(SSL_set_max_send_fragment(server, 512) == 1,
                     "failed to bound byte-split TlsClient server records");
    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    BIO_set_mem_eof_return(ls->rbio, -1);
    BIO_set_mem_eof_return(ls->wbio, -1);
    requireTlsClient(SSL_set_min_proto_version(ls->ssl, TLS1_3_VERSION) == 1 &&
                         SSL_set_max_proto_version(ls->ssl, TLS1_3_VERSION) == 1 &&
                         driveTls13Handshake(ls->ssl, server),
                     "failed to establish byte-split TLS 1.3 fixture");

    /* Any ticket bytes already transferred after the client completed are raw
     * transport bytes. Drain them before Begin so the clean-boundary contract
     * is checked and each record can be replayed through the public consumer. */
    sbuf_t *ticket_tail     = drainBioToBuffer(&fixture, ls->rbio);
    ls->handshake_completed = true;
    sbuf_t *pending_raw     = NULL;
    requireTlsClient(tlsclientTunnelBeginTakeoverDrain(fixture.tls, fixture.line, &pending_raw) && pending_raw == NULL,
                     "TlsClient byte-split fixture did not enter drain mode once");

    tlsclient_real_flight_stats_t ticket_stats = consumeRealFlightAtEveryByteBoundary(&fixture, ticket_tail);
    requireTlsClient(SSL_write(server, NULL, 0) == 0, "TlsClient byte-split fixture could not flush tickets");
    tlsclient_real_flight_stats_t flushed_ticket_stats =
        consumeRealFlightAtEveryByteBoundary(&fixture, drainBioToBuffer(&fixture, SSL_get_wbio(server)));
    ticket_stats.records += flushed_ticket_stats.records;
    ticket_stats.split_boundaries += flushed_ticket_stats.split_boundaries;
    requireTlsClient(ticket_stats.records == 2 && ticket_stats.split_boundaries > 2,
                     "TlsClient byte-split fixture did not exercise both distinct ticket-bearing records");

    uint32_t output_before = fixture.context.upstream_payload_count;
    requireTlsClient(SSL_key_update(server, SSL_KEY_UPDATE_NOT_REQUESTED) == 1 && SSL_write(server, NULL, 0) == 0,
                     "TlsClient byte-split fixture could not emit unrequested KeyUpdate");
    tlsclient_real_flight_stats_t unrequested_stats =
        consumeRealFlightAtEveryByteBoundary(&fixture, drainBioToBuffer(&fixture, SSL_get_wbio(server)));
    requireTlsClient(unrequested_stats.records == 1 && unrequested_stats.split_boundaries > 0 &&
                         fixture.context.upstream_payload_count == output_before,
                     "TlsClient byte-split unrequested KeyUpdate emitted a response");

    static const uint8_t after_unrequested[] = "read keys advanced";
    requireTlsClient(SSL_write(server, after_unrequested, sizeof(after_unrequested)) == (int) sizeof(after_unrequested),
                     "TlsClient byte-split fixture could not write after KeyUpdate");
    tlsclient_real_flight_stats_t application_stats =
        consumeRealFlightAtEveryByteBoundary(&fixture, drainBioToBuffer(&fixture, SSL_get_wbio(server)));
    requireTlsClient(application_stats.records == 1 && fixture.context.upstream_payload_count == output_before,
                     "TlsClient byte-split fixture did not advance read keys or discard cover plaintext");

    requireTlsClient(SSL_key_update(server, SSL_KEY_UPDATE_REQUESTED) == 1 && SSL_write(server, NULL, 0) == 0,
                     "TlsClient byte-split fixture could not emit requested KeyUpdate");
    fixture.context.upstream_capture = SSL_get_rbio(server);
    tlsclient_real_flight_stats_t requested_stats =
        consumeRealFlightAtEveryByteBoundary(&fixture, drainBioToBuffer(&fixture, SSL_get_wbio(server)));
    requireTlsClient(requested_stats.records == 1 && requested_stats.split_boundaries > 0 &&
                         fixture.context.upstream_payload_count == output_before + 1U,
                     "TlsClient byte-split requested KeyUpdate did not flush one response");
    uint8_t unused[1];
    int     read_result = SSL_read(server, unused, sizeof(unused));
    requireTlsClient(read_result < 0 && SSL_get_error(server, read_result) == SSL_ERROR_WANT_READ,
                     "TlsClient byte-split KeyUpdate response was invalid at the real peer");

    requireTlsClient(tlsclientTunnelCompleteTakeover(fixture.tls, fixture.line) && ls->resources_released &&
                         ls->ssl == NULL && ls->rbio == NULL && ls->wbio == NULL &&
                         ! tunnelInputHasItem(fixture.tls, fixture.line, false),
                     "TlsClient byte-split fixture did not release all retained state");
    SSL_free(server);
    SSL_CTX_free(server_ctx);
    tunnelCloseFrom(fixture.next, fixture.line);
    fixtureDestroy(&fixture);
}

static sbuf_t *makeRepeatedPlaintext(tlsclient_lifecycle_fixture_t *fixture, uint32_t length, uint8_t byte)
{
    sbuf_t *buf = bufferpoolGetBestFit(fixture->pool, length, 0);
    sbufSetLength(buf, length);
    memorySet(sbufGetMutablePtr(buf), byte, length);
    return buf;
}

static void testPendingPlaintextLimits(void)
{
    for (unsigned by_charge = 0; by_charge < 2; ++by_charge)
    {
        tlsclient_lifecycle_fixture_t fixture;
        fixtureStart(&fixture, kOrdinaryHandshake);
        tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
        size_t              remaining = kLinePayloadLimit;
        const size_t        overhead  = sizeof(sbuf_t) + kSbufAllocationAlignment + tunnelQueuedEventSize();
        while ((remaining - overhead) % kCpuLineCacheSize)
        {
            sbuf_t *prefix = sbufCreate(kCpuLineCacheSize);
            remaining -= sbufGetQueueCharge(prefix) + tunnelQueuedEventSize();
            tunnelNextUpstreamPayload(fixture.prev, fixture.line, prefix);
        }
        sbuf_t *payload = sbufCreate(remaining - overhead);
        if (! by_charge)
        {
            sbufSetLength(payload, (2U << 20) + 1U);
            memorySet(sbufGetMutablePtr(payload), 'A', sbufGetLength(payload));
        }
        tunnelNextUpstreamPayload(fixture.prev, fixture.line, payload);
        requireTlsClient(lineCanStartWork(fixture.line, fixture.tls) &&
                             lineQueuedCost(fixture.line, true).charge == kLinePayloadLimit &&
                             tunnelReceiverPayloadPending(fixture.tls, fixture.line, true),
                         "TLS exact plaintext charge limit was refused");
        requireTlsClient(! fixture.context.saw_payload && ! ls->handshake_completed,
                         "TLS early plaintext escaped before transport Est or handshake");
        tunnelDownstreamEst(fixture.tls, fixture.line);
        requireTlsClient(fixture.context.downstream_est_count == 1 && ! fixture.context.saw_payload,
                         "TLS transport Est released unencrypted early data");
        tunnelUpstreamPayload(fixture.tls, fixture.line, makeRepeatedPlaintext(&fixture, 1, 'B'));
        requireScenario(&fixture, "");
        requireTlsClient(fixture.line->aborting, "TLS pending input overflow did not abort");
        fixtureDestroy(&fixture);
    }
}

static void testTransportEstCanCloseBeforeHandshake(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureInitialize(&fixture);
    fixture.context.finish_on_est = true;
    tunnelDownstreamEst(fixture.tls, fixture.line);
    requireTlsClient(! lineIsAlive(fixture.line) && fixture.context.downstream_est_count == 1 &&
                         fixture.context.handshake_ready_count == 0 && strcmp(fixture.context.events, "U") == 0,
                     "TLS takeover transport Est could not close before handshake");
    fixtureDestroy(&fixture);
}

static void testOrdinaryHandshakePendingDrain(unsigned mode)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureStart(&fixture, kOrdinaryHandshake);
    tlsclient_lstate_t *ls         = lineGetState(fixture.line, fixture.tls);
    SSL_CTX            *server_ctx = NULL;
    SSL                *server     = createTls13Server(&server_ctx, 0);
    BIO_set_mem_eof_return(ls->rbio, -1);
    BIO_set_mem_eof_return(ls->wbio, -1);
    fixture.context.upstream_capture = SSL_get_rbio(server);

    tunnelUpstreamPayload(fixture.tls, fixture.line, makeRepeatedPlaintext(&fixture, 32768, 'A'));
    tunnelUpstreamPayload(fixture.tls, fixture.line, makeRepeatedPlaintext(&fixture, 1, 'B'));
    tunnelReleaseInput(fixture.next, fixture.line, true);
    requireTlsClient(fixture.context.source_pause_count == 1 && fixture.context.source_resume_count == 0 &&
                         tunnelReceiverPayloadPending(fixture.tls, fixture.line, true) &&
                         ! tunnelDispatchHasRunnableEntries(fixture.line),
                     "TLS wire Resume released early plaintext or dispatched a busy wait");
    tunnelDownstreamEst(fixture.tls, fixture.line);
    tunnelDownstreamEst(fixture.tls, fixture.line);
    requireTlsClient(fixture.context.downstream_est_count == 2 && fixture.context.handshake_ready_count == 0,
                     "ordinary TLS suppressed repeated Est or reported handshake readiness early");
    tunnelHoldPressure(fixture.next, fixture.line, true);
    tunnelHoldPressure(fixture.next, fixture.line, true);
    requireTlsClient(tunnelConsumerPaused(fixture.tls, fixture.line, true) && ! fixture.context.saw_payload &&
                         ! ls->handshake_completed,
                     "TLS wire Pause released plaintext before handshake");
    sbuf_t *flight                           = getServerHandshakeFlight(&fixture, server);
    fixture.context.pending_drain_mode       = mode + 1;
    fixture.context.finish_on_source_resume  = mode == 2;
    fixture.context.repause_on_source_resume = mode == 3;
    tunnelDownstreamPayload(fixture.tls, fixture.line, flight);
    requireTlsClient(ls->handshake_completed && fixture.context.upstream_payload_count == 1 &&
                         fixture.context.handshake_ready_count == 0 && fixture.context.source_resume_count == 0 &&
                         tunnelReceiverPayloadPending(fixture.tls, fixture.line, true),
                     "TLS paused the final handshake flight or began application replay through wire pressure");
    tunnelReleaseInput(fixture.next, fixture.line, true);
    requireTlsClient(fixture.context.pending_drain_mode == 0 && fixture.context.downstream_est_count == 2,
                     "TLS ready replay failed to reach the wire");

    if (mode == 1)
    {
        requireTlsClient(strcmp(fixture.context.events, "D") == 0 && fixture.context.upstream_payload_count == 2,
                         "TLS pending drain continued after callback Finish or duplicated completion");
    }
    else if (mode >= 4)
    {
        requireTlsClient(! lineIsAlive(fixture.line) && ! tunnelPayloadPending(fixture.line, true) &&
                             ! fixture.context.events[0] && fixture.line->aborting,
                         "TLS nested overflow did not settle the earlier input and abort");
    }
    else
    {
        requireTlsClient(tunnelConsumerPaused(fixture.tls, fixture.line, true) &&
                             fixture.context.source_resume_count == 0 && fixture.context.upstream_payload_count == 3 &&
                             tunnelReceiverPayloadPending(fixture.tls, fixture.line, true),
                         "an interleaved wire Pause did not stop the next plaintext input");
        tunnelReleaseInput(fixture.next, fixture.line, true);
        requireTlsClient(fixture.context.source_resume_count == 1 && ! tunnelPayloadPending(fixture.line, true),
                         "TLS did not finish replay before releasing the application");
        requireTlsClient(completeServerHandshake(server), "ordinary TLS server failed to complete handshake");
        uint8_t plaintext[32770];
        size_t  received = 0;
        while (received < sizeof(plaintext))
        {
            int n = SSL_read(server, plaintext + received, (int) (sizeof(plaintext) - received));
            requireTlsClient(n > 0, "TLS ready plaintext was lost at the peer");
            received += (size_t) n;
        }
        for (size_t i = 0; i < 32768; ++i)
            requireTlsClient(plaintext[i] == 'A', "TLS reentry reordered the active plaintext head");
        requireTlsClient(plaintext[32768] == 'B' && plaintext[32769] == 'C',
                         "TLS pending FIFO lost or reordered older and nested plaintext");
        if (mode == 2)
        {
            requireTlsClient(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "U") == 0,
                             "TLS source Resume close continued touching retired state");
        }
        else
        {
            const uint32_t sends_before = fixture.context.upstream_payload_count;
            requireTlsClient(tunnelConsumerPaused(fixture.tls, fixture.line, true) == (mode == 3),
                             "TLS source Resume overwrote a reentrant wire Pause");
            tunnelReleaseInput(fixture.next, fixture.line, true);
            requireTlsClient(fixture.context.source_resume_count == (mode == 3 ? 2U : 1U) &&
                                 ! tunnelConsumerPaused(fixture.tls, fixture.line, true) &&
                                 fixture.context.source_pause_count == (mode == 3 ? 2U : 1U) &&
                                 fixture.context.upstream_payload_count == sends_before,
                             "TLS repeated Resume released a mismatched hold or resent plaintext");
            tunnelCloseFrom(fixture.prev, fixture.line);
        }
    }
    SSL_free(server);
    SSL_CTX_free(server_ctx);
    fixtureDestroy(&fixture);
}

enum pending_close_case
{
    kReceiveRetiresShaping,
    kSourceFinishesOnResume,
    kSourceFinishesWhileShaped,
    kWireFinishesDuringFinalDrain,
};

static uint8_t patternByte(size_t i)
{
    return (uint8_t) (i + i / SSL3_RT_MAX_PLAIN_LENGTH);
}

static void requirePeerPlaintext(SSL *server, size_t length, bool has_fifo_tail)
{
    size_t received = 0;
    while (received != length)
    {
        uint8_t plaintext[4096];
        int     n = SSL_read(server, plaintext, (int) min(sizeof(plaintext), length - received));
        if (n <= 0)
        {
            char message[128];
            snprintf(message, sizeof(message), "TLS peer stopped at byte %zu of %zu", received, length);
            requireTlsClient(n > 0, message);
        }
        for (int i = 0; i < n; ++i, ++received)
        {
            uint8_t expected = has_fifo_tail && received == length - 1 ? 'B' : patternByte(received);
            requireTlsClient(plaintext[i] == expected, "TLS peer received reordered final plaintext");
        }
    }
    uint8_t extra;
    int     n = SSL_read(server, &extra, 1);
    requireTlsClient(n < 0 && SSL_get_error(server, n) == SSL_ERROR_WANT_READ,
                     "TLS peer received duplicate bytes or a close alert");
}

static sbuf_t *makePattern(tlsclient_lifecycle_fixture_t *fixture, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(fixture->pool, length, 0);
    sbufSetLength(buf, length);
    for (uint32_t i = 0; i < length; ++i)
        sbufGetMutablePtr(buf)[i] = patternByte(i);
    return buf;
}

static void enableDelayedShaping(tlsclient_lifecycle_fixture_t *fixture)
{
    tlsclient_tstate_t *ts = tunnelGetState(fixture->tls);
    tlsclient_lstate_t *ls = lineGetState(fixture->line, fixture->tls);
    ts->record_shaping     = (tlsrecordshaping_config_t) {
            .enabled                   = true,
            .sender_role               = kTlsRecordShapingSenderClient,
            .first_application_records = 4,
            .outcome_count             = 1,
    };
    ts->record_shaping.outcomes[0] = (tlsrecordshaping_outcome_t) {
        .probability       = 100,
        .has_delay         = true,
        .delay_probability = 100,
        .delay_ms          = {.minimum = 1000, .maximum = 1000},
    };
    tlsrecordshapingOutputQueueInitialize(&ls->shaping_output, fixture->pool);
    requireTlsClient(SSL_set_tls13_record_padding_callback(
                         ls->ssl, tlsclientRecordPaddingCallback, ls, kTlsRecordShapingMaxPaddingBytes),
                     "TLS fixture could not enable shaping");
}

static sbuf_t *queuePlaintextAndGetServerFlight(tlsclient_lifecycle_fixture_t *fixture, SSL *server)
{
    tlsclient_lstate_t *ls = lineGetState(fixture->line, fixture->tls);
    BIO_set_mem_eof_return(ls->rbio, -1);
    BIO_set_mem_eof_return(ls->wbio, -1);
    fixture->context.upstream_capture = SSL_get_rbio(server);
    tunnelUpstreamPayload(fixture->tls, fixture->line, makePattern(fixture, 81920));
    tunnelUpstreamPayload(fixture->tls, fixture->line, makeRepeatedPlaintext(fixture, 1, 'B'));

    return getServerHandshakeFlight(fixture, server);
}

static void testBlockedFinalHandshakeFlight(bool early_plaintext)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureStart(&fixture, kOrdinaryHandshake);
    SSL_CTX *server_ctx              = NULL;
    SSL     *server                  = createTls13Server(&server_ctx, 0);
    fixture.context.upstream_capture = SSL_get_rbio(server);
    if (early_plaintext)
        tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeRepeatedPlaintext(&fixture, 1, 'A'));

    sbuf_t *flight = getServerHandshakeFlight(&fixture, server);
    twf_payload_gate_t gate   = {0};
    twfParkPayload(&gate, fixture.next, fixture.line, true);
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, flight);
    requireTlsClient(tunnelReceiverPayloadPending(fixture.next, fixture.line, true) &&
                         tunnelReceiverPayloadPending(fixture.tls, fixture.line, true) == early_plaintext &&
                         ! fixture.context.upstream_payload_count && ! fixture.context.source_resume_count,
                     "TLS released plaintext before the wire accepted the final handshake flight");
    twfReleasePayload(&gate);
    requireTlsClient(completeServerHandshake(server) && fixture.context.source_resume_count == 1 &&
                         ! tunnelPayloadPending(fixture.line, true),
                     "unblocking the final TLS flight did not resume once");
    if (early_plaintext)
    {
        uint8_t byte;
        requireTlsClient(SSL_read(server, &byte, 1) == 1 && byte == 'A', "lost early plaintext after TLS Finished");
    }
    tunnelCloseFrom(fixture.prev, fixture.line);
    SSL_free(server);
    SSL_CTX_free(server_ctx);
    fixtureDestroy(&fixture);
}

static void testFinishDuringFinalHandshakeFlight(bool shaped)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureStart(&fixture, kOrdinaryHandshake);
    if (shaped)
        enableDelayedShaping(&fixture);

    wloop_t *loop                                 = fixture.worker.loop;
    SSL_CTX *server_ctx                           = NULL;
    SSL     *server                               = createTls13Server(&server_ctx, 0);
    sbuf_t  *flight                               = queuePlaintextAndGetServerFlight(&fixture, server);
    fixture.context.finish_source_on_next_payload = true;
    tunnelDownstreamPayload(fixture.tls, fixture.line, flight);
    runClientOutput(&fixture);

    if (shaped)
    {
        tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
        requireTlsClient(lineHasCloseDeadline(fixture.line) &&
                             tunnelReceiverPayloadPending(fixture.tls, fixture.line, true) &&
                             ls->shaping_output_timer.timer,
                         "source Finish discarded the queued plaintext suffix");
        loop->cur_hrtime += 2000000;
        requireTlsClient(tlsclientDrainShapedOutput(fixture.tls, fixture.line, ls, false, true) ||
                             ! lineIsAlive(fixture.line),
                         "failed to release the now-due shaped flight");
        runClientOutput(&fixture);
    }
    requireTlsClient(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "U") == 0 &&
                         fixture.context.source_pause_count == 1 && fixture.context.source_resume_count == 0,
                     "TLS final handshake write did not finish the wire exactly once");
    requireTlsClient(completeServerHandshake(server), "TLS peer could not complete its final handshake flight");
    requirePeerPlaintext(server, 81921, true);
    requireTlsClient(twfComponentTimers(loop) == 0, "TLS handshake Finish retained a shaping timer");

    SSL_free(server);
    SSL_CTX_free(server_ctx);
    fixtureDestroy(&fixture);
}

static void advanceReceiveClock(void *userdata)
{
    wloop_t *loop = userdata;
    loop->cur_hrtime += 2000000;
}

static void testReceiveRetirementDrainsPendingPlaintext(enum pending_close_case mode)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureStart(&fixture, kOrdinaryHandshake);
    tlsclient_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    enableDelayedShaping(&fixture);
    wloop_t **loops      = &fixture.worker.loop;
    SSL_CTX *server_ctx = NULL;
    SSL     *server     = createTls13Server(&server_ctx, 0);
    sbuf_t  *flight     = queuePlaintextAndGetServerFlight(&fixture, server);
    tunnelDownstreamPayload(fixture.tls, fixture.line, flight);
    runClientOutput(&fixture);
    requireTlsClient(ls->handshake_completed && ls->shaping_state.application_records_seen == 4 &&
                         tlsrecordshapingOutputQueueCount(&ls->shaping_output) == 5 &&
                         tunnelWakePending(&ls->shaping_output_timer) && ls->shaping_producer_paused &&
                         tunnelReceiverPayloadPending(fixture.tls, fixture.line, true),
                     "TLS delayed output did not hold later plaintext behind the first delivered input");
    requireTlsClient(completeServerHandshake(server), "TLS receive-retirement server handshake failed");
    size_t     ciphertext_before = fixture.context.upstream_capture_bytes;
    uint32_t   handoffs_before   = fixture.context.upstream_payload_count;
    const bool finish_on_resume  = mode == kSourceFinishesOnResume;
    const bool final_drain       = mode == kSourceFinishesWhileShaped || mode == kWireFinishesDuringFinalDrain;
    if (final_drain)
    {
        fixture.context.finish_downstream_on_next_payload = mode == kWireFinishesDuringFinalDrain;
        tunnelCloseFrom(fixture.prev, fixture.line);
        requireTlsClient(lineHasCloseDeadline(fixture.line) &&
                             tunnelReceiverPayloadPending(fixture.tls, fixture.line, true) &&
                             ls->shaping_output_timer.timer,
                         "Finish overtook the final plaintext suffix");
        advanceReceiveClock(loops[0]);
        discard tlsclientDrainShapedOutput(fixture.tls, fixture.line, ls, false, true);
        runClientOutput(&fixture);
        unsigned expected_records = mode == kWireFinishesDuringFinalDrain ? 1 : 6;
        requireTlsClient(strcmp(fixture.context.events, expected_records == 1 ? "" : "U") == 0 &&
                             fixture.context.source_pause_count == 1 && fixture.context.source_resume_count == 0,
                         "TLS final drain reflected pressure or notified a finished direction");
        requirePeerPlaintext(server, expected_records == 1 ? 16384 : 81921, expected_records != 1);
        requireTlsClient(fixture.context.upstream_capture_bytes > ciphertext_before &&
                             ! tunnelWakePending(&ls->shaping_output_timer) && twfComponentTimers(loops[0]) == 0,
                         "TLS final drain retained a timer or failed to hand off ciphertext");
        requireTlsClient(fixture.context.upstream_payload_count == handoffs_before + expected_records,
                         "TLS final drain lost or duplicated a ciphertext handoff");
        loops[0]->cur_hrtime += 2000000;
        requireTlsClient(wloopProcessEvents(loops[0], 0) >= 0 &&
                             fixture.context.upstream_payload_count == handoffs_before + expected_records,
                         "TLS shaping timer produced a late handoff");
        goto cleanup;
    }

    /* Make queued ciphertext due without dispatching the timer: an inbound
     * callback must release plaintext even when it wins the final-record drain. */
    /* The event loop refreshes its clock before deferred work. Republish
     * the same simulated expiry before the yielded output resumes. */
    wloop_deferred_t clock = {0};
    advanceReceiveClock(loops[0]);
    requireTlsClient(wloopDefer(loops[0], &clock, advanceReceiveClock, loops[0]), "advance the receive clock");
    requireTlsClient(SSL_write(server, "peer", 4) == 4,
                     "TLS receive-retirement server could not send its application record");
    sbuf_t *incoming = drainBioToBuffer(&fixture, SSL_get_wbio(server));
    requireTlsClient(incoming != NULL, "TLS receive-retirement server record missing");
    fixture.context.finish_on_source_resume = finish_on_resume;
    tunnelDownstreamPayload(fixture.tls, fixture.line, incoming);
    runClientOutput(&fixture);
    if (wloopDeferPending(&clock))
        discard wloopDeferCancel(loops[0], &clock);
    if (finish_on_resume)
    {
        requireTlsClient(! lineIsAlive(fixture.line) && fixture.context.source_resume_count == 1 &&
                             strcmp(fixture.context.events, "U") == 0,
                         "TLS receive-retirement Resume did not safely finish the line");
    }
    else
    {
        requireTlsClient(lineIsAlive(fixture.line) && ls->shaping_retired &&
                             ! tunnelWakePending(&ls->shaping_output_timer),
                         "TLS receive path did not retire its final shaped records and timer");
        requireTlsClient(! tunnelPayloadPending(fixture.line, true) &&
                             ! tunnelInputHeld(fixture.tls, fixture.line, true) &&
                             ! tunnelInputReleasing(fixture.tls, fixture.line, true) && ! ls->shaping_producer_paused &&
                             fixture.context.source_resume_count == 1,
                         "TLS receive-path retirement stranded queued plaintext or its source pressure");
    }

    requirePeerPlaintext(server, 81921, true);
    if (! finish_on_resume)
        tunnelCloseFrom(fixture.prev, fixture.line);
cleanup:
    SSL_free(server);
    SSL_CTX_free(server_ctx);
    fixtureDestroy(&fixture);
}

static void testFinishDuringDirectMultiRecordWrite(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureStart(&fixture, kOrdinaryHandshake);
    tlsclient_lstate_t *ls                    = lineGetState(fixture.line, fixture.tls);
    SSL_CTX *server_ctx            = NULL;
    SSL     *server                = createTls13Server(&server_ctx, 0);
    requireTlsClient(driveTls13Handshake(ls->ssl, server), "TLS direct final pump handshake failed");
    ls->handshake_completed                       = true;
    tunnelReleaseUpstreamInput(fixture.tls, fixture.line);
    fixture.context.upstream_capture              = SSL_get_rbio(server);
    fixture.context.finish_source_on_next_payload = true;
    tunnelUpstreamPayload(fixture.tls, fixture.line, makePattern(&fixture, 32769));

    requireTlsClient(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "U") == 0,
                     "TLS reentrant source Finish did not retire state exactly once");
    requirePeerPlaintext(server, 32769, false);
    requireTlsClient(fixture.context.upstream_payload_count == 3 && fixture.context.upstream_capture_bytes > 32769,
                     "TLS reentrant direct close lost or duplicated ciphertext");
    SSL_free(server);
    SSL_CTX_free(server_ctx);
    fixtureDestroy(&fixture);
}

static void testSourcePauseCanCloseQueuedPlaintext(void)
{
    tlsclient_lifecycle_fixture_t fixture;
    fixtureStart(&fixture, kCloseOnHold);
    requireTlsClient(lineIsAlive(fixture.line) && lineHasCloseDeadline(fixture.line) &&
                         ! lineCanStartWork(fixture.line, fixture.prev) &&
                         tunnelReceiverPayloadPending(fixture.tls, fixture.line, true) &&
                         fixture.context.source_pause_count == 1 && ! fixture.context.source_resume_count &&
                         ! fixture.context.events[0],
                     "early Finish passed startup plaintext");
    tunnelFailLine(fixture.next, fixture.line);
    requireTlsClient(! lineIsAlive(fixture.line) && ! fixture.context.events[0],
                     "wire loss leaked queued plaintext or emitted Finish");
    fixtureDestroy(&fixture);
}

int main(void)
{
    testCaseSet("tlsclient_close_lifecycle_test");
    requireTlsClient(globalstateInitializeSecureRandom(), "TLS test secure random initialization failed");
    requireTlsClient(frandGlobalInit(), "TLS test fast random initialization failed");
    frandInit();
    testPendingPlaintextLimits();
    testTransportEstCanCloseBeforeHandshake();
    testSourcePauseCanCloseQueuedPlaintext();
    testBlockedFinalHandshakeFlight(false);
    testBlockedFinalHandshakeFlight(true);
    testFinishDuringFinalHandshakeFlight(false);
    testFinishDuringFinalHandshakeFlight(true);
    testReceiveRetirementDrainsPendingPlaintext(kReceiveRetiresShaping);
    testReceiveRetirementDrainsPendingPlaintext(kSourceFinishesOnResume);
    testReceiveRetirementDrainsPendingPlaintext(kSourceFinishesWhileShaped);
    testReceiveRetirementDrainsPendingPlaintext(kWireFinishesDuringFinalDrain);
    testFinishDuringDirectMultiRecordWrite();
    testOrdinaryHandshakePendingDrain(0);
    testOrdinaryHandshakePendingDrain(1);
    testOrdinaryHandshakePendingDrain(2);
    testOrdinaryHandshakePendingDrain(3);
    testOrdinaryHandshakePendingDrain(4);
    testOrdinaryHandshakePendingDrain(5);
    testUpstreamFinishIsDirectional();
    testDownstreamFinishIsDirectional();
    testFatalCloseFinishesUpstreamThenDownstream();
    testFatalCloseKeepsOwnerThroughFirstFinish();
    testHandshakeTakeoverFinishStaysPayloadFree();
    testRetainedDrainStateIsDestroyedOnFinish();
    testPausedShapedFinishIsSynchronous();
    testTakeoverAccumulatorSplitsAndCoalescesRecords();
    testTakeoverAccumulatorRejectsInvalidHeader();
    testDrainModeBypassesTlsInBothDirections();
    testServerTicketsFollowQueuedClientFinished();
    testTakeoverDownstreamPathStopsAtRealTls13RecordBoundary();
    testPhasedTakeoverApisWithRealTls13();
    testRealTicketsAndKeyUpdatesAtEveryByteBoundary();
    testOrdinaryPeerCloseNotify(false, true);
    testOrdinaryPeerCloseNotify(true, false);
    testOrdinaryPeerCloseNotify(true, true);
    testInputBioLimitWarning(false);
    testInputBioLimitWarning(true);
    testRejectedTakeoverClosesBothSides();
    testCertificateFailureLog();
    testPostHandshakeCloseNotifyClosesDirectly();
    testPostHandshakeCorruptionClosesFatally();
    testPostHandshakeOutputReentryDestroysStateSafely();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    return 0;
}
