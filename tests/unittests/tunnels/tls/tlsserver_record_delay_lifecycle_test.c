/*
 * Covers: TlsServer record delays, plaintext ordering across reentrant callbacks, large writes
 * and synchronous shutdown during handshake, application and timer output.
 * Cases: testServerImmediateRetirementAndDirectOutput, testServerFullRecordFallbackRetires,
 * testServerRetiresBeforeReentrantProducerResume, testServerRetirementSurvivesReentrantFinalPause,
 * testServerRetiredCloseNotifyOrdering, testServerPausedRetiredCloseNotifyFinishes,
 * testServerCombinesWireAndShapingPressure, testServerSynchronousFinishSuppressesIncomingPayload;
 * the driver lists the remaining cases
 * CTest: waterwall.tlsserver_record_delay_lifecycle_unit
 */
#include "TlsServer/structure.h"
#include "fixtures/payload_gate.h"
#include "fixtures/protocols/flow_probe.h"
#include "fixtures/worker_registry_fixture.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"
#include "tlsserver_managed_fixture.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

#include <openssl/err.h>

/*
 * Fake worker table for the stubbed GSTATE below. Without it the identity
 * predicates correctly report "not an event worker" and the checked
 * current-worker accessors reject this test.
 */
static test_worker_registry_t g_test_worker_registry;

typedef struct server_delay_context_s
{
    tunnel_t *tls;
    uint32_t  prev_payload;
    uint32_t  prev_finish;
    uint32_t  next_init;
    uint32_t  next_payload;
    sbuf_t   *greeting, *following;
    uint32_t  next_est;
    uint32_t  next_pause;
    uint32_t  next_resume;
    uint32_t  next_finish;
    sbuf_t   *upstream_payload_on_prev_payload;
    sbuf_t   *downstream_payload_on_next_resume;
    SSL      *capture_client;
    uint8_t   captured_plaintext[128];
    size_t    captured_length;
    size_t    pattern_remaining;
    bool      captured_close_notify;
    bool      finish_on_prev_payload;
    bool      cleartext_finish_on_prev_payload;
    bool      finish_on_next_resume;
    bool      finish_on_next_pause;
    bool      hold_request_on_pause;
    bool               replies_paused_during_request;
    twf_payload_gate_t request_gate;
    bool      queue_pause;
    bool      resume_on_prev_payload;
    bool      pause_on_prev_payload;
    bool      downstream_resume_payload_sent;
} server_delay_context_t;

typedef struct server_delay_fixture_s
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
    wid_t                  saved_wid;
    SSL_CTX               *client_ctx;
    SSL_CTX               *server_ctx;
    SSL                   *client;
    tunnel_t              *prev;
    tunnel_t              *tls;
    tunnel_t              *next;
    line_t                *line;
    server_delay_context_t context;
} server_delay_fixture_t;

/* Preserve OpenSSL error-stack diagnostics before the original exit(1). */

#include "test_assert.h"

#define requireServer(condition, message)                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        bool        ok_  = (condition);                                                                                \
        const char *msg_ = (message);                                                                                  \
        if (! ok_)                                                                                                     \
        {                                                                                                              \
            ERR_print_errors_fp(stderr);                                                                               \
            testRequireFailedAt(TEST_FAILURE_EXIT, #condition, msg_, __FILE__, __LINE__);                              \
        }                                                                                                              \
    } while (0)

static server_delay_context_t *serverContext(tunnel_t *t)
{
    return *(server_delay_context_t **) tunnelGetState(t);
}

static uint8_t serverPatternByte(size_t remaining)
{
    return (uint8_t) (remaining % 251U);
}

static void serverCaptureOutput(server_delay_context_t *context, const sbuf_t *buf)
{
    if (context->capture_client == NULL)
    {
        return;
    }

    const int length = (int) sbufGetLength(buf);
    requireServer(BIO_write(SSL_get_rbio(context->capture_client), sbufGetRawPtr(buf), length) == length,
                  "server lifecycle client rejected captured ciphertext");
    /* The handshake driver advances the client until its Finished is ready. */
    if (! SSL_is_init_finished(context->capture_client))
        return;
    while (true)
    {
        uint8_t plaintext[4096];
        int     read_length = SSL_read(context->capture_client, plaintext, sizeof(plaintext));
        if (read_length > 0)
        {
            /* Check a large patterned prefix as it arrives, then capture the short suffix. */
            size_t prefix = min((size_t) read_length, context->pattern_remaining);
            for (size_t i = 0; i < prefix; ++i)
                requireServer(plaintext[i] == serverPatternByte(context->pattern_remaining - i),
                              "server changed the byte order of a multi-record write");
            context->pattern_remaining -= prefix;
            size_t length_to_copy = (size_t) read_length - prefix;
            requireServer(length_to_copy <= sizeof(context->captured_plaintext) - context->captured_length,
                          "server lifecycle plaintext capture overflowed");
            memoryCopy(context->captured_plaintext + context->captured_length, plaintext + prefix, length_to_copy);
            context->captured_length += length_to_copy;
            continue;
        }
        const int error = SSL_get_error(context->capture_client, read_length);
        requireServer(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE || error == SSL_ERROR_ZERO_RETURN,
                      "server lifecycle client could not decrypt captured output");
        if (error == SSL_ERROR_ZERO_RETURN)
        {
            context->captured_close_notify = true;
        }
        return;
    }
}

static void serverControl(tunnel_t *owner, line_t *line)
{
    discard owner;
    discard line;
}

static input_result_t serverPrevPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                 *buf     = inputTake(input);
    server_delay_context_t *context = serverContext(t);
    requireServer(context->prev_finish == 0, "server sent ciphertext after frontend Finish");
    ++context->prev_payload;
    serverCaptureOutput(context, buf);
    lineReuseBuffer(l, buf);
    if (context->finish_on_prev_payload)
    {
        context->finish_on_prev_payload = false;
        tunnelCloseFrom(t, l);
        return kInputReady;
    }
    if (context->cleartext_finish_on_prev_payload)
    {
        context->cleartext_finish_on_prev_payload = false;
        context->finish_on_next_pause             = true;
        tunnelHoldPressure(t, l, false);
        return kInputReady;
    }
    if (context->queue_pause)
    {
        context->queue_pause = false;
        for (unsigned i = 0; i < kTunnelDispatchQuantum + 1U; ++i)
            tunnelDownstreamEst(t, l);
        tunnelHoldPressure(t, l, false);
    }
    if (context->upstream_payload_on_prev_payload != NULL)
    {
        sbuf_t *upstream_payload                  = context->upstream_payload_on_prev_payload;
        context->upstream_payload_on_prev_payload = NULL;
        tunnelUpstreamPayload(context->tls, l, upstream_payload);
    }
    if (context->pause_on_prev_payload)
    {
        context->pause_on_prev_payload = false;
        tunnelHoldPressure(t, l, false);
    }
    if (context->resume_on_prev_payload)
    {
        context->resume_on_prev_payload = false;
        tunnelReleaseInput(t, l, false);
    }
    return kInputReady;
}

static void serverPrevFinish(tunnel_t *t, line_t *l)
{
    server_delay_context_t *context = serverContext(t);
    ++context->prev_finish;
    requireServer(context->prev_finish == 1, "server finished the frontend more than once");
    if (context->capture_client != NULL)
    {
        requireServer(context->captured_close_notify,
                      "server finished the frontend before its reciprocal close_notify");
    }
    requireServer(lineIsAlive(l), "TlsServer finished an already destroyed line");
}

static input_result_t serverNextPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    requireServer(serverContext(t)->next_finish == 0, "server sent plaintext after backend Finish");
    ++serverContext(t)->next_payload;
    serverContext(t)->replies_paused_during_request = tunnelConsumerPaused(t, l, false);
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void serverNextEst(tunnel_t *t, line_t *l)
{
    discard l;
    ++serverContext(t)->next_est;
}

static void serverNextPause(tunnel_t *t, line_t *l)
{
    server_delay_context_t *context = serverContext(t);
    ++context->next_pause;
    if (context->hold_request_on_pause)
        twfParkPayload(&context->request_gate, t, l, true);
    if (context->finish_on_next_pause)
    {
        context->finish_on_next_pause = false;
        tunnelCloseFrom(t, l);
    }
}

static void serverNextResume(tunnel_t *t, line_t *l)
{
    server_delay_context_t *context = serverContext(t);
    ++context->next_resume;
    if (context->hold_request_on_pause)
    {
        requireServer(tunnelProduceDownstream(t, l) == kTunnelFlowStopped,
                      "service retry did not settle the lost wire");
        twfReleasePayload(&context->request_gate);
        return;
    }
    if (context->downstream_payload_on_next_resume != NULL)
    {
        sbuf_t *payload                            = context->downstream_payload_on_next_resume;
        context->downstream_payload_on_next_resume = NULL;
        context->downstream_resume_payload_sent    = true;
        tunnelDownstreamPayload(context->tls, l, payload);
    }
    if (context->finish_on_next_resume)
    {
        requireServer(lineIsAlive(l), "server closed before the backend could finish its write");
        context->finish_on_next_resume = false;
        tunnelCloseFrom(t, l);
        requireServer(! lineCanStartWork(l, t), "backend Finish left admission open");
    }
}

static void serverNextFinish(tunnel_t *t, line_t *l)
{
    discard                 l;
    server_delay_context_t *context = serverContext(t);
    ++context->next_finish;
    requireServer(context->next_finish == 1, "server finished the backend more than once");
}

static tlsrecordshaping_config_t serverDelayConfig(void)
{
    tlsrecordshaping_config_t config = {
        .first_application_records = 1024,
        .outcome_count             = 1,
        .sender_role               = kTlsRecordShapingSenderServer,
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

static bool serverTransferBio(BIO *source, BIO *destination)
{
    uint8_t bytes[4096];
    while (BIO_ctrl_pending(source) > 0)
    {
        int read_length = BIO_read(source, bytes, (int) sizeof(bytes));
        if (read_length <= 0)
        {
            return false;
        }
        int offset = 0;
        while (offset < read_length)
        {
            int written = BIO_write(destination, bytes + offset, read_length - offset);
            if (written <= 0)
            {
                return false;
            }
            offset += written;
        }
    }
    return true;
}

static bool serverAdvanceHandshake(SSL *ssl, bool *complete)
{
    if (*complete)
    {
        return true;
    }
    int result = SSL_do_handshake(ssl);
    if (result == 1)
    {
        *complete = true;
        return true;
    }
    int error = SSL_get_error(ssl, result);
    return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

static void serverDriveHandshake(server_delay_fixture_t *fixture, tlsserver_lstate_t *ls)
{
    bool client_complete = false;
    bool server_complete = false;
    for (uint32_t step = 0; step < 100; ++step)
    {
        requireServer(serverAdvanceHandshake(fixture->client, &client_complete),
                      "delay lifecycle client handshake failed");
        requireServer(serverTransferBio(SSL_get_wbio(fixture->client), SSL_get_rbio(ls->ssl)),
                      "delay lifecycle client handshake transfer failed");
        requireServer(serverAdvanceHandshake(ls->ssl, &server_complete), "delay lifecycle TlsServer handshake failed");
        requireServer(serverTransferBio(SSL_get_wbio(ls->ssl), SSL_get_rbio(fixture->client)),
                      "delay lifecycle server handshake transfer failed");
        if (client_complete && server_complete)
        {
            requireServer(BIO_ctrl_pending(SSL_get_wbio(ls->ssl)) == 0,
                          "delay lifecycle server write BIO was not empty after handshake");
            ls->handshake_completed = true;
            ls->tls_committed       = true;
            tlsserverStartProtectedBranch(fixture->tls, fixture->line, ls);
            return;
        }
    }
    requireServer(false, "delay lifecycle TLS 1.3 handshake did not complete");
}

static void serverNextInit(tunnel_t *t, line_t *line)
{
    server_delay_context_t *context = serverContext(t);
    ++context->next_init;
    requireServer(context->next_init == 1, "TLS started service twice");
    if (context->hold_request_on_pause)
    {
        requireServer(tunnelProduceDownstream(t, line) == kTunnelFlowWaiting,
                      "service did not inherit the wire hold at Init");
        serverNextPause(t, line);
    }
    else
    {
        static twf_flow_probe_t source_probe;
        twfProbeFlow(&source_probe, t, line, false, serverNextPause, serverNextResume);
    }
    if (context->greeting != NULL)
    {
        sbuf_t *greeting  = context->greeting;
        context->greeting = NULL;
        tunnelPrevDownstreamPayload(t, line, greeting);
    }
    if (context->following != NULL)
    {
        sbuf_t *following  = context->following;
        context->following = NULL;
        tunnelPrevDownstreamPayload(t, line, following);
    }
}

static void serverFixtureBeforeHandshake(server_delay_fixture_t *fixture, bool shape_records)
{
    memoryZero(fixture, sizeof(*fixture));

    fixture->saved_workers_count = GSTATE.workers_count;
    fixture->saved_wid           = getWID();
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
    requireServer(fixture->large_master != NULL && fixture->small_master != NULL && fixture->pool != NULL,
                  "failed to create server lifecycle pools");
    bufferpoolUpdateAllocationPaddings(fixture->pool, 64, 64, 64, 64);
    fixture->buffer_pools[0]     = fixture->pool;
    GSTATE.shortcut_buffer_pools = fixture->buffer_pools;
    fixture->loops[0]            = wloopCreate(0, fixture->pool, 0);
    GSTATE.shortcut_loops        = fixture->loops;
    requireServer(fixture->loops[0] != NULL, "failed to create server lifecycle loop");

    fixture->prev = tunnelCreate(NULL, sizeof(server_delay_context_t *), 0);
    fixture->tls  = tunnelCreate(NULL, sizeof(tlsserver_tstate_t), sizeof(tlsserver_lstate_t));
    fixture->next = tunnelCreate(NULL, sizeof(server_delay_context_t *), 0);
    requireServer(fixture->prev != NULL && fixture->tls != NULL && fixture->next != NULL,
                  "failed to create server lifecycle tunnels");
    tunnelBind(fixture->prev, fixture->tls);
    tunnelBind(fixture->tls, fixture->next);
    fixture->context.tls                                       = fixture->tls;
    *(server_delay_context_t **) tunnelGetState(fixture->prev) = &fixture->context;
    *(server_delay_context_t **) tunnelGetState(fixture->next) = &fixture->context;
    fixture->prev->fnPayloadD                                  = serverPrevPayload;
    fixture->prev->fnEstD                                      = serverControl;
    fixture->prev->fnFinishD                                   = serverPrevFinish;
    fixture->next->fnPayloadU                                  = serverNextPayload;
    fixture->next->fnEstU                                      = serverNextEst;
    fixture->next->fnFinishU                                   = serverNextFinish;

    tlsrecordshaping_config_t config                                      = serverDelayConfig();
    config.enabled                                                        = shape_records;
    ((tlsserver_tstate_t *) tunnelGetState(fixture->tls))->record_shaping = config;

    fixture->client_ctx = SSL_CTX_new(TLS_client_method());
    fixture->server_ctx = SSL_CTX_new(TLS_server_method());
    requireServer(fixture->client_ctx != NULL && fixture->server_ctx != NULL,
                  "failed to create server lifecycle SSL contexts");
    SSL_CTX_set_verify(fixture->client_ctx, SSL_VERIFY_NONE, NULL);
    requireServer(SSL_CTX_set_min_proto_version(fixture->client_ctx, TLS1_3_VERSION) == 1 &&
                      SSL_CTX_set_max_proto_version(fixture->client_ctx, TLS1_3_VERSION) == 1 &&
                      SSL_CTX_set_min_proto_version(fixture->server_ctx, TLS1_3_VERSION) == 1 &&
                      SSL_CTX_set_max_proto_version(fixture->server_ctx, TLS1_3_VERSION) == 1 &&
                      SSL_CTX_use_certificate_chain_file(fixture->server_ctx, TLSSERVER_TEST_CERT_FILE) == 1 &&
                      SSL_CTX_use_PrivateKey_file(fixture->server_ctx, TLSSERVER_TEST_KEY_FILE, SSL_FILETYPE_PEM) == 1,
                  "failed to configure server lifecycle SSL contexts");
    if (shape_records)
    {
        SSL_CTX_set_record_padding_callback(fixture->server_ctx, tlsserverRecordPaddingCallback);
        SSL_CTX_set_msg_callback(fixture->server_ctx, tlsserverRecordMessageCallback);
    }

    GSTATE.workers[0].loop        = fixture->loops[0];
    GSTATE.workers[0].buffer_pool = fixture->pool;
    tlsserver_tstate_t *ts        = tunnelGetState(fixture->tls);
    ts->threadlocal_ssl_contexts  = &fixture->server_ctx;
    fixture->next->fnInitU = serverNextInit;
    fixture->line = tlsServerFixtureOpen(fixture->prev, fixture->tls, fixture->next, NULL, &fixture->server_ctx);
    tlsserver_lstate_t *ls = lineGetState(fixture->line, fixture->tls);
    requireServer(ls->ssl != NULL && ! lineTunnelIsAttached(fixture->line, fixture->next) &&
                      ! fixture->context.next_init,
                  "server lifecycle Init selected the wrong backend");

    fixture->client  = SSL_new(fixture->client_ctx);
    BIO *client_rbio = BIO_new(BIO_s_mem());
    BIO *client_wbio = BIO_new(BIO_s_mem());
    requireServer(fixture->client != NULL && client_rbio != NULL && client_wbio != NULL,
                  "failed to allocate server lifecycle client");
    BIO_set_mem_eof_return(client_rbio, -1);
    BIO_set_mem_eof_return(client_wbio, -1);
    BIO_set_mem_eof_return(SSL_get_rbio(ls->ssl), -1);
    BIO_set_mem_eof_return(SSL_get_wbio(ls->ssl), -1);
    SSL_set_bio(fixture->client, client_rbio, client_wbio);
    SSL_set_connect_state(fixture->client);
}

static void serverFixtureSetupWithShaping(server_delay_fixture_t *fixture, bool shape_records)
{
    serverFixtureBeforeHandshake(fixture, shape_records);
    serverDriveHandshake(fixture, lineGetState(fixture->line, fixture->tls));
}

static void serverFixtureSetup(server_delay_fixture_t *fixture)
{
    serverFixtureSetupWithShaping(fixture, true);
}

static bool serverStateIsZero(const server_delay_fixture_t *fixture)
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

static void serverFixtureTeardown(server_delay_fixture_t *fixture)
{
    if (lineIsAlive(fixture->line))
        tunnelCloseFrom(fixture->prev, fixture->line);
    requireServer(serverStateIsZero(fixture), "server lifecycle state was not zeroed");
    requireServer(twfComponentTimers(fixture->loops[0]) == 0, "server lifecycle retained a timer after line cleanup");
    twfReleaseObservedLine(fixture->line);
    fixture->line = NULL;
    tunnelDispatchQuiesce(getCurrentWorker());
    tunnelDispatchDrain(getCurrentWorker());
    twfChainDestroy(fixture->tls->chain);
    SSL_free(fixture->client);
    SSL_CTX_free(fixture->client_ctx);
    SSL_CTX_free(fixture->server_ctx);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->tls);
    tunnelDestroy(fixture->next);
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
    testWorkerRegistryRestore(&g_test_worker_registry);
    testWorkerBindWID(fixture->saved_wid);
    GSTATE.shortcut_buffer_pools = fixture->saved_buffer_pools;
    GSTATE.shortcut_loops        = fixture->saved_loops;
}

static sbuf_t *serverMakeBytes(server_delay_fixture_t *fixture, const uint8_t *bytes, uint32_t length)
{
    sbuf_t *buf = length <= bufferpoolGetSmallBufferSize(fixture->pool) ? bufferpoolGetSmallBuffer(fixture->pool)
                                                                        : bufferpoolGetLargeBuffer(fixture->pool);
    requireServer(length <= sbufGetWritableCapacity(buf), "server lifecycle buffer is too small");
    sbufSetLength(buf, length);
    if (length > 0)
    {
        memoryCopy(sbufGetMutablePtr(buf), bytes, length);
    }
    return buf;
}

static sbuf_t *serverDrainBio(server_delay_fixture_t *fixture, BIO *bio)
{
    size_t  pending = BIO_ctrl_pending(bio);
    sbuf_t *buf     = bufferpoolGetLargeBuffer(fixture->pool);
    requireServer(pending > 0 && pending <= sbufGetWritableCapacity(buf),
                  "server lifecycle BIO output did not fit one large buffer");

    size_t length = 0;
    while (length < pending)
    {
        int n = BIO_read(bio, sbufGetMutablePtr(buf) + length, (int) (pending - length));
        requireServer(n > 0, "failed to drain server lifecycle BIO output");
        length += (size_t) n;
    }
    sbufSetLength(buf, length);
    return buf;
}

static void serverQueueRecordWithDelay(server_delay_fixture_t *fixture, uint32_t body_length, uint32_t delay_ms)
{
    requireServer(body_length > 0 && body_length <= kTlsRecordShapingMaxRecordBody,
                  "invalid server lifecycle record length");
    tlsserver_lstate_t *ls  = lineGetState(fixture->line, fixture->tls);
    sbuf_t             *buf = bufferpoolGetLargeBuffer(fixture->pool);
    requireServer(body_length + kTlsRecordShapingRecordHeaderSize <= sbufGetWritableCapacity(buf),
                  "server lifecycle record exceeds its buffer");

    uint8_t *bytes = sbufGetMutablePtr(buf);
    bytes[0]       = SSL3_RT_APPLICATION_DATA;
    bytes[1]       = 0x03;
    bytes[2]       = 0x03;
    bytes[3]       = (uint8_t) (body_length >> 8U);
    bytes[4]       = (uint8_t) body_length;
    memorySet(bytes + kTlsRecordShapingRecordHeaderSize, 0x6b, body_length);
    sbufSetLength(buf, body_length + kTlsRecordShapingRecordHeaderSize);

    char error[kTlsRecordShapingErrorSize];
    requireServer(
        tlsrecordshapingOutputQueuePushMetadata(&ls->shaping_output, delay_ms) &&
            tlsrecordshapingOutputQueueFeed(&ls->shaping_output, buf, wloopNowMonotonicMS(fixture->loops[0]), error),
        "failed to queue server lifecycle TLS record");
}

static void serverQueueRecord(server_delay_fixture_t *fixture, uint32_t body_length)
{
    serverQueueRecordWithDelay(fixture, body_length, 1000);
}

static void serverUseSingleRecordScope(server_delay_fixture_t *fixture, uint32_t delay_ms)
{
    tlsserver_tstate_t *ts                          = tunnelGetState(fixture->tls);
    ts->record_shaping.first_application_records    = 1;
    ts->record_shaping.outcomes[0].delay_ms.minimum = delay_ms;
    ts->record_shaping.outcomes[0].delay_ms.maximum = delay_ms;
}

/* Stop with the client's Finished still in hand. The next upstream Payload
 * will complete SSL_accept and run the actual server handshake callbacks. */
static sbuf_t *serverPrepareClientFinished(server_delay_fixture_t *fixture, size_t tickets)
{
    serverFixtureBeforeHandshake(fixture, false);
    tlsserver_lstate_t *ls = lineGetState(fixture->line, fixture->tls);
    requireServer(SSL_set_num_tickets(ls->ssl, tickets) == 1, "failed to configure the final ticket flight");
    fixture->context.capture_client = fixture->client;
    bool complete                   = false;
    for (unsigned step = 0; step < 10; ++step)
    {
        requireServer(serverAdvanceHandshake(fixture->client, &complete), "client handshake failed before Finished");
        sbuf_t *flight = serverDrainBio(fixture, SSL_get_wbio(fixture->client));
        if (complete)
            return flight;
        tunnelUpstreamPayload(fixture->tls, fixture->line, flight);
        requireServer(lineIsAlive(fixture->line) && ! ls->handshake_completed && ! fixture->context.next_init,
                      "server closed or completed without client Finished");
    }
    requireServer(false, "client did not produce Finished");
    return NULL;
}

static bool serverSubmitApplication(tunnel_t *tls, line_t *line, tlsserver_lstate_t *ls, sbuf_t *buf)
{
    requireServer(ls == lineGetState(line, tls), "server application slot");
    tunnelPrevDownstreamPayload(tls->next, line, buf);
    return lineCanStartWork(line, tls);
}

typedef enum
{
    kServerDrainReady,
    kServerDrainAll,
    kServerSchedule
} server_shaping_action_t;

typedef struct
{
    server_delay_fixture_t *fixture;
    server_shaping_action_t action;
    bool                    result;
} server_shaping_turn_t;

static void serverRunShaping(void *userdata)
{
    server_shaping_turn_t *turn = userdata;
    tunnel_t              *tls  = turn->fixture->tls;
    line_t                *line = turn->fixture->line;
    tlsserver_lstate_t    *ls   = lineGetState(line, tls);
    turn->result                = turn->action == kServerSchedule
                                      ? tlsserverScheduleShapedOutput(tls, line, ls)
                                      : tlsserverDrainShapedOutput(tls, line, ls, turn->action == kServerDrainAll);
}

static bool serverShapingTurn(server_delay_fixture_t *fixture, server_shaping_action_t action)
{
    server_shaping_turn_t turn = {.fixture = fixture, .action = action};
    return tunnelRunRoot(fixture->tls, fixture->line, serverRunShaping, &turn) && turn.result;
}

static void runServerOutput(server_delay_fixture_t *fixture)
{
    tlsserver_lstate_t *ls = lineGetState(fixture->line, fixture->tls);
    for (unsigned i = 0;
         i < 32 && (tunnelWakePending(&ls->output_wake) || tunnelInputReleasing(fixture->tls, fixture->line, false) ||
                    tunnelDispatchHasRunnableEntries(fixture->line));
         ++i)
        requireServer(wloopProcessEvents(fixture->loops[0], 0) >= 0, "TLS server output wake");
    requireServer(! (tunnelWakePending(&ls->output_wake) || tunnelInputReleasing(fixture->tls, fixture->line, false) ||
                     tunnelDispatchHasRunnableEntries(fixture->line)),
                  "TLS server output did not settle");
}

static void testServerHandshakeBacklogOrder(void)
{
    server_delay_fixture_t fixture;
    /* No tickets, so the first post-Finished handoff carries A. Its wire
     * Resume causes C to arrive while the older B is still pending. */
    sbuf_t *finished = serverPrepareClientFinished(&fixture, 0);
    fixture.context.greeting                          = serverMakeBytes(&fixture, (const uint8_t *) "A", 1);
    fixture.context.following                         = serverMakeBytes(&fixture, (const uint8_t *) "B", 1);
    fixture.context.downstream_payload_on_next_resume = serverMakeBytes(&fixture, (const uint8_t *) "C", 1);
    fixture.context.pause_on_prev_payload             = true;
    tunnelUpstreamPayload(fixture.tls, fixture.line, finished);
    tunnelReleaseInput(fixture.prev, fixture.line, false);
    runServerOutput(&fixture);

    requireServer(lineIsAlive(fixture.line) && fixture.context.next_init == 1 &&
                      fixture.context.downstream_resume_payload_sent && fixture.context.captured_length == 3 &&
                      memcmp(fixture.context.captured_plaintext, "ABC", 3) == 0,
                  "reentrant backend write overtook a queued handshake payload");
    serverFixtureTeardown(&fixture);
}

static void testServerFinishDuringHandshakeOutput(void)
{
    server_delay_fixture_t fixture;
    /* SSL_accept finishes while the server is handing its ticket to the wire. */
    sbuf_t *finished                       = serverPrepareClientFinished(&fixture, 1);
    fixture.context.pause_on_prev_payload  = true;
    fixture.context.finish_on_next_resume  = true;
    tunnelUpstreamPayload(fixture.tls, fixture.line, finished);
    tunnelReleaseInput(fixture.prev, fixture.line, false);
    runServerOutput(&fixture);
    requireServer(! lineIsAlive(fixture.line) && serverStateIsZero(&fixture) && fixture.context.next_resume == 1 &&
                      fixture.context.captured_close_notify && fixture.context.prev_finish == 1 &&
                      fixture.context.next_finish == 0,
                  "backend Finish during the ticket handoff lost close_notify or reflected Finish");
    serverFixtureTeardown(&fixture);
}

static void testServerLargeWrite(bool finish_on_resume)
{
    server_delay_fixture_t fixture;
    serverFixtureSetupWithShaping(&fixture, false);
    /* Record headers and tags make a single write this large exceed the BIO
     * limit. A returning Resume appends a suffix during the first handoff. */
    const size_t length = kTlsBufferBioMaxBytes;
    sbuf_t      *input  = bufferpoolGetBestFit(fixture.pool, length, bufferpoolGetLargeBufferPadding(fixture.pool));
    sbufSetLength(input, length);
    uint8_t *bytes = sbufGetMutablePtr(input);
    for (size_t i = 0; i < length; ++i)
        bytes[i] = serverPatternByte(length - i);

    fixture.context.capture_client                    = fixture.client;
    fixture.context.pattern_remaining                 = length;
    fixture.context.downstream_payload_on_next_resume = serverMakeBytes(&fixture, (const uint8_t *) "end", 3);
    fixture.context.pause_on_prev_payload             = true;
    fixture.context.finish_on_next_resume             = finish_on_resume;
    tunnelDownstreamPayload(fixture.tls, fixture.line, input);
    tunnelReleaseInput(fixture.prev, fixture.line, false);
    requireServer(fixture.context.downstream_resume_payload_sent && fixture.context.pattern_remaining == 0 &&
                      fixture.context.captured_length == 3 && memcmp(fixture.context.captured_plaintext, "end", 3) == 0,
                  "server lost the active write or its reentrant suffix");
    if (finish_on_resume)
    {
        requireServer(! lineIsAlive(fixture.line) && serverStateIsZero(&fixture) && fixture.context.prev_finish == 1 &&
                          fixture.context.next_finish == 0 && fixture.context.captured_close_notify,
                      "reentrant backend Finish did not close after all accepted plaintext");
    }
    else
    {
        requireServer(lineIsAlive(fixture.line) && fixture.context.prev_finish == 0 &&
                          ! fixture.context.captured_close_notify,
                      "large plaintext handoff unexpectedly closed the server");
    }
    serverFixtureTeardown(&fixture);
}

static input_result_t serverCaptureBackend(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                 *buf     = inputTake(input);
    server_delay_context_t *context = serverContext(t);
    requireServer(sbufGetLength(buf) <= sizeof(context->captured_plaintext) - context->captured_length,
                  "unexpected backend data");
    memoryCopy(context->captured_plaintext + context->captured_length, sbufGetRawPtr(buf), sbufGetLength(buf));
    context->captured_length += sbufGetLength(buf);
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void testServerReentrantReadOrder(void)
{
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    fixture.next->fnPayloadU = serverCaptureBackend;
    requireServer(SSL_write(fixture.client, "A", 1) == 1, "could not encrypt initial client payload");
    sbuf_t *first = serverDrainBio(&fixture, SSL_get_wbio(fixture.client));
    requireServer(SSL_write(fixture.client, "B", 1) == 1, "could not encrypt nested client payload");
    fixture.context.upstream_payload_on_prev_payload = serverDrainBio(&fixture, SSL_get_wbio(fixture.client));

    /* A makes a response ready before its timer runs. The wire callback for
     * that response delivers B while A is still awaiting backend delivery. */
    tunnelDownstreamPayload(fixture.tls, fixture.line, serverMakeBytes(&fixture, (const uint8_t *) "X", 1));
    requireServer(fixture.context.prev_payload == 0 && twfComponentTimers(fixture.loops[0]) == 1,
                  "response was not delayed");
    fixture.loops[0]->cur_hrtime += 1000U * 1000U;
    tunnelUpstreamPayload(fixture.tls, fixture.line, first);
    requireServer(lineIsAlive(fixture.line) && fixture.context.upstream_payload_on_prev_payload == NULL &&
                      fixture.context.captured_length == 2 && memcmp(fixture.context.captured_plaintext, "AB", 2) == 0,
                  "nested wire data overtook older decrypted plaintext");
    serverFixtureTeardown(&fixture);
}

/* A successful TLS read flushes pending output in the server's Payload frame. */
static void serverFlushOnRead(server_delay_fixture_t *fixture)
{
    const uint32_t before = fixture->context.next_payload;
    requireServer(SSL_write(fixture->client, "X", 1) == 1, "failed to encrypt client input");
    tunnelNextUpstreamPayload(fixture->prev, fixture->line, serverDrainBio(fixture, SSL_get_wbio(fixture->client)));
    requireServer(lineCanStartWork(fixture->line, fixture->tls) && fixture->context.next_payload == before + 1,
                  "TLS read failed to flush output and deliver plaintext");
}

static void testServerDelayedOutputAtLimit(void)
{
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    tlsserver_lstate_t *ls          = lineGetState(fixture.line, fixture.tls);
    const uint32_t      record_size = 16384;
    for (size_t i = 0; i < kTlsRecordShapingQueueHardLimit / record_size; ++i)
        serverQueueRecord(&fixture, record_size - kTlsRecordShapingRecordHeaderSize);

    serverFlushOnRead(&fixture);
    requireServer(tlsrecordshapingOutputQueueBytes(&ls->shaping_output) == kTlsRecordShapingQueueHardLimit &&
                      fixture.context.prev_payload == 0 && tunnelWakePending(&ls->shaping_output_timer) &&
                      ls->shaping_producer_paused,
                  "the exact ciphertext limit must preserve the delayed FIFO");

    char    error[kTlsRecordShapingErrorSize];
    sbuf_t *extra = bufferpoolGetSmallBuffer(fixture.pool);
    sbufSetLength(extra, 1);
    sbufWriteUI8(extra, 0x17);
    requireServer(! tlsrecordshapingOutputQueueFeed(&ls->shaping_output, extra, 0, error) &&
                      tlsrecordshapingOutputQueueBytes(&ls->shaping_output) == kTlsRecordShapingQueueHardLimit,
                  "the shaping queue exceeded its ciphertext limit");
    serverFixtureTeardown(&fixture);
}

static void testServerImmediateRetirementAndDirectOutput(void)
{
    static const uint8_t first[]  = "server-final-shaped-record";
    static const uint8_t second[] = "server-direct-record";
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    serverUseSingleRecordScope(&fixture, 0);

    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    requireServer(
        serverSubmitApplication(fixture.tls, fixture.line, ls, serverMakeBytes(&fixture, first, sizeof(first))),
        "server could not flush its final shaped record");
    ls = lineGetState(fixture.line, fixture.tls);
    requireServer(ls->shaping_retired && ! ls->shaping_output.initialized &&
                      ! tunnelWakePending(&ls->shaping_output_timer) && fixture.context.prev_payload == 1,
                  "server did not retire immediately at its empty scoped boundary");

    uint8_t header[SSL3_RT_HEADER_LENGTH] = {SSL3_RT_APPLICATION_DATA, 0x03, 0x03, 0, 1};
    requireServer(tlsserverRecordPaddingCallback(ls->ssl, SSL3_RT_APPLICATION_DATA, 32, ls) == 0,
                  "server padding callback did not become a no-op after retirement");
    tlsserverRecordMessageCallback(1, TLS1_3_VERSION, SSL3_RT_HEADER, header, sizeof(header), ls->ssl, NULL);
    requireServer(! ls->shaping_metadata_error && ! ls->shaping_output.initialized,
                  "server record callback touched its retired queue");

    requireServer(
        serverSubmitApplication(fixture.tls, fixture.line, ls, serverMakeBytes(&fixture, second, sizeof(second))),
        "server post-retirement direct output failed");
    requireServer(fixture.context.prev_payload == 2 && ls->shaping_state.application_records_seen == 1 &&
                      ! ls->shaping_output.initialized,
                  "server post-retirement output re-entered the shaping queue");

    requireServer(SSL_key_update(ls->ssl, SSL_KEY_UPDATE_REQUESTED) == 1 && SSL_do_handshake(ls->ssl) == 1,
                  "server post-retirement KeyUpdate output failed");
    serverFlushOnRead(&fixture);
    requireServer(fixture.context.prev_payload == 3 && ls->shaping_state.application_records_seen == 1 &&
                      ! ls->shaping_output.initialized,
                  "server post-retirement KeyUpdate re-entered the shaping queue");

    serverFixtureTeardown(&fixture);
}

static void testServerFullRecordFallbackRetires(void)
{
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    serverUseSingleRecordScope(&fixture, 0);
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);

    uint8_t *plaintext = memoryAllocate(SSL3_RT_MAX_PLAIN_LENGTH);
    memorySet(plaintext, 0x4e, SSL3_RT_MAX_PLAIN_LENGTH);
    requireServer(serverSubmitApplication(
                      fixture.tls, fixture.line, ls, serverMakeBytes(&fixture, plaintext, SSL3_RT_MAX_PLAIN_LENGTH)),
                  "server full-record fallback output failed");
    memoryFree(plaintext);

    ls = lineGetState(fixture.line, fixture.tls);
    requireServer(ls->shaping_state.application_records_seen == 1 && ls->shaping_retired &&
                      ! ls->shaping_output.initialized && fixture.context.prev_payload == 1,
                  "server full application record did not consume scope and retire at its header callback boundary");

    serverFixtureTeardown(&fixture);
}

static void testServerRetiresBeforeReentrantProducerResume(void)
{
    static const uint8_t   first[]  = "server-final-record";
    static const uint8_t second[] = "server-reentrant-direct-record";
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    serverUseSingleRecordScope(&fixture, 1000);
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    requireServer(
        serverSubmitApplication(fixture.tls, fixture.line, ls, serverMakeBytes(&fixture, first, sizeof(first))) &&
            ls->shaping_producer_paused && ! ls->shaping_retired,
        "server delayed final record did not establish its local barrier");
    tunnelHoldPressure(fixture.prev, fixture.line, false);
    fixture.context.downstream_payload_on_next_resume = serverMakeBytes(&fixture, second, sizeof(second));
    requireServer(serverShapingTurn(&fixture, kServerDrainAll), "server final drain failed");
    requireServer(ls->shaping_retired && fixture.context.next_resume == 0 &&
                      ! fixture.context.downstream_resume_payload_sent,
                  "server retirement released source while wire pressure remained");
    tunnelReleaseInput(fixture.prev, fixture.line, false);
    requireServer(ls->shaping_retired && fixture.context.downstream_resume_payload_sent &&
                      fixture.context.next_resume == 1 && fixture.context.prev_payload == 2 &&
                      ! ls->shaping_output.initialized,
                  "server local Resume ran before retirement became direct");
    serverFixtureTeardown(&fixture);
}

static void testServerRetirementSurvivesReentrantFinalPause(bool hold_input)
{
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    serverUseSingleRecordScope(&fixture, 0);
    ls->shaping_state.application_records_seen = 1;
    serverQueueRecordWithDelay(&fixture, 32, 0);
    (hold_input ? tunnelHoldInput : tunnelHoldPressure)(fixture.prev, fixture.line, false);
    fixture.context.pause_on_prev_payload = true;
    requireServer(serverShapingTurn(&fixture, kServerDrainReady) && ! ls->shaping_retired &&
                      fixture.context.prev_payload == 0,
                  "paused server released shaping");
    tunnelReleaseInput(fixture.prev, fixture.line, false);
    runServerOutput(&fixture);
    requireServer(ls->shaping_retired && ! ls->shaping_output.initialized && fixture.context.prev_payload == 1 &&
                      fixture.context.next_pause == 1,
                  "server failed to retire after the final write paused the wire");
    requireServer(! fixture.context.next_resume && tunnelInputHeld(fixture.tls, fixture.line, false),
                  "retiring the shaper reopened plaintext while the wire was still blocked");
    requireServer(tunnelRetryPending(fixture.tls, fixture.line, false) &&
                      tunnelConsumerPaused(fixture.tls, fixture.line, false),
                  "the last record did not keep its wire retry through the renewed hold");
    tunnelReleaseInput(fixture.prev, fixture.line, false);
    tunnelReleaseInput(fixture.prev, fixture.line, false);
    requireServer(fixture.context.next_resume == 1 && fixture.context.prev_payload == 1,
                  "server retirement did not resume the held producer exactly once");
    serverFixtureTeardown(&fixture);
}

static void testServerLastWriteFeedback(void)
{
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    serverUseSingleRecordScope(&fixture, 1000);
    static const uint8_t data[] = "delayed";
    tlsserver_lstate_t  *ls     = lineGetState(fixture.line, fixture.tls);
    requireServer(
        serverSubmitApplication(fixture.tls, fixture.line, ls, serverMakeBytes(&fixture, data, sizeof(data))) &&
            ls->shaping_producer_paused,
        "server pressure before final write");
    fixture.context.queue_pause = true;
    requireServer(serverShapingTurn(&fixture, kServerDrainAll) && ls->shaping_retired &&
                      tunnelConsumerPaused(fixture.tls, fixture.line, false) && ! fixture.context.next_resume,
                  "server resumed before queued wire Pause");
    runServerOutput(&fixture);
    requireServer(tunnelConsumerPaused(fixture.tls, fixture.line, false) && ! ls->shaping_producer_paused &&
                      ! fixture.context.next_resume && fixture.context.prev_payload == 1,
                  "server lost late Pause");
    tunnelReleaseInput(fixture.prev, fixture.line, false);
    requireServer(fixture.context.next_resume == 1 && ! tunnelConsumerPaused(fixture.tls, fixture.line, false),
                  "server missed wire release");
    serverFixtureTeardown(&fixture);
}

static void testServerRetiredCloseNotifyOrdering(void)
{
    static const uint8_t plaintext[] = "server-before-retired-close-notify";
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    serverUseSingleRecordScope(&fixture, 0);
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);

    requireServer(serverSubmitApplication(
                      fixture.tls, fixture.line, ls, serverMakeBytes(&fixture, plaintext, sizeof(plaintext))) &&
                      ls->shaping_retired,
                  "server close_notify fixture did not retire shaping");
    tunnelCloseFrom(fixture.next, fixture.line);
    requireServer(fixture.context.prev_payload == 2 && fixture.context.prev_finish == 1 &&
                      fixture.context.next_finish == 0 && serverStateIsZero(&fixture),
                  "server retired close_notify was not handed off before downstream Finish");

    serverFixtureTeardown(&fixture);
}

static void testServerPausedRetiredCloseNotifyFinishes(void)
{
    static const uint8_t plaintext[] = "server-before-paused-retired-close-notify";
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    serverUseSingleRecordScope(&fixture, 0);
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);

    requireServer(serverSubmitApplication(
                      fixture.tls, fixture.line, ls, serverMakeBytes(&fixture, plaintext, sizeof(plaintext))) &&
                      ls->shaping_retired,
                  "server paused-close fixture did not retire shaping");
    tunnelHoldPressure(fixture.prev, fixture.line, false);
    tunnelCloseFrom(fixture.next, fixture.line);
    requireServer(fixture.context.prev_payload == 2 && fixture.context.prev_finish == 1 &&
                      fixture.context.next_resume == 0 && serverStateIsZero(&fixture),
                  "server close_notify waited for Resume instead of finishing through Pause");

    serverFixtureTeardown(&fixture);
}

static void testServerCombinesWireAndShapingPressure(void)
{
    for (unsigned local_first = 0; local_first < 2; ++local_first)
    {
        server_delay_fixture_t fixture;
        serverFixtureSetup(&fixture);
        tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
        while (tlsrecordshapingOutputQueueBytes(&ls->shaping_output) < kTlsRecordShapingQueueHighWatermark)
        {
            serverQueueRecord(&fixture, 18000);
        }
        requireServer(serverShapingTurn(&fixture, kServerDrainReady) && ls->shaping_producer_paused &&
                          fixture.context.next_pause == 1,
                      "server local high-water pressure did not pause the source");
        requireServer(serverShapingTurn(&fixture, kServerSchedule) && tunnelWakePending(&ls->shaping_output_timer),
                      "server pressure blocked the ciphertext delay timer");
        wtimer_t *timer = ls->shaping_output_timer.timer;
        tunnelHoldPressure(fixture.prev, fixture.line, false);
        tunnelHoldPressure(fixture.prev, fixture.line, false);
        requireServer(tunnelConsumerPaused(fixture.tls, fixture.line, false) && ls->shaping_output_timer.timer == timer,
                      "server Pause canceled the delay timer");
        if (! local_first)
        {
            tunnelReleaseInput(fixture.prev, fixture.line, false);
            tunnelReleaseInput(fixture.prev, fixture.line, false);
            requireServer(ls->shaping_producer_paused && ! tunnelConsumerPaused(fixture.tls, fixture.line, false) &&
                              fixture.context.next_resume == 0,
                          "server wire Resume released local shaping pressure");
        }
        tlsserverCancelShapedOutputTimer(ls);
        requireServer(serverShapingTurn(&fixture, kServerDrainAll) &&
                          tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output) && ! ls->shaping_producer_paused,
                      "server pressure prevented the ciphertext drain");
        if (local_first)
        {
            requireServer(tunnelConsumerPaused(fixture.tls, fixture.line, false) && fixture.context.next_resume == 0,
                          "server local release cleared wire pressure");
            tunnelReleaseInput(fixture.prev, fixture.line, false);
            tunnelReleaseInput(fixture.prev, fixture.line, false);
            requireServer(fixture.context.next_resume == 1, "server forwarded an unmatched duplicate Resume");
        }
        else
        {
            requireServer(fixture.context.next_resume == 1, "server final local release did not resume the source");
        }
        requireServer(! tunnelConsumerPaused(fixture.tls, fixture.line, false),
                      "server received pressure did not clear");
        serverFixtureTeardown(&fixture);
    }
}

static void testServerSynchronousFinishSuppressesIncomingPayload(void)
{
    static const uint8_t   first[]    = "accepted-first-server-record";
    static const uint8_t   second[]   = "accepted-second-server-record";
    static const uint8_t   incoming[] = {0x17, 0x03, 0x03, 0x00, 0x01, 0x00};
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    fixture.context.capture_client = fixture.client;
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);

    requireServer(
        serverSubmitApplication(fixture.tls, fixture.line, ls, serverMakeBytes(&fixture, first, sizeof(first))) &&
            serverSubmitApplication(fixture.tls, fixture.line, ls, serverMakeBytes(&fixture, second, sizeof(second))),
        "server lifecycle fixture could not queue application ciphertext");
    requireServer(tlsrecordshapingOutputQueueCount(&ls->shaping_output) == 2 &&
                      tunnelWakePending(&ls->shaping_output_timer) && fixture.context.prev_payload == 0,
                  "server lifecycle fixture did not defer application ciphertext");
    fixture.context.upstream_payload_on_prev_payload = serverMakeBytes(&fixture, incoming, sizeof(incoming));
    fixture.context.pause_on_prev_payload            = true;
    fixture.context.resume_on_prev_payload           = true;

    tunnelCloseFrom(fixture.next, fixture.line);

    requireServer(! lineIsAlive(fixture.line) && fixture.context.prev_finish == 1 &&
                      fixture.context.prev_payload == 3 && serverStateIsZero(&fixture) &&
                      twfComponentTimers(fixture.loops[0]) == 0,
                  "server Finish returned before final ciphertext, timer retirement and owner destruction");
    requireServer(fixture.context.captured_close_notify &&
                      fixture.context.captured_length == sizeof(first) + sizeof(second) &&
                      memcmp(fixture.context.captured_plaintext, first, sizeof(first)) == 0 &&
                      memcmp(fixture.context.captured_plaintext + sizeof(first), second, sizeof(second)) == 0,
                  "server synchronous close changed accepted bytes, FIFO order or reciprocal alert");
    requireServer(fixture.context.upstream_payload_on_prev_payload == NULL && fixture.context.next_payload == 0 &&
                      fixture.context.next_est == 0 && fixture.context.next_pause == 0 &&
                      fixture.context.next_resume == 0 && fixture.context.next_finish == 0,
                  "server synchronous Finish reflected a callback toward its finished cleartext side");
    serverFixtureTeardown(&fixture);
}

static void testServerDueTimerFinishRetiresExactLine(bool finish_from_owner)
{
    static const uint8_t   first[] = "due-timer-first";
    static const uint8_t   last[]  = "due-timer-last";
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);

    tlsserver_tstate_t *ts                          = tunnelGetState(fixture.tls);
    ts->record_shaping.outcomes[0].delay_ms.minimum = 2;
    ts->record_shaping.outcomes[0].delay_ms.maximum = 2;
    fixture.context.capture_client                  = fixture.client;

    wloop_t *loop = fixture.loops[0];
    wloopUpdateTime(loop);
    const uint64_t enqueue_time_us = loop->cur_hrtime;
    tunnelDownstreamPayload(fixture.tls, fixture.line, serverMakeBytes(&fixture, first, sizeof(first)));
    // Arming the timer refreshes the loop clock. Queue both records at the same cached time.
    loop->cur_hrtime = enqueue_time_us;
    tunnelDownstreamPayload(fixture.tls, fixture.line, serverMakeBytes(&fixture, last, sizeof(last)));
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    requireServer(tlsrecordshapingOutputQueueCount(&ls->shaping_output) == 2 &&
                      tunnelWakePending(&ls->shaping_output_timer) && twfComponentTimers(loop) == 1 &&
                      fixture.context.prev_payload == 0,
                  "server due-timer fixture did not retain delayed ciphertext");

    fixture.context.finish_on_prev_payload           = finish_from_owner;
    fixture.context.cleartext_finish_on_prev_payload = ! finish_from_owner;
    /* Dispatch the real one-shot timer, including its pending-allocation retirement. */
    wloopUpdateTime(loop);
    atomicStoreRelaxed(&loop->status, WLOOP_STATUS_RUNNING);
    const uint64_t deadline_us = getHRTimeUs() + 500000;
    while (lineIsAlive(fixture.line) && getHRTimeUs() < deadline_us)
    {
        requireServer(wloopProcessEvents(loop, 5) >= 0, "server due-timer dispatch failed");
    }
    atomicStoreRelaxed(&loop->status, WLOOP_STATUS_STOP);

    requireServer(! lineIsAlive(fixture.line) && serverStateIsZero(&fixture) && twfComponentTimers(loop) == 0,
                  "server due-timer Finish retained its line, state, or timer");
    requireServer(fixture.context.captured_length == sizeof(first) + (finish_from_owner ? 0 : sizeof(last)) &&
                      memoryCompare(fixture.context.captured_plaintext, first, sizeof(first)) == 0,
                  "server due-timer Finish changed the accepted ciphertext prefix");
    if (finish_from_owner)
    {
        requireServer(fixture.context.prev_payload == 1 && fixture.context.prev_finish == 0 &&
                          fixture.context.next_finish == 1 && ! fixture.context.captured_close_notify,
                      "server raw owner Finish emitted output or reflected a terminal callback");
    }
    else
    {
        requireServer(fixture.context.prev_payload == 3 && fixture.context.prev_finish == 1 &&
                          fixture.context.next_finish == 0 && fixture.context.captured_close_notify &&
                          memoryCompare(fixture.context.captured_plaintext + sizeof(first), last, sizeof(last)) == 0,
                      "server cleartext Finish lost final ciphertext or reflected a terminal callback");
    }
    serverFixtureTeardown(&fixture);
}

static void testBlockedOutput(void)
{
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    tunnelHoldDownstreamInput(fixture.prev, fixture.line);
    serverQueueRecordWithDelay(&fixture, 32, 0);
    serverQueueRecordWithDelay(&fixture, 32, 0);
    requireServer(serverShapingTurn(&fixture, kServerSchedule) &&
                      tunnelRetryPending(fixture.tls, fixture.line, false) && ! tunnelWakePending(&ls->output_wake) &&
                      tlsrecordshapingOutputQueueCount(&ls->shaping_output) == 2 && ! fixture.context.prev_payload,
                  "TLS replay consumed records despite an empty receiver block");
    tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
    requireServer(tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output) && fixture.context.prev_payload == 2 &&
                      fixture.context.next_resume == 1,
                  "TLS output stalled when the receiver reopened");
    serverFixtureTeardown(&fixture);
}

static void testServerReadyDrainStopsAtPause(void)
{
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    serverQueueRecordWithDelay(&fixture, 32, 0);
    serverQueueRecordWithDelay(&fixture, 32, 0);
    tunnelHoldPressure(fixture.prev, fixture.line, false);
    fixture.context.pause_on_prev_payload = true;
    requireServer(serverShapingTurn(&fixture, kServerSchedule) &&
                      tlsrecordshapingOutputQueueCount(&ls->shaping_output) == 2 && fixture.context.prev_payload == 0 &&
                      ! tunnelWakePending(&ls->output_wake),
                  "server started a delayed send while paused");
    tunnelReleaseInput(fixture.prev, fixture.line, false);
    runServerOutput(&fixture);
    requireServer(tlsrecordshapingOutputQueueCount(&ls->shaping_output) == 1 && fixture.context.prev_payload == 1 &&
                      fixture.context.next_pause == 1 && fixture.context.next_resume == 0,
                  "server did not stop after the wire paused the first record");
    tunnelReleaseInput(fixture.prev, fixture.line, false);
    runServerOutput(&fixture);
    requireServer(tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output) && fixture.context.prev_payload == 2 &&
                      fixture.context.next_resume == 1,
                  "server lost delayed ciphertext on Resume");

    serverQueueRecordWithDelay(&fixture, 32, 0);
    serverQueueRecordWithDelay(&fixture, 32, 1000);
    requireServer(serverShapingTurn(&fixture, kServerSchedule) && fixture.context.prev_payload == 3 &&
                      tlsrecordshapingOutputQueueCount(&ls->shaping_output) == 1 &&
                      tunnelWakePending(&ls->shaping_output_timer),
                  "ready prefix left its delayed suffix without a timer");
    serverFixtureTeardown(&fixture);
}

static void testServerPeerFinishSuppressesBackpressureCallbacks(void)
{
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    while (tlsrecordshapingOutputQueueBytes(&ls->shaping_output) < kTlsRecordShapingQueueHighWatermark)
    {
        serverQueueRecord(&fixture, 18000);
    }
    fixture.context.pause_on_prev_payload  = true;
    fixture.context.resume_on_prev_payload = true;
    tunnelCloseFrom(fixture.next, fixture.line);
    requireServer(! lineIsAlive(fixture.line) && fixture.context.prev_finish == 1 && serverStateIsZero(&fixture) &&
                      fixture.context.next_pause == 0 && fixture.context.next_resume == 0 &&
                      fixture.context.next_finish == 0 && twfComponentTimers(fixture.loops[0]) == 0,
                  "server terminal high-water drain reflected pressure or deferred its owner Finish");
    serverFixtureTeardown(&fixture);
}

static sbuf_t *serverMakePeerCloseNotify(server_delay_fixture_t *fixture)
{
    const int shutdown_result = SSL_shutdown(fixture->client);
    requireServer(shutdown_result == 0 || shutdown_result == 1, "client could not emit close_notify");
    return serverDrainBio(fixture, SSL_get_wbio(fixture->client));
}

static void testServerPeerCloseNotifyFinishes(bool shape_records, uint32_t delay_ms, bool pause_output)
{
    static const uint8_t   plaintext[] = "accepted-before-peer-close-notify";
    server_delay_fixture_t fixture;
    serverFixtureSetupWithShaping(&fixture, shape_records);
    serverUseSingleRecordScope(&fixture, delay_ms);
    fixture.context.capture_client      = fixture.client;
    tlsserver_lstate_t *ls              = lineGetState(fixture.line, fixture.tls);
    requireServer(
        serverSubmitApplication(fixture.tls, fixture.line, ls, serverMakeBytes(&fixture, plaintext, sizeof(plaintext))),
        "server could not accept response before peer close_notify");
    if (shape_records && delay_ms == 0)
    {
        requireServer(ls->shaping_retired, "server peer-close fixture did not retire shaping");
    }
    if (pause_output)
    {
        tunnelHoldPressure(fixture.prev, fixture.line, false);
        fixture.context.pause_on_prev_payload = true;
    }
    if (delay_ms != 0)
    {
        /* Scope exhaustion holds later plaintext until shaped output is ready.
         * A peer close must cancel that input without starting another write. */
        tunnelPrevDownstreamPayload(
            fixture.next, fixture.line, serverMakeBytes(&fixture, plaintext, sizeof(plaintext)));
        tunnelPrevDownstreamPayload(
            fixture.next, fixture.line, serverMakeBytes(&fixture, plaintext, sizeof(plaintext)));
        requireServer(tunnelReceiverPayloadPending(fixture.tls, fixture.line, false), "missing held backend input");
    }

    tunnelUpstreamPayload(fixture.tls, fixture.line, serverMakePeerCloseNotify(&fixture));
    requireServer(fixture.context.next_finish == 1, "peer close_notify did not retire the backend exactly once");
    /* Core withdraws the retired edge's Pause locally before Finish. */
    requireServer(fixture.context.prev_finish == 1 && fixture.context.next_finish == 1 &&
                      fixture.context.captured_close_notify && fixture.context.captured_length == sizeof(plaintext) &&
                      memcmp(fixture.context.captured_plaintext, plaintext, sizeof(plaintext)) == 0 &&
                      ! tunnelConsumerPaused(fixture.next, fixture.line, false) && serverStateIsZero(&fixture),
                  "peer close_notify lost response bytes, reciprocal alert, or final frontend Finish");
    requireServer(! lineIsAlive(fixture.line) && twfComponentTimers(fixture.loops[0]) == 0,
                  "peer close_notify returned before owner destruction or timer retirement");
    serverFixtureTeardown(&fixture);
}

static void testServerFinishBeforeProtectedBranch(void)
{
    server_delay_fixture_t fixture;
    sbuf_t                *finished = serverPrepareClientFinished(&fixture, 1);
    lineReuseBuffer(fixture.line, finished);
    tunnelCloseFrom(fixture.prev, fixture.line);
    requireServer(fixture.context.next_init == 0 && fixture.context.next_finish == 0 &&
                      fixture.context.prev_finish == 0 && serverStateIsZero(&fixture),
                  "wire Finish opened or finished an uninitialized service");
    serverFixtureTeardown(&fixture);
}

static void testServerRefusedTicket(void)
{
    server_delay_fixture_t fixture;
    sbuf_t                *finished = serverPrepareClientFinished(&fixture, 1);
    /* The ticket reverses direction and must use the downstream Payload budget. */
    requireServer(lineTryRebindBudget(fixture.prev, fixture.line, false, NULL, 0), "zero downstream ceiling");
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, finished);
    requireServer(fixture.line->aborting && ! lineIsAlive(fixture.line) && ! fixture.context.next_init &&
                      ! fixture.context.prev_finish && ! fixture.context.next_finish,
                  "refused TLS ticket started the service or completed gracefully");
    serverFixtureTeardown(&fixture);
}

typedef enum
{
    kTicketOpen,
    kTicketBlocked,
    kTicketServiceFinish,
    kTicketWireLoss,
    kTicketPausedWireLoss
} ticket_case_t;

static void testServerFirstPayloadAtAcceptance(ticket_case_t mode)
{
    server_delay_fixture_t fixture;
    sbuf_t                *finished = serverPrepareClientFinished(&fixture, 1);
    const uint32_t         flights  = fixture.context.prev_payload;
    fixture.context.greeting        = serverMakeBytes(&fixture, (const uint8_t *) "greeting", 8);
    requireServer(SSL_write(fixture.client, "first", 5) == 5, "post-handshake application output");
    sbuf_t *first     = serverDrainBio(&fixture, SSL_get_wbio(fixture.client));
    finished          = sbufAppendMerge(fixture.pool, finished, first);
    const bool paused = mode == kTicketPausedWireLoss;
    twf_payload_gate_t ticket = {0};
    if (mode != kTicketOpen)
        twfParkPayload(&ticket, fixture.prev, fixture.line, false);
    if (paused)
    {
        /* This service needs the wire's Pause withdrawn before it can
         * consume the last request and accept the following Finish. */
        fixture.context.hold_request_on_pause = true;
        fixture.next->onRetryDownstream       = serverNextResume;
    }
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, finished);
    if (mode == kTicketOpen)
        requireServer(fixture.context.replies_paused_during_request,
                      "the queued ticket did not hold service replies on a writable wire");
    else
    {
        requireServer(fixture.context.next_init == 1 && fixture.context.next_payload == (unsigned) ! paused &&
                          tunnelReceiverPayloadPending(fixture.next, fixture.line, true) == paused &&
                          fixture.context.prev_payload == flights && fixture.context.next_pause == 1 &&
                          tunnelInputHeld(fixture.tls, fixture.line, false) &&
                          tunnelReceiverPayloadPending(fixture.prev, fixture.line, false) &&
                          tunnelReceiverPayloadPending(fixture.tls, fixture.line, false),
                      "a blocked ticket stalled the request or admitted the service greeting early");
        if (mode == kTicketWireLoss || mode == kTicketPausedWireLoss)
        {
            tunnelCloseFrom(fixture.prev, fixture.line);
            requireServer(! lineIsAlive(fixture.line) && fixture.context.next_finish == 1 &&
                              fixture.context.next_payload == 1 && fixture.context.next_pause == 1 &&
                              fixture.context.next_resume == (unsigned) paused && ! fixture.context.captured_length &&
                              ! fixture.context.prev_finish,
                          "wire loss stranded a request or sent the greeting to a closed wire");
            serverFixtureTeardown(&fixture);
            return;
        }
        if (mode == kTicketServiceFinish)
            tunnelCloseFrom(fixture.next, fixture.line);
        twfReleasePayload(&ticket);
        requireServer(fixture.context.next_resume == (unsigned) (mode != kTicketServiceFinish),
                      "ticket release missed a live producer or resumed a finished service");
        if (mode == kTicketServiceFinish)
            requireServer(! lineIsAlive(fixture.line) && fixture.context.prev_finish == 1 &&
                              fixture.context.captured_close_notify,
                          "service Finish did not follow its greeting across the blocked ticket");
    }
    requireServer(fixture.context.next_init == 1 && fixture.context.next_payload == 1 &&
                      fixture.context.prev_payload >= flights + 2 && fixture.context.captured_length == 8 &&
                      memcmp(fixture.context.captured_plaintext, "greeting", 8) == 0,
                  "missing service Init, coalesced plaintext, ticket or greeting after client Finished");
    serverFixtureTeardown(&fixture);
}

static void testServerPausedPlaintextLimit(bool overflow, bool empty)
{
    server_delay_fixture_t fixture;
    serverFixtureSetupWithShaping(&fixture, false);
    tunnelHoldPressure(fixture.prev, fixture.line, false);
    /* A batch already in flight crosses advisory pressure. Its writer
     * check must stop the next input until the wire reopens. */
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, serverMakeBytes(&fixture, (const uint8_t *) "a", 1));
    requireServer(fixture.context.prev_payload == 1 && tunnelInputHeld(fixture.tls, fixture.line, false) &&
                      tunnelRetryPending(fixture.tls, fixture.line, false),
                  "late wire pressure did not stop the next plaintext batch");
    const size_t limit    = kLinePayloadLimit;
    const size_t overhead = sizeof(sbuf_t) + kSbufAllocationAlignment + tunnelQueuedEventSize();
    /* Buffer capacities round up to a cache line. Use empty Payloads
     * so the last allocation can reach the limit exactly on each ABI. */
    size_t remaining = limit;
    while ((remaining - overhead) % kCpuLineCacheSize != 0)
    {
        sbuf_t *prefix = sbufCreate(kCpuLineCacheSize);
        remaining -= sbufGetQueueCharge(prefix) + tunnelQueuedEventSize();
        tunnelPrevDownstreamPayload(fixture.next, fixture.line, prefix);
    }
    sbuf_t *buf = sbufCreate(remaining - overhead);
    sbufSetLength(buf, empty ? 0 : 1);
    if (! empty)
        sbufWriteUI8(buf, 0x71);
    requireServer(sbufGetQueueCharge(buf) + tunnelQueuedEventSize() == remaining, "exact charge geometry");
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, buf);
    requireServer(tunnelReceiverPayloadPending(fixture.tls, fixture.line, false) &&
                      lineQueuedCost(fixture.line, false).charge == limit && fixture.context.prev_payload == 1,
                  "TLS did not retain the exact queue limit under wire pressure");
    if (overflow)
    {
        tunnelPrevDownstreamPayload(fixture.next, fixture.line, bufferpoolGetSmallBuffer(fixture.pool));
        requireServer(! lineIsAlive(fixture.line) && fixture.line->aborting && ! fixture.context.prev_finish &&
                          ! fixture.context.next_finish && serverStateIsZero(&fixture),
                      "TLS queue overflow did not abort cleanly");
    }
    else
    {
        tunnelReleaseInput(fixture.prev, fixture.line, false);
        requireServer(lineIsAlive(fixture.line) && ! tunnelReceiverPayloadPending(fixture.tls, fixture.line, false) &&
                          fixture.context.prev_payload == 1U + ! empty && fixture.context.next_resume == 1,
                      "TLS did not settle the accepted queue on Resume");
    }
    serverFixtureTeardown(&fixture);
}

static void testServerPeerCloseNotifySurvivesFrontendClose(bool shape_records)
{
    server_delay_fixture_t fixture;
    serverFixtureSetupWithShaping(&fixture, shape_records);
    if (shape_records)
    {
        static const uint8_t plaintext[] = "accepted-before-wire-close";
        tlsserver_lstate_t  *ls          = lineGetState(fixture.line, fixture.tls);
        requireServer(serverSubmitApplication(
                          fixture.tls, fixture.line, ls, serverMakeBytes(&fixture, plaintext, sizeof(plaintext))),
                      "server could not queue ciphertext before reentrant wire close");
    }
    fixture.context.finish_on_prev_payload = true;
    tunnelUpstreamPayload(fixture.tls, fixture.line, serverMakePeerCloseNotify(&fixture));
    requireServer(fixture.context.next_finish == 1 && fixture.context.prev_finish == 0 &&
                      fixture.context.prev_payload == 1 && serverStateIsZero(&fixture) && ! lineIsAlive(fixture.line),
                  "peer close_notify continued through reentrant source Finish or reflected closure");
    serverFixtureTeardown(&fixture);
}

static void testServerPeerCloseNotifyIgnoresLateInvalidInput(void)
{
    static const uint8_t   plaintext[] = "accepted-before-terminal-failure";
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);
    requireServer(
        serverSubmitApplication(fixture.tls, fixture.line, ls, serverMakeBytes(&fixture, plaintext, sizeof(plaintext))),
        "server could not queue output before final-write failure");
    static const uint8_t invalid[]                   = {0x17, 0x03, 0x03, 0x00, 0x01, 0x00};
    fixture.context.upstream_payload_on_prev_payload = serverMakeBytes(&fixture, invalid, sizeof(invalid));
    tunnelUpstreamPayload(fixture.tls, fixture.line, serverMakePeerCloseNotify(&fixture));
    requireServer(! lineIsAlive(fixture.line) && fixture.context.next_finish == 1 && fixture.context.prev_finish == 1 &&
                      fixture.context.prev_payload == 2 && twfComponentTimers(fixture.loops[0]) == 0 &&
                      fixture.context.upstream_payload_on_prev_payload == NULL && serverStateIsZero(&fixture),
                  "late invalid input interrupted the final record and reciprocal alert");
    serverFixtureTeardown(&fixture);
}

static void testServerQueuedCloseNotifyFollowsDecryptedPayload(void)
{
    static const uint8_t   client_plaintext[] = "outer-decrypted-payload";
    static const uint8_t   server_plaintext[] = "flush-reentry-trigger";
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);

    requireServer(SSL_write(fixture.client, client_plaintext, (int) sizeof(client_plaintext)) ==
                      (int) sizeof(client_plaintext),
                  "client could not encrypt the outer application payload");
    sbuf_t *client_application = serverDrainBio(&fixture, SSL_get_wbio(fixture.client));

    int shutdown_result = SSL_shutdown(fixture.client);
    requireServer(shutdown_result == 0 || shutdown_result == 1, "client could not emit close_notify");
    fixture.context.upstream_payload_on_prev_payload = serverDrainBio(&fixture, SSL_get_wbio(fixture.client));

    tlsserver_tstate_t *ts                          = tunnelGetState(fixture.tls);
    ts->record_shaping.outcomes[0].delay_ms.minimum = 0;
    ts->record_shaping.outcomes[0].delay_ms.maximum = 0;
    ls->shaping_writing_application                 = true;
    int server_write                = SSL_write(ls->ssl, server_plaintext, (int) sizeof(server_plaintext));
    ls->shaping_writing_application = false;
    requireServer(server_write == (int) sizeof(server_plaintext) && BIO_ctrl_pending(SSL_get_wbio(ls->ssl)) > 0,
                  "server could not prepare the output that triggers flush re-entry");

    tunnelUpstreamPayload(fixture.tls, fixture.line, client_application);
    requireServer(serverStateIsZero(&fixture) && fixture.context.upstream_payload_on_prev_payload == NULL &&
                      fixture.context.prev_payload >= 2 && fixture.context.prev_finish == 1 &&
                      fixture.context.next_finish == 1 && fixture.context.next_payload == 1,
                  "server lost plaintext accepted before the queued close_notify");

    serverFixtureTeardown(&fixture);
}

static void testServerKeyUpdateFlushSurvivesReentrantCloseNotify(void)
{
    static const uint8_t   server_plaintext[] = "pending-before-key-update";
    server_delay_fixture_t fixture;
    serverFixtureSetup(&fixture);
    tlsserver_lstate_t *ls = lineGetState(fixture.line, fixture.tls);

    tlsserver_tstate_t *ts                          = tunnelGetState(fixture.tls);
    ts->record_shaping.outcomes[0].delay_ms.minimum = 0;
    ts->record_shaping.outcomes[0].delay_ms.maximum = 0;
    ls->shaping_writing_application                 = true;
    int server_write                = SSL_write(ls->ssl, server_plaintext, (int) sizeof(server_plaintext));
    ls->shaping_writing_application = false;
    requireServer(server_write == (int) sizeof(server_plaintext) && BIO_ctrl_pending(SSL_get_wbio(ls->ssl)) > 0,
                  "server could not prepare pending output before KeyUpdate");

    requireServer(SSL_key_update(fixture.client, SSL_KEY_UPDATE_REQUESTED) == 1 &&
                      SSL_do_handshake(fixture.client) == 1,
                  "client could not emit a requested TLS 1.3 KeyUpdate");
    sbuf_t *key_update = serverDrainBio(&fixture, SSL_get_wbio(fixture.client));

    int shutdown_result = SSL_shutdown(fixture.client);
    requireServer(shutdown_result == 0 || shutdown_result == 1, "client could not emit close_notify after KeyUpdate");
    fixture.context.upstream_payload_on_prev_payload = serverDrainBio(&fixture, SSL_get_wbio(fixture.client));

    tunnelUpstreamPayload(fixture.tls, fixture.line, key_update);
    requireServer(serverStateIsZero(&fixture) && fixture.context.upstream_payload_on_prev_payload == NULL &&
                      fixture.context.prev_payload >= 2 && fixture.context.prev_finish == 1 &&
                      fixture.context.next_finish == 1 && fixture.context.next_payload == 0,
                  "server misclassified KeyUpdate WANT_READ after re-entrant close_notify");

    serverFixtureTeardown(&fixture);
}

int main(void)
{
    testCaseSet("tlsserver_record_delay_lifecycle_test");
    requireServer(globalstateInitializeSecureRandom(), "secure random provider initialization failed");
    requireServer(frandGlobalInit(), "fast random global initialization failed");
    frandInit();
    requireServer(wCryptoGlobalInit() == kWCryptoOk, "OpenSSL global initialization failed");
    testServerLastWriteFeedback();
    testServerHandshakeBacklogOrder();
    testServerFinishDuringHandshakeOutput();
    testServerLargeWrite(false);
    testServerLargeWrite(true);
    testServerReentrantReadOrder();
    testServerDelayedOutputAtLimit();
    testServerImmediateRetirementAndDirectOutput();
    testServerFullRecordFallbackRetires();
    testServerRetiresBeforeReentrantProducerResume();
    testServerRetirementSurvivesReentrantFinalPause(false);
    testServerRetirementSurvivesReentrantFinalPause(true);
    testServerRetiredCloseNotifyOrdering();
    testServerPausedRetiredCloseNotifyFinishes();
    testServerCombinesWireAndShapingPressure();
    testServerSynchronousFinishSuppressesIncomingPayload();
    testServerDueTimerFinishRetiresExactLine(false);
    testServerDueTimerFinishRetiresExactLine(true);
    testServerReadyDrainStopsAtPause();
    testBlockedOutput();
    testServerPeerFinishSuppressesBackpressureCallbacks();
    testServerPeerCloseNotifyFinishes(false, 0, false);
    testServerPeerCloseNotifyFinishes(true, 0, true);
    testServerPeerCloseNotifyFinishes(true, 1000, true);
    testServerFinishBeforeProtectedBranch();
    testServerFirstPayloadAtAcceptance(kTicketOpen);
    testServerFirstPayloadAtAcceptance(kTicketBlocked);
    testServerFirstPayloadAtAcceptance(kTicketServiceFinish);
    testServerFirstPayloadAtAcceptance(kTicketWireLoss);
    testServerFirstPayloadAtAcceptance(kTicketPausedWireLoss);
    testServerRefusedTicket();
    for (unsigned overflow = 0; overflow < 2; ++overflow)
        for (unsigned empty = 0; empty < 2; ++empty)
            testServerPausedPlaintextLimit(overflow != 0, empty != 0);
    testServerPeerCloseNotifySurvivesFrontendClose(false);
    testServerPeerCloseNotifySurvivesFrontendClose(true);
    testServerPeerCloseNotifyIgnoresLateInvalidInput();
    testServerQueuedCloseNotifyFollowsDecryptedPayload();
    testServerKeyUpdateFlushSurvivesReentrantCloseNotify();
    wCryptoGlobalCleanup();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    printf("tlsserver_record_delay_lifecycle_test: all cases passed\n");
    return 0;
}
