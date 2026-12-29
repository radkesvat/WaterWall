/*
 * Covers: A managed frontend and an independently owned visitor using
 * the production selected edge. Tests cover record sizing, TLS flight
 * observation, early and competing close, pressure replay, candidate
 * limits, ordered handoff, visitor inventory and worker Stop. An observer
 * on each line checks final slot and pool balance after deferred cleanup.
 * Setup: The driver owns crypto initialization. Each case constructs
 * its worker loop, chain and controlled neighbors.
 * CTest: waterwall.reality_close_lifecycle_unit
 */
#include "RealityServer/structure.h"
#include "tunnel_flow_advanced.h"

#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "fixtures/worker_shutdown.h"
#include "net/tunnel_dispatch.h"
#include "test_assert.h"

#define requireServer(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#include "buffer_pool_internal.h"
#include "reality_close_lifecycle_test.h"
#include "reality_tls_binding_fixture.h"

typedef struct server_sizing_context_s
{
    const uint8_t *expected_payload;
    uint32_t       expected_payload_len;
    uint32_t       recovered_payload_len;
    uint32_t       record_count;
    bool           kill_after_first_record;
    sbuf_t        *nested_payload;
} server_sizing_context_t;

typedef struct server_lifecycle_context_s
{
    tunnel_t      *reality;
    buffer_pool_t *pool;
    tunnel_t      *destination;
    line_t        *frontend;
    line_t        *visitor;
    /* A queued terminal record can arrive after protocol cleanup. The
     * independent peer needs only its expected record material. */
    reality_v2_record_profile_t peer_profile;
    uint16_t                    peer_tls_version;
    uint64_t                    peer_sequence;
    uint8_t                     peer_session_id[kRealityV2SessionIdSize];
    uint8_t                     peer_key[kRealityV2KeySize];
    uint8_t                     peer_iv[kRealityV2IvSize];
    char           events[64];
    size_t         events_len;
    bool                        visitor_before_request;
    bool           kill_on_payload;
    bool           finish_on_destination_payload;
    bool           kill_on_cover_payload;
    bool           finish_on_final_cover;
    bool           kill_on_ack_payload;
    bool           expect_authorization_destination_finish;
    bool           finish_on_protected_init;
    bool           pause_on_protected_init;
    bool                        yield_before_protected_pause;
    bool           finish_on_protected_payload;
    bool           inject_destination_callbacks_on_ack;
    bool           inject_destination_callbacks_on_payload;
    bool           require_allowance_consumed_on_destination_payload;
    bool           reenter_peer_close;
    bool           send_data_after_close;
    bool           frontend_paused;
    bool                        close_during_init;
    bool           confirm_on_ack;
    bool                        queue_visitor_reply_after_confirm;
    bool                        reject_visitor_init;
    uint8_t        expected_alert_type;
    uint16_t       expected_alert_body_len;
    uint8_t        observed_alert;
    uint8_t        cover_downstream[128];
    uint32_t       cover_downstream_bytes;
    uint32_t       destination_upstream_records;
    uint32_t       handoff_ack_records;
    uint32_t       destination_callbacks_injected;
    const uint8_t *expected_destination_payload;
    uint32_t       expected_destination_payload_len;
    uint32_t       matched_destination_payloads;
    uint8_t                     expected_later_request[128];
    sbuf_t        *request_on_cover_payload;
    sbuf_t        *destination_payload_on_cover_payload;
    sbuf_t        *request_on_destination_payload;
    sbuf_t        *frontend_confirm;
    sbuf_t        *frontend_application;
    sbuf_t        *held_output;

    server_sizing_context_t sizing;
} server_lifecycle_context_t;

typedef struct server_lifecycle_fixture_s
{
    master_pool_t             *large_master;
    master_pool_t             *small_master;
    master_pool_t             *medium_master;
    master_pool_t             *splice_master;
    buffer_pool_t             *pool;
    buffer_pool_t             *shortcut[1];
    buffer_pool_t            **saved_shortcuts;
    tunnel_t                  *prev;
    tunnel_t                  *reality;
    tunnel_t                  *next;
    tunnel_t                  *destination;
    line_t                    *line;
    tunnel_chain_t            *chain;
    wloop_t                  **saved_loops;
    tunnel_t                  *drain;
    line_t                    *drain_line;
    worker_t                   worker;
    server_lifecycle_context_t context;
} server_lifecycle_fixture_t;


static void serverEvent(server_lifecycle_context_t *context, char event)
{
    requireServer(context->events_len + 1 < sizeof(context->events), "server lifecycle event overflow");
    context->events[context->events_len++] = event;
    context->events[context->events_len]   = '\0';
}

static server_lifecycle_context_t *serverContext(tunnel_t *t)
{
    return *(server_lifecycle_context_t **) tunnelGetState(t);
}

static void serverKillLineFromPrevious(server_lifecycle_context_t *context, line_t *l)
{
    tunnelCloseFrom(context->reality->prev, l);
}

static void serverTestClose(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l);
}

static void serverTestNoop(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

static bool serverSubmit(tunnel_t *t, line_t *frontend, sbuf_t *buf)
{
    server_lifecycle_context_t *context = serverContext(t->prev);
    requireServer(context->frontend == frontend, "wire input submitted on the visitor line");
    realityserver_lstate_t *ls = lineGetState(frontend, t);
    context->peer_profile      = ls->record_profile;
    context->peer_tls_version  = ls->tls_capture.binding.tls_version;
    context->peer_sequence     = ls->s2c_send_seq;
    memoryCopy(context->peer_session_id, ls->session_id, sizeof(ls->session_id));
    memoryCopy(context->peer_key, ls->s2c_key, sizeof(ls->s2c_key));
    memoryCopy(context->peer_iv, ls->s2c_iv, sizeof(ls->s2c_iv));
    tunnelNextUpstreamPayload(t->prev, frontend, buf);
    /* Both lines keep an observation reference through fixture teardown. */
    return lineCanStartWork(frontend, t);
}

static void serverInjectDestinationDownstreamCallbacks(server_lifecycle_context_t *context, line_t *l)
{
    sbuf_t *payload = bufferpoolGetSmallBuffer(context->pool);
    payload         = sbufReserveSpace(payload, 1);
    sbufSetLength(payload, 1);
    sbufGetMutablePtr(payload)[0] = 0xd7;

    line_t   *visitor     = context->visitor;
    tunnel_t *destination = context->destination;
    tunnelPrevDownstreamPayload(destination, visitor, payload);
    tunnelHoldPressure(destination, visitor, true);
    tunnelReleaseInput(destination, visitor, true);
    tunnelPrevDownstreamEst(destination, visitor);
    if (l == visitor)
        tunnelCloseFrom(destination, visitor);
    else
        tunnelDownstreamEst(destination, visitor);
    context->destination_callbacks_injected += 5;
}

static void serverPrevEst(tunnel_t *t, line_t *l)
{
    discard l;
    serverEvent(serverContext(t), 'e');
}

static void expectFrontendBlocked(server_lifecycle_fixture_t *fixture)
{
    tunnel_t *owner = fixture->prev;
    requireServer(tunnelConsumerPaused(owner, fixture->line, true) &&
                      tunnelProduceUpstream(owner, fixture->line) == kTunnelFlowWaiting,
                  "frontend did not stop for cover pressure");
    fixture->context.frontend_paused = true;
    serverEvent(&fixture->context, 'q');
}

static void serverFrontendConfirm(server_lifecycle_context_t *context, line_t *l)
{
    sbuf_t *confirm           = context->frontend_confirm;
    context->frontend_confirm = NULL;
    requireServer(context->handoff_ack_records == 1 && confirm != NULL && serverSubmit(context->reality, l, confirm),
                  "frontend received Resume before an authenticated ACK");
}

static void serverRetryFrontend(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    requireServer(tunnelProduceUpstream(t, l) == kTunnelFlowProceed, "frontend retried before release");
    context->frontend_paused = false;
    serverEvent(context, 's');
    if (context->frontend_confirm != NULL)
        serverFrontendConfirm(context, l);
    if (! context->frontend_paused && context->frontend_application != NULL)
    {
        sbuf_t *application           = context->frontend_application;
        context->frontend_application = NULL;
        requireServer(serverSubmit(context->reality, l, application),
                      "server rejected the frontend's first protected payload");
    }
}

static input_result_t serverPrevPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf     = inputTake(input);
    server_lifecycle_context_t *context = serverContext(t);
    realityserver_lstate_t     *ls      = lineGetState(l, context->reality);
    const uint8_t              *record  = sbufGetRawPtr(buf);
    const bool                  live    = lineTunnelIsAttached(l, context->reality);
    requireServer(sbufGetLength(buf) == (uint32_t) context->expected_alert_body_len + 5U &&
                      record[0] == context->expected_alert_type && record[1] == 0x03 && record[2] == 0x03 &&
                      (((uint16_t) record[3] << 8) | record[4]) == context->expected_alert_body_len,
                  "server final alert has the wrong TLS shape");
    reality_v2_record_descriptor_t descriptor;
    requireServer(realityV2BuildRecordDescriptor(live ? ls->tls_capture.binding.tls_version : context->peer_tls_version,
                                                 live ? &ls->record_profile : &context->peer_profile,
                                                 kRealityV2RecordKindAlert,
                                                 &descriptor),
                  "failed to classify server final alert");
    uint32_t       body_len       = ((uint32_t) record[3] << 8) | record[4];
    uint32_t       ciphertext_len = body_len - descriptor.visible_prefix_len;
    const uint8_t *visible_prefix = record + kRealityV2TlsRecordHeaderSize;
    const uint8_t *ciphertext     = visible_prefix + descriptor.visible_prefix_len;
    uint64_t       sequence       = live ? ls->s2c_send_seq - 1 : context->peer_sequence;
    uint8_t        nonce[kRealityV2IvSize];
    uint8_t        aad[kRealityV2RecordAadMaxSize];
    uint8_t        inner[64];
    size_t         aad_len = 0;
    realityV2BuildNonce(live ? ls->s2c_iv : context->peer_iv, sequence, nonce);
    requireServer(realityV2BuildRecordAad(&descriptor,
                                          kRealityV2DirectionServerToClient,
                                          sequence,
                                          live ? ls->session_id : context->peer_session_id,
                                          record,
                                          visible_prefix,
                                          descriptor.visible_prefix_len,
                                          aad,
                                          &aad_len) &&
                      wCryptoChaCha20Poly1305Decrypt(inner,
                                                     sizeof(inner),
                                                     ciphertext,
                                                     ciphertext_len,
                                                     aad,
                                                     aad_len,
                                                     nonce,
                                                     live ? ls->s2c_key : context->peer_key) == kWCryptoOk,
                  "failed to decrypt server final alert");
    uint32_t payload_offset = 0;
    uint32_t payload_len    = 0;
    requireServer(realityV2ValidateInnerPlaintext(
                      &descriptor, inner, ciphertext_len - kRealityV2TagSize, &payload_offset, &payload_len) &&
                      realityV2ParseAlert(inner + payload_offset, payload_len, &context->observed_alert),
                  "failed to parse server final alert semantics");
    memoryZero(nonce, sizeof(nonce));
    memoryZero(aad, sizeof(aad));
    memoryZero(inner, sizeof(inner));
    serverEvent(context, 'P');
    bufferpoolReuseBuffer(context->pool, buf);

    tunnelHoldPressure(context->reality->prev, l, false);
    tunnelReleaseInput(context->reality->prev, l, false);

    if (context->reenter_peer_close)
    {
        realityserverHandlePeerAlert(context->reality, l, kRealityV2AlertCloseNotify);
    }

    if (context->send_data_after_close)
    {
        sbuf_t *late = bufferpoolGetSmallBuffer(context->pool);
        late         = sbufReserveSpace(late, 1);
        sbufSetLength(late, 1);
        sbufGetMutablePtr(late)[0] = 0xff;
        tunnelUpstreamPayload(context->reality, l, late);
    }

    if (context->kill_on_payload)
    {
        tunnelCloseFrom(t, l);
    }
    return kInputReady;
}

static void serverPrevFinish(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    serverEvent(context, 'D');
    discard l;
}

static void serverNextFinish(tunnel_t *t, line_t *l)
{
    requireServer(lineIsAlive(l), "borrower received Finish after owner destruction");
    serverEvent(serverContext(t), 'U');
}

static input_result_t serverNextPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf     = inputTake(input);
    server_lifecycle_context_t *context = serverContext(t);
    const uint8_t              *payload = sbufGetRawPtr(buf);
    requireServer(sbufGetLength(buf) == 1 && payload[0] == 0x5a, "server delivered the wrong application payload");
    serverEvent(context, 'A');
    bufferpoolReuseBuffer(context->pool, buf);
    if (context->finish_on_protected_payload)
    {
        context->finish_on_protected_payload = false;
        tunnelCloseFrom(t, l);
    }
    return kInputReady;
}

static void serverNextInit(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    const realityserver_lstate_t *front   = lineGetState(l, context->reality);
    requireServer(front->peer == NULL && front->destination_up_finished && l == context->frontend &&
                      ! lineCanStartWork(context->visitor, context->reality),
                  "protected Init ran with independent visitor admission open");
    requireServer(! lineIsFallback(l) && ! lineHasPeerWriteShutdown(l),
                  "camouflage fallback state reached protected Init");
    serverEvent(context, 'I');
    if (context->yield_before_protected_pause)
        for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
            tunnelPrevDownstreamEst(t, l);
    if (context->pause_on_protected_init)
        tunnelHoldPressure(context->reality->next, l, true);
    if (context->finish_on_protected_init)
    {
        context->finish_on_protected_init = false;
        tunnelCloseFrom(t, l);
    }
}

static wcrypto_status_t serverControlDecrypt(void *context, unsigned char *dst, size_t dst_capacity,
                                             const unsigned char *src, size_t src_len, const unsigned char *ad,
                                             size_t ad_len, const unsigned char *nonce, const unsigned char *key)
{
    discard context;
    return wCryptoChaCha20Poly1305Decrypt(dst, dst_capacity, src, src_len, ad, ad_len, nonce, key);
}

static input_result_t serverHandoffPrevPayload(tunnel_t *t, line_t *l, input_t *input)
{
    server_lifecycle_context_t *context = serverContext(t);
    realityserver_lstate_t     *ls      = lineGetState(l, context->reality);

    if (! lineTunnelIsAttached(l, context->reality) ||
        (ls->mode == kRealityServerModeAuthorized && ls->terminal_closing))
    {
        return serverPrevPayload(t, l, input);
    }
    sbuf_t *buf = inputTake(input);
    if (ls->mode != kRealityServerModeHandoffAwaitConfirm ||
        sbufGetLength(buf) < kRealityV2TlsRecordHeaderSize + kRealityV2ControlMinPayload + kRealityV2TagSize)
    {
        uint32_t len = sbufGetLength(buf);
        requireServer(context->cover_downstream_bytes + len <= sizeof(context->cover_downstream),
                      "server cover capture overflow");
        memoryCopy(context->cover_downstream + context->cover_downstream_bytes, sbufGetRawPtr(buf), len);
        context->cover_downstream_bytes += len;
        serverEvent(context, 'c');
        bufferpoolReuseBuffer(context->pool, buf);
        if (context->kill_on_cover_payload)
        {
            context->kill_on_cover_payload = false;
            serverKillLineFromPrevious(context, l);
            return kInputReady;
        }
        if (context->finish_on_final_cover)
        {
            /* Apply a late frontend hold and trigger the visitor's own
             * close while the final cover record is in flight. */
            tunnelHoldPressure(context->reality->prev, l, false);
            tunnelDownstreamEst(context->destination, context->visitor);
        }
        if (context->request_on_cover_payload != NULL)
        {
            sbuf_t *request                   = context->request_on_cover_payload;
            context->request_on_cover_payload = NULL;
            requireServer(serverSubmit(context->reality, l, request), "server rejected queued handoff request");
            if (! context->visitor_before_request)
            {
                // Keep the visitor busy until the frontend processes REQUEST.
                context->destination->fnEstD = serverTestNoop;
                tunnelDownstreamEst(context->destination, context->visitor);
                tunnelDownstreamEst(context->destination, context->visitor);
            }
        }
        if (context->destination_payload_on_cover_payload != NULL)
        {
            sbuf_t *destination_payload                   = context->destination_payload_on_cover_payload;
            context->destination_payload_on_cover_payload = NULL;
            tunnelPrevDownstreamPayload(context->destination, context->visitor, destination_payload);
        }
        return kInputReady;
    }

    reality_v2_record_descriptor_t descriptor;
    uint8_t                        plaintext[kRealityV2ControlMaxInnerPlaintext];
    uint32_t                       payload_offset = 0;
    uint32_t                       payload_len    = 0;
    requireServer(ls->handoff_ack_sent && ls->destination_downstream_cutoff && ls->s2c_send_seq == 1 &&
                      realityV2BuildRecordDescriptor(
                          kRealityV2Tls13, &ls->record_profile, kRealityV2RecordKindHandoffAck, &descriptor) &&
                      realityV2TryDecryptExpectedRecord(&descriptor,
                                                        kRealityV2DirectionServerToClient,
                                                        0,
                                                        ls->session_id,
                                                        ls->s2c_key,
                                                        ls->s2c_iv,
                                                        sbufGetRawPtr(buf),
                                                        sbufGetLength(buf),
                                                        serverControlDecrypt,
                                                        NULL,
                                                        plaintext,
                                                        sizeof(plaintext),
                                                        &payload_offset,
                                                        &payload_len) &&
                      realityV2ParseControl(kRealityV2RecordKindHandoffAck, plaintext + payload_offset, payload_len),
                  "server handoff emitted an invalid ACK or marked cutoff too late");
    memoryZero(plaintext, sizeof(plaintext));
    ++context->handoff_ack_records;
    serverEvent(context, 'K');
    bufferpoolReuseBuffer(context->pool, buf);
    if (context->inject_destination_callbacks_on_ack)
    {
        context->inject_destination_callbacks_on_ack = false;
        serverInjectDestinationDownstreamCallbacks(context, l);
    }
    if (context->confirm_on_ack)
        serverFrontendConfirm(context, l);
    if (context->queue_visitor_reply_after_confirm)
    {
        /* CONFIRM precedes these replies in the worker queue. They precede
         * the visitor retirement that CONFIRM will request. */
        context->queue_visitor_reply_after_confirm = false;
        line_t *visitor                            = context->visitor;
        sbuf_t *late                               = bufferpoolGetSmallBuffer(context->pool);
        sbufSetLength(late, 1);
        sbufWriteUI8(late, 'X');
        tunnelPrevDownstreamPayload(context->destination, visitor, late);
        tunnelHoldPressure(context->destination, visitor, true);
        tunnelReleaseInput(context->destination, visitor, true);
        tunnelPrevDownstreamEst(context->destination, visitor);
    }
    if (context->kill_on_ack_payload)
    {
        context->kill_on_ack_payload = false;
        serverKillLineFromPrevious(context, l);
    }
    return kInputReady;
}

static input_result_t serverDestinationPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf     = inputTake(input);
    server_lifecycle_context_t *context = serverContext(t);
    if (context->require_allowance_consumed_on_destination_payload)
    {
        realityserver_lstate_t *ls = lineGetState(context->frontend, context->reality);
        requireServer(ls->tls13_pre_request_cover_records_remaining == 0,
                      "server forwarded a free cover candidate before consuming its allowance");
    }
    if (context->expected_destination_payload != NULL)
    {
        requireServer(sbufGetLength(buf) == context->expected_destination_payload_len &&
                          memoryEqual(sbufGetRawPtr(buf),
                                      context->expected_destination_payload,
                                      context->expected_destination_payload_len),
                      "server changed a failed handoff candidate before fallback forwarding");
        ++context->matched_destination_payloads;
    }
    ++context->destination_upstream_records;
    serverEvent(context, 'T');
    bufferpoolReuseBuffer(context->pool, buf);
    if (context->inject_destination_callbacks_on_payload)
    {
        context->inject_destination_callbacks_on_payload = false;
        serverInjectDestinationDownstreamCallbacks(context, l);
        return kInputReady;
    }
    if (context->finish_on_destination_payload)
    {
        context->finish_on_destination_payload = false;
        tunnelCloseFrom(t, l);
        return kInputReady;
    }
    if (context->request_on_destination_payload != NULL)
    {
        sbuf_t *request                         = context->request_on_destination_payload;
        context->request_on_destination_payload = NULL;
        if (context->expected_destination_payload != NULL)
        {
            requireServer(sbufGetLength(request) <= sizeof(context->expected_later_request),
                          "request larger than the expected byte fixture");
            context->expected_destination_payload     = context->expected_later_request;
            context->expected_destination_payload_len = sbufGetLength(request);
            memoryCopy(context->expected_later_request, sbufGetRawPtr(request), sbufGetLength(request));
        }
        requireServer(serverSubmit(context->reality, context->frontend, request),
                      "server rejected request queued by destination payload");
    }
    return kInputReady;
}

static void serverDestinationFinish(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    serverEvent(context, 'F');
    if (context->expect_authorization_destination_finish)
    {
        const realityserver_lstate_t *ls = lineGetState(context->frontend, context->reality);
        requireServer(l == context->visitor && ls->destination_up_finished && ls->peer == NULL &&
                          ! lineCanStartWork(l, context->reality),
                      "authorization did not detach the visitor before notifying it");
        context->expect_authorization_destination_finish = false;
    }
}

static void serverDestinationFallbackInit(tunnel_t *t, line_t *l);

static void serverFixtureAddDestination(server_lifecycle_fixture_t *fixture)
{
    fixture->destination = tunnelCreate(NULL, sizeof(server_lifecycle_context_t *), 0);
    requireServer(fixture->destination != NULL, "failed to create server destination fixture");
    *(server_lifecycle_context_t **) tunnelGetState(fixture->destination) = &fixture->context;
    fixture->destination->fnPayloadU                                      = serverDestinationPayload;
    fixture->destination->fnFinishU                                       = serverDestinationFinish;
    tunnelBindDown(fixture->reality, fixture->destination);

    fixture->destination->fnInitU   = serverDestinationFallbackInit;
    fixture->destination->fnEstD    = serverTestClose;
    fixture->context.destination    = fixture->destination;
    realityserver_tstate_t *ts = tunnelGetState(fixture->reality);
    ts->destination_tunnel          = fixture->destination;
    ts->workers_count               = 1;
    ts->workers                     = memoryAllocateZero(sizeof(*ts->workers));
}

static void serverFixtureSetup(server_lifecycle_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));

    GSTATE.flag_initialized = true;
    GSTATE.line_close_timeout_ms = 600000;
    GSTATE.workers_count    = 1;
    fixture->large_master   = masterpoolCreateWithCapacity(8);
    fixture->small_master   = masterpoolCreateWithCapacity(8);
    fixture->medium_master  = masterpoolCreateWithCapacity(8);
    fixture->splice_master  = masterpoolCreateWithCapacity(8);
    fixture->pool           = bufferpoolCreate(fixture->large_master,
                                     fixture->medium_master,
                                     fixture->small_master,
                                     8,
                                     LARGE_BUFFER_SIZE_RAM_HIGH,
                                     MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                     1024,
                                     8192,
                                     8192);
    bufferpoolUpdateAllocationPaddings(fixture->pool,
                                       kRealityServerMaxFramePrefixSize,
                                       kRealityServerMaxFramePrefixSize,
                                       kRealityServerMaxFramePrefixSize,
                                       kRealityServerMaxFramePrefixSize);
    fixture->saved_shortcuts     = GSTATE.shortcut_buffer_pools;
    fixture->shortcut[0]         = fixture->pool;
    GSTATE.shortcut_buffer_pools = fixture->shortcut;

    fixture->worker = (worker_t) {.wid = 0, .buffer_pool = fixture->pool};
    fixture->worker.loop = wloopCreate(0, fixture->pool, 0);
    requireServer(fixture->worker.loop != NULL, "server fixture worker loop");
    fixture->saved_loops  = GSTATE.shortcut_loops;
    GSTATE.shortcut_loops = &fixture->worker.loop;
    GSTATE.workers  = &fixture->worker;
    testWorkerBindWID(0);

    fixture->prev    = tunnelCreate(NULL, sizeof(server_lifecycle_context_t *), 0);
    fixture->reality = tunnelCreate(NULL, sizeof(realityserver_tstate_t), sizeof(realityserver_lstate_t));
    fixture->next    = tunnelCreate(NULL, sizeof(server_lifecycle_context_t *), 0);
    requireServer(fixture->prev != NULL && fixture->reality != NULL && fixture->next != NULL,
                  "failed to create server lifecycle tunnels");
    tunnelBind(fixture->prev, fixture->reality);
    tunnelBind(fixture->reality, fixture->next);
    fixture->reality->onLineCleanup = realityserverCleanup;
    fixture->reality->onProtocolProgress = realityserverProtocolProgress;
    fixture->reality->fnInitU       = realityserverTunnelUpstreamInit;
    fixture->reality->fnFinishU  = realityserverTunnelUpstreamFinish;
    fixture->reality->fnFinishD  = realityserverTunnelDownstreamFinish;
    fixture->reality->fnPayloadU = realityserverTunnelUpstreamPayload;
    fixture->reality->fnPayloadD    = realityserverTunnelDownstreamPayload;
    fixture->reality->fnEstD     = realityserverTunnelDownstreamEst;

    fixture->context = (server_lifecycle_context_t) {
        .reality                 = fixture->reality,
        .pool                    = fixture->pool,
        .expected_alert_type     = 0x17,
        .expected_alert_body_len = 19,
    };
    *(server_lifecycle_context_t **) tunnelGetState(fixture->prev) = &fixture->context;
    *(server_lifecycle_context_t **) tunnelGetState(fixture->next) = &fixture->context;
    fixture->prev->fnPayloadD                                      = serverPrevPayload;
    fixture->prev->fnFinishD                                       = serverPrevFinish;
    fixture->prev->fnEstD                                          = serverPrevEst;
    fixture->next->fnFinishU                                       = serverNextFinish;
    fixture->next->fnPayloadU                                      = serverNextPayload;
    fixture->next->fnInitU                                         = serverNextInit;

    serverFixtureAddDestination(fixture);
    tunnel_t *path[]           = {fixture->prev, fixture->reality, fixture->next, fixture->destination};
    fixture->chain             = twfChainCreate(path, ARRAY_SIZE(path), false);
    fixture->line              = twfObservedLine(fixture->prev);
    fixture->context.frontend  = fixture->line;
    realityserver_tstate_t *ts = tunnelGetState(fixture->reality);
    ts->algorithm              = kRealityV2AlgorithmChaCha20Poly1305;
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(fixture->line), kAddressContextTransportTcp);
}

static void serverFixtureOpenVisitor(server_lifecycle_fixture_t *fixture)
{
    serverFixtureSetup(fixture);
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
    requireServer(fixture->context.visitor != NULL && strcmp(fixture->context.events, "i") == 0,
                  "missing visitor Init");
}

static void serverResetEvents(server_lifecycle_fixture_t *fixture)
{
    fixture->context.events_len = 0;
    fixture->context.events[0]  = 0;
}

static realityserver_lstate_t *serverFixturePrepareVisitorPending(server_lifecycle_fixture_t *fixture)
{
    serverFixtureOpenVisitor(fixture);
    serverResetEvents(fixture);
    return lineGetState(fixture->line, fixture->reality);
}

static void serverFixtureInitializePending(server_lifecycle_fixture_t *fixture)
{
    realityserver_lstate_t *ls = serverFixturePrepareVisitorPending(fixture);
    ls->record_profile      = (reality_v2_record_profile_t) {
             .profile_id         = kRealityV2RecordProfileTls13Aead,
             .visible_prefix_len = 0,
    };
    ls->tls_capture.binding.tls_version = kRealityV2Tls13;
    ls->session_keys_ready              = true;
    memorySet(ls->session_id, 0x44, sizeof(ls->session_id));
    memorySet(ls->s2c_key, 0x55, sizeof(ls->s2c_key));
    memorySet(ls->s2c_iv, 0x66, sizeof(ls->s2c_iv));
}

static void serverFixtureInitialize(server_lifecycle_fixture_t *fixture)
{
    serverFixtureInitializePending(fixture);
    requireServer(realityserverStartProtected(fixture->reality, fixture->line), "prepare attached protected service");
    serverResetEvents(fixture);
}

static void serverFixtureDestroy(server_lifecycle_fixture_t *fixture)
{
    realityserver_lstate_t *ls    = lineGetState(fixture->line, fixture->reality);
    const uint8_t          *state = (const uint8_t *) ls;
    for (uint32_t i = 0; i < fixture->reality->lstate_size; ++i)
    {
        requireServer(state[i] == 0, "server terminal path did not zero line state");
    }
    twfReleaseObservedLine(fixture->context.visitor);
    twfReleaseObservedLine(fixture->line);
    twfBeginWorkerQuiesce(&fixture->worker);
    twfDrainWorkerDispatch(&fixture->worker);
    twfChainDestroy(fixture->chain);
    realityserverTunnelstateDestroy(tunnelGetState(fixture->reality));
    wloopDestroy(&fixture->worker.loop);
    GSTATE.shortcut_loops = fixture->saved_loops;
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->reality);
    tunnelDestroy(fixture->next);
    if (fixture->destination != NULL)
    {
        tunnelDestroy(fixture->destination);
    }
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

static void serverProtectedFinish(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t->next, l);
}

static void serverSourceFinish(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t->prev, l);
}

static void serverTrigger(server_lifecycle_fixture_t *fixture, void (*action)(tunnel_t *, line_t *))
{
    fixture->reality->fnEstD = action;
    tunnelDownstreamEst(fixture->reality, fixture->line);
}

static void runServerScenario(void (*action)(tunnel_t *, line_t *), const char *expected, bool kill_on_payload)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    fixture.context.kill_on_payload = kill_on_payload;
    if (action == serverProtectedFinish || action == serverSourceFinish)
        action(fixture.reality, fixture.line);
    else
        serverTrigger(&fixture, action);
    if (kill_on_payload)
        requireServer(! lineIsAlive(fixture.line), "wire owner kept its line after refusing the final alert");
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, fixture.context.events, expected, "server terminal callback ordering mismatch");
    requireServer(! tunnelRetryPending(fixture.prev, fixture.line, true), "server final alert leaked a retry");
    serverFixtureDestroy(&fixture);
}

static void serverPeerClose(tunnel_t *t, line_t *l)
{
    realityserverHandlePeerAlert(t, l, kRealityV2AlertCloseNotify);
}

static void serverPeerFatal(tunnel_t *t, line_t *l)
{
    realityserverHandlePeerAlert(t, l, kRealityV2AlertBadRecordMac);
}

static sbuf_t *serverBufferFromBytes(server_lifecycle_fixture_t *fixture, const uint8_t *data, uint32_t len)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(fixture->pool);
    /* Real ClientHellos can exceed the small-buffer tier, especially with hybrid key shares. */
    buf = sbufReserveSpace(buf, len);
    sbufSetLength(buf, len);
    memoryCopy(sbufGetMutablePtr(buf), data, len);
    return buf;
}

static sbuf_t *buildServerInboundRecord(server_lifecycle_fixture_t *fixture, uint16_t tls_version,
                                        const reality_v2_record_profile_t *profile, uint8_t record_kind,
                                        const uint8_t *payload, uint32_t payload_len, uint64_t sequence)
{
    realityserver_lstate_t        *ls = lineGetState(fixture->line, fixture->reality);
    reality_v2_record_descriptor_t descriptor;
    reality_v2_record_layout_t     layout;
    requireServer(realityV2BuildRecordDescriptor(tls_version, profile, record_kind, &descriptor) &&
                      realityV2CalculateDescriptorLayout(&descriptor, payload_len, &layout),
                  "failed to construct server inbound descriptor");
    if (record_kind == kRealityV2RecordKindAlert)
    {
        fixture->context.expected_alert_type     = descriptor.outer_content_type;
        fixture->context.expected_alert_body_len = (uint16_t) layout.wire_body_len;
    }

    sbuf_t  *buf       = bufferpoolGetSmallBuffer(fixture->pool);
    uint32_t frame_len = kRealityV2TlsRecordHeaderSize + layout.wire_body_len;
    requireServer(frame_len <= sbufGetWritableCapacity(buf), "first-alert fixture buffer is too small");
    sbufSetLength(buf, frame_len);
    uint8_t *frame          = sbufGetMutablePtr(buf);
    frame[0]                = descriptor.outer_content_type;
    frame[1]                = 0x03;
    frame[2]                = 0x03;
    frame[3]                = (uint8_t) (layout.wire_body_len >> 8);
    frame[4]                = (uint8_t) layout.wire_body_len;
    uint8_t *visible_prefix = frame + kRealityV2TlsRecordHeaderSize;
    memorySet(visible_prefix, 0xb6, descriptor.visible_prefix_len);
    if (profile->profile_id == kRealityV2RecordProfileTls12Gcm)
    {
        realityV2WriteBe64(visible_prefix, 1 + sequence);
    }
    uint8_t *ciphertext = visible_prefix + descriptor.visible_prefix_len;
    requireServer(
        realityV2BuildInnerPlaintext(&descriptor, payload, payload_len, ciphertext, layout.inner_plaintext_len),
        "failed to construct server inbound plaintext");

    uint8_t nonce[kRealityV2IvSize];
    uint8_t aad[kRealityV2RecordAadMaxSize];
    size_t  aad_len = 0;
    realityV2BuildNonce(ls->c2s_iv, sequence, nonce);
    requireServer(realityV2BuildRecordAad(&descriptor,
                                          kRealityV2DirectionClientToServer,
                                          sequence,
                                          ls->session_id,
                                          frame,
                                          visible_prefix,
                                          descriptor.visible_prefix_len,
                                          aad,
                                          &aad_len) &&
                      wCryptoChaCha20Poly1305Encrypt(ciphertext,
                                                     layout.inner_plaintext_len + kRealityV2TagSize,
                                                     ciphertext,
                                                     layout.inner_plaintext_len,
                                                     aad,
                                                     aad_len,
                                                     nonce,
                                                     ls->c2s_key) == kWCryptoOk,
                  "failed to encrypt server inbound fixture");
    memoryZero(nonce, sizeof(nonce));
    memoryZero(aad, sizeof(aad));
    return buf;
}

static sbuf_t *buildServerInboundControl(server_lifecycle_fixture_t *fixture, uint8_t record_kind, uint64_t sequence)
{
    const uint8_t padding[kRealityV2ControlMinPadding] = {0xa1, 0xb2, 0xc3};
    uint8_t       payload[kRealityV2ControlMinPayload];
    requireServer(realityV2SerializeControl(record_kind, padding, sizeof(padding), payload, sizeof(payload)),
                  "failed to serialize server handoff control fixture");
    realityserver_lstate_t *ls = lineGetState(fixture->line, fixture->reality);
    return buildServerInboundRecord(
        fixture, kRealityV2Tls13, &ls->record_profile, record_kind, payload, sizeof(payload), sequence);
}

static void prepareServerPendingProfile(server_lifecycle_fixture_t *fixture, uint16_t tls_version,
                                        const reality_v2_record_profile_t *profile)
{
    realityserver_lstate_t *ls          = lineGetState(fixture->line, fixture->reality);
    realityserver_tstate_t *ts          = tunnelGetState(fixture->reality);
    ls->mode                            = kRealityServerModePending;
    ls->protected_init_sent             = false;
    ls->client_hello_parser.complete    = true;
    ls->tls_capture.binding.tls_version = tls_version;
    ls->record_profile                  = *profile;
    ts->tls12_gcm_server_nonce_policy   = kRealityServerGcmNoncePolicyAuto;
    ts->max_sniffing_attempts           = kRealityServerDefaultSniffingAttempts;
    ls->tls13_pre_request_cover_records_remaining =
        tls_version == kRealityV2Tls13 ? kRealityServerTls13PreRequestCoverRecordAllowance : 0;

    if (tls_version == kRealityV2Tls12)
    {
        requireServer(realityserverTls12RecordTrackerSetProfile(&ls->client_record_tracker, profile) &&
                          realityserverTls12RecordTrackerSetProfile(&ls->server_record_tracker, profile),
                      "failed to configure pending TLS 1.2 trackers");
        ls->client_record_tracker.protected_epoch           = true;
        ls->client_record_tracker.next_sequence             = 1;
        ls->server_record_tracker.protected_epoch           = true;
        ls->server_record_tracker.saw_protected_record      = true;
        ls->server_record_tracker.last_record_was_protected = true;
        ls->server_record_tracker.next_sequence             = 1;
        if (profile->profile_id == kRealityV2RecordProfileTls12Gcm)
        {
            ls->server_record_tracker.explicit_nonce_sample_count = 1;
            ls->server_record_tracker.sequence_pattern            = true;
        }
    }
}

static uint32_t serverTlsRecordLength(const uint8_t *record, size_t remaining, const char *message)
{
    requireServer(remaining >= kRealityV2TlsRecordHeaderSize, message);
    uint32_t body_len   = ((uint32_t) record[3] << 8) | record[4];
    uint32_t record_len = kRealityV2TlsRecordHeaderSize + body_len;
    requireServer(record_len <= remaining, message);
    return record_len;
}

static sbuf_t *buildServerTls13GenericCandidate(server_lifecycle_fixture_t *fixture, uint32_t body_len, uint8_t fill)
{
    uint32_t frame_len = kRealityV2TlsRecordHeaderSize + body_len;
    sbuf_t  *record    = bufferpoolGetLargeBuffer(fixture->pool);
    requireServer(frame_len <= sbufGetWritableCapacity(record),
                  "server generic candidate fixture exceeds the large buffer");
    record = sbufReserveSpace(record, frame_len);
    sbufSetLength(record, frame_len);
    uint8_t *frame = sbufGetMutablePtr(record);
    memorySet(frame, fill, frame_len);
    frame[0] = 0x17;
    frame[1] = 0x03;
    frame[2] = 0x03;
    frame[3] = (uint8_t) (body_len >> 8);
    frame[4] = (uint8_t) body_len;
    return record;
}

static void runFirstFatalAuthorization(uint16_t tls_version, const reality_v2_record_profile_t *profile)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    prepareServerPendingProfile(&fixture, tls_version, profile);
    uint8_t alert[kRealityV2AlertMessageSize];
    requireServer(realityV2SerializeAlert(kRealityV2AlertBadRecordMac, alert),
                  "failed to serialize first fatal authorization alert");
    sbuf_t *record =
        buildServerInboundRecord(&fixture, tls_version, profile, kRealityV2RecordKindAlert, alert, sizeof(alert), 0);
    requireServer(! serverSubmit(fixture.reality, fixture.line, record),
                  "first alert did not terminate the authorized line");
    requireServer(strcmp(fixture.context.events, "IUFD") == 0,
                  "first fatal alert did not authorize and close without a response");
    serverFixtureDestroy(&fixture);
}

static void runServerFragmentedAlert(uint16_t tls_version, const reality_v2_record_profile_t *profile)
{
    server_lifecycle_fixture_t template_fixture;
    serverFixtureInitializePending(&template_fixture);
    prepareServerPendingProfile(&template_fixture, tls_version, profile);
    uint8_t alert[kRealityV2AlertMessageSize];
    requireServer(realityV2SerializeAlert(kRealityV2AlertBadRecordMac, alert),
                  "failed to serialize fragmented server alert");
    sbuf_t *whole = buildServerInboundRecord(
        &template_fixture, tls_version, profile, kRealityV2RecordKindAlert, alert, sizeof(alert), 0);
    uint32_t whole_len = sbufGetLength(whole);
    uint8_t  record[64];
    requireServer(whole_len <= sizeof(record), "fragmented server alert fixture overflow");
    memoryCopy(record, sbufGetRawPtr(whole), whole_len);
    lineReuseBuffer(template_fixture.line, whole);
    serverSourceFinish(template_fixture.reality, template_fixture.line);
    serverFixtureDestroy(&template_fixture);

    for (uint32_t split = 1; split < whole_len; ++split)
    {
        server_lifecycle_fixture_t fixture;
        serverFixtureInitializePending(&fixture);
        prepareServerPendingProfile(&fixture, tls_version, profile);
        reality_v2_record_descriptor_t descriptor;
        reality_v2_record_layout_t     layout;
        requireServer(realityV2BuildRecordDescriptor(tls_version, profile, kRealityV2RecordKindAlert, &descriptor) &&
                          realityV2CalculateDescriptorLayout(&descriptor, sizeof(alert), &layout),
                      "failed to restore fragmented server alert shape");
        fixture.context.expected_alert_type     = descriptor.outer_content_type;
        fixture.context.expected_alert_body_len = (uint16_t) layout.wire_body_len;
        requireServer(serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, record, split)),
                      "server rejected an incomplete alert fragment");
        requireServer(fixture.context.events_len == 0, "server emitted callbacks before the alert was complete");
        requireServer(! serverSubmit(fixture.reality,
                                     fixture.line,
                                     serverBufferFromBytes(&fixture, record + split, whole_len - split)),
                      "server did not terminate after a complete fragmented alert");
        requireServer(strcmp(fixture.context.events, "IUFD") == 0,
                      "server fragmented alert callback ordering mismatch");
        serverFixtureDestroy(&fixture);
    }
}

static void testServerCoalescedRecords(uint16_t tls_version, const reality_v2_record_profile_t *profile,
                                       bool alert_first)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    prepareServerPendingProfile(&fixture, tls_version, profile);
    uint8_t alert[kRealityV2AlertMessageSize];
    uint8_t application = 0x5a;
    requireServer(realityV2SerializeAlert(kRealityV2AlertBadRecordMac, alert),
                  "failed to serialize coalesced server alert");
    sbuf_t *first =
        buildServerInboundRecord(&fixture,
                                 tls_version,
                                 profile,
                                 alert_first ? kRealityV2RecordKindAlert : kRealityV2RecordKindApplicationData,
                                 alert_first ? alert : &application,
                                 alert_first ? sizeof(alert) : sizeof(application),
                                 0);
    sbuf_t *second =
        buildServerInboundRecord(&fixture,
                                 tls_version,
                                 profile,
                                 alert_first ? kRealityV2RecordKindApplicationData : kRealityV2RecordKindAlert,
                                 alert_first ? &application : alert,
                                 alert_first ? sizeof(application) : sizeof(alert),
                                 1);
    uint32_t combined_len = sbufGetLength(first) + sbufGetLength(second);
    uint8_t  combined[128];
    requireServer(combined_len <= sizeof(combined), "coalesced server fixture overflow");
    memoryCopy(combined, sbufGetRawPtr(first), sbufGetLength(first));
    memoryCopy(combined + sbufGetLength(first), sbufGetRawPtr(second), sbufGetLength(second));
    lineReuseBuffer(fixture.line, first);
    lineReuseBuffer(fixture.line, second);
    requireServer(
        ! serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, combined, combined_len)),
        "server did not terminate after a coalesced alert");
    requireServer(strcmp(fixture.context.events, alert_first ? "IUFD" : "IAUFD") == 0,
                  "server coalesced record behavior mismatch");
    serverFixtureDestroy(&fixture);
}

static void testServerTerminalReentry(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    fixture.context.reenter_peer_close    = true;
    fixture.context.send_data_after_close = true;
    serverProtectedFinish(fixture.reality, fixture.line);
    requireServer(strcmp(fixture.context.events, "PD") == 0, "server terminal re-entry emitted duplicate callbacks");
    requireServer(fixture.context.observed_alert == kRealityV2AlertCloseNotify,
                  "server simultaneous close changed the orderly alert");
    serverFixtureDestroy(&fixture);

    serverFixtureInitialize(&fixture);
    fixture.context.reenter_peer_close = true;
    serverTrigger(&fixture, realityserverFailAuthenticated);
    requireServer(strcmp(fixture.context.events, "PDU") == 0,
                  "server fatal terminal re-entry emitted duplicate callbacks");
    requireServer(fixture.context.observed_alert == kRealityV2AlertBadRecordMac,
                  "server orderly close displaced an in-progress fatal alert");
    serverFixtureDestroy(&fixture);
}

static void serverDestinationFallbackInit(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    realityserver_lstate_t     *cover   = lineGetState(l, context->reality);
    realityserver_lstate_t     *ls      = lineGetState(context->frontend, context->reality);
    requireServer(l != context->frontend && lineIsFallback(l) && ! lineHasPeerWriteShutdown(l) &&
                      ls->mode == kRealityServerModePending && ls->destination_init_sent && ls->peer == l &&
                      cover->peer == context->frontend && cover->visitor_link != NULL &&
                      ! lineTunnelIsAttached(l, context->reality->prev) &&
                      ! lineTunnelIsAttached(l, context->reality->next),
                  "visitor Init needs an independent fallback line and published association");
    context->visitor = l;
    lineRef(l);
    serverEvent(context, 'i');
    if (context->reject_visitor_init)
        tunnelCloseFrom(t, l);
}

static void serverFallbackPrevFinish(tunnel_t *t, line_t *l)
{
    requireServer(lineHasPeerWriteShutdown(l),
                  "destination half-close lost its peer write-shutdown marker before owner Finish");
    serverPrevFinish(t, l);
}

static void testServerVisitorAdmissionAndStop(void)
{
    testCaseSet("RealityServer owns the selected visitor from Init refusal through worker Stop");
    server_lifecycle_fixture_t fixture;
    serverFixtureSetup(&fixture);
    fixture.context.reject_visitor_init = true;
    tunnelNextUpstreamInit(fixture.prev, fixture.line);
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, fixture.context.events, "iD", "visitor Init refusal reached protected next");
    serverFixtureDestroy(&fixture);

    serverFixtureSetup(&fixture);
    const line_mark_t mark = {.bytes = {0xd1}};
    lineSetMark(fixture.line, &mark);
    linePreferOrdinaryReadBoth(fixture.line);
    lineAddAuthenticatedCredentials(fixture.line, "fixture-user", NULL);
    lineGetRoutingContext(fixture.line)->local_listener_port = 443;
    lineGetRoutingContext(fixture.line)->peer_source_port    = 25670;
    address_context_t   *source                              = lineGetSourceAddressContext(fixture.line);
    address_context_t   *destination                         = lineGetDestinationAddressContext(fixture.line);
    static const uint8_t observed[]                          = "visitor.invalid";
    requireServer(addresscontextSetIpAddressPortProtocol(source, "127.0.0.1", 25670, IP_PROTO_TCP) &&
                      addresscontextSetIpAddressPortProtocol(destination, "127.0.0.2", 443, IP_PROTO_TCP) &&
                      addresscontextSetObservedDomain(source, observed, sizeof(observed) - 1) &&
                      addresscontextSetObservedDomain(destination, observed, sizeof(observed) - 1),
                  "prepare visitor inherited route");
    tunnelNextUpstreamInit(fixture.prev, fixture.line);
    line_t            *first = fixture.context.visitor;
    address_context_t *in    = lineGetSourceAddressContext(first);
    address_context_t *out   = lineGetDestinationAddressContext(first);
    requireServer(in->domain != NULL && in->domain != source->domain && out->domain != NULL &&
                      out->domain != destination->domain && in->domain_resolved && out->domain_resolved &&
                      strcmp(in->domain, (const char *) observed) == 0 &&
                      strcmp(out->domain, (const char *) observed) == 0 &&
                      lineGetRoutingContext(first)->local_listener_port == 443 &&
                      lineGetRoutingContext(first)->peer_source_port == 25670 &&
                      lineHasAuthenticatedUsername(first, "fixture-user") && lineGetMark(first) != NULL &&
                      memoryEqual(lineGetMark(first), &mark, sizeof(mark)) && linePrefersOrdinaryReadUpstream(first) &&
                      linePrefersOrdinaryReadDownstream(first),
                  "visitor lost a route, user, mark, observation or read preference");

    line_t *second           = twfObservedLine(fixture.prev);
    fixture.context.frontend = second;
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(second), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(fixture.prev, second);
    line_t *other_visitor = fixture.context.visitor;
    requireServer(first != other_visitor && lineCanStartWork(first, fixture.reality) &&
                      lineCanStartWork(other_visitor, fixture.reality),
                  "visitor inventory overlap");
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    line_t *refused = twfObservedLine(fixture.prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(refused), kAddressContextTransportTcp);
    twfBeginWorkerQuiesce(&fixture.worker);
    tunnelNextUpstreamInit(fixture.prev, refused);
    requireServer(lineSlotPhase(refused, fixture.reality) == kLineSlotFresh, "quiescence allowed a new frontend");
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, fixture.context.events, "ii", "visitor admitted during quiescence");

    twfDrainWorkerDispatch(&fixture.worker);
    realityserverTunnelOnWorkerStop(fixture.reality, 0, context);
    realityserverTunnelOnWorkerStop(fixture.reality, 0, context);
    // The refused line never reached RealityServer. Its creator still owes cleanup.
    tunnelCloseFrom(fixture.prev, refused);
    twfReleaseObservedLine(refused);
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, fixture.context.events, "ii", "worker Stop delivered ordinary Finish");
    requireServer(! lineIsAlive(first) && ! lineIsAlive(second) && ! lineIsAlive(other_visitor) &&
                      ! lineIsAlive(fixture.line),
                  "worker Stop missed a visitor or its frontend");
    twfReleaseObservedLine(second);
    twfReleaseObservedLine(other_visitor);
    fixture.context.visitor = first;
    serverFixtureDestroy(&fixture);
}

static void testServerDestinationFallbackLifecycle(void)
{
    for (uint8_t visitor = 0; visitor <= 1; ++visitor)
    {
        server_lifecycle_fixture_t fixture;
        serverFixtureOpenVisitor(&fixture);
        realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
        fixture.prev->fnFinishD    = serverFallbackPrevFinish;
        requireServer(strcmp(fixture.context.events, "i") == 0, "server did not initialize the destination once");
        if (visitor != 0)
        {
            const uint8_t invalid_tls_prefix = 0x01;
            requireServer(
                serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, &invalid_tls_prefix, 1)) &&
                    ls->mode == kRealityServerModeVisitor && lineIsFallback(fixture.line),
                "visitor selection lost destination fallback state");
        }

        lineMarkPeerWriteShutdown(fixture.context.visitor);
        tunnelCloseFrom(fixture.destination, fixture.context.visitor);
        requireServer(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, visitor != 0 ? "iTD" : "iD") == 0,
                      "destination half-close did not finish only toward the owner");
        serverFixtureDestroy(&fixture);
    }
}

static void testServerTls12AuthorizationClearsFallback(const reality_v2_record_profile_t *profile, bool peer_shutdown)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    prepareServerPendingProfile(&fixture, kRealityV2Tls12, profile);
    lineMarkFallback(fixture.line);
    if (peer_shutdown)
        lineMarkPeerWriteShutdown(fixture.line);
    fixture.context.expect_authorization_destination_finish = true;

    const uint8_t application = 0x5a;
    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundRecord(&fixture,
                                                        kRealityV2Tls12,
                                                        profile,
                                                        kRealityV2RecordKindApplicationData,
                                                        &application,
                                                        sizeof(application),
                                                        0)),
                  "TLS 1.2 fallback fixture did not authorize");
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    requireServer(ls->mode == kRealityServerModeAuthorized && ls->destination_up_finished && ls->protected_init_sent &&
                      ! lineIsFallback(fixture.line) && ! lineHasPeerWriteShutdown(fixture.line) &&
                      ! fixture.context.expect_authorization_destination_finish &&
                      strcmp(fixture.context.events, "IAF") == 0,
                  "TLS 1.2 authorization did not retire fallback before protected routing");
    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void testServerUnauthenticatedCloseModes(void)
{
    const uint8_t modes[] = {
        kRealityServerModePending,
        kRealityServerModeHandoffAwaitBoundary,
        kRealityServerModeHandoffAwaitConfirm,
        kRealityServerModeVisitor,
    };
    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i)
    {
        server_lifecycle_fixture_t fixture;
        realityserver_lstate_t    *ls = serverFixturePrepareVisitorPending(&fixture);
        ls->mode                      = modes[i];
        tunnelCloseFrom(fixture.destination, fixture.context.visitor);
        if (modes[i] == kRealityServerModeHandoffAwaitConfirm)
        {
            requireServer(lineIsAlive(fixture.line) && ls->peer == NULL, "ACK should survive visitor loss");
            realityserverCloseLineBidirectional(fixture.reality, fixture.line);
        }
        requireServer(strcmp(fixture.context.events, "D") == 0, "pre-authorization close synthesized a Reality alert");
        serverFixtureDestroy(&fixture);
    }
}

static void testServerProgressiveVisitorPrefixForwarding(void)
{
    static const struct
    {
        uint8_t  bytes[3];
        uint32_t length;
    } invalid_prefixes[] = {
        {{0x01, 0, 0}, 1},
        {{0x16, 0x02, 0}, 2},
        {{0x16, 0x03, 0x05}, 3},
    };

    for (uint8_t parser_complete = 0; parser_complete <= 1; ++parser_complete)
    {
        for (size_t i = 0; i < sizeof(invalid_prefixes) / sizeof(invalid_prefixes[0]); ++i)
        {
            server_lifecycle_fixture_t fixture;
            realityserver_lstate_t    *ls                    = serverFixturePrepareVisitorPending(&fixture);
            ls->client_hello_parser.complete                 = parser_complete != 0;
            fixture.context.expected_destination_payload     = invalid_prefixes[i].bytes;
            fixture.context.expected_destination_payload_len = invalid_prefixes[i].length;

            for (uint32_t j = 0; j < invalid_prefixes[i].length; ++j)
            {
                requireServer(serverSubmit(fixture.reality,
                                           fixture.line,
                                           serverBufferFromBytes(&fixture, &invalid_prefixes[i].bytes[j], 1)),
                              "server rejected an ordinary visitor prefix");
                if (j + 1U < invalid_prefixes[i].length)
                {
                    requireServer(ls->mode == kRealityServerModePending && fixture.context.events_len == 0,
                                  "server classified a plausible visitor prefix too early");
                }
            }

            requireServer(ls->mode == kRealityServerModeVisitor && fixture.context.destination_upstream_records == 1 &&
                              fixture.context.matched_destination_payloads == 1 &&
                              strcmp(fixture.context.events, "T") == 0,
                          "server did not forward an impossible TLS prefix immediately");
            serverSourceFinish(fixture.reality, fixture.line);
            requireServer(fixture.context.destination_upstream_records == 1 &&
                              strcmp(fixture.context.events, "TF") == 0,
                          "server duplicated an already-forwarded invalid prefix at Finish");
            serverFixtureDestroy(&fixture);
        }
    }
}

static void testServerPendingPrefixFlushesBeforeFinish(void)
{
    const uint8_t plausible_prefix[] = {0x16, 0x03, 0x04, 0x00};
    for (uint32_t length = 1; length <= sizeof(plausible_prefix); ++length)
    {
        server_lifecycle_fixture_t fixture;
        realityserver_lstate_t    *ls                    = serverFixturePrepareVisitorPending(&fixture);
        fixture.context.expected_destination_payload     = plausible_prefix;
        fixture.context.expected_destination_payload_len = length;

        requireServer(
            serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, plausible_prefix, length)) &&
                ls->mode == kRealityServerModePending &&
                tunnelInputBytes(fixture.reality, fixture.line, true) == length && fixture.context.events_len == 0,
            "server did not retain a plausible incomplete TLS prefix while open");

        serverSourceFinish(fixture.reality, fixture.line);
        requireServer(fixture.context.destination_upstream_records == 1 &&
                          fixture.context.matched_destination_payloads == 1 &&
                          strcmp(fixture.context.events, "TF") == 0,
                      "server did not send a Pending prefix before destination Finish");
        serverFixtureDestroy(&fixture);
    }

    server_lifecycle_fixture_t fixture;
    serverFixturePrepareVisitorPending(&fixture);
    serverSourceFinish(fixture.reality, fixture.line);
    requireServer(fixture.context.destination_upstream_records == 0 && strcmp(fixture.context.events, "F") == 0,
                  "server changed empty Pending Finish behavior");
    serverFixtureDestroy(&fixture);
}

static void testServerPendingFinishReentryAndOwnership(void)
{
    const uint8_t              prefix[] = {0x16, 0x03, 0x04};
    server_lifecycle_fixture_t fixture;
    serverFixturePrepareVisitorPending(&fixture);
    fixture.context.expected_destination_payload     = prefix;
    fixture.context.expected_destination_payload_len = sizeof(prefix);
    requireServer(serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))),
                  "server rejected the terminal callback-suppression fixture");
    fixture.context.inject_destination_callbacks_on_payload = true;
    serverSourceFinish(fixture.reality, fixture.line);
    requireServer(fixture.context.destination_callbacks_injected == 5 && fixture.context.events_len == 1 &&
                      strcmp(fixture.context.events, "T") == 0,
                  "server reflected callbacks toward the side that sent Finish");
    serverFixtureDestroy(&fixture);

    serverFixturePrepareVisitorPending(&fixture);
    fixture.context.expected_destination_payload     = prefix;
    fixture.context.expected_destination_payload_len = sizeof(prefix);
    requireServer(serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))),
                  "server rejected the owner-recycled line fixture");
    fixture.context.finish_on_destination_payload = true;
    tunnelCloseFrom(fixture.prev, fixture.line);
    requireServer(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "T") == 0,
                  "server did not stop after the visitor finished during final Payload");
    serverFixtureDestroy(&fixture);

    realityserver_lstate_t *ls = serverFixturePrepareVisitorPending(&fixture);
    requireServer(serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))),
                  "server rejected the closed-destination prefix fixture");
    realityserverRetireVisitor(fixture.reality, fixture.line);
    requireServer(ls->peer == NULL && ! lineIsAlive(fixture.context.visitor), "failed to retire visitor");
    serverResetEvents(&fixture);
    serverSourceFinish(fixture.reality, fixture.line);
    requireServer(fixture.context.destination_upstream_records == 0 && fixture.context.events_len == 0,
                  "server sent detached bytes toward an already-finished destination");
    serverFixtureDestroy(&fixture);
}

static void testServerSensitiveModesDoNotFlushPendingBytes(void)
{
    const uint8_t prefix[] = {0x17, 0x03, 0x03, 0x00};
    const uint8_t modes[]  = {
        kRealityServerModeHandoffAwaitBoundary,
        kRealityServerModeHandoffAwaitConfirm,
        kRealityServerModeAuthorized,
    };
    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i)
    {
        server_lifecycle_fixture_t fixture;
        realityserver_lstate_t    *ls = serverFixturePrepareVisitorPending(&fixture);
        if (modes[i] == kRealityServerModeAuthorized)
        {
            requireServer(realityserverStartProtected(fixture.reality, fixture.line), "protected mode setup");
            serverResetEvents(&fixture);
        }
        else
            ls->mode = modes[i];
        requireServer(
            serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))) &&
                tunnelInputBytes(fixture.reality, fixture.line, true) == sizeof(prefix),
            "server rejected the sensitive-mode truncation fixture");
        serverSourceFinish(fixture.reality, fixture.line);
        requireServer(fixture.context.destination_upstream_records == 0 && fixture.line->aborting &&
                          ! fixture.context.events_len && ! tunnelInputHasItem(fixture.reality, fixture.line, true),
                      "server leaked truncated authenticated or handoff bytes to destination");
        serverFixtureDestroy(&fixture);
    }

    server_lifecycle_fixture_t fixture;
    serverFixturePrepareVisitorPending(&fixture);
    requireServer(serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))),
                  "server rejected the authentication-failure truncation fixture");
    serverTrigger(&fixture, realityserverFailAuthenticated);
    requireServer(fixture.context.destination_upstream_records == 0 && strcmp(fixture.context.events, "DF") == 0,
                  "server leaked Pending bytes during authentication failure");
    serverFixtureDestroy(&fixture);

    serverFixturePrepareVisitorPending(&fixture);
    requireServer(serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))),
                  "server rejected the downstream-Finish truncation fixture");
    tunnelCloseFrom(fixture.destination, fixture.context.visitor);
    requireServer(fixture.context.destination_upstream_records == 0 && strcmp(fixture.context.events, "D") == 0,
                  "server leaked Pending bytes during downstream-originated Finish");
    serverFixtureDestroy(&fixture);
}

static void testServerFastRandomIsIndependentOfOsProvider(void)
{
    const reality_v2_record_profile_t profiles[] = {
        {kRealityV2RecordProfileTls12Gcm, kRealityV2Tls12GcmPrefixSize, 0, 0},
        {kRealityV2RecordProfileTls12Cbc, kRealityV2Tls12CbcPrefixSize, 16, 20},
    };
    for (size_t i = 0; i < sizeof(profiles) / sizeof(profiles[0]); ++i)
    {
        server_lifecycle_fixture_t fixture;
        serverFixtureInitialize(&fixture);
        realityserver_lstate_t *ls          = lineGetState(fixture.line, fixture.reality);
        ls->tls_capture.binding.tls_version = kRealityV2Tls12;
        ls->record_profile                  = profiles[i];
        ls->server_gcm_nonce_policy         = kRealityServerGcmNoncePolicyRandom;
        reality_v2_record_descriptor_t descriptor;
        reality_v2_record_layout_t     layout;
        requireServer(
            realityV2BuildRecordDescriptor(kRealityV2Tls12, &profiles[i], kRealityV2RecordKindAlert, &descriptor) &&
                realityV2CalculateDescriptorLayout(&descriptor, kRealityV2AlertMessageSize, &layout),
            "failed to calculate server alert shape");
        fixture.context.expected_alert_type     = descriptor.outer_content_type;
        fixture.context.expected_alert_body_len = (uint16_t) layout.wire_body_len;

        const bool random_was_initialized = GSTATE.secure_random.initialized;
        GSTATE.secure_random.initialized  = false;
        serverProtectedFinish(fixture.reality, fixture.line);
        GSTATE.secure_random.initialized = random_was_initialized;

        requireServer(strcmp(fixture.context.events, "PD") == 0,
                      "server runtime random generation depended on the OS provider");
        requireServer(fixture.context.observed_alert == kRealityV2AlertCloseNotify,
                      "server did not emit the authenticated alert while the OS provider was unavailable");
        serverFixtureDestroy(&fixture);
    }
}

static void testServerTlsRecordBoundaryTracker(void)
{
    const uint8_t first_record[] = {
        0x17,
        0x03,
        0x03,
        0x00,
        0x06,
        0x10,
        0x11,
        0x12,
        0x13,
        0x14,
        0x15,
    };
    const uint8_t second_record[] = {
        0x16,
        0x03,
        0x03,
        0x00,
        0x03,
        0x20,
        0x21,
        0x22,
    };

    for (size_t split = 1; split < sizeof(first_record); ++split)
    {
        realityserver_tls_record_boundary_tracker_t tracker;
        realityserverTlsRecordBoundaryTrackerInitialize(&tracker);
        requireServer(realityserverTlsRecordBoundaryTrackerIsAtBoundary(&tracker),
                      "server boundary tracker did not start between records");

        size_t consumed = 0;
        requireServer(realityserverTlsRecordBoundaryTrackerFeed(&tracker, first_record, split, false, &consumed) &&
                          consumed == split && ! realityserverTlsRecordBoundaryTrackerIsAtBoundary(&tracker),
                      "server boundary tracker lost a fragmented record prefix");
        requireServer(realityserverTlsRecordBoundaryTrackerFeed(
                          &tracker, first_record + split, sizeof(first_record) - split, true, &consumed) &&
                          consumed == sizeof(first_record) - split &&
                          realityserverTlsRecordBoundaryTrackerIsAtBoundary(&tracker),
                      "server boundary tracker did not report the fragmented record end");
        realityserverTlsRecordBoundaryTrackerDestroy(&tracker);
    }

    uint8_t coalesced[sizeof(first_record) + sizeof(second_record)];
    memoryCopy(coalesced, first_record, sizeof(first_record));
    memoryCopy(coalesced + sizeof(first_record), second_record, sizeof(second_record));
    realityserver_tls_record_boundary_tracker_t tracker;
    realityserverTlsRecordBoundaryTrackerInitialize(&tracker);
    size_t consumed = 0;
    requireServer(realityserverTlsRecordBoundaryTrackerFeed(&tracker, coalesced, sizeof(coalesced), true, &consumed) &&
                      consumed == sizeof(first_record) && realityserverTlsRecordBoundaryTrackerIsAtBoundary(&tracker),
                  "server boundary tracker did not split at the first complete record");
    requireServer(realityserverTlsRecordBoundaryTrackerFeed(
                      &tracker, coalesced + consumed, sizeof(coalesced) - consumed, false, &consumed) &&
                      consumed == sizeof(second_record) && realityserverTlsRecordBoundaryTrackerIsAtBoundary(&tracker),
                  "server boundary tracker did not resume after a cutoff split");

    const uint8_t invalid_header[] = {0x18, 0x03, 0x03, 0x00, 0x00};
    realityserverTlsRecordBoundaryTrackerInitialize(&tracker);
    requireServer(! realityserverTlsRecordBoundaryTrackerFeed(
                      &tracker, invalid_header, sizeof(invalid_header), false, &consumed) &&
                      tracker.failed,
                  "server boundary tracker accepted an invalid TLS content type");
    realityserverTlsRecordBoundaryTrackerDestroy(&tracker);
}

static void testServerTls13AuthenticatedHandoff(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    lineMarkFallback(fixture.line);
    fixture.prev->fnPayloadD = serverHandoffPrevPayload;

    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    memorySet(ls->c2s_key, 0x31, sizeof(ls->c2s_key));
    memorySet(ls->c2s_iv, 0x42, sizeof(ls->c2s_iv));

    const uint8_t cover_record[] = {
        0x17,
        0x03,
        0x03,
        0x00,
        0x06,
        0x81,
        0x82,
        0x83,
        0x84,
        0x85,
        0x86,
    };
    const uint32_t first_cover_part = 8;
    tunnelPrevDownstreamPayload(
        fixture.destination, fixture.context.visitor, serverBufferFromBytes(&fixture, cover_record, first_cover_part));
    requireServer(strcmp(fixture.context.events, "c") == 0 &&
                      fixture.context.cover_downstream_bytes == first_cover_part &&
                      ! realityserverTlsRecordBoundaryTrackerIsAtBoundary(&ls->destination_record_boundary),
                  "server did not track the already-forwarded partial cover record");

    const uint8_t early_application[]        = {0x51, 0x52, 0x53, 0x54, 0x55};
    sbuf_t       *application_before_request = buildServerInboundRecord(&fixture,
                                                                  kRealityV2Tls13,
                                                                  &profile,
                                                                  kRealityV2RecordKindApplicationData,
                                                                  early_application,
                                                                  sizeof(early_application),
                                                                  0);
    requireServer(serverSubmit(fixture.reality, fixture.line, application_before_request) &&
                      ls->mode == kRealityServerModePending && ls->c2s_recv_seq == 0 &&
                      fixture.context.destination_upstream_records == 1,
                  "TLS 1.3 application data authorized before HANDOFF_REQUEST");

    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
                      ls->mode == kRealityServerModeHandoffAwaitBoundary && ls->handoff_request_authenticated &&
                      ! ls->handoff_ack_sent && ls->c2s_recv_seq == 1 && ! ls->protected_init_sent,
                  "server did not consume REQUEST while waiting for a cover-record boundary");

    const uint8_t suppressed_record[] = {
        0x17,
        0x03,
        0x03,
        0x00,
        0x02,
        0x91,
        0x92,
    };
    uint8_t  final_cover_callback[(sizeof(cover_record) - first_cover_part) + sizeof(suppressed_record)];
    uint32_t final_prefix_len = sizeof(cover_record) - first_cover_part;
    memoryCopy(final_cover_callback, cover_record + first_cover_part, final_prefix_len);
    memoryCopy(final_cover_callback + final_prefix_len, suppressed_record, sizeof(suppressed_record));
    tunnelPrevDownstreamPayload(fixture.destination,
                                fixture.context.visitor,
                                serverBufferFromBytes(&fixture, final_cover_callback, sizeof(final_cover_callback)));
    requireServer(ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->handoff_ack_sent &&
                      ls->destination_downstream_cutoff && ls->s2c_send_seq == 1 &&
                      fixture.context.handoff_ack_records == 1 &&
                      fixture.context.cover_downstream_bytes == sizeof(cover_record) &&
                      strcmp(fixture.context.events, "cTcK") == 0,
                  "server did not split the final cover record before sending ACK");

    tunnelPrevDownstreamPayload(fixture.destination,
                                fixture.context.visitor,
                                serverBufferFromBytes(&fixture, suppressed_record, sizeof(suppressed_record)));
    requireServer(strcmp(fixture.context.events, "cTcK") == 0,
                  "destination payload escaped after the downstream cutoff");

    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundRecord(&fixture,
                                                        kRealityV2Tls13,
                                                        &profile,
                                                        kRealityV2RecordKindApplicationData,
                                                        early_application,
                                                        sizeof(early_application),
                                                        1)) &&
                      ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->c2s_recv_seq == 1 &&
                      fixture.context.destination_upstream_records == 2 && strcmp(fixture.context.events, "cTcKT") == 0,
                  "server did not route late cover TLS output to the destination");

    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1)) &&
                      ls->mode == kRealityServerModeAuthorized && ls->c2s_recv_seq == 2 && ls->s2c_send_seq == 1 &&
                      ls->destination_up_finished && ls->protected_init_sent &&
                      strcmp(fixture.context.events, "cTcKTIF") == 0,
                  "server did not close the destination and initialize protected routing after CONFIRM");

    const uint8_t protected_application = 0x5a;
    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundRecord(&fixture,
                                                        kRealityV2Tls13,
                                                        &profile,
                                                        kRealityV2RecordKindApplicationData,
                                                        &protected_application,
                                                        sizeof(protected_application),
                                                        2)) &&
                      ls->c2s_recv_seq == 3 && strcmp(fixture.context.events, "cTcKTIFA") == 0,
                  "server did not enter strict application routing at c2s sequence two");

    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void testServerTls13QueuedRequestCutsOffLaterVisitorOutput(bool visitor_first)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    fixture.prev->fnPayloadD = serverHandoffPrevPayload;

    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    memorySet(ls->c2s_key, 0x37, sizeof(ls->c2s_key));
    memorySet(ls->c2s_iv, 0x48, sizeof(ls->c2s_iv));

    const uint8_t first_record[] = {
        0x17,
        0x03,
        0x03,
        0x00,
        0x03,
        0x81,
        0x82,
        0x83,
    };
    const uint8_t suppressed_record[] = {
        0x17,
        0x03,
        0x03,
        0x00,
        0x02,
        0x91,
        0x92,
    };
    uint8_t coalesced[sizeof(first_record) + sizeof(suppressed_record)];
    memoryCopy(coalesced, first_record, sizeof(first_record));
    memoryCopy(coalesced + sizeof(first_record), suppressed_record, sizeof(suppressed_record));
    fixture.context.request_on_cover_payload =
        buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0);

    /* The first two records have already crossed. The visitor can still
     * submit another record before REQUEST is processed on the frontend.
     * A visitor backlog makes it miss that cutoff. */
    fixture.context.visitor_before_request = visitor_first;
    fixture.context.destination_payload_on_cover_payload =
        serverBufferFromBytes(&fixture, suppressed_record, sizeof(suppressed_record));
    tunnelPrevDownstreamPayload(
        fixture.destination, fixture.context.visitor, serverBufferFromBytes(&fixture, coalesced, sizeof(coalesced)));

    requireServer(ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->handoff_request_authenticated &&
                      ls->handoff_ack_sent && ls->destination_downstream_cutoff && ls->c2s_recv_seq == 1 &&
                      ls->s2c_send_seq == 1 && fixture.context.handoff_ack_records == 1 &&
                      fixture.context.cover_downstream_bytes ==
                          sizeof(coalesced) + (visitor_first ? sizeof(suppressed_record) : 0) &&
                      fixture.context.destination_payload_on_cover_payload == NULL &&
                      memoryEqual(fixture.context.cover_downstream, coalesced, sizeof(coalesced)) &&
                      (! visitor_first || memoryEqual(fixture.context.cover_downstream + sizeof(coalesced),
                                                      suppressed_record,
                                                      sizeof(suppressed_record))) &&
                      strcmp(fixture.context.events, visitor_first ? "cccK" : "ccK") == 0,
                  "queued cutoff reordered an earlier record or admitted a later response");

    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void testServerTls13NestedDestinationPayloadCompletesBoundary(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    fixture.prev->fnPayloadD = serverHandoffPrevPayload;

    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    memorySet(ls->c2s_key, 0x39, sizeof(ls->c2s_key));
    memorySet(ls->c2s_iv, 0x4a, sizeof(ls->c2s_iv));

    const uint8_t first_record[] = {
        0x17,
        0x03,
        0x03,
        0x00,
        0x06,
        0x81,
        0x82,
        0x83,
        0x84,
        0x85,
        0x86,
    };
    const uint32_t first_part_len      = 8;
    const uint8_t  suppressed_record[] = {
        0x17,
        0x03,
        0x03,
        0x00,
        0x02,
        0x91,
        0x92,
    };
    uint8_t nested_payload[(sizeof(first_record) - first_part_len) + sizeof(suppressed_record)];
    memoryCopy(nested_payload, first_record + first_part_len, sizeof(first_record) - first_part_len);
    memoryCopy(nested_payload + sizeof(first_record) - first_part_len, suppressed_record, sizeof(suppressed_record));

    fixture.context.request_on_cover_payload =
        buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0);
    fixture.context.destination_payload_on_cover_payload =
        serverBufferFromBytes(&fixture, nested_payload, sizeof(nested_payload));

    tunnelPrevDownstreamPayload(
        fixture.destination, fixture.context.visitor, serverBufferFromBytes(&fixture, first_record, first_part_len));

    requireServer(fixture.context.request_on_cover_payload == NULL &&
                      fixture.context.destination_payload_on_cover_payload == NULL &&
                      lineCanStartWork(fixture.line, fixture.reality) &&
                      ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->handoff_request_authenticated &&
                      ls->handoff_ack_sent && ls->destination_downstream_cutoff && ls->c2s_recv_seq == 1 &&
                      ls->s2c_send_seq == 1 && fixture.context.handoff_ack_records == 1 &&
                      fixture.context.cover_downstream_bytes == sizeof(first_record) &&
                      memoryEqual(fixture.context.cover_downstream, first_record, sizeof(first_record)) &&
                      strcmp(fixture.context.events, "ccK") == 0,
                  "server did not defer ACK across nested visitor responses");

    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);
}

static input_result_t serverObservationPrevPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf = inputTake(input);
    discard                     l;
    server_lifecycle_context_t *context = serverContext(t);
    const uint8_t              *bytes   = sbufGetRawPtr(buf);
    for (uint32_t i = 0; i < sbufGetLength(buf); ++i)
    {
        requireServer(bytes[i] == context->expected_destination_payload[context->cover_downstream_bytes %
                                                                        context->expected_destination_payload_len],
                      "downstream observation changed or reordered cover bytes");
        ++context->cover_downstream_bytes;
    }
    bufferpoolReuseBuffer(context->pool, buf);
    return kInputReady;
}

static void testVisitorReplyReleasesFrontendPrefix(void)
{
    const uint8_t              prefix[] = {0x16, 0x03};
    const uint8_t              reply[]  = {0x16, 0x03, 0x16, 0x03, 0x16, 0x03};
    server_lifecycle_fixture_t fixture;
    realityserver_lstate_t    *ls                    = serverFixturePrepareVisitorPending(&fixture);
    fixture.prev->fnPayloadD                         = serverObservationPrevPayload;
    fixture.context.expected_destination_payload     = prefix;
    fixture.context.expected_destination_payload_len = sizeof(prefix);

    requireServer(
        serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))) &&
            tunnelInputBytes(fixture.reality, fixture.line, true) == sizeof(prefix),
        "frontend did not retain an incomplete prefix");
    /* An invalid reply on the other line selects Visitor. No later client
     * traffic should be needed to release previously accepted input. */
    tunnelPrevDownstreamPayload(
        fixture.destination, fixture.context.visitor, serverBufferFromBytes(&fixture, reply, sizeof(reply)));
    requireServer(ls->mode == kRealityServerModeVisitor && fixture.context.matched_destination_payloads == 1 &&
                      fixture.context.cover_downstream_bytes == sizeof(reply) &&
                      ! tunnelInputHasItem(fixture.reality, fixture.line, true),
                  "visitor reply did not release the older frontend prefix in a protected turn");
    serverSourceFinish(fixture.reality, fixture.line);
    requireServer(fixture.context.destination_upstream_records == 1, "Finish repeated a released visitor prefix");
    serverFixtureDestroy(&fixture);
}

static void testServerObservationDoesNotRetainBuffers(void)
{
    const uint8_t  record[] = {0x16, 0x03, 0x03, 0x00, 0x05, 0x0b, 0x00, 0x00, 0x01, 0xa5};
    const uint32_t chunks[] = {sizeof(record), 1};
    for (size_t split = 0; split < sizeof(chunks) / sizeof(chunks[0]); ++split)
    {
        server_lifecycle_fixture_t fixture;
        realityserver_lstate_t    *ls                    = serverFixturePrepareVisitorPending(&fixture);
        fixture.prev->fnPayloadD                         = serverObservationPrevPayload;
        fixture.context.expected_destination_payload     = record;
        fixture.context.expected_destination_payload_len = sizeof(record);

        /* Warm the input/forwarding slots, then detect retention on every callback. */
        sbuf_t *warm[] = {bufferpoolGetSmallBuffer(fixture.pool),
                          bufferpoolGetSmallBuffer(fixture.pool),
                          bufferpoolGetLargeBuffer(fixture.pool)};
        for (size_t i = 0; i < sizeof(warm) / sizeof(warm[0]); ++i)
        {
            bufferpoolReuseBuffer(fixture.pool, warm[i]);
        }
        uint32_t large_before, small_before;
        bufferpoolCachedTierCountsForTest(fixture.pool, &large_before, &small_before, NULL, NULL);
        for (uint32_t repetition = 0; repetition < 4096; ++repetition)
        {
            for (uint32_t offset = 0; offset < sizeof(record); offset += chunks[split])
            {
                tunnelPrevDownstreamPayload(fixture.destination,
                                            fixture.context.visitor,
                                            serverBufferFromBytes(&fixture, record + offset, chunks[split]));
                uint32_t large_after, small_after;
                bufferpoolCachedTierCountsForTest(fixture.pool, &large_after, &small_after, NULL, NULL);
                requireServer(large_before == large_after && small_before == small_after,
                              "pre-key downstream observation retained pooled buffers");
                requireServer(ls->mode == kRealityServerModePending && ! ls->session_keys_ready &&
                                  ! ls->tls_capture.server_ready && ! ls->protected_init_sent,
                              "non-ServerHello cover traffic changed pending state");
            }
        }
        requireServer(fixture.context.cover_downstream_bytes == 4096 * sizeof(record),
                      "pending destination bytes were not forwarded exactly once");
        serverSourceFinish(fixture.reality, fixture.line);
        serverFixtureDestroy(&fixture);
    }
}

static void testServerObservationTls12Flight(void)
{
    reality_tls_handshake_fixture_t *handshake = memoryAllocate(sizeof(*handshake));
    requireServer(handshake != NULL && realityTestBuildTlsHandshakeFixtureForCipher(
                                           kRealityV2Tls12, "ECDHE-RSA-AES128-GCM-SHA256", handshake),
                  "failed to build incremental TLS 1.2 observation fixture");
    uint32_t client_hello_len = serverTlsRecordLength(
        handshake->client_flight, handshake->client_flight_len, "invalid ClientHello fixture record");
    for (uint32_t fragmented = 0; fragmented < 2; ++fragmented)
    {
        server_lifecycle_fixture_t fixture;
        realityserver_lstate_t    *ls = serverFixturePrepareVisitorPending(&fixture);
        requireServer(serverSubmit(fixture.reality,
                                   fixture.line,
                                   serverBufferFromBytes(&fixture, handshake->client_flight, client_hello_len)) &&
                          ls->tls_capture.client_ready && ! ls->session_keys_ready,
                      "ClientHello did not prepare pending observation");
        size_t chunk = fragmented ? 1 : handshake->server_flight_len;
        for (size_t offset = 0; offset < handshake->server_flight_len; offset += chunk)
        {
            requireServer(realityserverObserveDownstreamHandshake(
                              fixture.reality, fixture.line, handshake->server_flight + offset, chunk),
                          "incremental TLS 1.2 observation failed");
        }
        requireServer(ls->mode == kRealityServerModePending && ls->session_keys_ready &&
                          ls->record_profile.profile_id == kRealityV2RecordProfileTls12Gcm &&
                          ls->server_record_tracker.protected_epoch &&
                          ls->server_record_tracker.next_sequence == handshake->accessor_binding.next_read_sequence &&
                          ls->server_record_tracker.explicit_nonce_sample_count ==
                              handshake->accessor_binding.next_read_sequence &&
                          ls->server_record_tracker.sequence_pattern && ! ls->server_record_tracker.failed &&
                          ! ls->protected_init_sent && fixture.context.destination_upstream_records == 1,
                      "single-pass observation changed TLS 1.2 keys, sequence, or nonce state");
        reality_v2_session_material_t expected;
        realityserver_tstate_t       *ts = tunnelGetState(fixture.reality);
        requireServer(realityV2DeriveSessionMaterial(ts->root_key, &ls->tls_capture.binding, &expected) &&
                          memoryEqual(ls->session_id, expected.session_id, sizeof(ls->session_id)) &&
                          memoryEqual(ls->c2s_key, expected.c2s_key, sizeof(ls->c2s_key)) &&
                          memoryEqual(ls->s2c_key, expected.s2c_key, sizeof(ls->s2c_key)),
                      "incremental observation derived incorrect session material");
        memoryZero(&expected, sizeof(expected));
        serverSourceFinish(fixture.reality, fixture.line);
        serverFixtureDestroy(&fixture);
    }

    /* Complete ServerHello before its containing record ends, both with and
     * without an already captured ClientHello. The suffix is another handshake. */
    const uint8_t  suffix[]  = {0x0b, 0x00, 0x00, 0x01, 0xa5};
    const uint8_t *server    = handshake->server_flight;
    size_t         hello_len = 4 + ((size_t) server[6] << 16) + ((size_t) server[7] << 8) + server[8];
    uint8_t        record[512];
    requireServer(server[0] == 0x16 && server[5] == 0x02 && hello_len + 5 + sizeof(suffix) <= sizeof(record) &&
                      hello_len + 5 <= handshake->server_flight_len,
                  "ServerHello fixture does not fit the partial-record test");
    memoryCopy(record, server, hello_len + 5);
    size_t body_len = hello_len + sizeof(suffix);
    record[3]       = (uint8_t) (body_len >> 8);
    record[4]       = (uint8_t) body_len;
    memoryCopy(record + 5 + hello_len, suffix, sizeof(suffix));
    for (uint32_t early_server = 0; early_server < 2; ++early_server)
    {
        server_lifecycle_fixture_t fixture;
        realityserver_lstate_t    *ls = serverFixturePrepareVisitorPending(&fixture);
        if (! early_server)
        {
            requireServer(serverSubmit(fixture.reality,
                                       fixture.line,
                                       serverBufferFromBytes(&fixture, handshake->client_flight, client_hello_len)),
                          "partial-record ClientHello failed");
        }
        for (size_t offset = 0; offset < hello_len + 5; ++offset)
        {
            requireServer(realityserverObserveDownstreamHandshake(fixture.reality, fixture.line, record + offset, 1),
                          "partial-record ServerHello observation failed");
        }
        requireServer(ls->tls_capture.server_ready && ls->session_keys_ready == ! early_server &&
                          ls->server_record_tracker.record_remaining == sizeof(suffix),
                      "ServerHello completion did not preserve the unfinished record");
        if (early_server)
        {
            requireServer(serverSubmit(fixture.reality,
                                       fixture.line,
                                       serverBufferFromBytes(&fixture, handshake->client_flight, client_hello_len)),
                          "early ServerHello was not resolved by ClientHello");
        }
        requireServer(ls->session_keys_ready && ls->mode == kRealityServerModePending &&
                          realityserverObserveDownstreamHandshake(
                              fixture.reality, fixture.line, record + 5 + hello_len, sizeof(suffix)) &&
                          ls->server_record_tracker.record_remaining == 0 &&
                          ls->server_record_tracker.record_header_length == 0 && ! ls->server_record_tracker.failed,
                      "profile installation mid-record lost the remaining bytes");
        serverSourceFinish(fixture.reality, fixture.line);
        serverFixtureDestroy(&fixture);
    }
    memoryZero(handshake, sizeof(*handshake));
    memoryFree(handshake);
}

static void testServerObservationEarlyServerHello(void)
{
    const uint16_t versions[] = {kRealityV2Tls12, kRealityV2Tls13};
    for (size_t version = 0; version < sizeof(versions) / sizeof(versions[0]); ++version)
    {
        reality_tls_handshake_fixture_t *handshake = memoryAllocate(sizeof(*handshake));
        requireServer(handshake != NULL && realityTestBuildTlsHandshakeFixture(versions[version], handshake),
                      "failed to build early ServerHello fixture");
        uint32_t client_hello_len = serverTlsRecordLength(
            handshake->client_flight, handshake->client_flight_len, "invalid early ClientHello record");
        uint32_t server_hello_len = serverTlsRecordLength(
            handshake->server_flight, handshake->server_flight_len, "invalid early ServerHello record");
        /* Boundary-only ServerHello, premature protected flight, and re-entrant
         * death while flushing the failed TLS 1.2 flight's pending client bytes. */
        for (uint32_t scenario = 0; scenario < 3; ++scenario)
        {
            server_lifecycle_fixture_t fixture;
            realityserver_lstate_t    *ls           = serverFixturePrepareVisitorPending(&fixture);
            size_t                     observed_len = scenario == 0 ? server_hello_len : handshake->server_flight_len;
            for (size_t offset = 0; offset < observed_len; ++offset)
            {
                requireServer(realityserverObserveDownstreamHandshake(
                                  fixture.reality, fixture.line, handshake->server_flight + offset, 1),
                              "early observation must defer TLS 1.2 tracker failure");
            }
            requireServer(ls->mode == kRealityServerModePending && ls->tls_capture.server_ready &&
                              ! ls->tls_capture.client_ready && ! ls->session_keys_ready &&
                              ls->server_record_tracker.failed == (scenario != 0),
                          "early ServerHello did not preserve deferred tracker state");
            bool fallback                                    = versions[version] == kRealityV2Tls12 && scenario != 0;
            bool kill_on_flush                               = fallback && scenario == 2;
            fixture.context.finish_on_destination_payload    = kill_on_flush;
            fixture.context.expected_destination_payload     = handshake->client_flight;
            fixture.context.expected_destination_payload_len = client_hello_len;
            requireServer(serverSubmit(fixture.reality,
                                       fixture.line,
                                       serverBufferFromBytes(&fixture, handshake->client_flight, 2)) &&
                              fixture.context.matched_destination_payloads == 0,
                          "partial ClientHello was flushed prematurely");
            bool alive =
                serverSubmit(fixture.reality,
                             fixture.line,
                             serverBufferFromBytes(&fixture, handshake->client_flight + 2, client_hello_len - 2));
            requireServer(alive == ! kill_on_flush && fixture.context.matched_destination_payloads == 1 &&
                              fixture.context.destination_upstream_records == 1,
                          "early ServerHello resolution did not settle client bytes exactly once");
            if (kill_on_flush)
            {
                requireServer(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "TD") == 0,
                              "Visitor fallback did not propagate re-entrant line death");
            }
            else
            {
                requireServer(ls->mode == (fallback ? kRealityServerModeVisitor : kRealityServerModePending) &&
                                  ls->session_keys_ready == ! fallback && ! ls->protected_init_sent &&
                                  ! tunnelInputHasItem(fixture.reality, fixture.line, true),
                              "early ServerHello selected the wrong derivation or Visitor policy");
                serverSourceFinish(fixture.reality, fixture.line);
            }
            serverFixtureDestroy(&fixture);
        }
        memoryZero(handshake, sizeof(*handshake));
        memoryFree(handshake);
    }
}

static void testServerTls13MinimumSniffingAllowsRealFinished(void)
{
    reality_tls_handshake_fixture_t *handshake = memoryAllocate(sizeof(*handshake));
    requireServer(handshake != NULL && realityTestBuildTlsHandshakeFixture(kRealityV2Tls13, handshake),
                  "failed to build the real TLS 1.3 Finished fixture");

    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    fixture.prev->fnPayloadD = serverHandoffPrevPayload;

    realityserver_tstate_t *ts = tunnelGetState(fixture.reality);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    ls->session_keys_ready     = false;
    ts->max_sniffing_attempts = 1;

    uint32_t client_hello_len = serverTlsRecordLength(handshake->client_flight,
                                                      handshake->client_flight_len,
                                                      "real TLS 1.3 client flight has an invalid ClientHello record");
    requireServer(handshake->client_flight[0] == kRealityServerTlsHandshake &&
                      serverSubmit(fixture.reality,
                                   fixture.line,
                                   serverBufferFromBytes(&fixture, handshake->client_flight, client_hello_len)) &&
                      ls->tls_capture.client_ready && ! ls->session_keys_ready &&
                      ls->tls13_pre_request_cover_records_remaining == 0,
                  "server did not isolate the real TLS 1.3 ClientHello before key derivation");

    requireServer(realityserverObserveDownstreamHandshake(
                      fixture.reality, fixture.line, handshake->server_flight, handshake->server_flight_len) &&
                      ls->session_keys_ready && ls->tls_capture.binding.tls_version == kRealityV2Tls13 &&
                      ls->tls13_pre_request_cover_records_remaining ==
                          kRealityServerTls13PreRequestCoverRecordAllowance &&
                      ls->failed_candidates == 0,
                  "server did not initialize the TLS 1.3 pre-request cover allowance");

    uint32_t protected_handshake_records = 0;
    size_t   offset                      = client_hello_len;
    while (offset < handshake->client_flight_len)
    {
        const uint8_t *record = handshake->client_flight + offset;
        uint32_t       record_len =
            serverTlsRecordLength(record,
                                  handshake->client_flight_len - offset,
                                  "real TLS 1.3 client flight has an invalid post-ClientHello record");
        uint8_t allowance_before = ls->tls13_pre_request_cover_records_remaining;
        if (record[0] == kRealityServerTlsApplicationData)
        {
            ++protected_handshake_records;
            requireServer(record_len == 58 && record[3] == 0 && record[4] == 53,
                          "real TLS 1.3 client Finished changed public record shape");
            fixture.context.expected_destination_payload     = record;
            fixture.context.expected_destination_payload_len = record_len;
        }

        requireServer(serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, record, record_len)),
                      "server rejected a real TLS 1.3 client handshake record");

        if (record[0] == kRealityServerTlsApplicationData)
        {
            requireServer(ls->mode == kRealityServerModePending && ls->tls13_pre_request_cover_records_remaining == 0 &&
                              ls->failed_candidates == 0 && ls->c2s_recv_seq == 0 &&
                              fixture.context.matched_destination_payloads == 1,
                          "real TLS 1.3 client Finished consumed the configured sniffing budget");
            fixture.context.expected_destination_payload     = NULL;
            fixture.context.expected_destination_payload_len = 0;
        }
        else
        {
            requireServer(ls->tls13_pre_request_cover_records_remaining == allowance_before &&
                              ls->failed_candidates == 0,
                          "non-candidate TLS handshake traffic consumed the cover allowance");
        }
        offset += record_len;
    }
    requireServer(protected_handshake_records == 1,
                  "real TLS 1.3 fixture did not contain exactly one client Finished record");

    requireServer(realityserverObserveDownstreamHandshake(
                      fixture.reality, fixture.line, handshake->server_flight, handshake->server_flight_len) &&
                      ls->tls13_pre_request_cover_records_remaining == 0,
                  "server replenished the consumed TLS 1.3 cover allowance");

    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
                      ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->handoff_request_authenticated &&
                      ls->handoff_ack_sent && ls->tls13_pre_request_cover_records_remaining == 0 &&
                      ls->c2s_recv_seq == 1 && ls->s2c_send_seq == 1,
                  "server did not authenticate REQUEST after the free real Finished record");

    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);
    memoryZero(handshake, sizeof(*handshake));
    memoryFree(handshake);
}

static void testServerTls13CandidateAllowanceIsSingleUse(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);

    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
    realityserver_tstate_t *ts = tunnelGetState(fixture.reality);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    ts->max_sniffing_attempts  = 1;

    const uint32_t body_len  = kRealityV2ControlMaxTlsRecordBody + 1U;
    const uint32_t frame_len = kRealityV2TlsRecordHeaderSize + body_len;
    uint8_t        expected[2][kRealityV2TlsRecordHeaderSize + kRealityV2ControlMaxTlsRecordBody + 1U];

    sbuf_t *first = buildServerTls13GenericCandidate(&fixture, body_len, 0x31);
    memoryCopy(expected[0], sbufGetRawPtr(first), frame_len);
    fixture.context.expected_destination_payload     = expected[0];
    fixture.context.expected_destination_payload_len = frame_len;
    requireServer(serverSubmit(fixture.reality, fixture.line, first) && ls->mode == kRealityServerModePending &&
                      ls->tls13_pre_request_cover_records_remaining == 0 && ls->failed_candidates == 0 &&
                      ls->c2s_recv_seq == 0,
                  "server charged the first TLS 1.3 cover candidate to the configured budget");

    sbuf_t *second = buildServerTls13GenericCandidate(&fixture, body_len, 0x52);
    memoryCopy(expected[1], sbufGetRawPtr(second), frame_len);
    fixture.context.expected_destination_payload = expected[1];
    requireServer(serverSubmit(fixture.reality, fixture.line, second) && ls->mode == kRealityServerModeVisitor &&
                      ls->tls13_pre_request_cover_records_remaining == 0 && ls->failed_candidates == 1 &&
                      ls->c2s_recv_seq == 0 && fixture.context.destination_upstream_records == 2 &&
                      fixture.context.matched_destination_payloads == 2 && strcmp(fixture.context.events, "TT") == 0,
                  "server did not charge the second TLS 1.3 candidate after the allowance");

    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void testServerTls13NonCandidateDoesNotConsumeAllowance(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);

    const uint8_t ccs[]                              = {0x14, 0x03, 0x03, 0x00, 0x01, 0x01};
    fixture.context.expected_destination_payload     = ccs;
    fixture.context.expected_destination_payload_len = sizeof(ccs);
    requireServer(
        serverSubmit(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, ccs, sizeof(ccs))) &&
            ls->mode == kRealityServerModePending &&
            ls->tls13_pre_request_cover_records_remaining == kRealityServerTls13PreRequestCoverRecordAllowance &&
            ls->failed_candidates == 0 && ls->c2s_recv_seq == 0 && fixture.context.destination_upstream_records == 1 &&
            fixture.context.matched_destination_payloads == 1,
        "server consumed the TLS 1.3 cover allowance for a non-candidate CCS record");

    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void testServerTls13NonRequestControlsStayPending(void)
{
    const uint8_t control_kinds[] = {
        kRealityV2RecordKindHandoffAck,
        kRealityV2RecordKindHandoffConfirm,
    };
    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };

    for (size_t i = 0; i < sizeof(control_kinds) / sizeof(control_kinds[0]); ++i)
    {
        server_lifecycle_fixture_t fixture;
        serverFixtureInitializePending(&fixture);
        prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
        realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);

        sbuf_t  *control = buildServerInboundControl(&fixture, control_kinds[i], 0);
        uint8_t  expected[128];
        uint32_t expected_len = sbufGetLength(control);
        requireServer(expected_len <= sizeof(expected), "server non-REQUEST control fixture overflow");
        memoryCopy(expected, sbufGetRawPtr(control), expected_len);
        fixture.context.expected_destination_payload     = expected;
        fixture.context.expected_destination_payload_len = expected_len;

        requireServer(serverSubmit(fixture.reality, fixture.line, control) && ls->mode == kRealityServerModePending &&
                          ! ls->handoff_request_authenticated && ! ls->handoff_ack_sent && ! ls->protected_init_sent &&
                          ls->c2s_recv_seq == 0 && ls->s2c_send_seq == 0 && ls->failed_candidates == 0 &&
                          ls->tls13_pre_request_cover_records_remaining == 0 &&
                          fixture.context.destination_upstream_records == 1 &&
                          fixture.context.matched_destination_payloads == 1 && strcmp(fixture.context.events, "T") == 0,
                      "server accepted ACK/CONFIRM as the initial handoff control");

        serverSourceFinish(fixture.reality, fixture.line);
        serverFixtureDestroy(&fixture);
    }
}

static void testServerTls13FailedRequestIsByteExactFallback(void)
{
    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };

    for (uint8_t allowance = 0; allowance <= kRealityServerTls13PreRequestCoverRecordAllowance; ++allowance)
    {
        server_lifecycle_fixture_t fixture;
        serverFixtureInitializePending(&fixture);
        prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
        realityserver_lstate_t *ls                    = lineGetState(fixture.line, fixture.reality);
        ls->tls13_pre_request_cover_records_remaining = allowance;

        sbuf_t  *request      = buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0);
        uint32_t expected_len = sbufGetLength(request);
        uint8_t  expected[128];
        requireServer(expected_len <= sizeof(expected), "server failed-REQUEST fixture overflow");
        sbufGetMutablePtr(request)[expected_len - 1U] ^= 0x80;
        memoryCopy(expected, sbufGetRawPtr(request), expected_len);
        fixture.context.expected_destination_payload     = expected;
        fixture.context.expected_destination_payload_len = expected_len;

        requireServer(serverSubmit(fixture.reality, fixture.line, request) && ls->mode == kRealityServerModePending &&
                          ! ls->handoff_request_authenticated && ! ls->handoff_ack_sent && ! ls->protected_init_sent &&
                          ls->c2s_recv_seq == 0 && ls->s2c_send_seq == 0 &&
                          ls->tls13_pre_request_cover_records_remaining == 0 &&
                          ls->failed_candidates == (allowance == 0 ? 1U : 0U) &&
                          fixture.context.destination_upstream_records == 1 &&
                          fixture.context.matched_destination_payloads == 1 && strcmp(fixture.context.events, "T") == 0,
                      "server mutated or misaccounted a failed HANDOFF_REQUEST trial");

        serverSourceFinish(fixture.reality, fixture.line);
        serverFixtureDestroy(&fixture);
    }
}

static void testServerTls12CandidateBudget(bool send_request, bool allow_second_candidate)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls12ChaCha,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls12, &profile);
    realityserver_tstate_t *ts = tunnelGetState(fixture.reality);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    ts->max_sniffing_attempts  = allow_second_candidate ? 2 : 1;

    const uint8_t plaintext[] = {0x71};
    sbuf_t       *candidate   = buildServerInboundRecord(
        &fixture, kRealityV2Tls12, &profile, kRealityV2RecordKindApplicationData, plaintext, sizeof(plaintext), 0);
    uint32_t expected_len = sbufGetLength(candidate);
    uint8_t  expected[128];
    requireServer(expected_len <= sizeof(expected), "server TLS 1.2 budget fixture overflow");
    sbufGetMutablePtr(candidate)[expected_len - 1U] ^= 0x80;
    memoryCopy(expected, sbufGetRawPtr(candidate), expected_len);
    fixture.context.expected_destination_payload     = expected;
    fixture.context.expected_destination_payload_len = expected_len;

    if (send_request)
    {
        const uint8_t application                      = 0x5a;
        fixture.context.request_on_destination_payload = buildServerInboundRecord(
            &fixture, kRealityV2Tls12, &profile, kRealityV2RecordKindApplicationData, &application, 1, 0);
    }

    requireServer(serverSubmit(fixture.reality, fixture.line, candidate) &&
                      ls->tls13_pre_request_cover_records_remaining == 0 && ls->failed_candidates == 1 &&
                      fixture.context.destination_upstream_records ==
                          (send_request && ! allow_second_candidate ? 2U : 1U) &&
                      fixture.context.matched_destination_payloads == fixture.context.destination_upstream_records,
                  "server changed TLS 1.2 failed-candidate budget accounting");
    if (send_request && allow_second_candidate)
    {
        requireServer(ls->mode == kRealityServerModeAuthorized && ls->c2s_recv_seq == 1 &&
                          strcmp(fixture.context.events, "TIAF") == 0,
                      "TLS 1.2 rejected a queued request within the candidate budget");
    }
    else
    {
        requireServer(ls->mode == kRealityServerModeVisitor && ls->c2s_recv_seq == 0,
                      "TLS 1.2 did not switch to visitor at its failed-candidate limit");
    }

    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void testServerTls13DuplicateConfirmDoesNotReinitializeNext(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    fixture.prev->fnPayloadD                  = serverHandoffPrevPayload;
    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);

    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
                      ls->mode == kRealityServerModeHandoffAwaitConfirm && strcmp(fixture.context.events, "K") == 0,
                  "server did not prepare duplicate-CONFIRM fixture");

    sbuf_t *confirm   = buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1);
    sbuf_t *duplicate = buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1);
    requireServer(serverSubmit(fixture.reality, fixture.line, confirm) && ls->mode == kRealityServerModeAuthorized &&
                      ls->protected_init_sent && strcmp(fixture.context.events, "KIF") == 0,
                  "server did not authorize the first valid CONFIRM");
    requireServer(! serverSubmit(fixture.reality, fixture.line, duplicate) &&
                      fixture.context.observed_alert == kRealityV2AlertBadRecordMac &&
                      strcmp(fixture.context.events, "KIFUPD") == 0,
                  "server accepted a duplicate CONFIRM or initialized protected routing twice");
    requireServer(strchr(fixture.context.events, 'I') == strrchr(fixture.context.events, 'I'),
                  "server emitted more than one protected Init for duplicate CONFIRM");

    serverFixtureDestroy(&fixture);
}

static void testServerTls13PendingForwardReentrantFinishKillsLine(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
    fixture.context.finish_on_destination_payload                     = true;
    fixture.context.require_allowance_consumed_on_destination_payload = true;

    requireServer(! serverSubmit(fixture.reality,
                                 fixture.line,
                                 buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffAck, 0)) &&
                      ! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "TD") == 0,
                  "visitor loss did not terminate pending frontend input");

    serverFixtureDestroy(&fixture);
}

static void testServerTls13PendingBudgetCannotOverwriteReentrantHandoff(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    fixture.prev->fnPayloadD = serverHandoffPrevPayload;

    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
    realityserver_tstate_t *ts                                        = tunnelGetState(fixture.reality);
    realityserver_lstate_t *ls                                        = lineGetState(fixture.line, fixture.reality);
    ts->max_sniffing_attempts                                         = 1;
    fixture.context.require_allowance_consumed_on_destination_payload = true;
    fixture.context.request_on_destination_payload =
        buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0);

    const uint32_t body_len  = kRealityV2ControlMaxTlsRecordBody + 1U;
    const uint32_t frame_len = kRealityV2TlsRecordHeaderSize + body_len;
    sbuf_t        *record    = bufferpoolGetLargeBuffer(fixture.pool);
    requireServer(frame_len <= sbufGetWritableCapacity(record),
                  "server re-entrant budget fixture exceeds the large buffer");
    record = sbufReserveSpace(record, frame_len);
    sbufSetLength(record, frame_len);
    uint8_t *frame = sbufGetMutablePtr(record);
    memoryZero(frame, frame_len);
    frame[0] = 0x17;
    frame[1] = 0x03;
    frame[2] = 0x03;
    frame[3] = (uint8_t) (body_len >> 8);
    frame[4] = (uint8_t) body_len;

    requireServer(serverSubmit(fixture.reality, fixture.line, record) &&
                      fixture.context.request_on_destination_payload == NULL &&
                      ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->handoff_request_authenticated &&
                      ls->handoff_ack_sent && ls->destination_downstream_cutoff && ls->failed_candidates == 0 &&
                      ls->tls13_pre_request_cover_records_remaining == 0 && ls->c2s_recv_seq == 1 &&
                      ls->s2c_send_seq == 1 && fixture.context.destination_upstream_records == 1 &&
                      fixture.context.handoff_ack_records == 1 && strcmp(fixture.context.events, "TK") == 0,
                  "server Pending budget overwrote a handoff authenticated by re-entry");

    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void prepareServerTls13ReentryFixture(server_lifecycle_fixture_t *fixture)
{
    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };

    serverFixtureInitializePending(fixture);
    fixture->prev->fnPayloadD = serverHandoffPrevPayload;
    prepareServerPendingProfile(fixture, kRealityV2Tls13, &profile);
}

static input_result_t serverQueueVisitorBeforeRequest(tunnel_t *t, line_t *l, input_t *input)
{
    server_lifecycle_context_t *context = serverContext(t);
    sbuf_t                     *request = context->request_on_cover_payload;
    context->request_on_cover_payload   = NULL;
    serverHandoffPrevPayload(t, l, input);
    if (request != NULL)
    {
        requireServer(lineIsAlive(l), "nested visitor output closed the line before handoff");
        tunnelUpstreamPayload(context->reality, l, request);
    }
    return kInputReady;
}

static void testServerNestedVisitorOutput(bool authorize_during_output)
{
    testCaseSet("RealityServer keeps an older visitor suffix ahead of nested output");
    server_lifecycle_fixture_t fixture;
    prepareServerTls13ReentryFixture(&fixture);
    /* A and B arrive together. Forwarding A submits C on the visitor line. */
    const uint8_t  records[]  = {0x17, 0x03, 0x03, 0, 1, 'A', 0x17, 0x03, 0x03, 0, 1, 'B', 0x17, 0x03, 0x03, 0, 1, 'C'};
    const uint32_t record_len = kRealityV2TlsRecordHeaderSize + 1U;
    const uint32_t first_two  = 2U * record_len;
    fixture.context.destination_payload_on_cover_payload =
        serverBufferFromBytes(&fixture, records + first_two, sizeof(records) - first_two);
    if (authorize_during_output)
    {
        /* The visitor has submitted B. C enters its queue before REQUEST. Both remain cover bytes. */
        fixture.prev->fnPayloadD = serverQueueVisitorBeforeRequest;
        fixture.context.request_on_cover_payload =
            buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0);
        fixture.context.frontend_confirm = buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1);
        fixture.context.confirm_on_ack   = true;
    }
    tunnelPrevDownstreamPayload(
        fixture.destination, fixture.context.visitor, serverBufferFromBytes(&fixture, records, first_two));

    const uint32_t expected = sizeof(records);
    requireServer(lineIsAlive(fixture.line) && fixture.context.destination_payload_on_cover_payload == NULL &&
                      fixture.context.cover_downstream_bytes == expected &&
                      memoryEqual(fixture.context.cover_downstream, records, expected),
                  "nested visitor output overtook an older record or escaped handoff");
    if (authorize_during_output)
        TEST_EQUAL_TEXT(
            TEST_FAILURE_EXIT, fixture.context.events, "cccKIF", "earlier visitor output must precede the cutoff");
    serverKillLineFromPrevious(&fixture.context, fixture.line);
    serverFixtureDestroy(&fixture);
}

static input_result_t serverRecordApplicationBytes(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    for (size_t i = 0; i < sbufGetLength(buf); ++i)
        serverEvent(serverContext(t), (char) sbufGetRawPtr(buf)[i]);
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static sbuf_t *serverTls12ApplicationByte(server_lifecycle_fixture_t *fixture, uint8_t byte, uint64_t sequence)
{
    realityserver_lstate_t *ls = lineGetState(fixture->line, fixture->reality);
    return buildServerInboundRecord(
        fixture, kRealityV2Tls12, &ls->record_profile, kRealityV2RecordKindApplicationData, &byte, 1, sequence);
}

static void prepareServerTls12ReentryFixture(server_lifecycle_fixture_t *fixture)
{
    const reality_v2_record_profile_t profile = {.profile_id = kRealityV2RecordProfileTls12ChaCha};
    serverFixtureInitializePending(fixture);
    prepareServerPendingProfile(fixture, kRealityV2Tls12, &profile);
    fixture->next->fnPayloadU = serverRecordApplicationBytes;
}

static input_result_t serverReceiveVisitorTail(tunnel_t *t, line_t *l, input_t *input)
{
    server_lifecycle_context_t *context = serverContext(t);
    sbuf_t                     *later   = context->frontend_application;
    if (later != NULL)
    {
        context->frontend_application = NULL;
        streamConsume(inputStream(input), kRealityV2TlsRecordHeaderSize);
    }
    serverRecordApplicationBytes(t, l, input);
    if (later != NULL)
        tunnelUpstreamPayload(context->reality, context->frontend, later);
    return kInputReady;
}

static void testServerTls12VisitorTailOrdering(void)
{
    testCaseSet("RealityServer preserves the coalesced visitor tail when TLS 1.2 tracking stops");
    server_lifecycle_fixture_t fixture;
    prepareServerTls12ReentryFixture(&fixture);
    fixture.destination->fnPayloadU = serverReceiveVisitorTail;
    /* Shorter than a protected record. A selects the visitor and B already
     * follows it in the reader when the destination causes C to arrive. */
    const uint8_t input[]                = {0x17, 3, 3, 0, 1, 'A', 'B'};
    const uint8_t later                  = 'C';
    fixture.context.frontend_application = serverBufferFromBytes(&fixture, &later, 1);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, serverBufferFromBytes(&fixture, input, sizeof(input)));
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, fixture.context.events, "ABC", "visitor input bypassed the older tail");
    serverKillLineFromPrevious(&fixture.context, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void serverReplyAndFinishDuringInit(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    sbuf_t                     *reply   = context->held_output;
    context->held_output                = NULL;
    serverEvent(context, 'I');
    tunnelPrevDownstreamPayload(t, l, reply);
    tunnelCloseFrom(t, l);
}

static input_result_t serverAuthorizeDuringCover(tunnel_t *t, line_t *l, input_t *input)
{
    server_lifecycle_context_t *context = serverContext(t);
    realityserver_lstate_t     *ls      = lineGetState(l, context->reality);
    if (ls->terminal_closing)
    {
        return serverPrevPayload(t, l, input);
    }
    inputDrop(input);
    if (ls->mode == kRealityServerModeAuthorized)
    {
        serverEvent(context, 'R');
        return kInputReady;
    }
    serverEvent(context, 'c');
    sbuf_t *first                 = context->frontend_application;
    context->frontend_application = NULL;
    tunnelUpstreamPayload(context->reality, l, first);
    return kInputReady;
}

static void testServerTls12ReplyBeforeFinish(void)
{
    testCaseSet("RealityServer starts the protected writer independently of the retired visitor");
    server_lifecycle_fixture_t fixture;
    prepareServerTls12ReentryFixture(&fixture);
    fixture.prev->fnPayloadD                = serverAuthorizeDuringCover;
    fixture.next->fnInitU                   = serverReplyAndFinishDuringInit;
    fixture.context.expected_alert_type     = 0x15;
    fixture.context.expected_alert_body_len = 18;
    fixture.context.frontend_application    = serverTls12ApplicationByte(&fixture, 'A', 0);
    const uint8_t reply                     = 'R';
    fixture.context.held_output             = serverBufferFromBytes(&fixture, &reply, 1);
    /* One complete protected TLS 1.2 record precedes the branch switch. */
    const uint8_t cover[22] = {0x17, 3, 3, 0, 17};
    tunnelPrevDownstreamPayload(
        fixture.destination, fixture.context.visitor, serverBufferFromBytes(&fixture, cover, sizeof(cover)));
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, fixture.context.events, "cIFRPD", "protected reply was lost before Finish");
    requireServer(! lineIsAlive(fixture.line), "immediate reply did not settle the frontend line");
    serverFixtureDestroy(&fixture);
}

static void serverSubmitInputDuringInit(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    sbuf_t                     *nested  = context->frontend_application;
    context->frontend_application       = NULL;
    serverEvent(context, 'I');
    requireServer(tunnelConsumerPaused(t, l, false), "protected Init did not inherit the frontend hold");
    tunnelUpstreamPayload(context->reality, l, nested);
    serverEvent(context, 'i');
    if (context->close_during_init)
        tunnelDownstreamEst(context->reality->prev, l);
    if (context->reject_visitor_init)
        tunnelCloseFrom(t, l);
}

/* Visitor retirement is a separate line turn. Only its detachment is
 * ordered before the protected branch starts. */
static void expectFrontendAndVisitorFinish(server_lifecycle_context_t *context, const char *expected)
{
    char   front[sizeof(context->events)];
    size_t count = 0, finished = 0;
    for (size_t i = 0; i < context->events_len; ++i)
    {
        if (context->events[i] == 'F')
            ++finished;
        else
            front[count++] = context->events[i];
    }
    front[count] = 0;
    requireServer(finished == 1 && ! lineIsAlive(context->visitor), "visitor did not retire exactly once");
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, front, expected, "protected branch order changed");
}

static void testServerTls12ProtectedStartup(bool close_during_pause)
{
    testCaseSet("RealityServer inherits pressure before the first TLS 1.2 payload and nested input");
    server_lifecycle_fixture_t fixture;
    prepareServerTls12ReentryFixture(&fixture);
    fixture.next->fnInitU = serverSubmitInputDuringInit;
    if (close_during_pause)
    {
        fixture.context.close_during_init = true;
        fixture.prev->fnEstD              = serverTestClose;
    }
    tunnelHoldPressure(fixture.prev, fixture.line, false);
    tunnelHoldPressure(fixture.prev, fixture.line, false);

    sbuf_t *first  = serverTls12ApplicationByte(&fixture, 'A', 0);
    sbuf_t *second = serverTls12ApplicationByte(&fixture, 'B', 1);
    sbufAppendBytesInPlace(first, sbufGetRawPtr(second), sbufGetLength(second));
    lineReuseBuffer(fixture.line, second);
    /* The queued wire payload keeps its original allocation until its
     * turn, independently of the size of the first protected input. */
    sbuf_t *third                        = serverTls12ApplicationByte(&fixture, 'C', 2);
    fixture.context.frontend_application = sbufReserveSpace(third, 7U * 1024U * 1024U);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, first);
    expectFrontendAndVisitorFinish(&fixture.context, close_during_pause ? "IiABCU" : "IiABC");
    if (close_during_pause)
        requireServer(! lineIsAlive(fixture.line), "frontend close during Pause did not settle the line");
    else
        serverKillLineFromPrevious(&fixture.context, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void testServerTls12ReleasesCoverPressure(bool pause_in_protected_init, bool yield)
{
    testCaseSet("RealityServer releases only retired visitor pressure during TLS 1.2 authorization");
    server_lifecycle_fixture_t fixture;
    prepareServerTls12ReentryFixture(&fixture);
    server_lifecycle_context_t *context = &fixture.context;
    context->pause_on_protected_init    = pause_in_protected_init;
    if (yield)
    {
        context->yield_before_protected_pause = true;
        fixture.prev->fnEstD                  = serverTestNoop;
    }
    fixture.prev->onRetryUpstream = serverRetryFrontend;
    tunnelHoldPressure(fixture.destination, fixture.context.visitor, true);
    expectFrontendBlocked(&fixture);
    context->frontend_application = serverTls12ApplicationByte(&fixture, 'B', 1);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, serverTls12ApplicationByte(&fixture, 'A', 0));
    if (yield)
        requireServer(tunnelConsumerPaused(fixture.reality, fixture.line, true) && context->frontend_paused,
                      "protected Pause did not cross the worker yield");
    requireServer(wloopProcessEvents(fixture.worker.loop, 0) >= 0, "queued protected pressure");
    if (pause_in_protected_init)
    {
        requireServer(context->frontend_paused, "visitor retirement cleared protected pressure");
        expectFrontendAndVisitorFinish(context, "qIA");
        tunnelReleaseInput(fixture.next, fixture.line, true);
        expectFrontendAndVisitorFinish(context, "qIAsB");
    }
    else
    {
        expectFrontendAndVisitorFinish(context, "qIAsB");
    }
    requireServer(! context->frontend_paused && context->frontend_application == NULL,
                  "TLS 1.2 frontend did not resume");
    serverKillLineFromPrevious(context, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void serverResumeDuringInit(tunnel_t *t, line_t *l)
{
    serverEvent(serverContext(t), 'I');
    requireServer(tunnelConsumerPaused(t, l, false), "expected inherited hold before release");
    tunnelReleaseInput(serverContext(t)->reality->prev, l, false);
    requireServer(! tunnelConsumerPaused(t, l, false), "stale pressure after in-Init release");
}

static void testServerTls13CancelPauseAndRepeatEst(bool resume_during_init)
{
    testCaseSet("RealityServer cancels pending Pause and relays repeated Est from both live branches");
    server_lifecycle_fixture_t fixture;
    prepareServerTls13ReentryFixture(&fixture);
    tunnelPrevDownstreamEst(fixture.destination, fixture.context.visitor);
    tunnelPrevDownstreamEst(fixture.destination, fixture.context.visitor);
    tunnelHoldPressure(fixture.prev, fixture.line, false);
    if (resume_during_init)
        fixture.next->fnInitU = serverResumeDuringInit;
    else
        tunnelReleaseInput(fixture.prev, fixture.line, false);

    requireServer(
        lineCallWithRefWithBuf(fixture.line,
                               tunnelNextUpstreamPayload,
                               fixture.prev,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
            lineCallWithRefWithBuf(fixture.line,
                                   tunnelNextUpstreamPayload,
                                   fixture.prev,
                                   buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1)),
        "handoff closed during Pause cancellation");
    tunnelPrevDownstreamEst(fixture.next, fixture.line);
    tunnelPrevDownstreamEst(fixture.next, fixture.line);
    expectFrontendAndVisitorFinish(&fixture.context, "eeKIee");

    /* A two-byte TLS 1.3 application record has the same wire length as an alert. */
    const uint8_t           bytes[] = {'A', 'B'};
    realityserver_lstate_t *ls      = lineGetState(fixture.line, fixture.reality);
    fixture.next->fnPayloadU        = serverRecordApplicationBytes;
    const size_t before             = fixture.context.events_len;
    sbuf_t      *application        = buildServerInboundRecord(
        &fixture, kRealityV2Tls13, &ls->record_profile, kRealityV2RecordKindApplicationData, bytes, sizeof(bytes), 2);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, application);
    requireServer(lineIsAlive(fixture.line) && strcmp(fixture.context.events + before, "AB") == 0,
                  "short application data was mistaken for a TLS 1.3 alert");
    serverKillLineFromPrevious(&fixture.context, fixture.line);
    serverFixtureDestroy(&fixture);
}

/* A frontend retains its final output on an independent line while
 * Reality and the visitor retire. The receiving owner observes that drain. */
static input_result_t serverHoldOutput(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf     = inputTake(input);
    server_lifecycle_context_t *context = serverContext(t);
    requireServer(lineIsAlive(l) && ! context->held_output, "frontend received unexpected additional output");
    context->held_output = buf;
    serverEvent(context, 'H');
    return kInputReady;
}

static input_result_t serverFinishDuringOutput(tunnel_t *t, line_t *l, input_t *input)
{
    serverHoldOutput(t, l, input);
    tunnelCloseFrom(t, l);
    return kInputReady;
}

static void serverDeferOwnerFinish(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    requireServer(context->held_output && lineIsAlive(l), "frontend deferred Finish without output to drain");
    serverEvent(context, 'f');
}

static input_result_t serverAcceptFinalOutput(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf     = inputTake(input);
    server_lifecycle_context_t *context = serverContext(t);
    requireServer(buf == context->held_output && lineIsAlive(l), "owner received the wrong final buffer");
    context->held_output = NULL;
    lineReuseBuffer(l, buf);
    serverEvent(context, 'B');
    return kInputReady;
}

static tunnel_t *serverAddDrainingFrontend(server_lifecycle_fixture_t *fixture)
{
    tunnel_t *owner = tunnelCreate(NULL, sizeof(server_lifecycle_context_t *), 0);
    requireServer(owner != NULL, "failed to create the frontend owner");
    *(server_lifecycle_context_t **) tunnelGetState(owner) = &fixture->context;
    owner->fnPayloadD                                      = serverAcceptFinalOutput;
    owner->fnFinishD                                       = serverPrevFinish;
    fixture->drain                                         = tunnelCreate(NULL, 0, 0);
    requireServer(fixture->drain != NULL, "missing drain participant");
    fixture->drain->fnInitU = serverTestNoop;
    tunnelBind(owner, fixture->drain);
    tunnel_t *path[] = {owner, fixture->drain};
    discard   twfChainCreate(path, ARRAY_SIZE(path), false);
    fixture->drain_line = twfObservedLine(owner);
    tunnelNextUpstreamInit(owner, fixture->drain_line);
    fixture->prev->fnFinishD  = serverDeferOwnerFinish;
    fixture->prev->fnPayloadD = serverHoldOutput;
    return owner;
}

static void serverDrainFrontend(server_lifecycle_fixture_t *fixture, tunnel_t *owner, const char *expected)
{
    requireServer(fixture->context.held_output && ! lineIsAlive(fixture->line) && lineIsAlive(fixture->drain_line),
                  "frontend did not hand off the pending final output to a live drain");
    tunnelPrevDownstreamPayload(fixture->drain, fixture->drain_line, fixture->context.held_output);
    tunnelCloseFrom(fixture->drain, fixture->drain_line);
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, fixture->context.events, expected, "draining frontend order");
    twfReleaseObservedLine(fixture->drain_line);
    twfChainDestroy(owner->chain);
    tunnelDestroy(fixture->drain);
    tunnelDestroy(owner);
    serverFixtureDestroy(fixture);
}

static void testServerProtectedInitRefusalDuringOwnerDrain(void)
{
    const reality_v2_record_profile_t profile     = {.profile_id = kRealityV2RecordProfileTls12ChaCha};
    const uint8_t                     application = 0x5a;
    server_lifecycle_fixture_t        fixture;
    serverFixtureInitializePending(&fixture);
    prepareServerPendingProfile(&fixture, kRealityV2Tls12, &profile);
    tunnel_t *owner                          = serverAddDrainingFrontend(&fixture);
    fixture.context.finish_on_protected_init = true;

    requireServer(! serverSubmit(fixture.reality,
                                 fixture.line,
                                 buildServerInboundRecord(&fixture,
                                                          kRealityV2Tls12,
                                                          &profile,
                                                          kRealityV2RecordKindApplicationData,
                                                          &application,
                                                          sizeof(application),
                                                          0)),
                  "server accepted the first application record after protected Init was refused");
    /* F = visitor Finish, I = protected Init, H = held alert, f = frontend Finish. */
    serverDrainFrontend(&fixture, owner, "IFHfBD");
}

static void testServerFrontendClosesDuringOutput(bool protected_output)
{
    server_lifecycle_fixture_t fixture;
    if (protected_output)
        serverFixtureInitialize(&fixture);
    else
        prepareServerTls13ReentryFixture(&fixture);
    tunnel_t *owner          = serverAddDrainingFrontend(&fixture);
    fixture.prev->fnPayloadD = serverFinishDuringOutput;
    if (protected_output)
    {
        const uint32_t length  = kRealityV2MaxPlaintextFragment + 1U;
        sbuf_t        *payload = bufferpoolGetBestFit(fixture.pool, length, 0);
        sbufSetLength(payload, length);
        memorySet(sbufGetMutablePtr(payload), 0x5a, length);
        tunnelPrevDownstreamPayload(fixture.next, fixture.line, payload);
        serverDrainFrontend(&fixture, owner, "HUBD");
        return;
    }

    const uint8_t records[] = {0x17, 0x03, 0x03, 0, 1, 0x81, 0x17, 0x03, 0x03, 0, 1, 0x82};
    tunnelPrevDownstreamPayload(
        fixture.destination, fixture.context.visitor, serverBufferFromBytes(&fixture, records, sizeof(records)));
    requireServer(fixture.context.held_output && sbufGetLength(fixture.context.held_output) == sizeof(records) / 2 &&
                      memoryEqual(sbufGetRawPtr(fixture.context.held_output), records, sizeof(records) / 2),
                  "server did not stop after the first accepted cover record");
    serverDrainFrontend(&fixture, owner, "HFBD");
}

static void testServerTls13ReleasesCoverPressure(bool finish_in_record, bool pause_in_protected_init)
{
    testCaseSet("RealityServer releases cover pressure after TLS 1.3 handoff ACK");
    server_lifecycle_fixture_t fixture;
    prepareServerTls13ReentryFixture(&fixture);
    server_lifecycle_context_t *context = &fixture.context;
    realityserver_lstate_t     *ls      = lineGetState(fixture.line, fixture.reality);

    const uint8_t  cover_record[] = {0x17, 0x03, 0x03, 0x00, 0x03, 0x81, 0x82, 0x83};
    const uint32_t first          = 6;
    tunnelPrevDownstreamPayload(
        fixture.destination, fixture.context.visitor, serverBufferFromBytes(&fixture, cover_record, first));
    fixture.prev->onRetryUpstream = serverRetryFrontend;
    tunnelHoldPressure(fixture.destination, fixture.context.visitor, true);
    expectFrontendBlocked(&fixture);
    requireServer(context->frontend_paused &&
                      serverSubmit(fixture.reality,
                                   fixture.line,
                                   buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)),
                  "server did not enter partial-record handoff with paused frontend reads");

    const uint8_t application      = 0x5a;
    context->frontend_confirm      = buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1);
    context->frontend_application  = buildServerInboundRecord(&fixture,
                                                             kRealityV2Tls13,
                                                             &ls->record_profile,
                                                             kRealityV2RecordKindApplicationData,
                                                             &application,
                                                             sizeof(application),
                                                             2);
    context->finish_on_final_cover = finish_in_record;

    context->inject_destination_callbacks_on_ack = ! finish_in_record;
    context->confirm_on_ack                      = pause_in_protected_init;
    context->pause_on_protected_init             = pause_in_protected_init;
    tunnelPrevDownstreamPayload(fixture.destination,
                                fixture.context.visitor,
                                serverBufferFromBytes(&fixture, cover_record + first, sizeof(cover_record) - first));

    requireServer(wloopProcessEvents(fixture.worker.loop, 0) >= 0, "queued protected pressure");
    if (pause_in_protected_init)
    {
        requireServer(context->frontend_paused && ls->protected_init_sent && context->frontend_application != NULL &&
                          strcmp(context->events, "cqcKI") == 0,
                      "ACK completion released pressure re-established during protected Init");
        tunnelReleaseInput(fixture.next, fixture.line, true);
    }
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT,
                    context->events,
                    pause_in_protected_init ? "cqcKIsA" : "cqcKsIA",
                    "retired cover pressure withheld frontend Resume or changed handoff order");
    requireServer(context->handoff_ack_records == 1 && ls->mode == kRealityServerModeAuthorized &&
                      ls->destination_up_finished && ! context->frontend_paused && context->frontend_confirm == NULL &&
                      context->frontend_application == NULL &&
                      context->cover_downstream_bytes == sizeof(cover_record) &&
                      memoryEqual(context->cover_downstream, cover_record, sizeof(cover_record)),
                  "handoff changed the final cover record or first protected payload");
    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void testServerTls13LineDeathAtHandoffCallbacks(void)
{
    server_lifecycle_fixture_t fixture;
    prepareServerTls13ReentryFixture(&fixture);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);

    const uint8_t cover_record[] = {
        0x17,
        0x03,
        0x03,
        0x00,
        0x06,
        0x81,
        0x82,
        0x83,
        0x84,
        0x85,
        0x86,
    };
    const uint8_t suppressed_record[] = {
        0x17,
        0x03,
        0x03,
        0x00,
        0x02,
        0x91,
        0x92,
    };
    const uint32_t first_part_len = 8;
    tunnelPrevDownstreamPayload(
        fixture.destination, fixture.context.visitor, serverBufferFromBytes(&fixture, cover_record, first_part_len));
    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
                      ls->mode == kRealityServerModeHandoffAwaitBoundary && strcmp(fixture.context.events, "c") == 0,
                  "server did not prepare the final-cover-prefix death fixture");

    uint8_t final_callback[(sizeof(cover_record) - first_part_len) + sizeof(suppressed_record)];
    memoryCopy(final_callback, cover_record + first_part_len, sizeof(cover_record) - first_part_len);
    memoryCopy(final_callback + sizeof(cover_record) - first_part_len, suppressed_record, sizeof(suppressed_record));
    fixture.context.kill_on_cover_payload = true;
    tunnelPrevDownstreamPayload(fixture.destination,
                                fixture.context.visitor,
                                serverBufferFromBytes(&fixture, final_callback, sizeof(final_callback)));
    requireServer(! lineIsAlive(fixture.line) && fixture.context.cover_downstream_bytes == sizeof(cover_record) &&
                      memoryEqual(fixture.context.cover_downstream, cover_record, sizeof(cover_record)) &&
                      fixture.context.handoff_ack_records == 0 && strcmp(fixture.context.events, "ccF") == 0,
                  "server continued after line death in final cover-prefix forwarding");
    serverFixtureDestroy(&fixture);

    prepareServerTls13ReentryFixture(&fixture);
    fixture.context.kill_on_ack_payload = true;
    requireServer(! serverSubmit(fixture.reality,
                                 fixture.line,
                                 buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
                      ! lineIsAlive(fixture.line) && fixture.context.handoff_ack_records == 1 &&
                      strcmp(fixture.context.events, "KF") == 0,
                  "server continued after line death during HANDOFF_ACK send");
    serverFixtureDestroy(&fixture);

    prepareServerTls13ReentryFixture(&fixture);
    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
                      strcmp(fixture.context.events, "K") == 0,
                  "server did not prepare the protected-Init death fixture");
    fixture.context.finish_on_protected_init = true;
    requireServer(! serverSubmit(fixture.reality,
                                 fixture.line,
                                 buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1)) &&
                      ! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "KIFPD") == 0,
                  "server continued after line death during protected Init");
    serverFixtureDestroy(&fixture);

    prepareServerTls13ReentryFixture(&fixture);
    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
                      serverSubmit(fixture.reality,
                                   fixture.line,
                                   buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1)) &&
                      strcmp(fixture.context.events, "KIF") == 0,
                  "server did not prepare the first-application death fixture");
    ls                                        = lineGetState(fixture.line, fixture.reality);
    fixture.context.finish_on_protected_payload = true;
    const uint8_t protected_application       = 0x5a;
    requireServer(! serverSubmit(fixture.reality,
                                 fixture.line,
                                 buildServerInboundRecord(&fixture,
                                                          kRealityV2Tls13,
                                                          &ls->record_profile,
                                                          kRealityV2RecordKindApplicationData,
                                                          &protected_application,
                                                          sizeof(protected_application),
                                                          2)) &&
                      ! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "KIFAPD") == 0,
                  "server continued after line death during first protected application");
    serverFixtureDestroy(&fixture);
}

static unsigned backlog_before, backlog_after;

static input_result_t queueBoundaryRecords(tunnel_t *destination, line_t *visitor, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(visitor, trigger);
    server_lifecycle_context_t *context           = serverContext(destination);
    sbuf_t                     *suffix            = context->destination_payload_on_cover_payload;
    context->destination_payload_on_cover_payload = NULL;
    /* Empty visitor reads consume turns without advancing the partial
     * record. Thousands of controls would exhaust the control reserve. */
    for (unsigned i = 0; i < backlog_before; ++i)
        tunnelPrevDownstreamPayload(destination, visitor, bufferpoolGetSmallBuffer(context->pool));
    requireServer(lineQueuedPayloadCount(visitor, false) == backlog_before, "visitor backlog did not fit");
    tunnelPrevDownstreamPayload(destination, visitor, suffix);
    for (unsigned i = 0; i < backlog_after; ++i)
        tunnelDownstreamEst(destination, visitor);
    sbuf_t *late = bufferpoolGetSmallBuffer(context->pool);
    sbufSetLength(late, 1);
    sbufWriteUI8(late, 'X');
    tunnelPrevDownstreamPayload(destination, visitor, late);
    return kInputReady;
}

static void testServerDelayedBoundary(void)
{
    const unsigned counts[][2] = {{0, 130}, {63, 1}, {65, 130}, {4097, 0}};
    const uint8_t  first[]     = {0x17, 3, 3, 0, 3, 'A'};
    const uint8_t  tail[]      = {'B', 'C', 0x17, 3, 3, 0, 1, 'X'};
    const uint8_t  expected[]  = {0x17, 3, 3, 0, 3, 'A', 'B', 'C'};
    for (size_t i = 0; i < ARRAY_SIZE(counts); ++i)
    {
        server_lifecycle_fixture_t fixture;
        prepareServerTls13ReentryFixture(&fixture);
        line_t *visitor = fixture.context.visitor;
        tunnelPrevDownstreamPayload(
            fixture.destination, visitor, serverBufferFromBytes(&fixture, first, sizeof(first)));
        requireServer(serverSubmit(fixture.reality,
                                   fixture.line,
                                   buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)),
                      "handoff request failed before the cover record boundary");
        twf_payload_gate_t gate = {0};
        twfParkPayload(&gate, fixture.prev, fixture.line, false);
        fixture.context.destination_payload_on_cover_payload = serverBufferFromBytes(&fixture, tail, sizeof(tail));
        fixture.destination->fnPayloadU                      = queueBoundaryRecords;
        fixture.destination->fnEstD                          = serverTestNoop;
        backlog_before                                       = counts[i][0];
        backlog_after                                        = counts[i][1];
        tunnelUpstreamPayload(fixture.destination, visitor, bufferpoolGetSmallBuffer(fixture.pool));
        for (unsigned turn = 0; turn < 70 && lineRunnableEventCount(visitor); ++turn)
            discard wloopProcessEvents(fixture.worker.loop, 0);
        const realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
        requireServer(! lineRunnableEventCount(visitor) && ! lineRunnableEventCount(fixture.line) &&
                          ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->destination_downstream_cutoff &&
                          ls->handoff_ack_sent && ! fixture.context.handoff_ack_records &&
                          lineQueuedPayloadCount(fixture.line, false) == 2 &&
                          fixture.context.cover_downstream_bytes == sizeof(first),
                      "a delayed visitor crossed the cutoff or reordered prefix and ACK");
        fixture.context.confirm_on_ack                    = true;
        fixture.context.queue_visitor_reply_after_confirm = true;
        fixture.context.frontend_confirm = buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1);
        twfReleasePayload(&gate);
        requireServer(fixture.context.cover_downstream_bytes == sizeof(expected) &&
                          memoryEqual(fixture.context.cover_downstream, expected, sizeof(expected)) &&
                          fixture.context.handoff_ack_records == 1 && ! lineIsAlive(visitor) &&
                          lineCanStartWork(fixture.line, fixture.next) && ! lineQueuedCost(fixture.line, false).charge,
                      "queued cover prefix or ACK did not settle before protected service");
        TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, fixture.context.events, "ccKIF", "stale visitor reached protected service");
        serverSourceFinish(fixture.reality, fixture.line);
        serverFixtureDestroy(&fixture);
    }
}

static void testServerTls13DestinationCallbacksStaySuppressed(void)
{
    testCaseSet("RealityServer rejects late visitor replies at the exact handoff");
    server_lifecycle_fixture_t fixture;
    prepareServerTls13ReentryFixture(&fixture);
    fixture.context.confirm_on_ack                    = true;
    fixture.context.queue_visitor_reply_after_confirm = true;
    fixture.context.frontend_confirm = buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1);
    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
                      ! fixture.context.queue_visitor_reply_after_confirm &&
                      lineCanStartWork(fixture.line, fixture.next) && ! lineIsAlive(fixture.context.visitor),
                  "queued visitor responses interfered with protected activation");
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, fixture.context.events, "KIF", "stale visitor entered protected stream");
    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);

    prepareServerTls13ReentryFixture(&fixture);
    lineMarkFallback(fixture.line);
    fixture.context.inject_destination_callbacks_on_ack = true;
    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)),
                  "server rejected REQUEST during cutoff callback injection");
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    requireServer(ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->destination_downstream_cutoff &&
                      ls->destination_up_finished && ! ls->protected_init_sent &&
                      fixture.context.destination_callbacks_injected == 5 &&
                      fixture.context.cover_downstream_bytes == 0 && strcmp(fixture.context.events, "K") == 0,
                  "destination callbacks escaped while the downstream cutoff was active");

    lineMarkPeerWriteShutdown(fixture.line);
    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1)) &&
                      ls->mode == kRealityServerModeAuthorized && ls->protected_init_sent &&
                      ! lineHasPeerWriteShutdown(fixture.line) && strcmp(fixture.context.events, "KI") == 0,
                  "cutoff callback suppression prevented clean authorization");
    const uint8_t protected_application = 0x5a;
    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundRecord(&fixture,
                                                        kRealityV2Tls13,
                                                        &ls->record_profile,
                                                        kRealityV2RecordKindApplicationData,
                                                        &protected_application,
                                                        sizeof(protected_application),
                                                        2)) &&
                      strcmp(fixture.context.events, "KIA") == 0,
                  "protected routing did not remain usable after cutoff callback suppression");
    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);

    prepareServerTls13ReentryFixture(&fixture);
    lineMarkFallback(fixture.line);
    lineMarkPeerWriteShutdown(fixture.line);
    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
                      strcmp(fixture.context.events, "K") == 0,
                  "server did not prepare the live visitor close");
    fixture.context.expect_authorization_destination_finish = true;
    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1)),
                  "server rejected CONFIRM while the visitor was live");
    ls = lineGetState(fixture.line, fixture.reality);
    requireServer(ls->mode == kRealityServerModeAuthorized && ls->destination_up_finished && ls->protected_init_sent &&
                      ! fixture.context.expect_authorization_destination_finish &&
                      fixture.context.cover_downstream_bytes == 0 && strcmp(fixture.context.events, "KIF") == 0,
                  "authorization did not detach the visitor before protected Init and settle its queued Finish");

    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundRecord(&fixture,
                                                        kRealityV2Tls13,
                                                        &ls->record_profile,
                                                        kRealityV2RecordKindApplicationData,
                                                        &protected_application,
                                                        sizeof(protected_application),
                                                        2)) &&
                      strcmp(fixture.context.events, "KIFA") == 0,
                  "protected routing did not remain usable after closing the visitor");
    serverSourceFinish(fixture.reality, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void testServerTls13HandoffTailBound(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitializePending(&fixture);
    fixture.prev->fnPayloadD = serverHandoffPrevPayload;

    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    memorySet(ls->c2s_key, 0x61, sizeof(ls->c2s_key));
    memorySet(ls->c2s_iv, 0x72, sizeof(ls->c2s_iv));

    requireServer(serverSubmit(fixture.reality,
                               fixture.line,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
                      ls->mode == kRealityServerModeHandoffAwaitConfirm && strcmp(fixture.context.events, "K") == 0,
                  "server did not ACK an authenticated request at an existing boundary");

    const uint8_t late_cover_record[] = {0x17, 0x03, 0x03, 0x00, 0x01, 0xa5};
    for (uint32_t i = 0; i < kRealityServerMaxHandoffTailRecords; ++i)
    {
        requireServer(serverSubmit(fixture.reality,
                                   fixture.line,
                                   serverBufferFromBytes(&fixture, late_cover_record, sizeof(late_cover_record))),
                      "server closed before reaching the handoff-tail record bound");
    }
    requireServer(ls->c2s_recv_seq == 1 &&
                      fixture.context.destination_upstream_records == kRealityServerMaxHandoffTailRecords &&
                      strcmp(fixture.context.events, "KTTTTTTTT") == 0,
                  "failed handoff trials changed sequence state or skipped destination routing");

    requireServer(! serverSubmit(fixture.reality,
                                 fixture.line,
                                 serverBufferFromBytes(&fixture, late_cover_record, sizeof(late_cover_record))) &&
                      strcmp(fixture.context.events, "KTTTTTTTTFD") == 0,
                  "server did not close silently at the handoff-tail record bound");
    serverFixtureDestroy(&fixture);
}

void realityTestServerCloseLifecycle(void)
{
    runServerScenario(serverProtectedFinish, "PD", false);
    runServerScenario(serverPeerClose, "PDU", false);
    runServerScenario(serverPeerFatal, "DU", false);
    runServerScenario(serverSourceFinish, "U", false);
    runServerScenario(realityserverFailAuthenticated, "PDU", false);
    runServerScenario(serverProtectedFinish, "P", true);
    runServerScenario(realityserverFailAuthenticated, "PU", true);
    runServerScenario(serverPeerClose, "PU", true);

    const reality_v2_record_profile_t profiles[] = {
        {kRealityV2RecordProfileTls13Aead, 0, 0, 0},
        {kRealityV2RecordProfileTls12Gcm, kRealityV2Tls12GcmPrefixSize, 0, 0},
        {kRealityV2RecordProfileTls12Cbc, kRealityV2Tls12CbcPrefixSize, 16, 20},
        {kRealityV2RecordProfileTls12ChaCha, 0, 0, 0},
    };
    const uint16_t versions[] = {
        kRealityV2Tls13,
        kRealityV2Tls12,
        kRealityV2Tls12,
        kRealityV2Tls12,
    };
    for (size_t i = 0; i < sizeof(profiles) / sizeof(profiles[0]); ++i)
    {
        if (versions[i] == kRealityV2Tls12)
        {
            testServerTls12AuthorizationClearsFallback(&profiles[i], false);
            testServerTls12AuthorizationClearsFallback(&profiles[i], true);
            runFirstFatalAuthorization(versions[i], &profiles[i]);
            runServerFragmentedAlert(versions[i], &profiles[i]);
            testServerCoalescedRecords(versions[i], &profiles[i], false);
            testServerCoalescedRecords(versions[i], &profiles[i], true);
        }
    }
    testServerTerminalReentry();
    testServerProtectedInitRefusalDuringOwnerDrain();
    testServerFrontendClosesDuringOutput(false);
    testServerFrontendClosesDuringOutput(true);
    testServerVisitorAdmissionAndStop();
    testServerDestinationFallbackLifecycle();
    testServerUnauthenticatedCloseModes();
    testServerProgressiveVisitorPrefixForwarding();
    testServerPendingPrefixFlushesBeforeFinish();
    testServerPendingFinishReentryAndOwnership();
    testServerSensitiveModesDoNotFlushPendingBytes();
    testServerFastRandomIsIndependentOfOsProvider();
    testServerTlsRecordBoundaryTracker();
    testVisitorReplyReleasesFrontendPrefix();
    testServerObservationDoesNotRetainBuffers();
    testServerObservationTls12Flight();
    testServerObservationEarlyServerHello();
    testServerTls13MinimumSniffingAllowsRealFinished();
    testServerTls13CandidateAllowanceIsSingleUse();
    testServerTls13NonCandidateDoesNotConsumeAllowance();
    testServerTls13NonRequestControlsStayPending();
    testServerTls13FailedRequestIsByteExactFallback();
    testServerTls12CandidateBudget(false, false);
    testServerTls12CandidateBudget(true, false);
    testServerTls12CandidateBudget(true, true);
    testServerTls12VisitorTailOrdering();
    testServerTls12ReplyBeforeFinish();
    testServerTls12ProtectedStartup(false);
    testServerTls12ProtectedStartup(true);
    testServerTls12ReleasesCoverPressure(false, false);
    testServerTls12ReleasesCoverPressure(true, false);
    testServerTls12ReleasesCoverPressure(true, true);
    testServerTls13CancelPauseAndRepeatEst(false);
    testServerTls13CancelPauseAndRepeatEst(true);
    testServerNestedVisitorOutput(false);
    testServerNestedVisitorOutput(true);
    testServerTls13DuplicateConfirmDoesNotReinitializeNext();
    testServerTls13PendingForwardReentrantFinishKillsLine();
    testServerTls13PendingBudgetCannotOverwriteReentrantHandoff();
    testServerTls13QueuedRequestCutsOffLaterVisitorOutput(false);
    testServerTls13QueuedRequestCutsOffLaterVisitorOutput(true);
    testServerTls13NestedDestinationPayloadCompletesBoundary();
    testServerTls13LineDeathAtHandoffCallbacks();
    testServerTls13DestinationCallbacksStaySuppressed();
    testServerDelayedBoundary();
    testServerTls13ReleasesCoverPressure(false, false);
    testServerTls13ReleasesCoverPressure(true, false);
    testServerTls13ReleasesCoverPressure(true, true);
    testServerTls13AuthenticatedHandoff();
    testServerTls13HandoffTailBound();
}

static input_result_t serverSizingCapture(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf        = inputTake(input);
    server_lifecycle_context_t *frontend   = serverContext(t);
    server_sizing_context_t    *context    = &frontend->sizing;
    realityserver_lstate_t     *ls         = lineGetState(l, frontend->reality);
    const uint8_t           *record     = sbufGetRawPtr(buf);
    uint32_t                 record_len = sbufGetLength(buf);
    requireServer(record_len >= kRealityV2TlsRecordHeaderSize, "server sizing capture received a truncated TLS record");

    reality_v2_record_descriptor_t descriptor;
    requireServer(
        realityV2BuildRecordDescriptor(
            ls->tls_capture.binding.tls_version, &ls->record_profile, kRealityV2RecordKindApplicationData, &descriptor),
        "server sizing descriptor construction failed");
    uint32_t chunk_len =
        min(context->expected_payload_len - context->recovered_payload_len, (uint32_t) kRealityV2MaxPlaintextFragment);
    reality_v2_record_layout_t layout;
    requireServer(realityV2CalculateDescriptorLayout(&descriptor, chunk_len, &layout) &&
                      record_len == kRealityV2TlsRecordHeaderSize + layout.wire_body_len &&
                      record[0] == descriptor.outer_content_type && record[1] == 0x03 && record[2] == 0x03 &&
                      ((((uint32_t) record[3] << 8) | record[4]) == layout.wire_body_len),
                  "server sizing capture observed the wrong native record body length");
    buffer_pool_fit_t fit;
    requireServer(
        bufferpoolQueryBestFit(frontend->pool, record_len, bufferpoolGetLargeBufferPadding(frontend->pool), &fit) &&
            sbufGetAllocationCharge(buf) == fit.allocation_charge && sbufGetHeadroom(buf) >= fit.left_padding,
        "server record did not use the smallest suitable padded buffer");

    const uint8_t *visible_prefix = record + kRealityV2TlsRecordHeaderSize;
    if (descriptor.profile.profile_id == kRealityV2RecordProfileTls12Gcm)
    {
        requireServer(realityV2ReadBe64(visible_prefix) == 10U + context->record_count,
                      "server sizing GCM explicit nonce did not continue the TLS sequence");
    }
    const uint8_t *ciphertext     = visible_prefix + descriptor.visible_prefix_len;
    uint32_t       ciphertext_len = layout.wire_body_len - descriptor.visible_prefix_len;
    uint8_t        nonce[kRealityV2IvSize];
    uint8_t        aad[kRealityV2RecordAadMaxSize];
    uint8_t        inner[kRealityV2MaxPlaintextFragment + kRealityV2TagSize + 1];
    size_t         aad_len = 0;
    const uint64_t sequence = frontend->peer_sequence + context->record_count;
    realityV2BuildNonce(ls->s2c_iv, sequence, nonce);
    requireServer(realityV2BuildRecordAad(&descriptor,
                                          kRealityV2DirectionServerToClient,
                                          sequence,
                                          ls->session_id,
                                          record,
                                          visible_prefix,
                                          descriptor.visible_prefix_len,
                                          aad,
                                          &aad_len) &&
                      wCryptoChaCha20Poly1305Decrypt(
                          inner, sizeof(inner), ciphertext, ciphertext_len, aad, aad_len, nonce, ls->s2c_key) ==
                          kWCryptoOk,
                  "server sizing record failed to decrypt");
    uint32_t payload_offset;
    uint32_t payload_len;
    requireServer(realityV2ValidateInnerPlaintext(
                      &descriptor, inner, ciphertext_len - kRealityV2TagSize, &payload_offset, &payload_len) &&
                      payload_len == chunk_len &&
                      memcmp(inner + payload_offset,
                             context->expected_payload + context->recovered_payload_len,
                             payload_len) == 0,
                  "server sizing record did not recover the original plaintext chunk");

    context->recovered_payload_len += payload_len;
    ++context->record_count;
    lineReuseBuffer(l, buf);
    if (context->nested_payload != NULL)
    {
        sbuf_t *nested          = context->nested_payload;
        context->nested_payload = NULL;
        tunnelDownstreamPayload(frontend->reality, l, nested);
    }
    if (context->kill_after_first_record)
    {
        serverKillLineFromPrevious(frontend, l);
    }
    return kInputReady;
}

static void testServerRecordRefusal(void)
{
    testCaseSet("RealityServer aborts when it cannot build an application record");
    uint8_t expected[2 * kRealityV2MaxPlaintextFragment];
    memorySet(expected, 0x5a, sizeof(expected));
    for (unsigned available = 0; available < 2; ++available)
    {
        server_lifecycle_fixture_t fixture;
        serverFixtureInitialize(&fixture);
        fixture.prev->fnPayloadD = serverSizingCapture;
        /* Leave zero or one usable record number for a two-record write. */
        realityserver_lstate_t *ls       = lineGetState(fixture.line, fixture.reality);
        ls->s2c_send_seq                 = UINT64_MAX - available;
        fixture.context.peer_sequence    = ls->s2c_send_seq;
        server_sizing_context_t *context = &fixture.context.sizing;
        context->expected_payload        = expected;
        context->expected_payload_len    = sizeof(expected);
        tunnelPrevDownstreamPayload(
            fixture.next, fixture.line, serverBufferFromBytes(&fixture, expected, sizeof(expected)));

        requireServer(context->record_count == available &&
                          context->recovered_payload_len == available * kRealityV2MaxPlaintextFragment,
                      "wrong server payload length before record refusal");
        requireServer(! lineIsAlive(fixture.line) && fixture.line->aborting && ! fixture.context.events_len,
                      "server record refusal must abort without Finish");
        serverFixtureDestroy(&fixture);
    }
}

static void runServerSizingCase(uint16_t tls_version, const reality_v2_record_profile_t *profile, uint32_t input_len,
                                uint32_t nested_len, bool kill_after_first_record)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    fixture.prev->fnPayloadD            = serverSizingCapture;
    realityserver_lstate_t *ls          = lineGetState(fixture.line, fixture.reality);
    ls->record_profile                  = *profile;
    ls->tls_capture.binding.tls_version = tls_version;
    ls->server_gcm_nonce_policy         = kRealityServerGcmNoncePolicySequence;
    ls->server_tls_sequence_base        = 10;

    /* The nested case adds a short callback while the first of two full records is in flight. */
    const uint32_t total          = input_len + nested_len;
    uint8_t       *expected_bytes = memoryAllocate(total);
    for (uint32_t i = 0; i < total; ++i)
        expected_bytes[i] = (uint8_t) (i * 31U + 11U);
    sbuf_t                  *input   = serverBufferFromBytes(&fixture, expected_bytes, input_len);
    server_sizing_context_t *context = &fixture.context.sizing;
    context->expected_payload        = expected_bytes;
    context->expected_payload_len    = total;
    context->kill_after_first_record = kill_after_first_record;
    if (nested_len != 0)
        context->nested_payload = serverBufferFromBytes(&fixture, expected_bytes + input_len, nested_len);

    bool sent = lineCallWithRefWithBuf(fixture.line, tunnelPrevDownstreamPayload, fixture.next, input);
    if (nested_len >= kLinePayloadLimit)
    {
        requireServer(! sent && ! lineIsAlive(fixture.line) && context->record_count == 1 &&
                          context->recovered_payload_len == kRealityV2MaxPlaintextFragment && fixture.line->aborting &&
                          ! fixture.context.events_len && ! lineQueuedCost(fixture.line, false).charge,
                      "nested plaintext overflow failed to cancel output or sent Finish");
    }
    else if (kill_after_first_record)
    {
        requireServer(! sent && ! lineIsAlive(fixture.line) && context->record_count == 1 &&
                          context->recovered_payload_len == kRealityV2MaxPlaintextFragment &&
                          strcmp(fixture.context.events, "U") == 0,
                      "server sizing sender did not stop immediately when the line died");
    }
    else
    {
        uint32_t expected_records = (total + kRealityV2MaxPlaintextFragment - 1U) / kRealityV2MaxPlaintextFragment;
        requireServer(sent && context->record_count == expected_records && context->recovered_payload_len == total,
                      "server sizing sender emitted the wrong chunk sequence");
        serverKillLineFromPrevious(&fixture.context, fixture.line);
    }
    memoryFree(expected_bytes);
    serverFixtureDestroy(&fixture);
}

void realityTestServerRecordSizing(void)
{
    testCaseSet("RealityServer preserves record order, sizing and pooled allocation charge");
    static const struct
    {
        uint16_t                    tls_version;
        reality_v2_record_profile_t profile;
    } profiles[] = {
        {kRealityV2Tls13, {kRealityV2RecordProfileTls13Aead, 0, 0, 0}},
        {kRealityV2Tls12, {kRealityV2RecordProfileTls12ChaCha, 0, 0, 0}},
        {kRealityV2Tls12, {kRealityV2RecordProfileTls12Gcm, kRealityV2Tls12GcmPrefixSize, 0, 0}},
        {kRealityV2Tls12, {kRealityV2RecordProfileTls12Cbc, kRealityV2Tls12CbcPrefixSize, 16, 20}},
    };
    static const uint32_t input_lengths[] = {1, 4096, 16383, 16384, 16385, 32768, 32769};
    for (size_t i = 0; i < sizeof(profiles) / sizeof(profiles[0]); ++i)
    {
        for (size_t j = 0; j < sizeof(input_lengths) / sizeof(input_lengths[0]); ++j)
        {
            runServerSizingCase(profiles[i].tls_version, &profiles[i].profile, input_lengths[j], 0, false);
        }
        runServerSizingCase(profiles[i].tls_version, &profiles[i].profile, 32768, 0, true);
        runServerSizingCase(profiles[i].tls_version, &profiles[i].profile, 32768, 8, false);
        runServerSizingCase(profiles[i].tls_version, &profiles[i].profile, 32768, 8, true);
    }
    /* The receiver can stream a large write queued during an earlier record.
     * Its second record must finish before the queued payload starts. */
    runServerSizingCase(profiles[0].tls_version, &profiles[0].profile, 32768, 2U << 20, false);
    runServerSizingCase(profiles[0].tls_version, &profiles[0].profile, 32768, (2U << 20) + 1U, false);
    runServerSizingCase(profiles[0].tls_version, &profiles[0].profile, 32768, kLinePayloadLimit, false);
    testServerRecordRefusal();
}
