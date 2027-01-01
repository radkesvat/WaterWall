/*
 * Covers: The application, RealityClient, private TLS and wire share a
 * finalized line. Real in-memory TLS exercises the handoff. Protocol-only
 * cases start in raw passthrough. Every profile checks fragmented alerts,
 * record sizing and exact recovered plaintext. Nested input and queued
 * reversals exercise pressure, takeover, overflow and terminal ordering.
 * Setup: The driver owns crypto initialization. Cases own the worker loop,
 * private endpoint state, credentials fixture and managed line teardown.
 * CTest: waterwall.reality_close_lifecycle_unit
 */
#include "RealityClient/interface.h"
#include "RealityClient/structure.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"

#include "test_assert.h"

#define requireClient(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "TlsRecordShapingCommon/record_shaping.h"

#include "reality_close_lifecycle_test.h"

#include "TlsClient/structure.h"
#include "fixtures/managed_lines.h"
#include "fixtures/worker_registry_fixture.h"

enum client_tls_fixture_e
{
    kClientTls13Version        = 0x0304,
    kClientSslFiletypePem      = 1,
    kClientKeyUpdateRequested  = SSL_KEY_UPDATE_REQUESTED,
    kClientTlsRecordHeaderSize = 5,
};

typedef struct client_lifecycle_context_s
{
    tunnel_t      *reality;
    buffer_pool_t *pool;
    char           events[16];
    size_t         events_len;
    bool           kill_on_payload;
    bool           owner_finish_on_payload;
    bool           reenter_peer_close;
    bool           send_data_after_close;
    bool           advance_kind_after_confirm;
    bool                    kill_on_est;
    bool           finish_on_source_resume;
    bool           repause_on_source_resume;
    uint32_t                read_retries;
    bool           kill_on_application_payload;
    bool           pause_and_reenter_application;
    bool           resume_consumer_on_application;
    unsigned       active_overflow_mode;
    const uint8_t *expected_application;
    size_t         expected_application_length;
    size_t         received_application_length;
    uint32_t       record_count;
    bool           record_tls_output_event;
    uint32_t       tls_output_count;
    realityclient_lstate_t *peer_session;
    uint64_t       wire_sequence;
    uint8_t        expected_control_kind;
    uint8_t        expected_alert_type;
    uint16_t       expected_alert_body_len;
    uint8_t        observed_alert;
    void          *tls_peer_rbio;
    sbuf_t        *nested_wire;
} client_lifecycle_context_t;

typedef struct client_lifecycle_fixture_s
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
    tunnel_t                  *tls;
    line_t                    *line;
    tunnel_chain_t            *chain;
    wloop_t                  **saved_loops;
    void                      *tls_client_ctx;
    void                      *tls_server_ctx;
    void                      *tls_server_ssl;
    void                      *tls_server_rbio;
    void                      *tls_server_wbio;
    worker_t                   worker;
    client_lifecycle_context_t context;
} client_lifecycle_fixture_t;


static void clientEvent(client_lifecycle_context_t *context, char event)
{
    requireClient(context->events_len + 1 < sizeof(context->events), "client lifecycle event overflow");
    context->events[context->events_len++] = event;
    context->events[context->events_len]   = '\0';
}

static client_lifecycle_context_t *clientContext(tunnel_t *t)
{
    return *(client_lifecycle_context_t **) tunnelGetState(t);
}

static void clientPrevFinish(tunnel_t *t, line_t *l)
{
    clientEvent(clientContext(t), 'D');
    discard l;
}

static input_result_t clientPrevPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf     = inputTake(input);
    client_lifecycle_context_t *context = clientContext(t);
    const uint8_t              *payload = sbufGetRawPtr(buf);
    requireClient(sbufGetLength(buf) == 1 && payload[0] == 0x5a, "client delivered the wrong application payload");
    clientEvent(context, 'A');
    bufferpoolReuseBuffer(context->pool, buf);
    discard l;
    return kInputReady;
}

static void clientRetryRead(tunnel_t *t, line_t *l)
{
    client_lifecycle_context_t *context = clientContext(t);
    requireClient(tunnelProduceUpstream(t, l) == kTunnelFlowProceed, "read retry ran while blocked");
    ++context->read_retries;
    if (context->repause_on_source_resume)
    {
        context->repause_on_source_resume = false;
        tunnelHoldPressure(context->reality->next, l, true);
        requireClient(tunnelProduceUpstream(t, l) == kTunnelFlowWaiting, "renewed hold lost its retry");
    }
    if (context->finish_on_source_resume)
    {
        tunnelCloseFrom(t, l);
    }
}

static void clientPrevEst(tunnel_t *t, line_t *l)
{
    client_lifecycle_context_t *context = clientContext(t);
    clientEvent(context, 'E');
    if (context->kill_on_est)
    {
        tunnelCloseFrom(t, l);
    }
}

static void clientTlsPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    client_lifecycle_context_t *context = clientContext(t);
    ++context->tls_output_count;
    if (context->tls_peer_rbio != NULL)
    {
        int len = (int) sbufGetLength(buf);
        requireClient(BIO_write(context->tls_peer_rbio, sbufGetRawPtr(buf), len) == len,
                      "client TLS handoff fixture could not forward generated protocol output");
    }
    if (context->record_tls_output_event)
    {
        clientEvent(context, 'K');
    }
    lineReuseBuffer(l, buf);
}

static input_result_t clientCloseOwner(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(l, trigger);
    tunnelCloseFrom(t, l);
    return kInputReady;
}

static void clientTlsInit(tunnel_t *t, line_t *l)
{
    /* The protocol-only cases start in transparent takeover mode. Cases
     * needing real TLS replace this empty slot with an in-memory handshake. */
    tlsclient_lstate_t *ls = lineGetState(l, t);
    ls->line               = l;
    ls->tunnel             = t;
    ls->resources_released = true;
    ls->takeover_phase     = kTlsClientTakeoverPassthrough;
    tunnelNextUpstreamInit(t, l);
}

static void clientWireInit(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

static void clientTlsReady(tunnel_t *t, line_t *l)
{
    realityclientHandshakeReady(t->prev, l);
}

/* Simulate handshake completion with a complete raw record in the same
 * callback. The owner must submit this tail before any nested reply. */
static input_result_t clientTlsReadyWithTail(tunnel_t *t, line_t *l, input_t *input)
{
    requireClient(inputHasItem(input), "TLS fixture needs a takeover tail");
    realityclientHandshakeReady(t->prev, l);
    return kInputReady;
}

static wcrypto_status_t clientLifecycleDecrypt(void *context, unsigned char *dst, size_t dst_capacity,
                                               const unsigned char *src, size_t src_len, const unsigned char *ad,
                                               size_t ad_len, const unsigned char *nonce, const unsigned char *key)
{
    discard context;
    return wCryptoChaCha20Poly1305Decrypt(dst, dst_capacity, src, src_len, ad, ad_len, nonce, key);
}

static input_result_t clientNextHandoffPayload(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t                     *buf     = inputTake(incoming);
    client_lifecycle_context_t *context = clientContext(t);
    realityclient_lstate_t     *ls = context->peer_session ? context->peer_session : lineGetState(l, context->reality);
    if (context->record_tls_output_event && context->tls_output_count == 0)
    {
        clientTlsPayload(t, l, buf);
        if (context->nested_wire != NULL)
        {
            sbuf_t *ack          = context->nested_wire;
            context->nested_wire = NULL;
            tunnelDownstreamPayload(context->reality, l, ack);
            requireClient(! ls->handoff_ack_authenticated && ! ls->handoff_confirm_sent && ls->s2c_recv_seq == 0 &&
                              lineRunnableEventCount(l) != 0,
                          "ACK overtook the KeyUpdate reply");
        }
        return kInputReady;
    }
    uint8_t                     expected_kind =
        context->expected_control_kind != 0 ? context->expected_control_kind : kRealityV2RecordKindApplicationData;
    if (expected_kind == kRealityV2RecordKindHandoffConfirm)
        context->wire_sequence = 1;
    reality_v2_record_descriptor_t descriptor;
    uint8_t                        plaintext[kRealityV2MaxPlaintextFragment + 32] = {0};
    uint32_t                       payload_offset                                 = 0;
    uint32_t                       payload_len                                    = 0;
    requireClient(realityV2BuildRecordDescriptor(ls->tls_version, &ls->record_profile, expected_kind, &descriptor) &&
                      realityV2TryDecryptExpectedRecord(&descriptor,
                                                        kRealityV2DirectionClientToServer,
                                                        context->wire_sequence++,
                                                        ls->session_id,
                                                        ls->c2s_key,
                                                        ls->c2s_iv,
                                                        sbufGetRawPtr(buf),
                                                        sbufGetLength(buf),
                                                        clientLifecycleDecrypt,
                                                        NULL,
                                                        plaintext,
                                                        sizeof(plaintext),
                                                        &payload_offset,
                                                        &payload_len),
                  "failed to authenticate client handoff lifecycle output");

    if (context->expected_control_kind != 0)
    {
        requireClient(realityV2ParseControl(expected_kind, plaintext + payload_offset, payload_len),
                      "client handoff lifecycle emitted invalid control semantics");
        clientEvent(context, expected_kind == kRealityV2RecordKindHandoffRequest ? 'R' : 'C');
        if (expected_kind == kRealityV2RecordKindHandoffConfirm && context->advance_kind_after_confirm)
        {
            context->expected_control_kind = 0;
        }
    }
    else
    {
        if (context->expected_application != NULL)
        {
            requireClient(payload_len <= context->expected_application_length - context->received_application_length &&
                              memoryCompare(plaintext + payload_offset,
                                            context->expected_application + context->received_application_length,
                                            payload_len) == 0,
                          "Reality early-data FIFO changed or reordered plaintext");
            context->received_application_length += payload_len;
        }
        else
        {
            requireClient(payload_len == 1 && plaintext[payload_offset] == 0x5a,
                          "client handoff pending flush changed application payload");
        }
        clientEvent(context, 'Q');
    }
    memoryZero(plaintext, sizeof(plaintext));
    bufferpoolReuseBuffer(context->pool, buf);

    if (expected_kind == kRealityV2RecordKindApplicationData &&
        (context->pause_and_reenter_application || context->active_overflow_mode != 0))
    {
        requireClient(tunnelReceiverPayloadPending(context->reality, l, true),
                      "wire callback lost the earlier waiting input");
        if (context->resume_consumer_on_application)
        {
            tunnelReleaseInput(context->reality->next, l, true);
            tunnelReleaseInput(context->reality->next, l, true);
            requireClient(tunnelInputReleasing(context->reality, l, true) && context->read_retries == 0,
                          "consumer Resume released the active plaintext FIFO hold");
        }
        else
            tunnelHoldPressure(context->reality->next, l, true);
        if (context->active_overflow_mode != 0)
        {
            /* Oversized nested work closes new admission immediately.
             * The current frame remains valid until it returns. */
            const bool by_charge          = context->active_overflow_mode == 2;
            context->active_overflow_mode = 0;
            const size_t size             = kLinePayloadLimit;
            sbuf_t      *nested           = bufferpoolGetBestFit(context->pool, size, 0);
            sbufSetLength(nested, by_charge ? 1 : size);
            memorySet(sbufGetMutablePtr(nested), 0x5a, sbufGetLength(nested));
            tunnelUpstreamPayload(context->reality, l, nested);
            requireClient(! lineCanStartWork(l, context->reality) && ls->phase == kRealityClientPhaseRealityActive,
                          "refusal did not close admission or destroyed the active frame");
            return kInputReady;
        }
        context->pause_and_reenter_application = false;
        sbuf_t *nested = bufferpoolGetSmallBuffer(context->pool);
        sbufSetLength(nested, 1);
        sbufWriteUI8(nested, 'C');
        tunnelUpstreamPayload(context->reality, l, nested);
    }
    if (context->kill_on_payload ||
        (expected_kind == kRealityV2RecordKindApplicationData && context->kill_on_application_payload))
    {
        tunnelCloseFrom(t, l);
    }
    return kInputReady;
}

static input_result_t clientNextPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf     = inputTake(input);
    client_lifecycle_context_t *context = clientContext(t);
    realityclient_lstate_t     *ls      = lineGetState(l, context->reality);
    const uint8_t              *record  = sbufGetRawPtr(buf);
    requireClient(sbufGetLength(buf) == (uint32_t) context->expected_alert_body_len + 5U &&
                      record[0] == context->expected_alert_type && record[1] == 0x03 && record[2] == 0x03 &&
                      (((uint16_t) record[3] << 8) | record[4]) == context->expected_alert_body_len,
                  "client final alert has the wrong TLS shape");
    reality_v2_record_descriptor_t descriptor;
    requireClient(
        realityV2BuildRecordDescriptor(ls->tls_version, &ls->record_profile, kRealityV2RecordKindAlert, &descriptor),
        "failed to classify client final alert");
    uint32_t       body_len       = ((uint32_t) record[3] << 8) | record[4];
    uint32_t       ciphertext_len = body_len - descriptor.visible_prefix_len;
    const uint8_t *visible_prefix = record + kRealityV2TlsRecordHeaderSize;
    const uint8_t *ciphertext     = visible_prefix + descriptor.visible_prefix_len;
    uint64_t       sequence       = ls->c2s_send_seq - 1;
    uint8_t        nonce[kRealityV2IvSize];
    uint8_t        aad[kRealityV2RecordAadMaxSize];
    uint8_t        inner[64];
    size_t         aad_len = 0;
    realityV2BuildNonce(ls->c2s_iv, sequence, nonce);
    requireClient(realityV2BuildRecordAad(&descriptor,
                                          kRealityV2DirectionClientToServer,
                                          sequence,
                                          ls->session_id,
                                          record,
                                          visible_prefix,
                                          descriptor.visible_prefix_len,
                                          aad,
                                          &aad_len) &&
                      wCryptoChaCha20Poly1305Decrypt(
                          inner, sizeof(inner), ciphertext, ciphertext_len, aad, aad_len, nonce, ls->c2s_key) ==
                          kWCryptoOk,
                  "failed to decrypt client final alert");
    uint32_t payload_offset = 0;
    uint32_t payload_len    = 0;
    requireClient(realityV2ValidateInnerPlaintext(
                      &descriptor, inner, ciphertext_len - kRealityV2TagSize, &payload_offset, &payload_len) &&
                      realityV2ParseAlert(inner + payload_offset, payload_len, &context->observed_alert),
                  "failed to parse client final alert semantics");
    memoryZero(nonce, sizeof(nonce));
    memoryZero(aad, sizeof(aad));
    memoryZero(inner, sizeof(inner));
    clientEvent(context, 'P');
    bufferpoolReuseBuffer(context->pool, buf);

    tunnelHoldPressure(context->reality->next, l, true);
    tunnelReleaseInput(context->reality->next, l, true);
    tunnelDownstreamEst(context->reality, l);

    if (context->reenter_peer_close)
    {
        realityclientHandlePeerAlert(context->reality, l, kRealityV2AlertCloseNotify);
    }

    if (context->send_data_after_close)
    {
        sbuf_t *late = bufferpoolGetSmallBuffer(context->pool);
        late         = sbufReserveSpace(late, 1);
        sbufSetLength(late, 1);
        sbufGetMutablePtr(late)[0] = 0xff;
        tunnelDownstreamPayload(context->reality, l, late);
    }

    if (context->kill_on_payload)
    {
        tunnelCloseFrom(t, l);
        requireClient(lineIsAlive(l), "wire close interrupted a running send");
    }
    if (context->owner_finish_on_payload)
    {
        /* Reenter an owner callback in the current direction. Its Finish
         * waits for the Reality slot's active terminal handoff. */
        tunnelUpstreamPayload(context->reality->prev, l, bufferpoolGetSmallBuffer(context->pool));
        requireClient(lineIsAlive(l) && strcmp(context->events, "P") == 0, "owner Finish cut through an active alert");
    }
    return kInputReady;
}

static void clientNextFinish(tunnel_t *t, line_t *l)
{
    requireClient(lineIsAlive(l), "borrower received Finish after owner destruction");
    clientEvent(clientContext(t), 'U');
}

enum client_fixture_start
{
    kClientPending,
    kClientActive,
    kClientFinishOnPause
};

static void clientFixtureInitializeWithPoolSizes(client_lifecycle_fixture_t *fixture, uint32_t large_size,
                                                 uint32_t medium_size, uint32_t small_size,
                                                 enum client_fixture_start start)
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
                                     large_size,
                                     medium_size,
                                     small_size,
                                     large_size,
                                     large_size);
    bufferpoolUpdateAllocationPaddings(fixture->pool,
                                       kRealityClientMaxFramePrefixSize,
                                       kRealityClientMaxFramePrefixSize,
                                       kRealityClientMaxFramePrefixSize,
                                       kRealityClientMaxFramePrefixSize);
    fixture->saved_shortcuts     = GSTATE.shortcut_buffer_pools;
    fixture->shortcut[0]         = fixture->pool;
    GSTATE.shortcut_buffer_pools = fixture->shortcut;

    fixture->worker = (worker_t) {.wid = 0, .buffer_pool = fixture->pool};
    fixture->worker.loop = wloopCreate(0, fixture->pool, 0);
    requireClient(fixture->worker.loop != NULL, "client fixture worker loop");
    fixture->saved_loops  = GSTATE.shortcut_loops;
    GSTATE.shortcut_loops = &fixture->worker.loop;
    GSTATE.workers  = &fixture->worker;
    testWorkerBindWID(0);

    fixture->prev      = tunnelCreate(NULL, sizeof(client_lifecycle_context_t *), 0);
    fixture->reality   = tunnelCreate(NULL, sizeof(realityclient_tstate_t), sizeof(realityclient_lstate_t));
    fixture->next      = tunnelCreate(NULL, sizeof(client_lifecycle_context_t *), 0);
    requireClient(fixture->prev != NULL && fixture->reality != NULL && fixture->next != NULL,
                  "failed to create client lifecycle tunnels");
    realityclient_tstate_t *ts = tunnelGetState(fixture->reality);
    ts->algorithm              = kRealityV2AlgorithmChaCha20Poly1305;
    ts->tls_node               = nodeTlsClientGet();
    fixture->tls               = tunnelCreate(&ts->tls_node, sizeof(tlsclient_tstate_t), sizeof(tlsclient_lstate_t));
    requireClient(fixture->tls != NULL, "failed to create private TLS fixture");
    ts->tls_node.instance = fixture->tls;
    tunnelBind(fixture->prev, fixture->reality);
    tunnelBind(fixture->reality, fixture->tls);
    tunnelBind(fixture->tls, fixture->next);

    fixture->prev->fnPayloadU       = clientCloseOwner;
    fixture->reality->fnInitU       = realityclientTunnelUpstreamInit;
    fixture->reality->fnPayloadU = realityclientTunnelUpstreamPayload;
    fixture->reality->fnPayloadD = realityclientTunnelDownstreamPayload;
    fixture->reality->fnFinishD     = realityclientTunnelDownstreamFinish;
    fixture->reality->onLineCleanup = realityclientCleanup;
    fixture->reality->fnEstD     = realityclientTunnelDownstreamEst;
    fixture->tls->fnInitU           = clientTlsInit;
    fixture->tls->fnPayloadU     = tlsclientTunnelUpstreamPayload;
    fixture->tls->fnFinishU      = tlsclientTunnelUpstreamFinish;
    fixture->tls->onLineCleanup     = tlsclientCleanup;
    fixture->tls->fnEstD            = clientTlsReady;
    fixture->next->fnInitU       = clientWireInit;

    fixture->context = (client_lifecycle_context_t) {
        .reality                 = fixture->reality,
        .pool                    = fixture->pool,
        .expected_alert_type     = 0x17,
        .expected_alert_body_len = 19,
    };
    *(client_lifecycle_context_t **) tunnelGetState(fixture->prev)      = &fixture->context;
    *(client_lifecycle_context_t **) tunnelGetState(fixture->next)      = &fixture->context;
    fixture->prev->fnFinishD                                            = clientPrevFinish;
    fixture->prev->fnEstD                                               = clientPrevEst;
    fixture->prev->fnPayloadD                                           = clientPrevPayload;
    fixture->prev->onRetryUpstream                                      = clientRetryRead;
    fixture->next->fnPayloadU                                           = clientNextPayload;
    fixture->next->fnFinishU                                            = clientNextFinish;
    tunnel_t *path[] = {fixture->prev, fixture->reality, fixture->tls, fixture->next};
    fixture->chain   = twfChainCreate(path, ARRAY_SIZE(path), false);
    fixture->line    = twfObservedLine(fixture->prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(fixture->line), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
    requireClient(tunnelConsumerPaused(fixture->prev, fixture->line, true),
                  "Reality startup did not pause the application");
    if (start == kClientFinishOnPause)
    {
        sbuf_t *nested = bufferpoolGetSmallBuffer(fixture->pool);
        sbufSetLength(nested, 1);
        sbufWriteUI8(nested, 'B');
        tunnelUpstreamPayload(fixture->reality, fixture->line, nested);
        tunnelCloseFrom(fixture->prev, fixture->line);
        return;
    }
    requireClient(tunnelProduceUpstream(fixture->prev, fixture->line) == kTunnelFlowWaiting,
                  "paused application did not request another read");
    realityclient_lstate_t *ls = lineGetState(fixture->line, fixture->reality);
    requireClient(lineCanStartWork(fixture->line, fixture->next), "private TLS path not initialized");
    ls->record_profile = (reality_v2_record_profile_t) {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    ls->tls_version               = kRealityV2Tls13;
    ls->phase                     = kRealityClientPhaseRealityActive;
    ls->session_keys_ready        = true;
    ls->handoff_ack_authenticated = true;
    ls->handoff_confirm_sent      = true;

    memorySet(ls->session_id, 0x11, sizeof(ls->session_id));
    memorySet(ls->c2s_key, 0x22, sizeof(ls->c2s_key));
    memorySet(ls->c2s_iv, 0x33, sizeof(ls->c2s_iv));
    memorySet(ls->s2c_key, 0x44, sizeof(ls->s2c_key));
    memorySet(ls->s2c_iv, 0x55, sizeof(ls->s2c_iv));
    if (start == kClientActive)
    {
        tunnelStartupOpen(fixture->reality, fixture->line, false);
        requireClient(fixture->context.read_retries == 1, "active protocol fixture did not settle the startup hold");
        fixture->context.read_retries = 0;
    }
}

static void clientFixtureInitialize(client_lifecycle_fixture_t *fixture)
{
    clientFixtureInitializeWithPoolSizes(fixture, 8192, MEDIUM_BUFFER_SIZE_RAM_HIGH, 1024, kClientActive);
}

static void clientFixturePending(client_lifecycle_fixture_t *fixture)
{
    clientFixtureInitializeWithPoolSizes(fixture, 8192, MEDIUM_BUFFER_SIZE_RAM_HIGH, 1024, kClientPending);
}

static void clientFixtureDestroy(client_lifecycle_fixture_t *fixture)
{
    realityclient_lstate_t *ls    = lineGetState(fixture->line, fixture->reality);
    const uint8_t          *state = (const uint8_t *) ls;
    for (uint32_t i = 0; i < fixture->reality->lstate_size; ++i)
    {
        requireClient(state[i] == 0, "client terminal path did not zero line state");
    }

    const uint8_t *tls_state = lineGetState(fixture->line, fixture->tls);
    for (uint32_t i = 0; i < fixture->tls->lstate_size; ++i)
    {
        requireClient(tls_state[i] == 0, "client TLS handoff fixture did not zero retained state");
    }

    SSL_free(fixture->tls_server_ssl);
    SSL_CTX_free(fixture->tls_server_ctx);
    SSL_CTX_free(fixture->tls_client_ctx);
    twfReleaseObservedLine(fixture->line);
    twfChainDestroy(fixture->chain);
    tunnelDispatchQuiesce(&fixture->worker);
    tunnelDispatchDrain(&fixture->worker);
    wloopDestroy(&fixture->worker.loop);
    GSTATE.shortcut_loops = fixture->saved_loops;
    tunnelDestroy(fixture->prev);
    realityclientTunnelDestroy(fixture->reality, wwLifecycleStartupRollback());
    tunnelDestroy(fixture->next);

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

/* Enter the tested slot under dispatcher protection without inventing a
 * protocol event. Only use this from an idle fixture with no earlier work. */
static void clientTestAction(tunnel_t *owner, line_t *line, TunnelProgressFn run)
{
    owner->onProtocolProgress = run;
    requireClient(tunnelRequestTurn(owner, line, true, false) &&
                      (! lineIsAlive(line) || ! tunnelNotifyPending(owner, line, true, kNotifyTurn)),
                  "terminal action did not run at the fixture boundary");
}

static void runClientScenario(void (*action)(tunnel_t *, line_t *), const char *expected, bool kill_on_payload)
{
    client_lifecycle_fixture_t fixture;
    clientFixtureInitialize(&fixture);
    fixture.context.kill_on_payload = kill_on_payload;
    clientTestAction(fixture.reality, fixture.line, action);
    requireClient(strcmp(fixture.context.events, expected) == 0, "client terminal callback ordering mismatch");
    requireClient(fixture.context.read_retries == 0, "client final alert restarted a retired reader");
    clientFixtureDestroy(&fixture);
}

static void clientPeerClose(tunnel_t *t, line_t *l)
{
    realityclientHandlePeerAlert(t, l, kRealityV2AlertCloseNotify);
}

static void clientPeerFatal(tunnel_t *t, line_t *l)
{
    realityclientHandlePeerAlert(t, l, kRealityV2AlertBadRecordMac);
}

static sbuf_t *clientBufferFromBytes(client_lifecycle_fixture_t *fixture, const uint8_t *data, uint32_t len)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(fixture->pool);
    requireClient(len <= sbufGetWritableCapacity(buf), "client parser fixture buffer is too small");
    buf = sbufReserveSpace(buf, len);
    sbufSetLength(buf, len);
    memoryCopy(sbufGetMutablePtr(buf), data, len);
    return buf;
}

static sbuf_t *buildClientInboundRecord(client_lifecycle_fixture_t *fixture, uint16_t tls_version,
                                        const reality_v2_record_profile_t *profile, uint8_t record_kind,
                                        const uint8_t *payload, uint32_t payload_len, uint64_t sequence)
{
    realityclient_lstate_t        *ls = lineGetState(fixture->line, fixture->reality);
    reality_v2_record_descriptor_t descriptor;
    reality_v2_record_layout_t     layout;
    requireClient(realityV2BuildRecordDescriptor(tls_version, profile, record_kind, &descriptor) &&
                      realityV2CalculateDescriptorLayout(&descriptor, payload_len, &layout),
                  "failed to construct client inbound descriptor");

    if (record_kind == kRealityV2RecordKindAlert)
    {
        fixture->context.expected_alert_type     = descriptor.outer_content_type;
        fixture->context.expected_alert_body_len = (uint16_t) layout.wire_body_len;
    }

    uint32_t frame_len = kRealityV2TlsRecordHeaderSize + layout.wire_body_len;
    sbuf_t  *buf       = bufferpoolGetSmallBuffer(fixture->pool);
    requireClient(frame_len <= sbufGetWritableCapacity(buf), "client inbound record is too large");
    buf = sbufReserveSpace(buf, frame_len);
    sbufSetLength(buf, frame_len);
    uint8_t *frame          = sbufGetMutablePtr(buf);
    frame[0]                = descriptor.outer_content_type;
    frame[1]                = 0x03;
    frame[2]                = 0x03;
    frame[3]                = (uint8_t) (layout.wire_body_len >> 8);
    frame[4]                = (uint8_t) layout.wire_body_len;
    uint8_t *visible_prefix = frame + kRealityV2TlsRecordHeaderSize;
    memorySet(visible_prefix, 0xa5, descriptor.visible_prefix_len);
    if (profile->profile_id == kRealityV2RecordProfileTls12Gcm)
    {
        realityV2WriteBe64(visible_prefix, 1 + sequence);
    }
    uint8_t *ciphertext = visible_prefix + descriptor.visible_prefix_len;
    requireClient(
        realityV2BuildInnerPlaintext(&descriptor, payload, payload_len, ciphertext, layout.inner_plaintext_len),
        "failed to construct client inbound plaintext");

    uint8_t nonce[kRealityV2IvSize];
    uint8_t aad[kRealityV2RecordAadMaxSize];
    size_t  aad_len = 0;
    realityV2BuildNonce(ls->s2c_iv, sequence, nonce);
    requireClient(realityV2BuildRecordAad(&descriptor,
                                          kRealityV2DirectionServerToClient,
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
                                                     ls->s2c_key) == kWCryptoOk,
                  "failed to encrypt client inbound record");
    memoryZero(nonce, sizeof(nonce));
    memoryZero(aad, sizeof(aad));
    return buf;
}

static void clientTlsCredentialPath(char *out, size_t out_size, const char *name)
{
    static const char source_marker[] = "/tests/unittests/";
    const char       *marker          = strstr(__FILE__, source_marker);
    requireClient(marker != NULL, "client TLS fixture cannot locate the source root");
    size_t root_len = (size_t) (marker - __FILE__);
    int    n        = snprintf(out, out_size, "%.*s/tests/cases/tls_roundtrip/%s", (int) root_len, __FILE__, name);
    requireClient(n > 0 && (size_t) n < out_size, "client TLS fixture credential path overflow");
}

static uint32_t clientTransferTlsBytes(void *from, void *to)
{
    uint8_t  bytes[65536];
    uint32_t total = 0;
    while (true)
    {
        int n = BIO_read(from, bytes, (int) sizeof(bytes));
        if (n <= 0)
        {
            return total;
        }
        requireClient(BIO_write(to, bytes, n) == n, "client TLS fixture failed to transfer handshake bytes");
        total += (uint32_t) n;
    }
}

static void clientFixtureEnableTlsTakeover(client_lifecycle_fixture_t *fixture, size_t ticket_count,
                                           uint16_t tls_version)
{
    char certificate[1024];
    char private_key[1024];
    clientTlsCredentialPath(certificate, sizeof(certificate), "server.crt");
    clientTlsCredentialPath(private_key, sizeof(private_key), "server.key");

    fixture->tls_client_ctx = SSL_CTX_new(TLS_method());
    fixture->tls_server_ctx = SSL_CTX_new(TLS_server_method());
    requireClient(fixture->tls_client_ctx != NULL && fixture->tls_server_ctx != NULL,
                  "client TLS fixture failed to create contexts");
    requireClient(SSL_CTX_set_min_proto_version(fixture->tls_client_ctx, tls_version) == 1 &&
                      SSL_CTX_set_max_proto_version(fixture->tls_client_ctx, tls_version) == 1 &&
                      SSL_CTX_set_min_proto_version(fixture->tls_server_ctx, tls_version) == 1 &&
                      SSL_CTX_set_max_proto_version(fixture->tls_server_ctx, tls_version) == 1 &&
                      SSL_CTX_set_num_tickets(fixture->tls_server_ctx, ticket_count) == 1 &&
                      SSL_CTX_use_certificate_chain_file(fixture->tls_server_ctx, certificate) == 1 &&
                      SSL_CTX_use_PrivateKey_file(fixture->tls_server_ctx, private_key, kClientSslFiletypePem) == 1 &&
                      SSL_CTX_check_private_key(fixture->tls_server_ctx) == 1,
                  "client TLS fixture failed to configure credentials");

    tlsclient_lstate_t *tls_ls = lineGetState(fixture->line, fixture->tls);
    requireClient(tlsclientLinestateInitialize(
                      (struct tlsclient_lstate_s *) tls_ls, fixture->tls_client_ctx, fixture->pool, NULL, 0),
                  "client TLS fixture failed to initialize the TlsClient line state");
    tls_ls->tunnel                 = fixture->tls;
    tls_ls->line                   = fixture->line;
    requireClient(tlsclientConfigureSslForConnect(tls_ls->ssl, "example.com", NULL, 0),
                  "client TLS fixture failed to configure the retained client");
    requireClient(tlsclientTunnelEnableHandshakeTakeover(fixture->tls, fixture->reality, realityclientHandshakeReady),
                  "client TLS fixture failed to enable handshake takeover");

    fixture->tls_server_ssl  = SSL_new(fixture->tls_server_ctx);
    fixture->tls_server_rbio = BIO_new(BIO_s_mem());
    fixture->tls_server_wbio = BIO_new(BIO_s_mem());
    requireClient(fixture->tls_server_ssl != NULL && fixture->tls_server_rbio != NULL &&
                      fixture->tls_server_wbio != NULL,
                  "client TLS fixture failed to create the in-memory server");
    if (ticket_count > 1)
    {
        requireClient(SSL_set_max_send_fragment(fixture->tls_server_ssl, 512) == 1,
                      "client TLS fixture failed to separate multiple ticket records");
    }
    SSL_set_bio(fixture->tls_server_ssl, fixture->tls_server_rbio, fixture->tls_server_wbio);
    SSL_set_accept_state(fixture->tls_server_ssl);
    fixture->context.tls_peer_rbio = fixture->tls_server_rbio;

    bool completed = false;
    for (uint32_t iteration = 0; iteration < 100; ++iteration)
    {
        discard  SSL_do_handshake(tls_ls->ssl);
        uint32_t moved = clientTransferTlsBytes(tls_ls->wbio, fixture->tls_server_rbio);
        discard  SSL_do_handshake(fixture->tls_server_ssl);
        if (SSL_is_init_finished(tls_ls->ssl) == 1 && SSL_is_init_finished(fixture->tls_server_ssl) == 1)
        {
            /* Keep configured post-handshake tickets in the server write BIO.
             * They belong to the record-at-a-time handoff path, not SSL_connect. */
            completed = true;
            break;
        }
        moved += clientTransferTlsBytes(fixture->tls_server_wbio, tls_ls->rbio);
        requireClient(moved > 0, "client TLS fixture handshake stalled before completion");
    }
    requireClient(completed, "client TLS fixture did not complete its handshake");
    requireClient(tls_ls->outer_client_random_captured,
                  "client TLS fixture did not capture its emitted ClientHello random");

    tls_ls->handshake_completed = true;
    if (((realityclient_lstate_t *) lineGetState(fixture->line, fixture->reality))->phase ==
        kRealityClientPhaseTlsHandshake)
    {
        return; /* The completion-callback regression owns the handoff below. */
    }
    sbuf_t *pending_raw = NULL;
    bool    began_drain = tlsclientTunnelBeginTakeoverDrain(fixture->tls, fixture->line, &pending_raw);
    if (! began_drain)
    {
        fprintf(
            stderr,
            "client drain diagnostics: handshake=%d phase=%u released=%d ssl=%p version=0x%x clean=%d queue-empty=%d\n",
            (int) tls_ls->handshake_completed,
            (unsigned int) tls_ls->takeover_phase,
            (int) tls_ls->resources_released,
            (void *) tls_ls->ssl,
            tls_ls->ssl != NULL ? SSL_version(tls_ls->ssl) : 0,
            (int) tlsclientSslReadBoundaryIsClean((struct tlsclient_lstate_s *) tls_ls),
            (int) tlsrecordshapingOutputQueueIsEmpty(&tls_ls->shaping_output));
    }
    requireClient(began_drain && pending_raw == NULL,
                  "client TLS fixture failed to enter retained drain mode at a clean boundary");
}

static void clientFixtureEnableTls13TakeoverWithTickets(client_lifecycle_fixture_t *fixture, size_t ticket_count)
{
    clientFixtureEnableTlsTakeover(fixture, ticket_count, kClientTls13Version);
}

static void clientFixtureEnableTls13Takeover(client_lifecycle_fixture_t *fixture)
{
    clientFixtureEnableTls13TakeoverWithTickets(fixture, 0);
}

static sbuf_t *clientDrainTlsServerWire(client_lifecycle_fixture_t *fixture, const char *failure_message)
{
    uint8_t wire[8192];
    int     wire_len = BIO_read(fixture->tls_server_wbio, wire, (int) sizeof(wire));
    requireClient(wire_len > 0 && BIO_read(fixture->tls_server_wbio, wire, (int) sizeof(wire)) <= 0, failure_message);
    sbuf_t *flight = (uint32_t) wire_len <= bufferpoolGetSmallBufferSize(fixture->pool)
                         ? bufferpoolGetSmallBuffer(fixture->pool)
                         : bufferpoolGetLargeBuffer(fixture->pool);
    requireClient((uint32_t) wire_len <= sbufGetWritableCapacity(flight),
                  "client TLS server flight exceeds its pooled buffer");
    flight = sbufReserveSpace(flight, (uint32_t) wire_len);
    sbufSetLength(flight, (uint32_t) wire_len);
    memoryCopy(sbufGetMutablePtr(flight), wire, (uint32_t) wire_len);
    memoryZero(wire, sizeof(wire));
    return flight;
}

static uint32_t clientCountTlsRecords(const sbuf_t *flight)
{
    const uint8_t *bytes  = sbufGetRawPtr(flight);
    uint32_t       len    = sbufGetLength(flight);
    uint32_t       offset = 0;
    uint32_t       count  = 0;
    while (offset < len)
    {
        requireClient(len - offset >= kClientTlsRecordHeaderSize, "client TLS flight ended in a partial header");
        uint32_t body_len   = ((uint32_t) bytes[offset + 3] << 8U) | (uint32_t) bytes[offset + 4];
        uint32_t record_len = kClientTlsRecordHeaderSize + body_len;
        requireClient(bytes[offset] == 0x17 && record_len <= len - offset,
                      "client TLS flight did not contain complete protected TLS 1.3 records");
        offset += record_len;
        ++count;
    }
    return count;
}

static sbuf_t *clientCopyTlsRecord(client_lifecycle_fixture_t *fixture, const sbuf_t *flight, uint32_t record_index)
{
    const uint8_t *bytes  = sbufGetRawPtr(flight);
    uint32_t       len    = sbufGetLength(flight);
    uint32_t       offset = 0;
    for (uint32_t index = 0; offset < len; ++index)
    {
        requireClient(len - offset >= kClientTlsRecordHeaderSize, "client TLS record copy found a partial header");
        uint32_t body_len   = ((uint32_t) bytes[offset + 3] << 8U) | (uint32_t) bytes[offset + 4];
        uint32_t record_len = kClientTlsRecordHeaderSize + body_len;
        requireClient(record_len <= len - offset, "client TLS record copy found a partial body");
        if (index == record_index)
        {
            return clientBufferFromBytes(fixture, bytes + offset, record_len);
        }
        offset += record_len;
    }
    requireClient(false, "client TLS record index is out of range");
    return NULL;
}

static sbuf_t *clientBuildCoverApplicationRecord(client_lifecycle_fixture_t *fixture)
{
    uint8_t plaintext[32];
    for (uint32_t i = 0; i < sizeof(plaintext); ++i)
    {
        plaintext[i] = (uint8_t) (0x80U + i);
    }
    requireClient(SSL_write(fixture->tls_server_ssl, plaintext, (int) sizeof(plaintext)) == (int) sizeof(plaintext),
                  "client TLS fixture failed to emit cover application data");

    uint8_t wire[1024];
    int     wire_len = BIO_read(fixture->tls_server_wbio, wire, (int) sizeof(wire));
    requireClient(wire_len > 0 && BIO_read(fixture->tls_server_wbio, wire, (int) sizeof(wire)) <= 0,
                  "client TLS fixture emitted an unexpected cover-record flight");
    memoryZero(plaintext, sizeof(plaintext));
    return clientBufferFromBytes(fixture, wire, (uint32_t) wire_len);
}

static sbuf_t *clientBuildRequestedKeyUpdateRecord(client_lifecycle_fixture_t *fixture)
{
    requireClient(SSL_key_update(fixture->tls_server_ssl, kClientKeyUpdateRequested) == 1 &&
                      SSL_write(fixture->tls_server_ssl, NULL, 0) == 0,
                  "client TLS fixture failed to emit requested KeyUpdate");
    sbuf_t *record = clientDrainTlsServerWire(fixture, "client TLS fixture emitted no KeyUpdate record");
    requireClient(clientCountTlsRecords(record) == 1, "client TLS fixture emitted an unexpected KeyUpdate flight");
    return record;
}

static sbuf_t *clientBuildHandoffAck(client_lifecycle_fixture_t *fixture)
{
    uint8_t padding[kRealityV2ControlMinPadding];
    uint8_t control[kRealityV2ControlMinPayload];
    memorySet(padding, 0xa6, sizeof(padding));
    requireClient(
        realityV2SerializeControl(kRealityV2RecordKindHandoffAck, padding, sizeof(padding), control, sizeof(control)),
        "failed to serialize client ACK fixture");
    realityclient_lstate_t *ls  = lineGetState(fixture->line, fixture->reality);
    sbuf_t                 *ack = buildClientInboundRecord(
        fixture, kRealityV2Tls13, &ls->record_profile, kRealityV2RecordKindHandoffAck, control, sizeof(control), 0);
    memoryZero(padding, sizeof(padding));
    memoryZero(control, sizeof(control));
    return ack;
}

static sbuf_t *clientJoinRecords(client_lifecycle_fixture_t *fixture, sbuf_t *first, sbuf_t *second)
{
    uint32_t first_len    = sbufGetLength(first);
    uint32_t second_len   = sbufGetLength(second);
    uint32_t combined_len = first_len + second_len;
    sbuf_t  *combined     = bufferpoolGetSmallBuffer(fixture->pool);
    requireClient(combined_len <= sbufGetWritableCapacity(combined),
                  "client coalesced handoff fixture exceeds its buffer");
    combined = sbufReserveSpace(combined, combined_len);
    sbufSetLength(combined, combined_len);
    memoryCopy(sbufGetMutablePtr(combined), sbufGetRawPtr(first), first_len);
    memoryCopy(sbufGetMutablePtr(combined) + first_len, sbufGetRawPtr(second), second_len);
    lineReuseBuffer(fixture->line, first);
    lineReuseBuffer(fixture->line, second);
    return combined;
}

static void configureClientProfile(client_lifecycle_fixture_t *fixture, uint16_t tls_version,
                                   const reality_v2_record_profile_t *profile)
{
    realityclient_lstate_t *ls    = lineGetState(fixture->line, fixture->reality);
    ls->tls_version               = tls_version;
    ls->record_profile            = *profile;
    ls->tls12_sequences_valid     = tls_version == kRealityV2Tls12;
    ls->tls12_next_write_sequence = 1;
}

static bool clientSubmitInbound(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelDownstreamPayload(t, l, buf);
    return lineCanStartWork(l, t);
}

static void runClientFragmentedAlert(uint16_t tls_version, const reality_v2_record_profile_t *profile)
{
    client_lifecycle_fixture_t template_fixture;
    clientFixtureInitialize(&template_fixture);
    configureClientProfile(&template_fixture, tls_version, profile);
    uint8_t alert[kRealityV2AlertMessageSize];
    requireClient(realityV2SerializeAlert(kRealityV2AlertCloseNotify, alert),
                  "failed to serialize fragmented client alert");
    sbuf_t *whole = buildClientInboundRecord(
        &template_fixture, tls_version, profile, kRealityV2RecordKindAlert, alert, sizeof(alert), 0);
    uint32_t whole_len = sbufGetLength(whole);
    uint8_t  record[64];
    requireClient(whole_len <= sizeof(record), "fragmented client alert fixture overflow");
    memoryCopy(record, sbufGetRawPtr(whole), whole_len);
    lineReuseBuffer(template_fixture.line, whole);
    tunnelCloseFrom(template_fixture.prev, template_fixture.line);
    clientFixtureDestroy(&template_fixture);

    for (uint32_t split = 1; split < whole_len; ++split)
    {
        client_lifecycle_fixture_t fixture;
        clientFixtureInitialize(&fixture);
        configureClientProfile(&fixture, tls_version, profile);
        reality_v2_record_descriptor_t descriptor;
        reality_v2_record_layout_t     layout;
        requireClient(realityV2BuildRecordDescriptor(tls_version, profile, kRealityV2RecordKindAlert, &descriptor) &&
                          realityV2CalculateDescriptorLayout(&descriptor, sizeof(alert), &layout),
                      "failed to restore fragmented client alert shape");
        fixture.context.expected_alert_type     = descriptor.outer_content_type;
        fixture.context.expected_alert_body_len = (uint16_t) layout.wire_body_len;
        requireClient(
            clientSubmitInbound(fixture.reality, fixture.line, clientBufferFromBytes(&fixture, record, split)),
            "client rejected an incomplete alert fragment");
        requireClient(fixture.context.events_len == 0, "client emitted callbacks before the alert was complete");
        requireClient(! clientSubmitInbound(fixture.reality,
                                            fixture.line,
                                            clientBufferFromBytes(&fixture, record + split, whole_len - split)),
                      "client did not terminate after a complete fragmented alert");
        requireClient(strcmp(fixture.context.events, "DU") == 0,
                      "fragmented close_notify did not retire both directions");
        clientFixtureDestroy(&fixture);
    }
}

static void testClientCoalescedRecords(uint16_t tls_version, const reality_v2_record_profile_t *profile,
                                       bool alert_first)
{
    client_lifecycle_fixture_t fixture;
    clientFixtureInitialize(&fixture);
    configureClientProfile(&fixture, tls_version, profile);
    uint8_t alert[kRealityV2AlertMessageSize];
    uint8_t application = 0x5a;
    requireClient(realityV2SerializeAlert(kRealityV2AlertCloseNotify, alert),
                  "failed to serialize coalesced client alert");
    sbuf_t *first =
        buildClientInboundRecord(&fixture,
                                 tls_version,
                                 profile,
                                 alert_first ? kRealityV2RecordKindAlert : kRealityV2RecordKindApplicationData,
                                 alert_first ? alert : &application,
                                 alert_first ? sizeof(alert) : sizeof(application),
                                 0);
    sbuf_t *second =
        buildClientInboundRecord(&fixture,
                                 tls_version,
                                 profile,
                                 alert_first ? kRealityV2RecordKindApplicationData : kRealityV2RecordKindAlert,
                                 alert_first ? &application : alert,
                                 alert_first ? sizeof(application) : sizeof(alert),
                                 1);
    uint32_t combined_len = sbufGetLength(first) + sbufGetLength(second);
    uint8_t  combined[128];
    requireClient(combined_len <= sizeof(combined), "coalesced client fixture overflow");
    memoryCopy(combined, sbufGetRawPtr(first), sbufGetLength(first));
    memoryCopy(combined + sbufGetLength(first), sbufGetRawPtr(second), sbufGetLength(second));
    lineReuseBuffer(fixture.line, first);
    lineReuseBuffer(fixture.line, second);
    requireClient(
        ! clientSubmitInbound(fixture.reality, fixture.line, clientBufferFromBytes(&fixture, combined, combined_len)),
        "client did not terminate after a coalesced alert");
    requireClient(strcmp(fixture.context.events, alert_first ? "DU" : "ADU") == 0,
                  "coalesced close_notify forwarded a trailing record or retired out of order");
    clientFixtureDestroy(&fixture);
}

static void testClientTerminalReentry(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixtureInitialize(&fixture);
    fixture.context.reenter_peer_close    = true;
    fixture.context.send_data_after_close = true;
    clientTestAction(fixture.reality, fixture.line, realityclientFailAuthenticated);
    requireClient(strcmp(fixture.context.events, "PUD") == 0,
                  "client fatal terminal re-entry emitted duplicate callbacks");
    requireClient(fixture.context.observed_alert == kRealityV2AlertBadRecordMac,
                  "client orderly close displaced an in-progress fatal alert");
    clientFixtureDestroy(&fixture);
}

static void testClientOwnerFinishDuringFinalPayload(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixtureInitialize(&fixture);
    fixture.context.owner_finish_on_payload = true;
    clientTestAction(fixture.reality, fixture.line, realityclientFailAuthenticated);
    requireClient(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "PU") == 0,
                  "client sent a duplicate terminal notification to a retired owner");
    clientFixtureDestroy(&fixture);
}

static void testClientFastRandomIsIndependentOfOsProvider(void)
{
    const reality_v2_record_profile_t profile = {kRealityV2RecordProfileTls12Cbc, kRealityV2Tls12CbcPrefixSize, 16, 20};
    client_lifecycle_fixture_t        fixture;
    clientFixtureInitialize(&fixture);
    configureClientProfile(&fixture, kRealityV2Tls12, &profile);
    reality_v2_record_descriptor_t descriptor;
    reality_v2_record_layout_t     layout;
    requireClient(realityV2BuildRecordDescriptor(kRealityV2Tls12, &profile, kRealityV2RecordKindAlert, &descriptor) &&
                      realityV2CalculateDescriptorLayout(&descriptor, kRealityV2AlertMessageSize, &layout),
                  "failed to calculate client alert shape");
    fixture.context.expected_alert_type     = descriptor.outer_content_type;
    fixture.context.expected_alert_body_len = (uint16_t) layout.wire_body_len;

    const bool random_was_initialized = GSTATE.secure_random.initialized;
    GSTATE.secure_random.initialized  = false;
    clientTestAction(fixture.reality, fixture.line, realityclientFailAuthenticated);
    GSTATE.secure_random.initialized = random_was_initialized;

    requireClient(strcmp(fixture.context.events, "PUD") == 0,
                  "client runtime random generation depended on the OS provider");
    requireClient(fixture.context.observed_alert == kRealityV2AlertBadRecordMac,
                  "client did not emit the authenticated alert while the OS provider was unavailable");
    clientFixtureDestroy(&fixture);
}

static void configureClientAwaitAck(client_lifecycle_fixture_t *fixture, bool request_already_sent)
{
    realityclient_lstate_t *ls            = lineGetState(fixture->line, fixture->reality);
    ls->phase                             = kRealityClientPhaseTls13AwaitAck;
    ls->handoff_request_sent              = request_already_sent;
    ls->handoff_ack_authenticated         = false;
    ls->handoff_confirm_sent              = false;
    ls->c2s_send_seq                      = request_already_sent ? 1 : 0;
    ls->s2c_recv_seq                      = 0;
    tunnelDownstreamEst(fixture->reality, fixture->line);
    tunnelDownstreamEst(fixture->reality, fixture->line);
    requireClient(strcmp(fixture->context.events, "EE") == 0 && ls->phase == kRealityClientPhaseTls13AwaitAck,
                  "Reality failed to relay both transport Est notifications while awaiting ACK");
    fixture->context.events_len = 0;
    fixture->context.events[0]  = '\0';
}

static sbuf_t *clientOneBytePayload(client_lifecycle_fixture_t *fixture)
{
    const uint8_t payload = 0x5a;
    return clientBufferFromBytes(fixture, &payload, sizeof(payload));
}

static void testClientHandoffRequestAndQueue(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    configureClientAwaitAck(&fixture, false);
    fixture.next->fnPayloadU              = clientNextHandoffPayload;
    fixture.context.expected_control_kind = kRealityV2RecordKindHandoffRequest;

    requireClient(realityclientSendHandoffControl(fixture.reality, fixture.line, kRealityV2RecordKindHandoffRequest),
                  "client failed to send handoff request");
    realityclient_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    requireClient(strcmp(fixture.context.events, "R") == 0 && ls->handoff_request_sent && ls->c2s_send_seq == 1,
                  "client did not send exactly one sequence-zero request");
    requireClient(
        ! realityclientSendHandoffControl(fixture.reality, fixture.line, kRealityV2RecordKindHandoffRequest) &&
            ls->c2s_send_seq == 1 && strcmp(fixture.context.events, "R") == 0,
        "client sent a duplicate handoff request");

    tunnelUpstreamPayload(fixture.reality, fixture.line, clientOneBytePayload(&fixture));
    requireClient(tunnelReceiverPayloadPending(fixture.reality, fixture.line, true) &&
                      strcmp(fixture.context.events, "R") == 0,
                  "client released application data before ACK");

    tunnelCloseFrom(fixture.prev, fixture.line);
    requireClient(lineHasCloseDeadline(fixture.line) && ! lineRunnableEventCount(fixture.line) &&
                      tunnelReceiverPayloadPending(fixture.reality, fixture.line, true) &&
                      strcmp(fixture.context.events, "R") == 0,
                  "client pre-ACK local Finish crossed held plaintext");
    tunnelCloseFrom(fixture.next, fixture.line);
    requireClient(! lineIsAlive(fixture.line) && ! lineQueuedCost(fixture.line, true).charge &&
                      strcmp(fixture.context.events, "R") == 0,
                  "wire loss leaked held plaintext or reflected Finish");
    clientFixtureDestroy(&fixture);

    clientFixturePending(&fixture);
    configureClientAwaitAck(&fixture, true);
    tunnelCloseFrom(fixture.prev, fixture.line);
    requireClient(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "U") == 0,
                  "an empty pre-ACK close waited for startup or emitted a Reality alert");
    clientFixtureDestroy(&fixture);
}

static void testClientConfirmEstAndFlushOrdering(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    configureClientAwaitAck(&fixture, true);
    clientFixtureEnableTls13Takeover(&fixture);
    realityclient_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    tunnelDownstreamEst(fixture.reality, fixture.line);
    fixture.next->fnPayloadU = clientNextHandoffPayload;
    tunnelUpstreamPayload(fixture.reality, fixture.line, clientOneBytePayload(&fixture));
    requireClient(tunnelReceiverPayloadPending(fixture.reality, fixture.line, true),
                  "client did not queue application before ACK completion");
    fixture.context.expected_control_kind = kRealityV2RecordKindHandoffConfirm;
    fixture.context.advance_kind_after_confirm = true;
    tunnelDownstreamPayload(fixture.reality, fixture.line, clientBuildHandoffAck(&fixture));
    requireClient(strcmp(fixture.context.events, "ECQ") == 0 && ls->c2s_send_seq == 3 &&
                      ! tunnelPayloadPending(fixture.line, true),
                  "client did not preserve Est -> CONFIRM -> queued-application order");

    tunnelCloseFrom(fixture.prev, fixture.line);
    requireClient(strcmp(fixture.context.events, "ECQU") == 0, "client handoff ordering fixture did not close cleanly");
    clientFixtureDestroy(&fixture);
}

static void testClientFailedAckDelegatesOriginalCoverRecord(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    configureClientAwaitAck(&fixture, true);
    clientFixtureEnableTls13Takeover(&fixture);

    sbuf_t  *cover_record = clientBuildCoverApplicationRecord(&fixture);
    uint32_t cover_len    = sbufGetLength(cover_record);
    uint8_t  cover_snapshot[1024];
    requireClient(cover_len <= sizeof(cover_snapshot), "client cover-record snapshot overflow");
    memoryCopy(cover_snapshot, sbufGetRawPtr(cover_record), cover_len);

    tunnelDownstreamPayload(fixture.reality, fixture.line, cover_record);
    realityclient_lstate_t   *ls     = lineGetState(fixture.line, fixture.reality);
    tlsclient_lstate_t       *tls_ls = lineGetState(fixture.line, fixture.tls);
    requireClient(ls->phase == kRealityClientPhaseTls13AwaitAck && ! ls->handoff_ack_authenticated &&
                      ! ls->handoff_confirm_sent && ls->s2c_recv_seq == 0 && ls->c2s_send_seq == 1 &&
                      ! tunnelInputHasItem(fixture.reality, fixture.line, false),
                  "failed ACK trial advanced Reality state or retained the cover record");
    requireClient(tls_ls->takeover_phase == 1U && ! tls_ls->resources_released &&
                      fixture.context.tls_output_count == 0 && lineCanStartWork(fixture.line, fixture.tls) &&
                      fixture.context.events_len == 0,
                  "failed ACK trial did not delegate the original record cleanly to TLS");

    /* The record carried valid TLS 1.3 ciphertext of a control-plausible public
     * length. BoringSSL accepting it proves the duplicate ACK trial did not
     * mutate the owner record before delegation. */
    requireClient(cover_snapshot[0] == 0x17 && cover_snapshot[1] == 0x03 && cover_snapshot[2] == 0x03 &&
                      cover_len >= 5U + 22U,
                  "client cover record did not exercise the ACK candidate range");
    memoryZero(cover_snapshot, sizeof(cover_snapshot));

    tunnelCloseFrom(fixture.prev, fixture.line);
    requireClient(strcmp(fixture.context.events, "U") == 0, "client cover-delegation fixture did not close cleanly");
    clientFixtureDestroy(&fixture);
}

static void testClientRequestedKeyUpdateResponsePrecedesConfirm(bool ack_during_wire)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    configureClientAwaitAck(&fixture, true);
    clientFixtureEnableTls13Takeover(&fixture);
    fixture.next->fnPayloadU                = clientNextHandoffPayload;
    fixture.context.expected_control_kind   = kRealityV2RecordKindHandoffConfirm;
    fixture.context.record_tls_output_event = true;

    sbuf_t *requested_key_update = clientBuildRequestedKeyUpdateRecord(&fixture);
    sbuf_t *ack                  = clientBuildHandoffAck(&fixture);
    if (ack_during_wire)
    {
        fixture.context.nested_wire = ack;
        tunnelDownstreamPayload(fixture.reality, fixture.line, requested_key_update);
    }
    else
        tunnelDownstreamPayload(fixture.reality, fixture.line, clientJoinRecords(&fixture, requested_key_update, ack));

    realityclient_lstate_t   *ls     = lineGetState(fixture.line, fixture.reality);
    tlsclient_lstate_t       *tls_ls = lineGetState(fixture.line, fixture.tls);
    requireClient(strcmp(fixture.context.events, "KC") == 0 && fixture.context.tls_output_count == 1 &&
                      ls->phase == kRealityClientPhaseRealityActive && ls->handoff_ack_authenticated &&
                      ls->handoff_confirm_sent && ls->c2s_send_seq == 2 && ls->s2c_recv_seq == 1 &&
                      tls_ls->resources_released && tls_ls->ssl == NULL,
                  "requested KeyUpdate response was not forwarded before HANDOFF_CONFIRM");

    tunnelCloseFrom(fixture.prev, fixture.line);
    requireClient(strcmp(fixture.context.events, "KCU") == 0,
                  "requested-KeyUpdate ordering fixture did not close cleanly");
    clientFixtureDestroy(&fixture);
}

static void testClientFragmentedTicketsThenCoalescedAck(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    configureClientAwaitAck(&fixture, true);
    clientFixtureEnableTls13TakeoverWithTickets(&fixture, 3);
    fixture.next->fnPayloadU              = clientNextHandoffPayload;
    fixture.context.expected_control_kind = kRealityV2RecordKindHandoffConfirm;

    requireClient(SSL_write(fixture.tls_server_ssl, NULL, 0) == 0,
                  "client TLS fixture could not flush configured tickets");
    sbuf_t *ticket_flight = clientDrainTlsServerWire(&fixture, "client TLS fixture emitted no ticket flight");
    requireClient(clientCountTlsRecords(ticket_flight) == 2,
                  "client TLS fixture did not emit multiple distinct ticket-bearing records");
    sbuf_t        *first_ticket_record = clientCopyTlsRecord(&fixture, ticket_flight, 0);
    const uint8_t *first_bytes         = sbufGetRawPtr(first_ticket_record);
    uint32_t       first_len           = sbufGetLength(first_ticket_record);
    for (uint32_t i = 0; i < first_len; ++i)
    {
        tunnelDownstreamPayload(fixture.reality, fixture.line, clientBufferFromBytes(&fixture, first_bytes + i, 1));
        requireClient(lineIsAlive(fixture.line), "client closed on a fragmented genuine ticket record");
    }
    lineReuseBuffer(fixture.line, first_ticket_record);

    realityclient_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    requireClient(ls->phase == kRealityClientPhaseTls13AwaitAck && ! ls->handoff_ack_authenticated &&
                      ls->s2c_recv_seq == 0 && ls->c2s_send_seq == 1 && fixture.context.events_len == 0 &&
                      ! tunnelInputHasItem(fixture.reality, fixture.line, false),
                  "fragmented ticket record advanced Reality authentication state");

    sbuf_t *second_ticket_record = clientCopyTlsRecord(&fixture, ticket_flight, 1);
    lineReuseBuffer(fixture.line, ticket_flight);
    tunnelDownstreamPayload(fixture.reality,
                            fixture.line,
                            clientJoinRecords(&fixture, second_ticket_record, clientBuildHandoffAck(&fixture)));

    ls                               = lineGetState(fixture.line, fixture.reality);
    tlsclient_lstate_t *tls_ls       = lineGetState(fixture.line, fixture.tls);
    requireClient(strcmp(fixture.context.events, "C") == 0 && fixture.context.tls_output_count == 0 &&
                      ls->phase == kRealityClientPhaseRealityActive && ls->handoff_ack_authenticated &&
                      ls->handoff_confirm_sent && ls->c2s_send_seq == 2 && ls->s2c_recv_seq == 1 &&
                      ! tunnelInputHasItem(fixture.reality, fixture.line, false) && tls_ls->resources_released &&
                      tls_ls->ssl == NULL,
                  "multiple fragmented tickets plus coalesced ACK did not complete handoff once");

    tunnelCloseFrom(fixture.prev, fixture.line);
    requireClient(strcmp(fixture.context.events, "CU") == 0, "fragmented-ticket handoff fixture did not close cleanly");
    clientFixtureDestroy(&fixture);
}

static void testClientAckCoalescedApplicationCompletesHandoff(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    configureClientAwaitAck(&fixture, true);
    clientFixtureEnableTls13Takeover(&fixture);
    fixture.next->fnPayloadU                   = clientNextHandoffPayload;
    fixture.context.expected_control_kind      = kRealityV2RecordKindHandoffConfirm;
    fixture.context.advance_kind_after_confirm = true;

    tunnelUpstreamPayload(fixture.reality, fixture.line, clientOneBytePayload(&fixture));
    realityclient_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    requireClient(tunnelReceiverPayloadPending(fixture.reality, fixture.line, true),
                  "client ACK transition fixture did not queue local application data");

    const uint8_t server_application = 0x5a;
    sbuf_t       *ack                = clientBuildHandoffAck(&fixture);
    sbuf_t       *application        = buildClientInboundRecord(&fixture,
                                                   kRealityV2Tls13,
                                                   &ls->record_profile,
                                                   kRealityV2RecordKindApplicationData,
                                                   &server_application,
                                                   sizeof(server_application),
                                                   1);
    tunnelDownstreamPayload(fixture.reality, fixture.line, clientJoinRecords(&fixture, ack, application));

    ls                               = lineGetState(fixture.line, fixture.reality);
    tlsclient_lstate_t *tls_ls       = lineGetState(fixture.line, fixture.tls);
    requireClient(strcmp(fixture.context.events, "ACQ") == 0 && ls->phase == kRealityClientPhaseRealityActive &&
                      ls->handoff_ack_authenticated && ls->handoff_confirm_sent && ls->c2s_send_seq == 3 &&
                      ls->s2c_recv_seq == 2 && ! tunnelPayloadPending(fixture.line, true) &&
                      ! tunnelInputHasItem(fixture.reality, fixture.line, false),
                  "ACK must deliver its coalesced tail before queued CONFIRM and application bytes");
    requireClient(tls_ls->resources_released && tls_ls->takeover_phase == 2U && tls_ls->ssl == NULL &&
                      lineCanStartWork(fixture.line, fixture.tls),
                  "authenticated ACK did not release retained TLS exactly once");

    tunnelCloseFrom(fixture.prev, fixture.line);
    requireClient(strcmp(fixture.context.events, "ACQU") == 0,
                  "client authenticated handoff fixture did not close cleanly");
    clientFixtureDestroy(&fixture);
}

typedef enum client_ack_death_point_e
{
    kClientAckDeathDuringConfirm = 0,
    kClientAckDeathDuringPendingFlush,
} client_ack_death_point_t;

static void runClientAckTransitionLineDeath(client_ack_death_point_t death_point, const char *expected_events)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    configureClientAwaitAck(&fixture, true);
    clientFixtureEnableTls13Takeover(&fixture);
    fixture.next->fnPayloadU              = clientNextHandoffPayload;
    fixture.context.expected_control_kind = kRealityV2RecordKindHandoffConfirm;

    if (death_point == kClientAckDeathDuringConfirm)
    {
        fixture.context.kill_on_payload = true;
    }
    else
    {
        fixture.context.advance_kind_after_confirm  = true;
        fixture.context.kill_on_application_payload = true;
        tunnelUpstreamPayload(fixture.reality, fixture.line, clientOneBytePayload(&fixture));
    }

    tunnelDownstreamPayload(fixture.reality, fixture.line, clientBuildHandoffAck(&fixture));
    requireClient(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, expected_events) == 0,
                  "client ACK-transition line death emitted callbacks after teardown");
    clientFixtureDestroy(&fixture);
}

static void testClientAckTransitionLineDeath(void)
{
    runClientAckTransitionLineDeath(kClientAckDeathDuringConfirm, "CD");

    runClientAckTransitionLineDeath(kClientAckDeathDuringPendingFlush, "CQD");
}

static void testClientPreAckSilentFailures(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    configureClientAwaitAck(&fixture, true);
    clientTestAction(fixture.reality, fixture.line, realityclientFailAuthenticated);
    requireClient(strcmp(fixture.context.events, "UD") == 0 && fixture.context.observed_alert == kRealityV2AlertInvalid,
                  "client pre-ACK failure emitted a simulated Reality alert");
    clientFixtureDestroy(&fixture);

    clientFixturePending(&fixture);
    configureClientAwaitAck(&fixture, true);
    tunnelCloseFrom(fixture.next, fixture.line);
    requireClient(strcmp(fixture.context.events, "D") == 0,
                  "client pre-ACK wire finish reflected a callback to the wire");
    clientFixtureDestroy(&fixture);
}

static void testClientRequestLineDeath(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    configureClientAwaitAck(&fixture, false);
    fixture.next->fnPayloadU              = clientNextHandoffPayload;
    fixture.context.expected_control_kind = kRealityV2RecordKindHandoffRequest;
    fixture.context.kill_on_payload       = true;
    requireClient(realityclientSendHandoffControl(fixture.reality, fixture.line, kRealityV2RecordKindHandoffRequest) &&
                      ! lineIsAlive(fixture.line),
                  "request submission did not settle the wire's refusal");
    requireClient(strcmp(fixture.context.events, "RD") == 0, "client request line-death callback ordering changed");
    clientFixtureDestroy(&fixture);
}

static sbuf_t *clientRepeatedPayload(client_lifecycle_fixture_t *fixture, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(fixture->pool, length, 0);
    sbufSetLength(buf, length);
    memorySet(sbufGetMutablePtr(buf), 0x5a, length);
    return buf;
}

static void testClientEarlyPlaintextBounds(void)
{
    for (unsigned by_charge = 0; by_charge < 2; ++by_charge)
    {
        client_lifecycle_fixture_t fixture;
        clientFixturePending(&fixture);
        realityclient_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
        ls->phase                  = kRealityClientPhaseTlsHandshake;
        ls->session_keys_ready     = false;
        const size_t count         = 64;
        const size_t overhead      = tunnelQueuedEventSize() + sizeof(sbuf_t) + kSbufAllocationAlignment;
        size_t       remaining     = kLinePayloadLimit - count * overhead;
        for (size_t i = 0; i < count; ++i)
        {
            size_t capacity = (remaining / (count - i)) & ~(size_t) kCpuLineCacheSizeMin1;
            remaining -= capacity;
            sbuf_t *buf = sbufCreate(capacity);
            sbufSetLength(buf, by_charge ? 0 : capacity);
            tunnelUpstreamPayload(fixture.reality, fixture.line, buf);
        }
        buffer_budget_cost_t usage = lineQueuedCost(fixture.line, true);
        requireClient(! remaining && usage.charge == kLinePayloadLimit &&
                          (by_charge ? ! usage.bytes : usage.bytes > (2U << 20)) &&
                          lineCanStartWork(fixture.line, fixture.reality) &&
                          tunnelReceiverPayloadPending(fixture.reality, fixture.line, true),
                      "Reality exact shared queue charge or payload count changed");
        requireClient(fixture.context.events_len == 0, "Reality sent early plaintext before TLS completion");
        tunnelDownstreamEst(fixture.reality, fixture.line);
        tunnelDownstreamEst(fixture.reality, fixture.line);
        requireClient(strcmp(fixture.context.events, "EE") == 0 && ls->phase == kRealityClientPhaseTlsHandshake,
                      "Reality lost a transport Est or started takeover during the handshake");
        tunnelUpstreamPayload(fixture.reality, fixture.line, clientOneBytePayload(&fixture));
        requireClient(! lineIsAlive(fixture.line) && fixture.line->aborting &&
                          ! lineQueuedCost(fixture.line, true).charge && strcmp(fixture.context.events, "EE") == 0,
                      "Reality early plaintext overflow leaked charges or sent Finish");
        clientFixtureDestroy(&fixture);
    }
}

static void testClientTransportEstClose(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    realityclient_lstate_t *ls  = lineGetState(fixture.line, fixture.reality);
    ls->phase                   = kRealityClientPhaseTlsHandshake;
    ls->session_keys_ready      = false;
    fixture.context.kill_on_est = true;
    tunnelDownstreamEst(fixture.reality, fixture.line);
    requireClient(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "EU") == 0,
                  "Reality transport Est close waited for ACK or emitted a final alert");
    clientFixtureDestroy(&fixture);
}

static void testClientCompletionWaitsForResume(unsigned mode)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    realityclient_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    ls->phase                  = kRealityClientPhaseTlsHandshake;
    ls->session_keys_ready     = false;
    ls->handoff_confirm_sent   = false;
    ls->c2s_send_seq           = 0;
    ls->s2c_recv_seq           = 0;
    uint8_t expected[32770];
    memorySet(expected, 'A', 32768);
    expected[32768]                             = 'B';
    expected[32769]                             = 'C';
    fixture.context.expected_application        = expected;
    fixture.context.expected_application_length = sizeof(expected);
    sbuf_t *head                                = bufferpoolGetBestFit(fixture.pool, 32768, 0);
    sbufSetLength(head, 32768);
    sbufWrite(head, expected, 32768);
    tunnelUpstreamPayload(fixture.reality, fixture.line, head);
    tunnelUpstreamPayload(fixture.reality, fixture.line, clientBufferFromBytes(&fixture, expected + 32768, 1));
    tunnelDownstreamEst(fixture.reality, fixture.line);
    tunnelHoldPressure(fixture.reality->next, fixture.line, true);
    tunnelHoldPressure(fixture.reality->next, fixture.line, true);
    requireClient(strcmp(fixture.context.events, "E") == 0 &&
                      tunnelReceiverPayloadPending(fixture.reality, fixture.line, true) &&
                      fixture.context.read_retries == 0 && tunnelInputHeld(fixture.reality, fixture.line, true) &&
                      tunnelConsumerPaused(fixture.reality, fixture.line, true),
                  "Reality lost its plaintext hold during repeated consumer pressure");

    tunnelHoldPressure(fixture.prev, fixture.line, false);
    clientFixtureEnableTls13Takeover(&fixture);
    fixture.next->fnPayloadU              = clientNextHandoffPayload;
    fixture.context.expected_control_kind = kRealityV2RecordKindHandoffRequest;
    tunnelDownstreamEst(fixture.tls, fixture.line);
    requireClient(ls->phase == kRealityClientPhaseTls13AwaitAck && ls->session_keys_ready &&
                      ! tunnelConsumerPaused(fixture.next, fixture.line, false) &&
                      strcmp(fixture.context.events, "ER") == 0 &&
                      tunnelReceiverPayloadPending(fixture.reality, fixture.line, true),
                  "Reality completion hook failed to bind TLS or released pre-ACK plaintext");
    if (mode == 3)
        tunnelReleaseInput(fixture.prev, fixture.line, false);
    fixture.context.expected_control_kind          = kRealityV2RecordKindHandoffConfirm;
    fixture.context.advance_kind_after_confirm     = true;
    fixture.context.active_overflow_mode           = (mode == 4 || mode == 5) ? mode - 3 : 0;
    fixture.context.pause_and_reenter_application  = (mode < 4 && mode != 1) || mode == 6;
    fixture.context.resume_consumer_on_application = mode == 6;
    fixture.context.kill_on_application_payload    = mode == 1;
    fixture.context.finish_on_source_resume        = mode == 2;
    fixture.context.repause_on_source_resume       = mode == 3;
    tunnelDownstreamPayload(fixture.reality, fixture.line, clientBuildHandoffAck(&fixture));
    requireClient(strcmp(fixture.context.events, "ERC") == 0 &&
                      tunnelConsumerPaused(fixture.next, fixture.line, false) == (mode != 3) &&
                      tunnelReceiverPayloadPending(fixture.reality, fixture.line, true) &&
                      fixture.context.read_retries == 0,
                  "Reality failed to send CONFIRM or sent application bytes through wire pressure");
    tunnelReleaseInput(fixture.reality->next, fixture.line, true);
    if (mode == 1)
    {
        requireClient(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "ERCQD") == 0,
                      "Reality wire Finish leaked a later plaintext record");
    }
    else if (mode == 4 || mode == 5)
    {
        requireClient(! lineIsAlive(fixture.line) && fixture.line->aborting &&
                          strcmp(fixture.context.events, "ERCQ") == 0 &&
                          fixture.context.received_application_length == kRealityV2MaxPlaintextFragment,
                      "oversized nested plaintext did not stop subsequent records");
    }
    else
    {
        if (mode != 6)
        {
            /* The hold is visible during A. B and the nested C wait at
             * the Reality gate until the receiver releases it. */
            requireClient(strcmp(fixture.context.events, "ERCQQ") == 0 &&
                              tunnelConsumerPaused(fixture.reality, fixture.line, true) &&
                              fixture.context.read_retries == 0 &&
                              tunnelReceiverPayloadPending(fixture.reality, fixture.line, true),
                          "a delivered Pause failed to stop later plaintext input");
            tunnelReleaseInput(fixture.reality->next, fixture.line, true);
        }
        requireClient(fixture.context.read_retries == 1 &&
                          fixture.context.received_application_length == sizeof(expected) &&
                          ! tunnelPayloadPending(fixture.line, true),
                      "Reality lost plaintext or repeated source release");
        if (mode == 2)
        {
            requireClient(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "ERCQQQQU") == 0,
                          "Reality source Resume close accessed destroyed state");
        }
        else
        {
            requireClient(ls->phase == kRealityClientPhaseRealityActive &&
                              ! tunnelInputGated(fixture.reality, fixture.line, true) &&
                              ! tunnelInputReleasing(fixture.reality, fixture.line, true) &&
                              tunnelConsumerPaused(fixture.prev, fixture.line, true) == (mode == 3),
                          "source Resume overwrote renewed consumer pressure");
            tunnelReleaseInput(fixture.reality->next, fixture.line, true);
            requireClient(fixture.context.read_retries == (mode == 3 ? 2U : 1U) &&
                              strcmp(fixture.context.events, "ERCQQQQ") == 0,
                          "Reality repeated a read retry or the completed plaintext drain");
            tunnelCloseFrom(fixture.prev, fixture.line);
        }
    }
    clientFixtureDestroy(&fixture);
}

static input_result_t clientReenterDirectSend(tunnel_t *t, line_t *l, input_t *input)
{
    client_lifecycle_context_t *context = clientContext(t);
    clientNextHandoffPayload(t, l, input);
    if (context->received_application_length == kRealityV2MaxPlaintextFragment)
    {
        sbuf_t *nested = bufferpoolGetSmallBuffer(context->pool);
        sbufSetLength(nested, 1);
        sbufWriteUI8(nested, 'B');
        tunnelUpstreamPayload(context->reality, l, nested);
    }
    return kInputReady;
}

static void testClientDirectSendReentry(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixtureInitialize(&fixture);
    fixture.next->fnPayloadU = clientReenterDirectSend;

    uint8_t expected[2 * kRealityV2MaxPlaintextFragment + 1];
    memorySet(expected, 0x5a, sizeof(expected) - 1);
    expected[sizeof(expected) - 1]              = 'B';
    fixture.context.expected_application        = expected;
    fixture.context.expected_application_length = sizeof(expected);
    tunnelDownstreamEst(fixture.reality, fixture.line);
    tunnelUpstreamPayload(fixture.reality, fixture.line, clientRepeatedPayload(&fixture, sizeof(expected) - 1));
    tunnelDownstreamEst(fixture.reality, fixture.line);
    requireClient(wloopProcessEvents(fixture.worker.loop, 0) >= 0, "settle direct pressure");

    requireClient(strcmp(fixture.context.events, "EQQQE") == 0 &&
                      fixture.context.received_application_length == sizeof(expected) &&
                      fixture.context.read_retries == 0 && ! tunnelInputGated(fixture.reality, fixture.line, true) &&
                      ! tunnelInputReleasing(fixture.reality, fixture.line, true) &&
                      ! tunnelPayloadPending(fixture.line, true),
                  "direct send lost nested input or reintroduced a startup hold");
    tunnelCloseFrom(fixture.prev, fixture.line);
    clientFixtureDestroy(&fixture);
}

static void testClientRecordRefusal(void)
{
    testCaseSet("RealityClient aborts when it cannot build an application record");
    uint8_t expected[2 * kRealityV2MaxPlaintextFragment];
    memorySet(expected, 0x5a, sizeof(expected));
    for (unsigned available = 0; available < 2; ++available)
    {
        client_lifecycle_fixture_t fixture;
        clientFixtureInitialize(&fixture);
        fixture.next->fnPayloadU = clientNextHandoffPayload;
        /* Leave zero or one usable record number for a two-record write. */
        realityclient_lstate_t *ls                  = lineGetState(fixture.line, fixture.reality);
        ls->c2s_send_seq                            = UINT64_MAX - available;
        fixture.context.wire_sequence               = ls->c2s_send_seq;
        fixture.context.expected_application        = expected;
        fixture.context.expected_application_length = sizeof(expected);
        tunnelNextUpstreamPayload(fixture.prev, fixture.line, clientRepeatedPayload(&fixture, sizeof(expected)));

        requireClient(fixture.context.received_application_length == available * kRealityV2MaxPlaintextFragment,
                      "wrong client payload length before record refusal");
        requireClient(! lineIsAlive(fixture.line) && fixture.line->aborting &&
                          strcmp(fixture.context.events, available ? "Q" : "") == 0,
                      "client record refusal must abort without Finish");
        clientFixtureDestroy(&fixture);
    }
}

static void testClientSourcePauseClose(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixtureInitializeWithPoolSizes(&fixture, 8192, MEDIUM_BUFFER_SIZE_RAM_HIGH, 1024, kClientFinishOnPause);
    requireClient(lineHasCloseDeadline(fixture.line) &&
                      tunnelReceiverPayloadPending(fixture.reality, fixture.line, true) &&
                      ! lineRunnableEventCount(fixture.line) && ! fixture.context.events_len,
                  "Reality source Finish crossed blocked plaintext");
    clientFixtureEnableTls13Takeover(&fixture);
    fixture.next->fnPayloadU              = clientNextHandoffPayload;
    fixture.context.expected_control_kind = kRealityV2RecordKindHandoffRequest;
    tunnelDownstreamEst(fixture.tls, fixture.line);
    fixture.context.expected_control_kind      = kRealityV2RecordKindHandoffConfirm;
    fixture.context.advance_kind_after_confirm = true;
    /* TLS can own the last application record after the Reality slot has
     * retired. Authenticate it with the peer's copy of this session. */
    const realityclient_lstate_t *ls   = lineGetState(fixture.line, fixture.reality);
    realityclient_lstate_t        peer = {.tls_version = ls->tls_version, .record_profile = ls->record_profile};
    memoryCopy(peer.session_id, ls->session_id, sizeof(peer.session_id));
    memoryCopy(peer.c2s_key, ls->c2s_key, sizeof(peer.c2s_key));
    memoryCopy(peer.c2s_iv, ls->c2s_iv, sizeof(peer.c2s_iv));
    fixture.context.peer_session                = &peer;
    const uint8_t expected                      = 'B';
    fixture.context.expected_application        = &expected;
    fixture.context.expected_application_length = 1;
    tunnelDownstreamPayload(fixture.reality, fixture.line, clientBuildHandoffAck(&fixture));
    requireClient(! lineIsAlive(fixture.line) && ! fixture.context.read_retries &&
                      fixture.context.received_application_length == 1 && strcmp(fixture.context.events, "RCQU") == 0,
                  "Reality source Finish lost plaintext or reflected Resume");
    clientFixtureDestroy(&fixture);
}

static void testClientIndependentStartupClose(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    fixture.next->fnPayloadU   = clientNextHandoffPayload;
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, clientOneBytePayload(&fixture));
    tunnelCloseFrom(fixture.prev, fixture.line);
    /* The observed line remains allocated. The protocol state can be
     * gone when an independent gate release returns from replay. */
    tunnelStartupOpen(fixture.reality, fixture.line, false);
    requireClient(! lineIsAlive(fixture.line) && ! fixture.context.read_retries &&
                      ! stringCompare(fixture.context.events, "QU"),
                  "independent startup lost final input or resumed a departed source");
    clientFixtureDestroy(&fixture);
}

static input_result_t clientNextNestedWire(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf     = inputTake(input);
    client_lifecycle_context_t *context = clientContext(t);
    clientEvent(context, 'Q');
    lineReuseBuffer(l, buf);
    sbuf_t *nested       = context->nested_wire;
    context->nested_wire = NULL;
    if (nested != NULL)
        tunnelDownstreamPayload(context->reality, l, nested);
    return kInputReady;
}

static void testClientTls12CoalescedWireBeforeReentrantReply(void)
{
    client_lifecycle_fixture_t fixture;
    clientFixturePending(&fixture);
    realityclient_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    ls->phase                  = kRealityClientPhaseTlsHandshake;
    ls->session_keys_ready     = false;

    tunnelDownstreamEst(fixture.reality, fixture.line);
    tunnelUpstreamPayload(fixture.reality, fixture.line, clientOneBytePayload(&fixture));
    clientFixtureEnableTlsTakeover(&fixture, 0, kRealityV2Tls12);

    tlsclient_handshake_binding_t binding = {0};
    requireClient(tlsclientTunnelGetHandshakeBinding(fixture.tls, fixture.line, &binding) &&
                      binding.tls_version == kRealityV2Tls12 && binding.tls12_sequences_valid,
                  "TLS 1.2 handoff fixture has no validated binding");
    reality_v2_handshake_binding_t reality_binding = {0};
    memoryCopy(reality_binding.client_random, binding.client_random, sizeof(binding.client_random));
    memoryCopy(reality_binding.server_random, binding.server_random, sizeof(binding.server_random));
    reality_binding.tls_version            = binding.tls_version;
    reality_binding.cipher_suite           = binding.cipher_suite;
    reality_v2_session_material_t material = {0};
    realityclient_tstate_t       *ts       = tunnelGetState(fixture.reality);
    requireClient(realityV2SelectRecordProfile(binding.tls_version, binding.cipher_suite, &ls->record_profile) &&
                      realityV2DeriveSessionMaterial(ts->root_key, &reality_binding, &material),
                  "TLS 1.2 handoff fixture could not prepare peer records");
    memoryCopy(ls->session_id, material.session_id, sizeof(ls->session_id));
    memoryCopy(ls->s2c_key, material.s2c_key, sizeof(ls->s2c_key));
    memoryCopy(ls->s2c_iv, material.s2c_iv, sizeof(ls->s2c_iv));
    const uint8_t application = 0x5a;
    sbuf_t       *older       = buildClientInboundRecord(
        &fixture, kRealityV2Tls12, &ls->record_profile, kRealityV2RecordKindApplicationData, &application, 1, 0);
    fixture.context.nested_wire = buildClientInboundRecord(
        &fixture, kRealityV2Tls12, &ls->record_profile, kRealityV2RecordKindApplicationData, &application, 1, 1);
    fixture.tls->fnPayloadD  = clientTlsReadyWithTail;
    fixture.next->fnPayloadU = clientNextNestedWire;
    tunnelDownstreamPayload(fixture.tls, fixture.line, older);
    requireClient(lineIsAlive(fixture.line) && ls->phase == kRealityClientPhaseRealityActive && ls->s2c_recv_seq == 2 &&
                      strcmp(fixture.context.events, "EAQA") == 0 &&
                      ! tunnelInputHasItem(fixture.reality, fixture.line, false) && fixture.context.nested_wire == NULL,
                  "TLS 1.2 handoff let a reentrant reply overtake coalesced wire input");
    tunnelCloseFrom(fixture.prev, fixture.line);
    clientFixtureDestroy(&fixture);
}

static void testClientTruncatedRecord(void)
{
    const uint8_t              prefix[] = {0x17, 0x03};
    client_lifecycle_fixture_t fixture;
    clientFixtureInitialize(&fixture);
    requireClient(
        clientSubmitInbound(fixture.reality, fixture.line, clientBufferFromBytes(&fixture, prefix, sizeof(prefix))) &&
            tunnelInputBytes(fixture.reality, fixture.line, false) == sizeof(prefix),
        "client did not retain a partial record");
    tunnelCloseFrom(fixture.next, fixture.line);
    requireClient(fixture.line->aborting && ! fixture.context.events_len &&
                      ! tunnelInputHasItem(fixture.reality, fixture.line, false),
                  "client accepted or leaked a partial record at EOF");
    clientFixtureDestroy(&fixture);
}

static void testClientPrivateTlsOwnership(void)
{
    testCaseSet("RealityClient private TLS settings and takeover rollback");
    const uint32_t         saved_workers = GSTATE.workers_count;
    test_worker_registry_t registry      = {0};
    GSTATE.workers_count                 = 1;
    testWorkerRegistryInstall(&registry);

    node_t client    = nodeRealityClientGet();
    client.name      = (char *) "client";
    client.next      = (char *) "wire";
    client.hash_name = calcHashBytes(client.name, stringLength(client.name));
    client.hash_next = calcHashBytes(client.next, stringLength(client.next));
    client.node_settings_json =
        cJSON_Parse("{\"sni\":\"tls.integration.test\",\"verify\":false,\"password\":\"p\",\"kdf-iterations\":1,"
                    "\"fragment\":{\"mode\":\"counter\",\"count\":1,\"cuts\":[[250,0,100]]}}");
    requireClient(client.node_settings_json != NULL && nodemanagerCreateTunnelInstance(&client),
                  "RealityClient with nested fragment helper failed to initialize");
    const realityclient_tstate_t *ts = tunnelGetState(client.instance);
    requireClient(ts->tls_node.instance != NULL && ts->tls_node.instance->node == &ts->tls_node &&
                      ts->tls_node.node_settings_json == client.node_settings_json,
                  "private TLS must borrow the client settings");
    const tlsclient_tstate_t *tls      = tunnelGetState(ts->tls_node.instance);
    const cJSON              *fragment = cJSON_GetObjectItemCaseSensitive(client.node_settings_json, "fragment");
    requireClient(tls->fragment_node.instance != NULL && cJSON_IsObject(tls->fragment_node.node_settings_json) &&
                      tls->fragment_node.node_settings_json != fragment,
                  "private fragment helper must own its settings");
    client.instance->onDestroy(client.instance, wwLifecycleStartupRollback());
    client.instance = NULL;

    /* A valid TLS delay refuses takeover after both private children exist. */
    cJSON *shaping = cJSON_Parse("{\"scope\":{\"first-application-records\":1},"
                                 "\"outcomes\":[{\"probability\":100,\"delay\":{\"probability\":100,\"ms\":1}}]}");
    requireClient(shaping != NULL && cJSON_AddItemToObject(client.node_settings_json, "tls13-record-shaping", shaping),
                  "could not add the TLS delay to the original client settings");
    requireClient(! nodemanagerCreateTunnelInstance(&client) && client.instance == NULL,
                  "failed TLS takeover published an instance");
    cJSON_Delete(client.node_settings_json);
    memoryFree(client.type);
    testWorkerRegistryRestore(&registry);
    GSTATE.workers_count = saved_workers;
}

void realityTestClientCloseLifecycle(void)
{
    testClientPrivateTlsOwnership();
    testCaseSet("RealityClient close lifecycle");
    testClientTruncatedRecord();
    testClientTls12CoalescedWireBeforeReentrantReply();
    client_lifecycle_fixture_t fixture;
    clientFixtureInitialize(&fixture);
    tunnelCloseFrom(fixture.prev, fixture.line);
    requireClient(strcmp(fixture.context.events, "U") == 0, "source Finish must propagate to the wire");
    clientFixtureDestroy(&fixture);
    runClientScenario(clientPeerClose, "UD", false);
    runClientScenario(clientPeerFatal, "UD", false);
    clientFixtureInitialize(&fixture);
    tunnelCloseFrom(fixture.next, fixture.line);
    requireClient(strcmp(fixture.context.events, "D") == 0, "wire Finish must propagate to the source");
    clientFixtureDestroy(&fixture);
    runClientScenario(realityclientFailAuthenticated, "PUD", false);
    runClientScenario(realityclientFailAuthenticated, "PD", true);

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
        runClientFragmentedAlert(versions[i], &profiles[i]);
        testClientCoalescedRecords(versions[i], &profiles[i], false);
        testClientCoalescedRecords(versions[i], &profiles[i], true);
    }
    testClientEarlyPlaintextBounds();
    testClientTransportEstClose();
    testClientSourcePauseClose();
    testClientIndependentStartupClose();
    testClientDirectSendReentry();
    testClientCompletionWaitsForResume(0);
    testClientCompletionWaitsForResume(1);
    testClientCompletionWaitsForResume(2);
    testClientCompletionWaitsForResume(3);
    testClientCompletionWaitsForResume(4);
    testClientCompletionWaitsForResume(5);
    testClientCompletionWaitsForResume(6);
    testClientTerminalReentry();
    testClientOwnerFinishDuringFinalPayload();
    testClientFastRandomIsIndependentOfOsProvider();
    testClientHandoffRequestAndQueue();
    testClientFailedAckDelegatesOriginalCoverRecord();
    testClientRequestedKeyUpdateResponsePrecedesConfirm(false);
    testClientRequestedKeyUpdateResponsePrecedesConfirm(true);
    testClientFragmentedTicketsThenCoalescedAck();
    testClientAckCoalescedApplicationCompletesHandoff();
    testClientAckTransitionLineDeath();
    testClientConfirmEstAndFlushOrdering();
    testClientPreAckSilentFailures();
    testClientRequestLineDeath();
}

static input_result_t clientSizingCapture(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf        = inputTake(input);
    client_lifecycle_context_t *context    = clientContext(t);
    realityclient_lstate_t  *ls         = lineGetState(l, context->reality);
    const uint8_t           *record     = sbufGetRawPtr(buf);
    uint32_t                 record_len = sbufGetLength(buf);
    requireClient(record_len >= kRealityV2TlsRecordHeaderSize, "client sizing capture received a truncated TLS record");
    buffer_pool_fit_t expected;
    requireClient(
        bufferpoolQueryBestFit(context->pool, record_len, bufferpoolGetLargeBufferPadding(context->pool), &expected) &&
            sbufGetAllocationCharge(buf) == expected.allocation_charge && sbufGetHeadroom(buf) >= expected.left_padding,
        "client record skipped its smallest eligible padded buffer tier");

    reality_v2_record_descriptor_t descriptor;
    requireClient(realityV2BuildRecordDescriptor(
                      ls->tls_version, &ls->record_profile, kRealityV2RecordKindApplicationData, &descriptor),
                  "client sizing descriptor construction failed");
    uint32_t chunk_len = (uint32_t) min(context->expected_application_length - context->received_application_length,
                                        (size_t) kRealityV2MaxPlaintextFragment);
    reality_v2_record_layout_t layout;
    requireClient(realityV2CalculateDescriptorLayout(&descriptor, chunk_len, &layout) &&
                      record_len == kRealityV2TlsRecordHeaderSize + layout.wire_body_len &&
                      record[0] == descriptor.outer_content_type && record[1] == 0x03 && record[2] == 0x03 &&
                      ((((uint32_t) record[3] << 8) | record[4]) == layout.wire_body_len),
                  "client sizing capture observed the wrong native record body length");
    requireClient(context->record_count < 3, "client sizing capture emitted too many records");

    const uint8_t *visible_prefix = record + kRealityV2TlsRecordHeaderSize;
    if (descriptor.profile.profile_id == kRealityV2RecordProfileTls12Gcm)
    {
        requireClient(realityV2ReadBe64(visible_prefix) == 10U + context->record_count,
                      "client sizing GCM explicit nonce did not continue the TLS sequence");
    }
    const uint8_t *ciphertext     = visible_prefix + descriptor.visible_prefix_len;
    uint32_t       ciphertext_len = layout.wire_body_len - descriptor.visible_prefix_len;
    uint8_t        nonce[kRealityV2IvSize];
    uint8_t        aad[kRealityV2RecordAadMaxSize];
    uint8_t        inner[kRealityV2MaxPlaintextFragment + kRealityV2TagSize + 1];
    size_t         aad_len = 0;
    realityV2BuildNonce(ls->c2s_iv, context->record_count, nonce);
    requireClient(realityV2BuildRecordAad(&descriptor,
                                          kRealityV2DirectionClientToServer,
                                          context->record_count,
                                          ls->session_id,
                                          record,
                                          visible_prefix,
                                          descriptor.visible_prefix_len,
                                          aad,
                                          &aad_len) &&
                      wCryptoChaCha20Poly1305Decrypt(
                          inner, sizeof(inner), ciphertext, ciphertext_len, aad, aad_len, nonce, ls->c2s_key) ==
                          kWCryptoOk,
                  "client sizing record failed to decrypt");
    uint32_t payload_offset;
    uint32_t payload_len;
    requireClient(realityV2ValidateInnerPlaintext(
                      &descriptor, inner, ciphertext_len - kRealityV2TagSize, &payload_offset, &payload_len) &&
                      payload_len == chunk_len &&
                      memcmp(inner + payload_offset,
                             context->expected_application + context->received_application_length,
                             payload_len) == 0,
                  "client sizing record did not recover the original plaintext chunk");

    context->received_application_length += payload_len;
    ++context->record_count;
    bufferpoolReuseBuffer(context->pool, buf);
    if (context->kill_on_payload)
    {
        tunnelCloseFrom(t, l);
    }
    return kInputReady;
}

static void runClientSizingCase(uint16_t tls_version, const reality_v2_record_profile_t *profile, uint32_t input_len,
                                bool kill_after_first_record)
{
    client_lifecycle_fixture_t fixture;
    clientFixtureInitializeWithPoolSizes(
        &fixture, LARGE_BUFFER_SIZE_RAM_LOW, MEDIUM_BUFFER_SIZE_RAM_LOW, SMALL_BUFFER_SIZE, kClientActive);
    fixture.next->fnPayloadU = clientSizingCapture;
    configureClientProfile(&fixture, tls_version, profile);
    realityclient_lstate_t *ls    = lineGetState(fixture.line, fixture.reality);
    ls->handoff_ack_authenticated = tls_version == kRealityV2Tls13;
    ls->handoff_confirm_sent      = tls_version == kRealityV2Tls13;
    ls->tls12_next_write_sequence = 10;

    sbuf_t  *input    = bufferpoolGetBestFit(fixture.pool, input_len, 0);
    uint8_t *expected = memoryAllocate(input_len);
    for (uint32_t i = 0; i < input_len; ++i)
    {
        expected[i] = (uint8_t) (i * 29U + 7U);
    }
    sbufSetLength(input, input_len);
    sbufWrite(input, expected, input_len);

    client_lifecycle_context_t *context  = &fixture.context;
    context->expected_application        = expected;
    context->expected_application_length = input_len;
    context->kill_on_payload             = kill_after_first_record;
    tunnelUpstreamPayload(fixture.reality, fixture.line, input);

    if (kill_after_first_record)
    {
        requireClient(! lineIsAlive(fixture.line) && strcmp(context->events, "D") == 0 && context->record_count == 1 &&
                          context->received_application_length == kRealityV2MaxPlaintextFragment,
                      "client sizing sender did not stop immediately when the line died");
    }
    else
    {
        const uint32_t expected_records =
            (input_len + kRealityV2MaxPlaintextFragment - 1U) / kRealityV2MaxPlaintextFragment;
        requireClient(lineIsAlive(fixture.line) && context->record_count == expected_records &&
                          context->received_application_length == input_len && context->read_retries == 0,
                      "client sizing sender emitted the wrong chunk sequence or paused a direct write");
        tunnelCloseFrom(fixture.prev, fixture.line);
    }

    memoryFree(expected);
    clientFixtureDestroy(&fixture);
}

void realityTestClientRecordSizing(void)
{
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
            runClientSizingCase(profiles[i].tls_version, &profiles[i].profile, input_lengths[j], false);
        }
        runClientSizingCase(profiles[i].tls_version, &profiles[i].profile, 32768, true);
    }
    testClientRecordRefusal();
}
