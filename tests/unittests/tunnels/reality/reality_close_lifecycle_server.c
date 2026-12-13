/*
 * Covers: Uses synchronous fake neighbors to verify server/fatal Payload-before-Finish ordering, no
 * reflection toward a finished side, raw-Finish behavior, Reality-owned cleanup after line death during
 * final Payload, and fatal no-response/dominance behavior. Every record profile covers fragmented and
 * coalesced alerts. A client consumes server `close_notify` without replying and immediately closes both
 * sides even when the fake peer supplies no FIN. Generic first-alert authorization uses a fatal record;
 * Pending/Visitor/destination teardown remains free of synthetic alerts. The same fixture injects `1`,
 * `16383`, `16384`, `16385`, `32768`, and `32769` byte callbacks through both real send helpers for
 * every profile, decrypts/reassembles every record, checks exact native body lengths, and proves
 * re-entrant line death stops a multi-record send after the transferred record. A real BoringSSL TLS 1.3
 * client Finished fixture verifies that the one-shot pre-request cover allowance is initialized only
 * after TLS 1.3 key derivation, consumed before re-entrant destination forwarding, never reset, and
 * leaves the minimum configured sniffing budget available for later failed candidates; TLS 1.2
 * accounting remains unchanged. Reentrant callbacks check the order of application and visitor
 * bytes and the transfer of Pause, Resume and Est across branch changes.
 * Setup: Auxiliary translation unit; linked into its owning suite with the same feature/seam
 * definitions. The suite driver owns initialization and teardown.
 * Cases: testServerCoalescedRecords, testServerTerminalReentry, testServerUnauthenticatedCloseModes,
 * testServerProgressiveVisitorPrefixForwarding, testServerPendingPrefixFlushesBeforeFinish,
 * testServerPendingFinishReentryAndOwnership, testServerSensitiveModesDoNotFlushPendingBytes,
 * testServerFastRandomIsIndependentOfOsProvider; the driver lists the remaining cases
 * CTest: waterwall.reality_close_lifecycle_unit
 * Organization: The server handshake, authorization and terminal callbacks share one synchronous
 * neighbor/line fixture. The opposite side uses a separate translation unit, preserving its structure
 * header and seam isolation.
 */
#include "RealityServer/structure.h"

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
    char           events[64];
    size_t         events_len;
    bool           kill_on_payload;
    bool           finish_on_destination_payload;
    bool           kill_on_cover_payload;
    bool           finish_on_final_cover;
    bool           kill_on_ack_payload;
    bool           expect_authorization_destination_finish;
    bool           finish_on_protected_init;
    bool           pause_on_protected_init;
    bool           finish_on_protected_payload;
    bool           inject_destination_callbacks_on_ack;
    bool           inject_destination_callbacks_on_payload;
    bool           require_allowance_consumed_on_destination_payload;
    bool           reenter_peer_close;
    bool           send_data_after_close;
    bool           frontend_paused;
    bool           confirm_on_ack;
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
    reality_fixture_line_pool_t lines;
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
    tunnelNextUpStreamFinish(context->reality->prev, l);
    lineDestroy(l);
}

static void serverInjectDestinationDownstreamCallbacks(server_lifecycle_context_t *context, line_t *l)
{
    sbuf_t *payload = bufferpoolGetSmallBuffer(context->pool);
    payload         = sbufReserveSpace(payload, 1);
    sbufSetLength(payload, 1);
    sbufGetMutablePtr(payload)[0] = 0xd7;

    realityserverTunnelDownStreamPayload(context->reality, l, payload);
    realityserverTunnelDownStreamPause(context->reality, l);
    realityserverTunnelDownStreamResume(context->reality, l);
    realityserverTunnelDownStreamEst(context->reality, l);
    realityserverTunnelDownStreamFinish(context->reality, l);
    context->destination_callbacks_injected += 5;
}

static void serverPrevEst(tunnel_t *t, line_t *l)
{
    discard l;
    serverEvent(serverContext(t), 'e');
}

static void serverPrevPause(tunnel_t *t, line_t *l)
{
    discard l;
    server_lifecycle_context_t *context = serverContext(t);
    context->frontend_paused            = true;
    serverEvent(context, 'q');
}

static void serverFrontendConfirm(server_lifecycle_context_t *context, line_t *l)
{
    sbuf_t *confirm           = context->frontend_confirm;
    context->frontend_confirm = NULL;
    requireServer(context->handoff_ack_records == 1 && confirm != NULL &&
                      realityserverProcessUpstream(context->reality, l, confirm),
                  "frontend received Resume before an authenticated ACK");
}

static void serverPrevResume(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    context->frontend_paused            = false;
    serverEvent(context, 's');
    if (context->frontend_confirm != NULL)
        serverFrontendConfirm(context, l);
    if (! context->frontend_paused && context->frontend_application != NULL)
    {
        sbuf_t *application           = context->frontend_application;
        context->frontend_application = NULL;
        requireServer(realityserverProcessUpstream(context->reality, l, application),
                      "server rejected the frontend's first protected payload");
    }
}

static void serverPrevPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    server_lifecycle_context_t *context = serverContext(t);
    realityserver_lstate_t     *ls      = lineGetState(l, context->reality);
    const uint8_t              *record  = sbufGetRawPtr(buf);
    requireServer(sbufGetLength(buf) == (uint32_t) context->expected_alert_body_len + 5U &&
                      record[0] == context->expected_alert_type && record[1] == 0x03 && record[2] == 0x03 &&
                      (((uint16_t) record[3] << 8) | record[4]) == context->expected_alert_body_len,
                  "server final alert has the wrong TLS shape");
    reality_v2_record_descriptor_t descriptor;
    requireServer(realityV2BuildRecordDescriptor(
                      ls->tls_capture.binding.tls_version, &ls->record_profile, kRealityV2RecordKindAlert, &descriptor),
                  "failed to classify server final alert");
    uint32_t       body_len       = ((uint32_t) record[3] << 8) | record[4];
    uint32_t       ciphertext_len = body_len - descriptor.visible_prefix_len;
    const uint8_t *visible_prefix = record + kRealityV2TlsRecordHeaderSize;
    const uint8_t *ciphertext     = visible_prefix + descriptor.visible_prefix_len;
    uint64_t       sequence       = ls->s2c_send_seq - 1;
    uint8_t        nonce[kRealityV2IvSize];
    uint8_t        aad[kRealityV2RecordAadMaxSize];
    uint8_t        inner[64];
    size_t         aad_len = 0;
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

    realityserverTunnelUpStreamPause(context->reality, l);
    realityserverTunnelUpStreamResume(context->reality, l);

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
        realityserverTunnelUpStreamPayload(context->reality, l, late);
    }

    if (context->kill_on_payload)
    {
        tunnelNextUpStreamFinish(t, l);
        lineDestroy(l);
    }
}

static void serverPrevFinish(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    serverEvent(context, 'D');
    lineDestroy(l);
}

static void serverNextFinish(tunnel_t *t, line_t *l)
{
    requireServer(lineIsAlive(l), "borrower received Finish after owner destruction");
    serverEvent(serverContext(t), 'U');
}

static void serverNextPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    server_lifecycle_context_t *context = serverContext(t);
    const uint8_t              *payload = sbufGetRawPtr(buf);
    requireServer(sbufGetLength(buf) == 1 && payload[0] == 0x5a, "server delivered the wrong application payload");
    serverEvent(context, 'A');
    bufferpoolReuseBuffer(context->pool, buf);
    if (context->finish_on_protected_payload)
    {
        context->finish_on_protected_payload = false;
        tunnelPrevDownStreamFinish(t, l);
    }
}

static void serverNextInit(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    requireServer(! lineIsFallback(l) && ! lineHasPeerWriteShutdown(l),
                  "camouflage fallback state reached protected Init");
    serverEvent(context, 'I');
    if (context->pause_on_protected_init)
        realityserverTunnelDownStreamPause(context->reality, l);
    if (context->finish_on_protected_init)
    {
        context->finish_on_protected_init = false;
        tunnelPrevDownStreamFinish(t, l);
    }
}

static void serverNextPause(tunnel_t *t, line_t *l)
{
    discard l;
    serverEvent(serverContext(t), 'p');
}

static void serverNextResume(tunnel_t *t, line_t *l)
{
    discard l;
    serverEvent(serverContext(t), 'r');
}

static wcrypto_status_t serverControlDecrypt(void *context, unsigned char *dst, size_t dst_capacity,
                                             const unsigned char *src, size_t src_len, const unsigned char *ad,
                                             size_t ad_len, const unsigned char *nonce, const unsigned char *key)
{
    discard context;
    return wCryptoChaCha20Poly1305Decrypt(dst, dst_capacity, src, src_len, ad, ad_len, nonce, key);
}

static void serverHandoffPrevPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    server_lifecycle_context_t *context = serverContext(t);
    realityserver_lstate_t     *ls      = lineGetState(l, context->reality);

    if (ls->mode == kRealityServerModeAuthorized && ls->terminal_closing)
    {
        serverPrevPayload(t, l, buf);
        return;
    }
    if (ls->mode != kRealityServerModeHandoffAwaitConfirm)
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
            return;
        }
        if (context->finish_on_final_cover)
        {
            /* The frontend's backpressure reaches the visitor while its final
             * cover record is being delivered. The visitor can close in Pause. */
            realityserverTunnelUpStreamPause(context->reality, l);
            requireServer(! context->finish_on_final_cover, "frontend Pause did not reach the live visitor");
        }
        if (context->request_on_cover_payload != NULL)
        {
            sbuf_t *request                   = context->request_on_cover_payload;
            context->request_on_cover_payload = NULL;
            requireServer(realityserverProcessUpstream(context->reality, l, request),
                          "server rejected re-entrant handoff request");
        }
        if (context->destination_payload_on_cover_payload != NULL)
        {
            sbuf_t *destination_payload                   = context->destination_payload_on_cover_payload;
            context->destination_payload_on_cover_payload = NULL;
            realityserverTunnelDownStreamPayload(context->reality, l, destination_payload);
        }
        return;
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
    if (context->kill_on_ack_payload)
    {
        context->kill_on_ack_payload = false;
        serverKillLineFromPrevious(context, l);
    }
}

static void serverDestinationPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    server_lifecycle_context_t *context = serverContext(t);
    if (context->require_allowance_consumed_on_destination_payload)
    {
        realityserver_lstate_t *ls = lineGetState(l, context->reality);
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
        return;
    }
    if (context->finish_on_destination_payload)
    {
        context->finish_on_destination_payload = false;
        tunnelPrevDownStreamFinish(t, l);
        return;
    }
    if (context->request_on_destination_payload != NULL)
    {
        sbuf_t *request                         = context->request_on_destination_payload;
        context->request_on_destination_payload = NULL;
        requireServer(realityserverProcessUpstream(context->reality, l, request),
                      "server rejected request re-entered by destination payload");
    }
}

static void serverDestinationFinish(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    serverEvent(context, 'F');
    if (context->expect_authorization_destination_finish)
    {
        const realityserver_lstate_t *ls = lineGetState(l, context->reality);
        requireServer(ls->destination_up_finished && ! ls->protected_init_sent,
                      "authorization did not retire the visitor before notifying it");
        context->expect_authorization_destination_finish = false;
    }
}

static void serverDestinationPause(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    if (context->finish_on_final_cover)
    {
        context->finish_on_final_cover = false;
        tunnelPrevDownStreamFinish(t, l);
    }
}

static void serverFixtureAddDestination(server_lifecycle_fixture_t *fixture)
{
    fixture->destination = tunnelCreate(NULL, sizeof(server_lifecycle_context_t *), 0);
    requireServer(fixture->destination != NULL, "failed to create server destination fixture");
    *(server_lifecycle_context_t **) tunnelGetState(fixture->destination) = &fixture->context;
    fixture->destination->fnPayloadU                                      = serverDestinationPayload;
    fixture->destination->fnFinU                                          = serverDestinationFinish;
    fixture->destination->fnPauseU                                        = serverDestinationPause;
    tunnelBindDown(fixture->reality, fixture->destination);

    realityserver_tstate_t *ts = tunnelGetState(fixture->reality);
    realityserver_lstate_t *ls = lineGetState(fixture->line, fixture->reality);
    ts->destination_tunnel     = fixture->destination;
    ls->destination_init_sent  = true;
}

static void serverFixtureInitialize(server_lifecycle_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));

    GSTATE.flag_initialized = true;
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
    GSTATE.workers  = &fixture->worker;
    testWorkerBindWID(0);

    fixture->prev    = tunnelCreate(NULL, sizeof(server_lifecycle_context_t *), 0);
    fixture->reality = tunnelCreate(NULL, sizeof(realityserver_tstate_t), sizeof(realityserver_lstate_t));
    fixture->next    = tunnelCreate(NULL, sizeof(server_lifecycle_context_t *), 0);
    requireServer(fixture->prev != NULL && fixture->reality != NULL && fixture->next != NULL,
                  "failed to create server lifecycle tunnels");
    tunnelBind(fixture->prev, fixture->reality);
    tunnelBind(fixture->reality, fixture->next);
    fixture->reality->fnFinU     = realityserverTunnelUpStreamFinish;
    fixture->reality->fnFinD     = realityserverTunnelDownStreamFinish;
    fixture->reality->fnPayloadU = realityserverTunnelUpStreamPayload;
    fixture->reality->fnPayloadD = realityserverTunnelDownStreamPayload;
    fixture->reality->fnPauseU   = realityserverTunnelUpStreamPause;
    fixture->reality->fnResumeU  = realityserverTunnelUpStreamResume;
    fixture->reality->fnEstD     = realityserverTunnelDownStreamEst;

    fixture->context = (server_lifecycle_context_t) {
        .reality                 = fixture->reality,
        .pool                    = fixture->pool,
        .expected_alert_type     = 0x17,
        .expected_alert_body_len = 19,
    };
    *(server_lifecycle_context_t **) tunnelGetState(fixture->prev) = &fixture->context;
    *(server_lifecycle_context_t **) tunnelGetState(fixture->next) = &fixture->context;
    fixture->prev->fnPayloadD                                      = serverPrevPayload;
    fixture->prev->fnFinD                                          = serverPrevFinish;
    fixture->prev->fnEstD                                          = serverPrevEst;
    fixture->prev->fnPauseD                                        = serverPrevPause;
    fixture->prev->fnResumeD                                       = serverPrevResume;
    fixture->next->fnFinU                                          = serverNextFinish;
    fixture->next->fnPayloadU                                      = serverNextPayload;
    fixture->next->fnInitU                                         = serverNextInit;
    fixture->next->fnPauseU                                        = serverNextPause;
    fixture->next->fnResumeU                                       = serverNextResume;

    fixture->line = realityFixtureCreateLine(&fixture->lines, fixture->reality->lstate_size);

    realityserver_tstate_t *ts = tunnelGetState(fixture->reality);
    ts->algorithm              = kRealityV2AlgorithmChaCha20Poly1305;
    realityserver_lstate_t *ls = lineGetState(fixture->line, fixture->reality);
    realityserverLinestateInitialize(ls, fixture->pool);
    ls->mode                = kRealityServerModeAuthorized;
    ls->protected_init_sent = true;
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

static void serverFixtureDestroy(server_lifecycle_fixture_t *fixture)
{
    realityserver_lstate_t *ls    = lineGetState(fixture->line, fixture->reality);
    const uint8_t          *state = (const uint8_t *) ls;
    for (uint32_t i = 0; i < fixture->reality->lstate_size; ++i)
    {
        requireServer(state[i] == 0, "server terminal path did not zero line state");
    }
    realityFixtureReleaseLine(&fixture->lines, fixture->line);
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

static realityserver_lstate_t *serverFixturePrepareVisitorPending(server_lifecycle_fixture_t *fixture)
{
    serverFixtureInitialize(fixture);
    realityserver_lstate_t *ls = lineGetState(fixture->line, fixture->reality);
    realityserverLinestateDestroy(ls);
    realityserverLinestateInitialize(ls, fixture->pool);
    ls->mode = kRealityServerModePending;
    serverFixtureAddDestination(fixture);
    return ls;
}

static void runServerScenario(void (*action)(tunnel_t *, line_t *), const char *expected, bool kill_on_payload)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    fixture.context.kill_on_payload = kill_on_payload;
    action(fixture.reality, fixture.line);
    if (kill_on_payload)
        requireServer(! lineIsAlive(fixture.line), "wire owner kept its line after refusing the final alert");
    requireServer(strcmp(fixture.context.events, expected) == 0, "server terminal callback ordering mismatch");
    requireServer(strchr(fixture.context.events, 'p') == NULL && strchr(fixture.context.events, 'r') == NULL,
                  "server final alert reflected Pause/Resume toward a terminal side");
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
    serverFixtureInitialize(&fixture);
    prepareServerPendingProfile(&fixture, tls_version, profile);
    uint8_t alert[kRealityV2AlertMessageSize];
    requireServer(realityV2SerializeAlert(kRealityV2AlertBadRecordMac, alert),
                  "failed to serialize first fatal authorization alert");
    sbuf_t *record =
        buildServerInboundRecord(&fixture, tls_version, profile, kRealityV2RecordKindAlert, alert, sizeof(alert), 0);
    requireServer(! realityserverProcessUpstream(fixture.reality, fixture.line, record),
                  "first alert did not terminate the authorized line");
    requireServer(strcmp(fixture.context.events, "IUD") == 0,
                  "first fatal alert did not authorize and close without a response");
    serverFixtureDestroy(&fixture);
}

static void runServerFragmentedAlert(uint16_t tls_version, const reality_v2_record_profile_t *profile)
{
    server_lifecycle_fixture_t template_fixture;
    serverFixtureInitialize(&template_fixture);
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
    realityserverLinestateDestroy(lineGetState(template_fixture.line, template_fixture.reality));
    serverFixtureDestroy(&template_fixture);

    for (uint32_t split = 1; split < whole_len; ++split)
    {
        server_lifecycle_fixture_t fixture;
        serverFixtureInitialize(&fixture);
        prepareServerPendingProfile(&fixture, tls_version, profile);
        reality_v2_record_descriptor_t descriptor;
        reality_v2_record_layout_t     layout;
        requireServer(realityV2BuildRecordDescriptor(tls_version, profile, kRealityV2RecordKindAlert, &descriptor) &&
                          realityV2CalculateDescriptorLayout(&descriptor, sizeof(alert), &layout),
                      "failed to restore fragmented server alert shape");
        fixture.context.expected_alert_type     = descriptor.outer_content_type;
        fixture.context.expected_alert_body_len = (uint16_t) layout.wire_body_len;
        requireServer(
            realityserverProcessUpstream(fixture.reality, fixture.line, serverBufferFromBytes(&fixture, record, split)),
            "server rejected an incomplete alert fragment");
        requireServer(fixture.context.events_len == 0, "server emitted callbacks before the alert was complete");
        requireServer(
            ! realityserverProcessUpstream(
                fixture.reality, fixture.line, serverBufferFromBytes(&fixture, record + split, whole_len - split)),
            "server did not terminate after a complete fragmented alert");
        requireServer(strcmp(fixture.context.events, "IUD") == 0, "server fragmented alert callback ordering mismatch");
        serverFixtureDestroy(&fixture);
    }
}

static void testServerCoalescedRecords(uint16_t tls_version, const reality_v2_record_profile_t *profile,
                                       bool alert_first)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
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
    requireServer(! realityserverProcessUpstream(
                      fixture.reality, fixture.line, serverBufferFromBytes(&fixture, combined, combined_len)),
                  "server did not terminate after a coalesced alert");
    requireServer(strcmp(fixture.context.events, alert_first ? "IUD" : "IAUD") == 0,
                  "server coalesced record behavior mismatch");
    serverFixtureDestroy(&fixture);
}

static void testServerTerminalReentry(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    fixture.context.reenter_peer_close    = true;
    fixture.context.send_data_after_close = true;
    realityserverHandleDownstreamFinish(fixture.reality, fixture.line);
    requireServer(strcmp(fixture.context.events, "PD") == 0, "server terminal re-entry emitted duplicate callbacks");
    requireServer(fixture.context.observed_alert == kRealityV2AlertCloseNotify,
                  "server simultaneous close changed the orderly alert");
    serverFixtureDestroy(&fixture);

    serverFixtureInitialize(&fixture);
    fixture.context.reenter_peer_close = true;
    realityserverFailAuthenticated(fixture.reality, fixture.line);
    requireServer(strcmp(fixture.context.events, "PUD") == 0,
                  "server fatal terminal re-entry emitted duplicate callbacks");
    requireServer(fixture.context.observed_alert == kRealityV2AlertBadRecordMac,
                  "server orderly close displaced an in-progress fatal alert");
    serverFixtureDestroy(&fixture);
}

static void serverDestinationFallbackInit(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    realityserver_lstate_t     *ls      = lineGetState(l, context->reality);
    requireServer(lineIsFallback(l) && ! lineHasPeerWriteShutdown(l) && ls->mode == kRealityServerModePending &&
                      ls->destination_init_sent,
                  "destination Init did not receive initialized fallback state");
    serverEvent(context, 'i');
}

static void serverFallbackPrevFinish(tunnel_t *t, line_t *l)
{
    requireServer(lineHasPeerWriteShutdown(l),
                  "destination half-close lost its peer write-shutdown marker before owner Finish");
    serverPrevFinish(t, l);
}

static void testServerDestinationFallbackLifecycle(void)
{
    for (uint8_t visitor = 0; visitor <= 1; ++visitor)
    {
        server_lifecycle_fixture_t fixture;
        serverFixtureInitialize(&fixture);
        serverFixtureAddDestination(&fixture);
        realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
        realityserverLinestateDestroy(ls);
        fixture.destination->fnInitU        = serverDestinationFallbackInit;
        fixture.prev->fnFinD                = serverFallbackPrevFinish;

        addresscontextSetTransportOffer(lineGetDestinationAddressContext(fixture.line), kAddressContextTransportTcp);
        realityserverTunnelUpStreamInit(fixture.reality, fixture.line);
        requireServer(strcmp(fixture.context.events, "i") == 0, "server did not initialize the destination once");
        if (visitor != 0)
        {
            const uint8_t invalid_tls_prefix = 0x01;
            requireServer(realityserverProcessUpstream(
                              fixture.reality, fixture.line, serverBufferFromBytes(&fixture, &invalid_tls_prefix, 1)) &&
                              ls->mode == kRealityServerModeVisitor && lineIsFallback(fixture.line),
                          "visitor selection lost destination fallback state");
        }

        lineMarkPeerWriteShutdown(fixture.line);
        realityserverTunnelDownStreamFinish(fixture.reality, fixture.line);
        requireServer(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, visitor != 0 ? "iTD" : "iD") == 0,
                      "destination half-close did not finish only toward the owner");
        serverFixtureDestroy(&fixture);
    }
}

static void testServerTls12AuthorizationClearsFallback(const reality_v2_record_profile_t *profile, bool peer_shutdown)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);
    prepareServerPendingProfile(&fixture, kRealityV2Tls12, profile);
    lineMarkFallback(fixture.line);
    if (peer_shutdown)
        lineMarkPeerWriteShutdown(fixture.line);
    fixture.context.expect_authorization_destination_finish = true;

    const uint8_t application = 0x5a;
    requireServer(realityserverProcessUpstream(fixture.reality,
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
                      strcmp(fixture.context.events, "FIA") == 0,
                  "TLS 1.2 authorization did not retire fallback before protected routing");
    realityserverLinestateDestroy(ls);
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
        serverFixtureInitialize(&fixture);
        realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
        ls->mode                   = modes[i];
        ls->protected_init_sent    = false;
        realityserverHandleDownstreamFinish(fixture.reality, fixture.line);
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
                requireServer(
                    realityserverProcessUpstream(fixture.reality,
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
            realityserverHandleUpstreamFinish(fixture.reality, fixture.line);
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

        requireServer(realityserverProcessUpstream(
                          fixture.reality, fixture.line, serverBufferFromBytes(&fixture, plausible_prefix, length)) &&
                          ls->mode == kRealityServerModePending && bufferstreamGetLength(&ls->read_stream) == length &&
                          fixture.context.events_len == 0,
                      "server did not retain a plausible incomplete TLS prefix while open");

        realityserverHandleUpstreamFinish(fixture.reality, fixture.line);
        requireServer(fixture.context.destination_upstream_records == 1 &&
                          fixture.context.matched_destination_payloads == 1 &&
                          strcmp(fixture.context.events, "TF") == 0,
                      "server did not send a Pending prefix before destination Finish");
        serverFixtureDestroy(&fixture);
    }

    server_lifecycle_fixture_t fixture;
    serverFixturePrepareVisitorPending(&fixture);
    realityserverHandleUpstreamFinish(fixture.reality, fixture.line);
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
    requireServer(realityserverProcessUpstream(
                      fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))),
                  "server rejected the terminal callback-suppression fixture");
    fixture.context.inject_destination_callbacks_on_payload = true;
    realityserverHandleUpstreamFinish(fixture.reality, fixture.line);
    requireServer(fixture.context.destination_callbacks_injected == 5 && fixture.context.events_len == 1 &&
                      strcmp(fixture.context.events, "T") == 0,
                  "server reflected callbacks toward the side that sent Finish");
    serverFixtureDestroy(&fixture);

    serverFixturePrepareVisitorPending(&fixture);
    fixture.context.expected_destination_payload     = prefix;
    fixture.context.expected_destination_payload_len = sizeof(prefix);
    requireServer(realityserverProcessUpstream(
                      fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))),
                  "server rejected the owner-recycled line fixture");
    fixture.context.finish_on_destination_payload = true;
    tunnelNextUpStreamFinish(fixture.prev, fixture.line);
    requireServer(lineIsAlive(fixture.line) && strcmp(fixture.context.events, "T") == 0,
                  "server did not stop after the visitor finished during final Payload");
    lineDestroy(fixture.line);
    serverFixtureDestroy(&fixture);

    realityserver_lstate_t *ls = serverFixturePrepareVisitorPending(&fixture);
    requireServer(realityserverProcessUpstream(
                      fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))),
                  "server rejected the closed-destination prefix fixture");
    ls->destination_up_finished = true;
    realityserverHandleUpstreamFinish(fixture.reality, fixture.line);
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
        ls->mode                      = modes[i];
        ls->protected_init_sent       = modes[i] == kRealityServerModeAuthorized;
        requireServer(realityserverProcessUpstream(
                          fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))) &&
                          bufferstreamGetLength(&ls->read_stream) == sizeof(prefix),
                      "server rejected the sensitive-mode truncation fixture");
        realityserverHandleUpstreamFinish(fixture.reality, fixture.line);
        requireServer(fixture.context.destination_upstream_records == 0 &&
                          strcmp(fixture.context.events, modes[i] == kRealityServerModeAuthorized ? "U" : "F") == 0,
                      "server leaked truncated authenticated or handoff bytes to destination");
        serverFixtureDestroy(&fixture);
    }

    server_lifecycle_fixture_t fixture;
    serverFixturePrepareVisitorPending(&fixture);
    requireServer(realityserverProcessUpstream(
                      fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))),
                  "server rejected the authentication-failure truncation fixture");
    realityserverFailAuthenticated(fixture.reality, fixture.line);
    requireServer(fixture.context.destination_upstream_records == 0 && strcmp(fixture.context.events, "FD") == 0,
                  "server leaked Pending bytes during authentication failure");
    serverFixtureDestroy(&fixture);

    serverFixturePrepareVisitorPending(&fixture);
    requireServer(realityserverProcessUpstream(
                      fixture.reality, fixture.line, serverBufferFromBytes(&fixture, prefix, sizeof(prefix))),
                  "server rejected the downstream-Finish truncation fixture");
    realityserverHandleDownstreamFinish(fixture.reality, fixture.line);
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
        realityserverHandleDownstreamFinish(fixture.reality, fixture.line);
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
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);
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
    realityserverTunnelDownStreamPayload(
        fixture.reality, fixture.line, serverBufferFromBytes(&fixture, cover_record, first_cover_part));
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
    requireServer(realityserverProcessUpstream(fixture.reality, fixture.line, application_before_request) &&
                      ls->mode == kRealityServerModePending && ls->c2s_recv_seq == 0 &&
                      fixture.context.destination_upstream_records == 1,
                  "TLS 1.3 application data authorized before HANDOFF_REQUEST");

    requireServer(
        realityserverProcessUpstream(fixture.reality,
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
    realityserverTunnelDownStreamPayload(
        fixture.reality,
        fixture.line,
        serverBufferFromBytes(&fixture, final_cover_callback, sizeof(final_cover_callback)));
    requireServer(ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->handoff_ack_sent &&
                      ls->destination_downstream_cutoff && ls->s2c_send_seq == 1 &&
                      fixture.context.handoff_ack_records == 1 &&
                      fixture.context.cover_downstream_bytes == sizeof(cover_record) &&
                      strcmp(fixture.context.events, "cTcK") == 0,
                  "server did not split the final cover record before sending ACK");

    realityserverTunnelDownStreamPayload(
        fixture.reality, fixture.line, serverBufferFromBytes(&fixture, suppressed_record, sizeof(suppressed_record)));
    requireServer(strcmp(fixture.context.events, "cTcK") == 0,
                  "destination payload escaped after the downstream cutoff");

    requireServer(realityserverProcessUpstream(fixture.reality,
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

    requireServer(
        realityserverProcessUpstream(fixture.reality,
                                     fixture.line,
                                     buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1)) &&
            ls->mode == kRealityServerModeAuthorized && ls->c2s_recv_seq == 2 && ls->s2c_send_seq == 1 &&
            ls->destination_up_finished && ls->protected_init_sent && strcmp(fixture.context.events, "cTcKTFI") == 0,
        "server did not close the destination and initialize protected routing after CONFIRM");

    const uint8_t protected_application = 0x5a;
    requireServer(realityserverProcessUpstream(fixture.reality,
                                               fixture.line,
                                               buildServerInboundRecord(&fixture,
                                                                        kRealityV2Tls13,
                                                                        &profile,
                                                                        kRealityV2RecordKindApplicationData,
                                                                        &protected_application,
                                                                        sizeof(protected_application),
                                                                        2)) &&
                      ls->c2s_recv_seq == 3 && strcmp(fixture.context.events, "cTcKTFIA") == 0,
                  "server did not enter strict application routing at c2s sequence two");

    realityserverLinestateDestroy(ls);
    serverFixtureDestroy(&fixture);
}

static void testServerTls13ReentrantRequestCutsOffCoalescedSuffix(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);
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

    realityserverTunnelDownStreamPayload(
        fixture.reality, fixture.line, serverBufferFromBytes(&fixture, coalesced, sizeof(coalesced)));

    requireServer(ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->handoff_request_authenticated &&
                      ls->handoff_ack_sent && ls->destination_downstream_cutoff && ls->c2s_recv_seq == 1 &&
                      ls->s2c_send_seq == 1 && fixture.context.handoff_ack_records == 1 &&
                      fixture.context.cover_downstream_bytes == sizeof(first_record) &&
                      memoryEqual(fixture.context.cover_downstream, first_record, sizeof(first_record)) &&
                      strcmp(fixture.context.events, "cK") == 0,
                  "server forwarded a coalesced record after the first re-entrant safe boundary");

    realityserverLinestateDestroy(ls);
    serverFixtureDestroy(&fixture);
}

static void testServerTls13NestedDestinationPayloadCompletesBoundary(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);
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

    realityserverTunnelDownStreamPayload(
        fixture.reality, fixture.line, serverBufferFromBytes(&fixture, first_record, first_part_len));

    requireServer(fixture.context.request_on_cover_payload == NULL &&
                      fixture.context.destination_payload_on_cover_payload == NULL && ! ls->forwarding_cover &&
                      ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->handoff_request_authenticated &&
                      ls->handoff_ack_sent && ls->destination_downstream_cutoff && ls->c2s_recv_seq == 1 &&
                      ls->s2c_send_seq == 1 && fixture.context.handoff_ack_records == 1 &&
                      fixture.context.cover_downstream_bytes == sizeof(first_record) &&
                      memoryEqual(fixture.context.cover_downstream, first_record, sizeof(first_record)) &&
                      strcmp(fixture.context.events, "ccK") == 0,
                  "server did not defer ACK across nested destination Payload callbacks");

    realityserverLinestateDestroy(ls);
    serverFixtureDestroy(&fixture);
}

static void serverObservationPrevPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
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
                realityserverTunnelDownStreamPayload(
                    fixture.reality, fixture.line, serverBufferFromBytes(&fixture, record + offset, chunks[split]));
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
        realityserverLinestateDestroy(ls);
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
        requireServer(
            realityserverProcessUpstream(fixture.reality,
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
        realityserverLinestateDestroy(ls);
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
            requireServer(realityserverProcessUpstream(
                              fixture.reality,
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
            requireServer(realityserverProcessUpstream(
                              fixture.reality,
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
        realityserverLinestateDestroy(ls);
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
            requireServer(realityserverProcessUpstream(fixture.reality,
                                                       fixture.line,
                                                       serverBufferFromBytes(&fixture, handshake->client_flight, 2)) &&
                              fixture.context.matched_destination_payloads == 0,
                          "partial ClientHello was flushed prematurely");
            bool alive = realityserverProcessUpstream(
                fixture.reality,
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
                                  bufferstreamIsEmpty(&ls->read_stream),
                              "early ServerHello selected the wrong derivation or Visitor policy");
                realityserverLinestateDestroy(ls);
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
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);
    fixture.prev->fnPayloadD = serverHandoffPrevPayload;

    realityserver_tstate_t *ts = tunnelGetState(fixture.reality);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    realityserverLinestateDestroy(ls);
    realityserverLinestateInitialize(ls, fixture.pool);
    ls->destination_init_sent = true;
    ts->max_sniffing_attempts = 1;

    uint32_t client_hello_len = serverTlsRecordLength(handshake->client_flight,
                                                      handshake->client_flight_len,
                                                      "real TLS 1.3 client flight has an invalid ClientHello record");
    requireServer(
        handshake->client_flight[0] == kRealityServerTlsHandshake &&
            realityserverProcessUpstream(fixture.reality,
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

        requireServer(realityserverProcessUpstream(
                          fixture.reality, fixture.line, serverBufferFromBytes(&fixture, record, record_len)),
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

    requireServer(
        realityserverProcessUpstream(fixture.reality,
                                     fixture.line,
                                     buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
            ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->handoff_request_authenticated &&
            ls->handoff_ack_sent && ls->tls13_pre_request_cover_records_remaining == 0 && ls->c2s_recv_seq == 1 &&
            ls->s2c_send_seq == 1,
        "server did not authenticate REQUEST after the free real Finished record");

    realityserverLinestateDestroy(ls);
    serverFixtureDestroy(&fixture);
    memoryZero(handshake, sizeof(*handshake));
    memoryFree(handshake);
}

static void testServerTls13CandidateAllowanceIsSingleUse(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);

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
    requireServer(realityserverProcessUpstream(fixture.reality, fixture.line, first) &&
                      ls->mode == kRealityServerModePending && ls->tls13_pre_request_cover_records_remaining == 0 &&
                      ls->failed_candidates == 0 && ls->c2s_recv_seq == 0,
                  "server charged the first TLS 1.3 cover candidate to the configured budget");

    sbuf_t *second = buildServerTls13GenericCandidate(&fixture, body_len, 0x52);
    memoryCopy(expected[1], sbufGetRawPtr(second), frame_len);
    fixture.context.expected_destination_payload = expected[1];
    requireServer(realityserverProcessUpstream(fixture.reality, fixture.line, second) &&
                      ls->mode == kRealityServerModeVisitor && ls->tls13_pre_request_cover_records_remaining == 0 &&
                      ls->failed_candidates == 1 && ls->c2s_recv_seq == 0 &&
                      fixture.context.destination_upstream_records == 2 &&
                      fixture.context.matched_destination_payloads == 2 && strcmp(fixture.context.events, "TT") == 0,
                  "server did not charge the second TLS 1.3 candidate after the allowance");

    realityserverLinestateDestroy(ls);
    serverFixtureDestroy(&fixture);
}

static void testServerTls13NonCandidateDoesNotConsumeAllowance(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);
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
        realityserverProcessUpstream(
            fixture.reality, fixture.line, serverBufferFromBytes(&fixture, ccs, sizeof(ccs))) &&
            ls->mode == kRealityServerModePending &&
            ls->tls13_pre_request_cover_records_remaining == kRealityServerTls13PreRequestCoverRecordAllowance &&
            ls->failed_candidates == 0 && ls->c2s_recv_seq == 0 && fixture.context.destination_upstream_records == 1 &&
            fixture.context.matched_destination_payloads == 1,
        "server consumed the TLS 1.3 cover allowance for a non-candidate CCS record");

    realityserverLinestateDestroy(ls);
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
        serverFixtureInitialize(&fixture);
        serverFixtureAddDestination(&fixture);
        prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
        realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);

        sbuf_t  *control = buildServerInboundControl(&fixture, control_kinds[i], 0);
        uint8_t  expected[128];
        uint32_t expected_len = sbufGetLength(control);
        requireServer(expected_len <= sizeof(expected), "server non-REQUEST control fixture overflow");
        memoryCopy(expected, sbufGetRawPtr(control), expected_len);
        fixture.context.expected_destination_payload     = expected;
        fixture.context.expected_destination_payload_len = expected_len;

        requireServer(realityserverProcessUpstream(fixture.reality, fixture.line, control) &&
                          ls->mode == kRealityServerModePending && ! ls->handoff_request_authenticated &&
                          ! ls->handoff_ack_sent && ! ls->protected_init_sent && ls->c2s_recv_seq == 0 &&
                          ls->s2c_send_seq == 0 && ls->failed_candidates == 0 &&
                          ls->tls13_pre_request_cover_records_remaining == 0 &&
                          fixture.context.destination_upstream_records == 1 &&
                          fixture.context.matched_destination_payloads == 1 && strcmp(fixture.context.events, "T") == 0,
                      "server accepted ACK/CONFIRM as the initial handoff control");

        realityserverLinestateDestroy(ls);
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
        serverFixtureInitialize(&fixture);
        serverFixtureAddDestination(&fixture);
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

        requireServer(realityserverProcessUpstream(fixture.reality, fixture.line, request) &&
                          ls->mode == kRealityServerModePending && ! ls->handoff_request_authenticated &&
                          ! ls->handoff_ack_sent && ! ls->protected_init_sent && ls->c2s_recv_seq == 0 &&
                          ls->s2c_send_seq == 0 && ls->tls13_pre_request_cover_records_remaining == 0 &&
                          ls->failed_candidates == (allowance == 0 ? 1U : 0U) &&
                          fixture.context.destination_upstream_records == 1 &&
                          fixture.context.matched_destination_payloads == 1 && strcmp(fixture.context.events, "T") == 0,
                      "server mutated or misaccounted a failed HANDOFF_REQUEST trial");

        realityserverLinestateDestroy(ls);
        serverFixtureDestroy(&fixture);
    }
}

static void testServerTls12CandidateBudget(bool authorize_during_forward)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);
    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls12ChaCha,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls12, &profile);
    realityserver_tstate_t *ts = tunnelGetState(fixture.reality);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    ts->max_sniffing_attempts  = 1;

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

    if (authorize_during_forward)
    {
        const uint8_t application                      = 0x5a;
        fixture.context.request_on_destination_payload = buildServerInboundRecord(
            &fixture, kRealityV2Tls12, &profile, kRealityV2RecordKindApplicationData, &application, 1, 0);
    }

    requireServer(realityserverProcessUpstream(fixture.reality, fixture.line, candidate) &&
                      ls->tls13_pre_request_cover_records_remaining == 0 && ls->failed_candidates == 1 &&
                      fixture.context.destination_upstream_records == 1 &&
                      fixture.context.matched_destination_payloads == 1,
                  "server changed TLS 1.2 failed-candidate budget accounting");
    if (authorize_during_forward)
    {
        requireServer(ls->mode == kRealityServerModeAuthorized && ls->c2s_recv_seq == 1 &&
                          strcmp(fixture.context.events, "TFIA") == 0,
                      "a stale TLS 1.2 budget decision overrode reentrant authorization");
    }
    else
    {
        requireServer(ls->mode == kRealityServerModeVisitor && ls->c2s_recv_seq == 0,
                      "TLS 1.2 did not switch to visitor at its failed-candidate limit");
    }

    realityserverLinestateDestroy(ls);
    serverFixtureDestroy(&fixture);
}

static void testServerTls13DuplicateConfirmDoesNotReinitializeNext(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);
    fixture.prev->fnPayloadD                  = serverHandoffPrevPayload;
    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);

    requireServer(
        realityserverProcessUpstream(fixture.reality,
                                     fixture.line,
                                     buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
            ls->mode == kRealityServerModeHandoffAwaitConfirm && strcmp(fixture.context.events, "K") == 0,
        "server did not prepare duplicate-CONFIRM fixture");

    sbuf_t *confirm   = buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1);
    sbuf_t *duplicate = buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1);
    requireServer(realityserverProcessUpstream(fixture.reality, fixture.line, confirm) &&
                      ls->mode == kRealityServerModeAuthorized && ls->protected_init_sent &&
                      strcmp(fixture.context.events, "KFI") == 0,
                  "server did not authorize the first valid CONFIRM");
    requireServer(! realityserverProcessUpstream(fixture.reality, fixture.line, duplicate) &&
                      fixture.context.observed_alert == kRealityV2AlertBadRecordMac &&
                      strcmp(fixture.context.events, "KFIPUD") == 0,
                  "server accepted a duplicate CONFIRM or initialized protected routing twice");
    requireServer(strchr(fixture.context.events, 'I') == strrchr(fixture.context.events, 'I'),
                  "server emitted more than one protected Init for duplicate CONFIRM");

    serverFixtureDestroy(&fixture);
}

static void testServerTls13PendingForwardReentrantFinishKillsLine(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);
    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
    fixture.context.finish_on_destination_payload                     = true;
    fixture.context.require_allowance_consumed_on_destination_payload = true;

    requireServer(
        ! realityserverProcessUpstream(
            fixture.reality, fixture.line, buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffAck, 0)) &&
            ! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "TD") == 0,
        "server touched Pending state after a re-entrant destination Finish killed the line");

    serverFixtureDestroy(&fixture);
}

static void testServerTls13PendingBudgetCannotOverwriteReentrantHandoff(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);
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

    requireServer(realityserverProcessUpstream(fixture.reality, fixture.line, record) &&
                      fixture.context.request_on_destination_payload == NULL &&
                      ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->handoff_request_authenticated &&
                      ls->handoff_ack_sent && ls->destination_downstream_cutoff && ls->failed_candidates == 0 &&
                      ls->tls13_pre_request_cover_records_remaining == 0 && ls->c2s_recv_seq == 1 &&
                      ls->s2c_send_seq == 1 && fixture.context.destination_upstream_records == 1 &&
                      fixture.context.handoff_ack_records == 1 && strcmp(fixture.context.events, "TK") == 0,
                  "server Pending budget overwrote a handoff authenticated by re-entry");

    realityserverLinestateDestroy(ls);
    serverFixtureDestroy(&fixture);
}

static void prepareServerTls13ReentryFixture(server_lifecycle_fixture_t *fixture)
{
    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };

    serverFixtureInitialize(fixture);
    serverFixtureAddDestination(fixture);
    fixture->prev->fnPayloadD = serverHandoffPrevPayload;
    prepareServerPendingProfile(fixture, kRealityV2Tls13, &profile);
}

static void serverQueueVisitorBeforeRequest(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    server_lifecycle_context_t *context = serverContext(t);
    sbuf_t                     *request = context->request_on_cover_payload;
    context->request_on_cover_payload   = NULL;
    serverHandoffPrevPayload(t, l, buf);
    if (request != NULL)
    {
        requireServer(lineIsAlive(l), "nested visitor output closed the line before handoff");
        tunnelUpStreamPayload(context->reality, l, request);
    }
}

static void testServerNestedVisitorOutput(bool authorize_during_output)
{
    testCaseSet("RealityServer keeps an older visitor suffix ahead of nested output");
    server_lifecycle_fixture_t fixture;
    prepareServerTls13ReentryFixture(&fixture);
    /* A and B arrive together. Forwarding A reenters the server with C. */
    const uint8_t  records[]  = {0x17, 0x03, 0x03, 0, 1, 'A', 0x17, 0x03, 0x03, 0, 1, 'B', 0x17, 0x03, 0x03, 0, 1, 'C'};
    const uint32_t record_len = kRealityV2TlsRecordHeaderSize + 1U;
    const uint32_t first_two  = 2U * record_len;
    fixture.context.destination_payload_on_cover_payload =
        serverBufferFromBytes(&fixture, records + first_two, sizeof(records) - first_two);
    if (authorize_during_output)
    {
        /* Authorize before returning from A. Neither B nor C belongs to the protected stream. */
        fixture.prev->fnPayloadD = serverQueueVisitorBeforeRequest;
        fixture.context.request_on_cover_payload =
            buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0);
        fixture.context.frontend_confirm = buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1);
        fixture.context.confirm_on_ack   = true;
    }
    tunnelPrevDownStreamPayload(fixture.destination, fixture.line, serverBufferFromBytes(&fixture, records, first_two));

    const uint32_t expected = authorize_during_output ? record_len : sizeof(records);
    requireServer(lineIsAlive(fixture.line) && fixture.context.destination_payload_on_cover_payload == NULL &&
                      fixture.context.cover_downstream_bytes == expected &&
                      memoryEqual(fixture.context.cover_downstream, records, expected),
                  "nested visitor output overtook an older record or escaped handoff");
    if (authorize_during_output)
        TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, fixture.context.events, "cKFI", "visitor output leaked after cutoff");
    serverKillLineFromPrevious(&fixture.context, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void serverRecordApplicationBytes(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    for (size_t i = 0; i < sbufGetLength(buf); ++i)
        serverEvent(serverContext(t), (char) sbufGetRawPtr(buf)[i]);
    lineReuseBuffer(l, buf);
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
    serverFixtureInitialize(fixture);
    serverFixtureAddDestination(fixture);
    prepareServerPendingProfile(fixture, kRealityV2Tls12, &profile);
    fixture->next->fnPayloadU = serverRecordApplicationBytes;
}

static void serverReceiveVisitorTail(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    server_lifecycle_context_t *context = serverContext(t);
    sbuf_t                     *later   = context->frontend_application;
    if (later != NULL)
    {
        context->frontend_application = NULL;
        sbufShiftRight(buf, kRealityV2TlsRecordHeaderSize);
    }
    serverRecordApplicationBytes(t, l, buf);
    if (later != NULL)
        tunnelUpStreamPayload(context->reality, l, later);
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
    tunnelNextUpStreamPayload(fixture.prev, fixture.line, serverBufferFromBytes(&fixture, input, sizeof(input)));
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
    if (lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, reply))
        tunnelPrevDownStreamFinish(t, l);
}

static void serverAuthorizeDuringCover(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    server_lifecycle_context_t *context = serverContext(t);
    realityserver_lstate_t     *ls      = lineGetState(l, context->reality);
    if (ls->terminal_closing)
    {
        serverPrevPayload(t, l, buf);
        return;
    }
    lineReuseBuffer(l, buf);
    if (ls->mode == kRealityServerModeAuthorized)
    {
        serverEvent(context, 'R');
        return;
    }
    serverEvent(context, 'c');
    sbuf_t *first                 = context->frontend_application;
    context->frontend_application = NULL;
    tunnelUpStreamPayload(context->reality, l, first);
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
    tunnelPrevDownStreamPayload(
        fixture.destination, fixture.line, serverBufferFromBytes(&fixture, cover, sizeof(cover)));
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, fixture.context.events, "cFIRPD", "protected reply was lost before Finish");
    requireServer(! lineIsAlive(fixture.line), "immediate reply did not settle the frontend line");
    serverFixtureDestroy(&fixture);
}

static void serverSubmitInputDuringInit(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    sbuf_t                     *nested  = context->frontend_application;
    context->frontend_application       = NULL;
    serverEvent(context, 'I');
    if (lineCallWithRefWithBuf(l, tunnelUpStreamPayload, context->reality, nested))
        serverEvent(context, 'i');
}

static void serverCloseDuringPause(tunnel_t *t, line_t *l)
{
    serverEvent(serverContext(t), 'p');
    serverKillLineFromPrevious(serverContext(t), l);
}

static void testServerTls12ProtectedStartup(bool close_during_pause)
{
    testCaseSet("RealityServer replays Pause before the first TLS 1.2 payload and nested input");
    server_lifecycle_fixture_t fixture;
    prepareServerTls12ReentryFixture(&fixture);
    fixture.next->fnInitU = serverSubmitInputDuringInit;
    if (close_during_pause)
        fixture.next->fnPauseU = serverCloseDuringPause;
    tunnelNextUpStreamPause(fixture.prev, fixture.line);
    tunnelNextUpStreamPause(fixture.prev, fixture.line);

    sbuf_t *first  = serverTls12ApplicationByte(&fixture, 'A', 0);
    sbuf_t *second = serverTls12ApplicationByte(&fixture, 'B', 1);
    sbufAppendBytesInPlace(first, sbufGetRawPtr(second), sbufGetLength(second));
    lineReuseBuffer(fixture.line, second);
    fixture.context.frontend_application = serverTls12ApplicationByte(&fixture, 'C', 2);
    tunnelNextUpStreamPayload(fixture.prev, fixture.line, first);
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT,
                    fixture.context.events,
                    close_during_pause ? "FIipU" : "FIipABC",
                    "protected input escaped Init, bypassed Pause replay or changed order");
    if (close_during_pause)
        requireServer(! lineIsAlive(fixture.line), "frontend close during Pause did not settle the line");
    else
        serverKillLineFromPrevious(&fixture.context, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void testServerTls12ReleasesCoverPressure(bool pause_in_protected_init)
{
    testCaseSet("RealityServer releases only retired visitor pressure during TLS 1.2 authorization");
    server_lifecycle_fixture_t fixture;
    prepareServerTls12ReentryFixture(&fixture);
    server_lifecycle_context_t *context = &fixture.context;
    context->pause_on_protected_init    = pause_in_protected_init;
    realityserverTunnelDownStreamPause(fixture.reality, fixture.line);
    context->frontend_application = serverTls12ApplicationByte(&fixture, 'B', 1);
    tunnelNextUpStreamPayload(fixture.prev, fixture.line, serverTls12ApplicationByte(&fixture, 'A', 0));
    if (pause_in_protected_init)
    {
        requireServer(context->frontend_paused && strcmp(context->events, "qFIqA") == 0,
                      "visitor retirement cleared protected pressure or withheld admitted data");
        realityserverTunnelDownStreamResume(fixture.reality, fixture.line);
        TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, context->events, "qFIqAsB", "protected Resume did not restart input");
    }
    else
    {
        requireServer(strcmp(context->events, "qFIsAB") == 0 || strcmp(context->events, "qFIAsB") == 0,
                      "visitor retirement left the frontend paused or let resumed input overtake the first payload");
    }
    requireServer(! context->frontend_paused && context->frontend_application == NULL,
                  "TLS 1.2 frontend did not resume");
    serverKillLineFromPrevious(context, fixture.line);
    serverFixtureDestroy(&fixture);
}

static void serverResumeDuringInit(tunnel_t *t, line_t *l)
{
    serverEvent(serverContext(t), 'I');
    tunnelUpStreamResume(serverContext(t)->reality, l);
}

static void testServerTls13CancelPauseAndRepeatEst(bool resume_during_init)
{
    testCaseSet("RealityServer cancels pending Pause and relays repeated Est from both live branches");
    server_lifecycle_fixture_t fixture;
    prepareServerTls13ReentryFixture(&fixture);
    fixture.destination->fnPauseU  = serverNextPause;
    fixture.destination->fnResumeU = serverNextResume;
    tunnelPrevDownStreamEst(fixture.destination, fixture.line);
    tunnelPrevDownStreamEst(fixture.destination, fixture.line);
    tunnelNextUpStreamPause(fixture.prev, fixture.line);
    if (resume_during_init)
        fixture.next->fnInitU = serverResumeDuringInit;
    else
        tunnelNextUpStreamResume(fixture.prev, fixture.line);

    requireServer(
        lineCallWithRefWithBuf(fixture.line,
                               tunnelNextUpStreamPayload,
                               fixture.prev,
                               buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
            lineCallWithRefWithBuf(fixture.line,
                                   tunnelNextUpStreamPayload,
                                   fixture.prev,
                                   buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1)),
        "handoff closed during Pause cancellation");
    tunnelPrevDownStreamEst(fixture.next, fixture.line);
    tunnelPrevDownStreamEst(fixture.next, fixture.line);
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT,
                    fixture.context.events,
                    resume_during_init ? "eepKFIree" : "eeprKFIee",
                    "a cancelled Pause was replayed or a live branch's Est was suppressed");

    /* A two-byte TLS 1.3 application record has the same wire length as an alert. */
    const uint8_t           bytes[] = {'A', 'B'};
    realityserver_lstate_t *ls      = lineGetState(fixture.line, fixture.reality);
    fixture.next->fnPayloadU        = serverRecordApplicationBytes;
    const size_t before             = fixture.context.events_len;
    sbuf_t      *application        = buildServerInboundRecord(
        &fixture, kRealityV2Tls13, &ls->record_profile, kRealityV2RecordKindApplicationData, bytes, sizeof(bytes), 2);
    tunnelNextUpStreamPayload(fixture.prev, fixture.line, application);
    requireServer(lineIsAlive(fixture.line) && strcmp(fixture.context.events + before, "AB") == 0,
                  "short application data was mistaken for a TLS 1.3 alert");
    serverKillLineFromPrevious(&fixture.context, fixture.line);
    serverFixtureDestroy(&fixture);
}

/* A frontend borrower can retain its final output while Reality and its right
 * neighbor finish. The real owner only sees Finish after accepting that output. */
static void serverHoldOutput(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    server_lifecycle_context_t *context = serverContext(t);
    requireServer(lineIsAlive(l) && ! context->held_output, "frontend received unexpected additional output");
    context->held_output = buf;
    serverEvent(context, 'H');
}

static void serverFinishDuringOutput(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    serverHoldOutput(t, l, buf);
    tunnelNextUpStreamFinish(t, l);
}

static void serverDeferOwnerFinish(tunnel_t *t, line_t *l)
{
    server_lifecycle_context_t *context = serverContext(t);
    requireServer(context->held_output && lineIsAlive(l), "frontend deferred Finish without output to drain");
    serverEvent(context, 'f');
}

static void serverAcceptFinalOutput(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    server_lifecycle_context_t *context = serverContext(t);
    requireServer(buf == context->held_output && lineIsAlive(l), "owner received the wrong final buffer");
    context->held_output = NULL;
    lineReuseBuffer(l, buf);
    serverEvent(context, 'B');
}

static tunnel_t *serverAddDrainingFrontend(server_lifecycle_fixture_t *fixture)
{
    tunnel_t *owner = tunnelCreate(NULL, sizeof(server_lifecycle_context_t *), 0);
    requireServer(owner != NULL, "failed to create the frontend owner");
    *(server_lifecycle_context_t **) tunnelGetState(owner) = &fixture->context;
    owner->fnPayloadD                                      = serverAcceptFinalOutput;
    owner->fnFinD                                          = serverPrevFinish;
    tunnelBind(owner, fixture->prev);
    fixture->prev->fnFinD     = serverDeferOwnerFinish;
    fixture->prev->fnPayloadD = serverHoldOutput;
    return owner;
}

static void serverDrainFrontend(server_lifecycle_fixture_t *fixture, tunnel_t *owner, const char *expected)
{
    requireServer(fixture->context.held_output && lineIsAlive(fixture->line), "owner lost the pending final output");
    tunnelPrevDownStreamPayload(fixture->prev, fixture->line, fixture->context.held_output);
    tunnelPrevDownStreamFinish(fixture->prev, fixture->line);
    requireServer(! lineIsAlive(fixture->line) && strcmp(fixture->context.events, expected) == 0,
                  "frontend did not deliver the accepted buffer and exactly one Finish");
    tunnelDestroy(owner);
    serverFixtureDestroy(fixture);
}

static void testServerProtectedInitRefusalDuringOwnerDrain(void)
{
    const reality_v2_record_profile_t profile     = {.profile_id = kRealityV2RecordProfileTls12ChaCha};
    const uint8_t                     application = 0x5a;
    server_lifecycle_fixture_t        fixture;
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);
    prepareServerPendingProfile(&fixture, kRealityV2Tls12, &profile);
    tunnel_t *owner                          = serverAddDrainingFrontend(&fixture);
    fixture.context.finish_on_protected_init = true;

    requireServer(! realityserverProcessUpstream(fixture.reality,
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
    serverDrainFrontend(&fixture, owner, "FIHfBD");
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
        tunnelPrevDownStreamPayload(fixture.next, fixture.line, payload);
        serverDrainFrontend(&fixture, owner, "HUBD");
        return;
    }

    const uint8_t records[] = {0x17, 0x03, 0x03, 0, 1, 0x81, 0x17, 0x03, 0x03, 0, 1, 0x82};
    tunnelPrevDownStreamPayload(
        fixture.destination, fixture.line, serverBufferFromBytes(&fixture, records, sizeof(records)));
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
    realityserverTunnelDownStreamPayload(
        fixture.reality, fixture.line, serverBufferFromBytes(&fixture, cover_record, first));
    realityserverTunnelDownStreamPause(fixture.reality, fixture.line);
    requireServer(
        context->frontend_paused &&
            realityserverProcessUpstream(fixture.reality,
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
    realityserverTunnelDownStreamPayload(
        fixture.reality,
        fixture.line,
        serverBufferFromBytes(&fixture, cover_record + first, sizeof(cover_record) - first));

    if (pause_in_protected_init)
    {
        requireServer(context->frontend_paused && ls->protected_init_sent && context->frontend_application != NULL &&
                          strcmp(context->events, "cqcKIqp") == 0,
                      "ACK completion released pressure re-established during protected Init");
        realityserverTunnelDownStreamResume(fixture.reality, fixture.line);
    }
    TEST_EQUAL_TEXT(TEST_FAILURE_EXIT,
                    context->events,
                    pause_in_protected_init ? "cqcKIqpsA" : (finish_in_record ? "cqcKsIpA" : "cqcKsIA"),
                    "retired cover pressure withheld frontend Resume or changed handoff order");
    requireServer(context->handoff_ack_records == 1 && ls->mode == kRealityServerModeAuthorized &&
                      ls->destination_up_finished && ! context->frontend_paused && context->frontend_confirm == NULL &&
                      context->frontend_application == NULL &&
                      context->cover_downstream_bytes == sizeof(cover_record) &&
                      memoryEqual(context->cover_downstream, cover_record, sizeof(cover_record)),
                  "handoff changed the final cover record or first protected payload");
    realityserverLinestateDestroy(ls);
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
    realityserverTunnelDownStreamPayload(
        fixture.reality, fixture.line, serverBufferFromBytes(&fixture, cover_record, first_part_len));
    requireServer(
        realityserverProcessUpstream(fixture.reality,
                                     fixture.line,
                                     buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
            ls->mode == kRealityServerModeHandoffAwaitBoundary && strcmp(fixture.context.events, "c") == 0,
        "server did not prepare the final-cover-prefix death fixture");

    uint8_t final_callback[(sizeof(cover_record) - first_part_len) + sizeof(suppressed_record)];
    memoryCopy(final_callback, cover_record + first_part_len, sizeof(cover_record) - first_part_len);
    memoryCopy(final_callback + sizeof(cover_record) - first_part_len, suppressed_record, sizeof(suppressed_record));
    fixture.context.kill_on_cover_payload = true;
    realityserverTunnelDownStreamPayload(
        fixture.reality, fixture.line, serverBufferFromBytes(&fixture, final_callback, sizeof(final_callback)));
    requireServer(! lineIsAlive(fixture.line) && fixture.context.cover_downstream_bytes == sizeof(cover_record) &&
                      memoryEqual(fixture.context.cover_downstream, cover_record, sizeof(cover_record)) &&
                      fixture.context.handoff_ack_records == 0 && strcmp(fixture.context.events, "ccF") == 0,
                  "server continued after line death in final cover-prefix forwarding");
    serverFixtureDestroy(&fixture);

    prepareServerTls13ReentryFixture(&fixture);
    fixture.context.kill_on_ack_payload = true;
    requireServer(
        ! realityserverProcessUpstream(fixture.reality,
                                       fixture.line,
                                       buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
            ! lineIsAlive(fixture.line) && fixture.context.handoff_ack_records == 1 &&
            strcmp(fixture.context.events, "KF") == 0,
        "server continued after line death during HANDOFF_ACK send");
    serverFixtureDestroy(&fixture);

    prepareServerTls13ReentryFixture(&fixture);
    requireServer(
        realityserverProcessUpstream(fixture.reality,
                                     fixture.line,
                                     buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
            strcmp(fixture.context.events, "K") == 0,
        "server did not prepare the protected-Init death fixture");
    fixture.context.finish_on_protected_init = true;
    requireServer(
        ! realityserverProcessUpstream(fixture.reality,
                                       fixture.line,
                                       buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1)) &&
            ! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "KFIPD") == 0,
        "server continued after line death during protected Init");
    serverFixtureDestroy(&fixture);

    prepareServerTls13ReentryFixture(&fixture);
    requireServer(
        realityserverProcessUpstream(fixture.reality,
                                     fixture.line,
                                     buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
            realityserverProcessUpstream(fixture.reality,
                                         fixture.line,
                                         buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1)) &&
            strcmp(fixture.context.events, "KFI") == 0,
        "server did not prepare the first-application death fixture");
    ls                                        = lineGetState(fixture.line, fixture.reality);
    fixture.context.finish_on_protected_payload = true;
    const uint8_t protected_application       = 0x5a;
    requireServer(! realityserverProcessUpstream(fixture.reality,
                                                 fixture.line,
                                                 buildServerInboundRecord(&fixture,
                                                                          kRealityV2Tls13,
                                                                          &ls->record_profile,
                                                                          kRealityV2RecordKindApplicationData,
                                                                          &protected_application,
                                                                          sizeof(protected_application),
                                                                          2)) &&
                      ! lineIsAlive(fixture.line) && strcmp(fixture.context.events, "KFIAPD") == 0,
                  "server continued after line death during first protected application");
    serverFixtureDestroy(&fixture);
}

static void testServerTls13DestinationCallbacksStaySuppressed(void)
{
    server_lifecycle_fixture_t fixture;
    prepareServerTls13ReentryFixture(&fixture);
    lineMarkFallback(fixture.line);
    fixture.context.inject_destination_callbacks_on_ack = true;
    requireServer(
        realityserverProcessUpstream(
            fixture.reality, fixture.line, buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)),
        "server rejected REQUEST during cutoff callback injection");
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    requireServer(ls->mode == kRealityServerModeHandoffAwaitConfirm && ls->destination_downstream_cutoff &&
                      ls->destination_up_finished && ! ls->protected_init_sent &&
                      fixture.context.destination_callbacks_injected == 5 &&
                      fixture.context.cover_downstream_bytes == 0 && strcmp(fixture.context.events, "K") == 0,
                  "destination callbacks escaped while the downstream cutoff was active");

    lineMarkPeerWriteShutdown(fixture.line);
    requireServer(
        realityserverProcessUpstream(fixture.reality,
                                     fixture.line,
                                     buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1)) &&
            ls->mode == kRealityServerModeAuthorized && ls->protected_init_sent &&
            ! lineHasPeerWriteShutdown(fixture.line) && strcmp(fixture.context.events, "KI") == 0,
        "cutoff callback suppression prevented clean authorization");
    const uint8_t protected_application = 0x5a;
    requireServer(realityserverProcessUpstream(fixture.reality,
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
    realityserverLinestateDestroy(ls);
    serverFixtureDestroy(&fixture);

    prepareServerTls13ReentryFixture(&fixture);
    lineMarkFallback(fixture.line);
    lineMarkPeerWriteShutdown(fixture.line);
    requireServer(
        realityserverProcessUpstream(fixture.reality,
                                     fixture.line,
                                     buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
            strcmp(fixture.context.events, "K") == 0,
        "server did not prepare the live visitor close");
    fixture.context.expect_authorization_destination_finish = true;
    requireServer(
        realityserverProcessUpstream(
            fixture.reality, fixture.line, buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffConfirm, 1)),
        "server rejected CONFIRM while the visitor was live");
    ls = lineGetState(fixture.line, fixture.reality);
    requireServer(ls->mode == kRealityServerModeAuthorized && ls->destination_up_finished && ls->protected_init_sent &&
                      ! fixture.context.expect_authorization_destination_finish &&
                      fixture.context.cover_downstream_bytes == 0 && strcmp(fixture.context.events, "KFI") == 0,
                  "authorization did not finish the visitor before initializing the protected branch");

    requireServer(realityserverProcessUpstream(fixture.reality,
                                               fixture.line,
                                               buildServerInboundRecord(&fixture,
                                                                        kRealityV2Tls13,
                                                                        &ls->record_profile,
                                                                        kRealityV2RecordKindApplicationData,
                                                                        &protected_application,
                                                                        sizeof(protected_application),
                                                                        2)) &&
                      strcmp(fixture.context.events, "KFIA") == 0,
                  "protected routing did not remain usable after closing the visitor");
    realityserverLinestateDestroy(ls);
    serverFixtureDestroy(&fixture);
}

static void testServerTls13HandoffTailBound(void)
{
    server_lifecycle_fixture_t fixture;
    serverFixtureInitialize(&fixture);
    serverFixtureAddDestination(&fixture);
    fixture.prev->fnPayloadD = serverHandoffPrevPayload;

    const reality_v2_record_profile_t profile = {
        .profile_id         = kRealityV2RecordProfileTls13Aead,
        .visible_prefix_len = 0,
    };
    prepareServerPendingProfile(&fixture, kRealityV2Tls13, &profile);
    realityserver_lstate_t *ls = lineGetState(fixture.line, fixture.reality);
    memorySet(ls->c2s_key, 0x61, sizeof(ls->c2s_key));
    memorySet(ls->c2s_iv, 0x72, sizeof(ls->c2s_iv));

    requireServer(
        realityserverProcessUpstream(fixture.reality,
                                     fixture.line,
                                     buildServerInboundControl(&fixture, kRealityV2RecordKindHandoffRequest, 0)) &&
            ls->mode == kRealityServerModeHandoffAwaitConfirm && strcmp(fixture.context.events, "K") == 0,
        "server did not ACK an authenticated request at an existing boundary");

    const uint8_t late_cover_record[] = {0x17, 0x03, 0x03, 0x00, 0x01, 0xa5};
    for (uint32_t i = 0; i < kRealityServerMaxHandoffTailRecords; ++i)
    {
        requireServer(
            realityserverProcessUpstream(fixture.reality,
                                         fixture.line,
                                         serverBufferFromBytes(&fixture, late_cover_record, sizeof(late_cover_record))),
            "server closed before reaching the handoff-tail record bound");
    }
    requireServer(ls->c2s_recv_seq == 1 &&
                      fixture.context.destination_upstream_records == kRealityServerMaxHandoffTailRecords &&
                      strcmp(fixture.context.events, "KTTTTTTTT") == 0,
                  "failed handoff trials changed sequence state or skipped destination routing");

    requireServer(
        ! realityserverProcessUpstream(fixture.reality,
                                       fixture.line,
                                       serverBufferFromBytes(&fixture, late_cover_record, sizeof(late_cover_record))) &&
            strcmp(fixture.context.events, "KTTTTTTTTFD") == 0,
        "server did not close silently at the handoff-tail record bound");
    serverFixtureDestroy(&fixture);
}

void realityTestServerCloseLifecycle(void)
{
    runServerScenario(realityserverHandleDownstreamFinish, "PD", false);
    runServerScenario(serverPeerClose, "PUD", false);
    runServerScenario(serverPeerFatal, "UD", false);
    runServerScenario(realityserverHandleUpstreamFinish, "U", false);
    runServerScenario(realityserverFailAuthenticated, "PUD", false);
    runServerScenario(realityserverHandleDownstreamFinish, "P", true);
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
    testServerDestinationFallbackLifecycle();
    testServerUnauthenticatedCloseModes();
    testServerProgressiveVisitorPrefixForwarding();
    testServerPendingPrefixFlushesBeforeFinish();
    testServerPendingFinishReentryAndOwnership();
    testServerSensitiveModesDoNotFlushPendingBytes();
    testServerFastRandomIsIndependentOfOsProvider();
    testServerTlsRecordBoundaryTracker();
    testServerObservationDoesNotRetainBuffers();
    testServerObservationTls12Flight();
    testServerObservationEarlyServerHello();
    testServerTls13MinimumSniffingAllowsRealFinished();
    testServerTls13CandidateAllowanceIsSingleUse();
    testServerTls13NonCandidateDoesNotConsumeAllowance();
    testServerTls13NonRequestControlsStayPending();
    testServerTls13FailedRequestIsByteExactFallback();
    testServerTls12CandidateBudget(false);
    testServerTls12CandidateBudget(true);
    testServerTls12VisitorTailOrdering();
    testServerTls12ReplyBeforeFinish();
    testServerTls12ProtectedStartup(false);
    testServerTls12ProtectedStartup(true);
    testServerTls12ReleasesCoverPressure(false);
    testServerTls12ReleasesCoverPressure(true);
    testServerTls13CancelPauseAndRepeatEst(false);
    testServerTls13CancelPauseAndRepeatEst(true);
    testServerNestedVisitorOutput(false);
    testServerNestedVisitorOutput(true);
    testServerTls13DuplicateConfirmDoesNotReinitializeNext();
    testServerTls13PendingForwardReentrantFinishKillsLine();
    testServerTls13PendingBudgetCannotOverwriteReentrantHandoff();
    testServerTls13ReentrantRequestCutsOffCoalescedSuffix();
    testServerTls13NestedDestinationPayloadCompletesBoundary();
    testServerTls13LineDeathAtHandoffCallbacks();
    testServerTls13DestinationCallbacksStaySuppressed();
    testServerTls13ReleasesCoverPressure(false, false);
    testServerTls13ReleasesCoverPressure(true, false);
    testServerTls13ReleasesCoverPressure(true, true);
    testServerTls13AuthenticatedHandoff();
    testServerTls13HandoffTailBound();
}

static void serverSizingCapture(tunnel_t *t, line_t *l, sbuf_t *buf)
{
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
    realityV2BuildNonce(ls->s2c_iv, context->record_count, nonce);
    requireServer(realityV2BuildRecordAad(&descriptor,
                                          kRealityV2DirectionServerToClient,
                                          context->record_count,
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
        if (! lineCallWithRefWithBuf(l, tunnelDownStreamPayload, frontend->reality, nested))
            return;
    }
    if (context->kill_after_first_record)
    {
        serverKillLineFromPrevious(frontend, l);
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

    bool sent = lineCallWithRefWithBuf(fixture.line, tunnelPrevDownStreamPayload, fixture.next, input);
    if (kill_after_first_record)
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

static void serverSubmitOversizedOutput(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    server_lifecycle_context_t *context = serverContext(t);
    sbuf_t                     *nested  = context->sizing.nested_payload;
    requireServer(nested != NULL, "server sent output after a nested admission refusal");
    context->sizing.nested_payload = NULL;
    serverEvent(context, 'W');
    lineReuseBuffer(l, buf);
    tunnelDownStreamPayload(context->reality, l, nested);
}

static void testServerNestedInputRefusal(bool during_init, bool charge_limit)
{
    testCaseSet("RealityServer closes both sides on nested input overflow");
    server_lifecycle_fixture_t fixture;
    if (during_init)
    {
        prepareServerTls12ReentryFixture(&fixture);
        fixture.next->fnInitU = serverSubmitInputDuringInit;
    }
    else
    {
        serverFixtureInitialize(&fixture);
        fixture.prev->fnPayloadD = serverSubmitOversizedOutput;
    }

    /* A small payload can still exceed the retained allocation budget. */
    const size_t capacity = charge_limit ? kRealityServerPendingCharge : kRealityServerPendingBytes + 1U;
    sbuf_t      *nested   = bufferpoolGetBestFit(fixture.pool, capacity, 0);
    sbufSetLength(nested, charge_limit ? 1 : capacity);
    memoryZero(sbufGetMutablePtr(nested), sbufGetLength(nested));
    if (during_init)
    {
        fixture.context.frontend_application = nested;
        tunnelNextUpStreamPayload(fixture.prev, fixture.line, serverTls12ApplicationByte(&fixture, 'A', 0));
    }
    else
    {
        fixture.context.sizing.nested_payload = nested;
        const uint8_t first                   = 'A';
        tunnelPrevDownStreamPayload(fixture.next, fixture.line, serverBufferFromBytes(&fixture, &first, 1));
    }
    requireServer(! lineIsAlive(fixture.line) && strcmp(fixture.context.events, during_init ? "FIUD" : "WUD") == 0,
                  "nested input overflow did not close the protected branch before its owner");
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
    testServerNestedInputRefusal(false, false);
    testServerNestedInputRefusal(false, true);
    testServerNestedInputRefusal(true, false);
    testServerNestedInputRefusal(true, true);
}
