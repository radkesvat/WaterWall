#include "structure.h"

#include "RealityCommon/record.h"
#include "loggers/network_logger.h"

bool realityserverFreezeTlsCamouflage(realityserver_tstate_t *ts, realityserver_lstate_t *ls)
{
    if (ls->tls_capture.binding.tls_version != kRealityV2Tls12)
    {
        return true;
    }

    realityserver_tls12_record_tracker_t *client = &ls->client_record_tracker;
    realityserver_tls12_record_tracker_t *server = &ls->server_record_tracker;
    if (client->failed || server->failed || ! client->protected_epoch || ! server->protected_epoch ||
        ! client->saw_protected_record || ! server->saw_protected_record || ! client->last_record_was_protected ||
        client->last_record_sequence == 0 || ls->c2s_recv_seq != 1)
    {
        return false;
    }

    ls->client_tls_sequence_base = client->last_record_sequence;
    ls->server_tls_sequence_base = server->next_sequence;

    if (ls->record_profile.profile_id == kRealityV2RecordProfileTls12Gcm)
    {
        if (! realityserverResolveGcmNoncePolicy(
                ts->tls12_gcm_server_nonce_policy, server, &ls->server_gcm_nonce_policy, &ls->server_gcm_counter_next))
        {
            return false;
        }
    }

    realityserverTls12RecordTrackerFreeze(client);
    realityserverTls12RecordTrackerFreeze(server);
    return true;
}

static bool realityserverForwardHandoffTail(tunnel_t *t, line_t *l, sbuf_t *record)
{
    realityserver_lstate_t *ls   = lineGetState(l, t);
    buffer_pool_t          *pool = lineGetBufferPool(l);
    uint32_t                len  = sbufGetLength(record);

    bool over_record_limit = ls->handoff_tail_records >= kRealityServerMaxHandoffTailRecords;
    bool over_byte_limit   = ls->handoff_tail_bytes > kRealityServerMaxHandoffTailBytes ||
                           len > kRealityServerMaxHandoffTailBytes - ls->handoff_tail_bytes;
    if (ls->destination_up_finished || over_record_limit || over_byte_limit)
    {
        LOGW("RealityServer: closing connection: authenticated handoff tail refused (%s) "
             "(tail_records=%u, record_limit=%u, tail_bytes=%u, incoming_record_bytes=%u, byte_limit=%u)",
             ls->destination_up_finished ? "destination finished"
             : over_record_limit         ? "record limit"
                                         : "byte limit",
             ls->handoff_tail_records,
             (unsigned) kRealityServerMaxHandoffTailRecords,
             ls->handoff_tail_bytes,
             len,
             (unsigned) kRealityServerMaxHandoffTailBytes);
        bufferpoolReuseBuffer(pool, record);
        bufferstreamEmpty(&ls->read_stream);
        realityserverCloseLineBidirectional(t, l);
        return false;
    }

    ++ls->handoff_tail_records;
    ls->handoff_tail_bytes += len;
    return realityserverForwardToDestination(t, l, record);
}

/* The protected service may submit Pause from Init. Settle that feedback
 * before releasing the visitor's read hold, including a Pause on the last write. */
static void releaseCoverPause(void *userdata)
{
    realityserver_lstate_t *ls = userdata;
    tunnel_t               *t  = ls->owner;
    line_t                 *l  = ls->line;
    if (! lineCanStartWork(l, t))
        return;
    if (! tunnelDispatchCanStartBatch(l))
    {
        discard wloopDefer(getWorkerLoop(lineGetWID(l)), &ls->cover_resume, releaseCoverPause, ls);
        return;
    }
    if (ls->frontend_read_paused && ! ls->protected_read_paused)
    {
        ls->frontend_read_paused = false;
        tunnelPrevDownStreamResume(t, l);
    }
}

static void realityserverReleaseCoverPause(tunnel_t *t, line_t *l, realityserver_lstate_t *ls)
{
    if (! ls->frontend_read_paused || ls->protected_read_paused)
        return;
    if (tunnelDispatchHasFeedback(l))
    {
        discard wloopDefer(getWorkerLoop(lineGetWID(l)), &ls->cover_resume, releaseCoverPause, ls);
        return;
    }
    ls->frontend_read_paused = false;
    tunnelPrevDownStreamResume(t, l);
}

static bool startupStillConnected(tunnel_t *t, line_t *l, realityserver_lstate_t *ls)
{
    if (! tunnelNeighborIsAttached(t, l, false))
    {
        /* Source Finish can wait behind input submitted during Init.
         * Once the first record is abandoned, no later record can pass
         * it. Leave cleanup and the backend notification to that Finish. */
        ls->terminal_closing = true;
        return false;
    }
    return tunnelNeighborIsAttached(t, l, true);
}

bool realityserverStartProtected(tunnel_t *t, line_t *l)
{
    realityserver_lstate_t *ls = lineGetState(l, t);

    /* Disconnect the visitor before submitting its retirement. Its queued
     * replies cannot become input from the protected service. */
    realityserverRetireVisitor(t, l);
    ls->mode         = kRealityServerModeAuthorized;
    l->fallback_mode = false;
    lineClearPeerWriteShutdown(l);
    ls->protected_init_sent = true;
    tunnelNextUpStreamInit(t, l);
    if (! startupStillConnected(t, l, ls))
        return false;

    if (ls->pending_protected_pause)
    {
        ls->pending_protected_pause = false;
        tunnelNextUpStreamPause(t, l);
        if (! startupStillConnected(t, l, ls))
            return false;
    }
    realityserverReleaseCoverPause(t, l, ls);

    return true;
}

bool realityserverSendHandoffAckAtBoundary(tunnel_t *t, line_t *l)
{
    realityserver_lstate_t *ls = lineGetState(l, t);

    if (ls->mode != kRealityServerModeHandoffAwaitBoundary || ! ls->handoff_request_authenticated ||
        ls->handoff_ack_sent || ! realityserverTlsRecordBoundaryTrackerIsAtBoundary(&ls->destination_record_boundary) ||
        ls->c2s_recv_seq != 1 || ls->s2c_send_seq != 0 || ls->protected_init_sent)
    {
        return false;
    }

    /* Publish the cutoff before ACK so even previously queued visitor replies stop here. */
    ls->destination_downstream_cutoff = true;

    uint8_t  control[kRealityV2ControlMaxPayload];
    uint32_t control_len = 0;
    sbuf_t  *frame       = NULL;
    if (realityV2BuildControlPayload(kRealityV2RecordKindHandoffAck, control, sizeof(control), &control_len))
        frame = realityserverEncryptFrame(t, l, kRealityV2RecordKindHandoffAck, control, control_len);
    memoryZero(control, sizeof(control));
    if (frame == NULL)
    {
        realityserverCloseLineBidirectional(t, l);
        return false;
    }

    assert(ls->s2c_send_seq == 1);
    ls->handoff_ack_sent        = true;
    ls->mode                    = kRealityServerModeHandoffAwaitConfirm;
    tunnelPrevDownStreamPayload(t, l, frame);
    realityserverReleaseCoverPause(t, l, ls);
    return true;
}

static bool realityserverAcceptControl(tunnel_t *t, line_t *l, const sbuf_t *record, uint8_t kind)
{
    const realityserver_tstate_t     *ts      = tunnelGetState(t);
    const realityserver_lstate_t     *ls      = lineGetState(l, t);
    const reality_v2_record_context_t context = {
        .algorithm  = ts->algorithm,
        .direction  = kRealityV2DirectionClientToServer,
        .sequence   = ls->c2s_recv_seq,
        .session_id = ls->session_id,
        .key        = ls->c2s_key,
        .iv         = ls->c2s_iv,
    };
    return realityV2CheckControl(&context, &ls->record_profile, kind, record) == kRealityV2ControlAccepted;
}

bool realityserverHandleTls13PendingRecord(tunnel_t *t, line_t *l, sbuf_t *record)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->mode == kRealityServerModePending && ls->session_keys_ready);

    if (ls->c2s_recv_seq != 0 || ! realityserverAcceptControl(t, l, record, kRealityV2RecordKindHandoffRequest))
    {
        reality_v2_record_descriptor_t descriptor;
        if (! realityV2ClassifyRecord(kRealityV2Tls13, &ls->record_profile, sbufGetRawPtr(record), &descriptor))
            return realityserverForwardToDestination(t, l, record);
        if (ls->tls13_pre_request_cover_records_remaining > 0)
        {
            --ls->tls13_pre_request_cover_records_remaining;
            return realityserverForwardToDestination(t, l, record);
        }
        return realityserverForwardFailedCandidate(t, l, record);
    }

    lineReuseBuffer(l, record);
    ls->c2s_recv_seq                              = 1;
    ls->tls13_pre_request_cover_records_remaining = 0;
    ls->handoff_request_authenticated             = true;
    ls->mode                                      = kRealityServerModeHandoffAwaitBoundary;
    if (ls->destination_record_boundary.failed)
    {
        realityserverCloseLineBidirectional(t, l);
        return false;
    }

    if (! realityserverTlsRecordBoundaryTrackerIsAtBoundary(&ls->destination_record_boundary))
        return true;
    return realityserverSendHandoffAckAtBoundary(t, l);
}

bool realityserverHandleTls13HandoffRecord(tunnel_t *t, line_t *l, sbuf_t *record)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    if (ls->mode == kRealityServerModeHandoffAwaitBoundary || ls->c2s_recv_seq != 1 ||
        ! realityserverAcceptControl(t, l, record, kRealityV2RecordKindHandoffConfirm))
        return realityserverForwardHandoffTail(t, l, record);

    lineReuseBuffer(l, record);
    if (ls->mode != kRealityServerModeHandoffAwaitConfirm || ! ls->handoff_request_authenticated ||
        ! ls->handoff_ack_sent || ! ls->destination_downstream_cutoff || ls->s2c_send_seq != 1)
    {
        realityserverCloseLineBidirectional(t, l);
        return false;
    }

    ls->c2s_recv_seq = 2;
    return realityserverStartProtected(t, l);
}
