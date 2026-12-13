#include "structure.h"

#include "RealityCommon/record.h"
#include "loggers/network_logger.h"

static realityclient_read_result_t realityclientTryReadCompleteTlsRecord(buffer_stream_t *stream, sbuf_t **record)
{
    if (bufferstreamGetLength(stream) < kRealityV2TlsRecordHeaderSize)
    {
        return kRealityFrameNeedMore;
    }

    uint8_t header[kRealityV2TlsRecordHeaderSize];
    bufferstreamCopyBytesAt(stream, 0, header, sizeof(header));
    bool plausible_type = header[0] == 0x14 || header[0] == 0x15 || header[0] == 0x16 || header[0] == 0x17;
    if (! plausible_type || header[1] != 0x03 || header[2] != 0x03)
    {
        return kRealityFrameInvalid;
    }

    uint32_t body_len = ((uint32_t) header[3] << 8) | header[4];
    if (body_len > kRealityV2MaxTlsRecordBody)
    {
        return kRealityFrameInvalid;
    }

    uint32_t record_len = kRealityV2TlsRecordHeaderSize + body_len;
    if (bufferstreamGetLength(stream) < record_len)
    {
        return kRealityFrameNeedMore;
    }
    *record = bufferstreamReadExact(stream, record_len);
    return kRealityFrameOk;
}

bool realityclientSendHandoffControl(tunnel_t *t, line_t *l, uint8_t record_kind)
{
    realityclient_lstate_t *ls      = lineGetState(l, t);
    bool                    request = record_kind == kRealityV2RecordKindHandoffRequest;
    bool                    confirm = record_kind == kRealityV2RecordKindHandoffConfirm;
    if ((request && ls->handoff_request_sent) || (confirm && ls->handoff_confirm_sent))
    {
        return false;
    }
    if (! ls->session_keys_ready || ls->tls_version != kRealityV2Tls13 ||
        (request && (ls->phase != kRealityClientPhaseTls13AwaitAck || ls->c2s_send_seq != 0)) ||
        (confirm &&
         (ls->phase != kRealityClientPhaseRealityActive || ! ls->handoff_ack_authenticated || ls->c2s_send_seq != 1)) ||
        (! request && ! confirm))
    {
        realityclientCloseLineBidirectional(t, l);
        return false;
    }

    uint8_t  control_payload[kRealityV2ControlMaxPayload] = {0};
    uint32_t control_payload_len                          = 0;
    sbuf_t  *frame                                        = NULL;
    if (realityV2BuildControlPayload(record_kind, control_payload, sizeof(control_payload), &control_payload_len))
    {
        frame = realityclientEncryptFrame(t, l, record_kind, control_payload, control_payload_len);
    }
    memoryZero(control_payload, sizeof(control_payload));
    if (frame == NULL)
    {
        realityclientCloseLineBidirectional(t, l);
        return false;
    }

    if (request)
    {
        ls->handoff_request_sent = true;
    }
    else
    {
        ls->handoff_confirm_sent = true;
    }
    return lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, frame);
}

static bool realityclientCompleteTls13Handoff(tunnel_t *t, line_t *l)
{
    realityclient_tstate_t *ts = tunnelGetState(t);
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kRealityClientPhaseTls13AwaitAck || ! ls->handoff_request_sent ||
        ! ls->handoff_ack_authenticated || ls->handoff_confirm_sent || ls->c2s_send_seq != 1 || ls->s2c_recv_seq != 1)
    {
        realityclientCloseLineBidirectional(t, l);
        return false;
    }

    sbuf_t *buffered_after_ack = bufferstreamFullRead(&ls->handoff_stream);
    if (buffered_after_ack != NULL)
    {
        bufferstreamPush(&ls->read_stream, buffered_after_ack);
    }

    if (! tlsclientTunnelCompleteTakeover(ts->tls_tunnel, l))
    {
        LOGW("RealityClient: failed to complete authenticated TLS 1.3 takeover");
        realityclientCloseLineBidirectional(t, l);
        return false;
    }

    ls                                 = lineGetState(l, t);
    ls->phase                          = kRealityClientPhaseRealityActive;
    ls->handoff_completion_in_progress = true;
    if (! realityclientSendHandoffControl(t, l, kRealityV2RecordKindHandoffConfirm) ||
        ls->phase != kRealityClientPhaseRealityActive)
    {
        return false;
    }

    ls->handoff_completion_in_progress = false;
    if (! realityclientFlushPendingUpstream(t, l))
    {
        return false;
    }
    return realityclientProcessDownstream(t, l, NULL);
}

bool realityclientProcessHandoffDownstream(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityclient_tstate_t *ts = tunnelGetState(t);
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kRealityClientPhaseTls13AwaitAck || ! ls->session_keys_ready || ! ls->handoff_request_sent)
    {
        if (buf != NULL)
        {
            lineReuseBuffer(l, buf);
        }
        realityclientCloseLineBidirectional(t, l);
        return false;
    }

    if (buf != NULL)
    {
        bufferstreamPush(&ls->handoff_stream, buf);
    }

    /*
     * Consuming a requested KeyUpdate may synchronously emit TLS protocol
     * output.  The destination can answer that output while this stack is
     * still inside BoringSSL.  Queue such downstream records and let the
     * outer dispatcher authenticate ACK only after Consume has returned, so
     * CompleteTakeover can never free SSL/BIO state beneath it.
     */
    if (ls->handoff_cover_consume_in_progress)
    {
        return true;
    }

    while (true)
    {
        sbuf_t                           *record = NULL;
        const realityclient_read_result_t read_result =
            realityclientTryReadCompleteTlsRecord(&ls->handoff_stream, &record);
        if (read_result == kRealityFrameNeedMore)
        {
            return true;
        }
        if (read_result == kRealityFrameInvalid)
        {
            LOGW("RealityClient: invalid TLS record during authenticated handoff");
            bufferstreamEmpty(&ls->handoff_stream);
            realityclientCloseLineBidirectional(t, l);
            return false;
        }

        const reality_v2_record_context_t context = {
            .algorithm  = ts->algorithm,
            .direction  = kRealityV2DirectionServerToClient,
            .sequence   = ls->s2c_recv_seq,
            .session_id = ls->session_id,
            .key        = ls->s2c_key,
            .iv         = ls->s2c_iv,
        };
        const reality_v2_control_result_t ack =
            realityV2CheckControl(&context, &ls->record_profile, kRealityV2RecordKindHandoffAck, record);
        if (ack != kRealityV2ControlUnmatched)
        {
            lineReuseBuffer(l, record);
            if (ack != kRealityV2ControlAccepted || ls->s2c_recv_seq != 0)
            {
                LOGW("RealityClient: invalid authenticated handoff ACK");
                bufferstreamEmpty(&ls->handoff_stream);
                realityclientCloseLineBidirectional(t, l);
                return false;
            }
            ls->s2c_recv_seq              = 1;
            ls->handoff_ack_authenticated = true;
            return realityclientCompleteTls13Handoff(t, l);
        }

        ls->handoff_cover_consume_in_progress = true;
        lineRef(l);
        tlsclient_post_handshake_result_t consume_result =
            tlsclientTunnelConsumePostHandshakeRecord(ts->tls_tunnel, l, record);
        if (! lineIsAlive(l))
        {
            lineUnref(l);
            return false;
        }

        ls = lineGetState(l, t);
        /* Teardown clears the handoff flags and changes the phase. */
        if (ls->phase != kRealityClientPhaseTls13AwaitAck)
        {
            lineUnref(l);
            return false;
        }
        ls->handoff_cover_consume_in_progress = false;
        lineUnref(l);
        if (consume_result != kTlsClientPostHandshakeNeedMore)
        {
            return false;
        }
    }
}
