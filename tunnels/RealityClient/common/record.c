#include "structure.h"

#include "RealityCommon/record.h"
#include "loggers/network_logger.h"

sbuf_t *realityclientEncryptFrame(tunnel_t *t, line_t *l, uint8_t record_kind, const uint8_t *plaintext,
                                  uint32_t plaintext_len)
{
    const realityclient_tstate_t  *ts = tunnelGetState(t);
    realityclient_lstate_t        *ls = lineGetState(l, t);
    reality_v2_record_descriptor_t descriptor;
    if (! ls->session_keys_ready || ! realityV2SequenceAvailable(ls->c2s_send_seq) ||
        ! realityV2BuildRecordDescriptor(ls->tls_version, &ls->record_profile, record_kind, &descriptor))
    {
        return NULL;
    }

    /* TLS 1.2 GCM continues the visible TLS write sequence independently of
     * the authenticated Reality counter. */
    uint64_t        tls_sequence;
    const uint64_t *explicit_nonce = NULL;
    if (descriptor.profile.profile_id == kRealityV2RecordProfileTls12Gcm)
    {
        if (! ls->tls12_sequences_valid ||
            ! realityV2AddTlsRecordSequence(ls->tls12_next_write_sequence, ls->c2s_send_seq, &tls_sequence))
        {
            return NULL;
        }
        explicit_nonce = &tls_sequence;
    }

    const reality_v2_record_context_t context = {
        .algorithm  = ts->algorithm,
        .direction  = kRealityV2DirectionClientToServer,
        .sequence   = ls->c2s_send_seq,
        .session_id = ls->session_id,
        .key        = ls->c2s_key,
        .iv         = ls->c2s_iv,
    };
    sbuf_t *out =
        realityV2SealRecord(&context, &descriptor, lineGetBufferPool(l), explicit_nonce, plaintext, plaintext_len);
    if (out != NULL)
    {
        ++ls->c2s_send_seq;
    }
    return out;
}

static realityclient_read_result_t realityclientReadFrame(const realityclient_tstate_t *ts, realityclient_lstate_t *ls,
                                                          sbuf_t **frame, uint8_t *alert)
{
    buffer_stream_t *stream = &ls->read_stream;
    if (bufferstreamGetLength(stream) < kRealityV2TlsRecordHeaderSize)
    {
        return kRealityFrameNeedMore;
    }

    uint8_t header[kRealityV2TlsRecordHeaderSize];
    bufferstreamCopyBytesAt(stream, 0, header, sizeof(header));
    reality_v2_record_descriptor_t descriptor;
    if (! realityV2ClassifyRecord(ls->tls_version, &ls->record_profile, header, &descriptor))
    {
        LOGW("RealityClient: invalid Reality record received");
        return kRealityFrameInvalid;
    }

    const uint32_t body_len  = ((uint32_t) header[3] << 8) | header[4];
    const uint32_t frame_len = kRealityV2TlsRecordHeaderSize + body_len;
    if (bufferstreamGetLength(stream) < frame_len)
    {
        return kRealityFrameNeedMore;
    }
    if (! ls->session_keys_ready || ! realityV2SequenceAvailable(ls->s2c_recv_seq))
    {
        LOGW("RealityClient: downstream sequence exhausted");
        return kRealityFrameInvalid;
    }

    const reality_v2_record_context_t context = {
        .algorithm  = ts->algorithm,
        .direction  = kRealityV2DirectionServerToClient,
        .sequence   = ls->s2c_recv_seq,
        .session_id = ls->session_id,
        .key        = ls->s2c_key,
        .iv         = ls->s2c_iv,
    };
    sbuf_t *record = bufferstreamReadExact(stream, frame_len);
    if (! realityV2OpenRecord(&context, descriptor, record, alert))
    {
        LOGW("RealityClient: invalid protected Reality record");
        bufferpoolReuseBuffer(stream->pool, record);
        return kRealityFrameInvalid;
    }
    ++ls->s2c_recv_seq;
    *frame = record;
    return kRealityFrameOk;
}

bool realityclientProcessDownstream(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    const realityclient_tstate_t *ts = tunnelGetState(t);
    realityclient_lstate_t       *ls = lineGetState(l, t);

    if (ls->phase != kRealityClientPhaseRealityActive ||
        (ls->tls_version == kRealityV2Tls13 && ! ls->handoff_confirm_sent))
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
        bufferstreamPush(&ls->read_stream, buf);
    }

    while (true)
    {
        sbuf_t                           *frame = NULL;
        uint8_t                           alert;
        const realityclient_read_result_t result = realityclientReadFrame(ts, ls, &frame, &alert);
        if (result == kRealityFrameNeedMore)
        {
            return true;
        }
        if (result == kRealityFrameInvalid)
        {
            bufferstreamEmpty(&ls->read_stream);
            realityclientFailAuthenticated(t, l);
            return false;
        }
        if (alert != kRealityV2AlertInvalid)
        {
            lineReuseBuffer(l, frame);
            bufferstreamEmpty(&ls->read_stream);
            realityclientHandlePeerAlert(t, l, alert);
            return false;
        }
        if (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, frame) ||
            ls->phase != kRealityClientPhaseRealityActive)
        {
            return false;
        }
    }
}
