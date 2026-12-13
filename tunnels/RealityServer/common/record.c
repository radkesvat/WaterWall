#include "RealityCommon/record.h"
#include "structure.h"

sbuf_t *realityserverEncryptFrame(tunnel_t *t, line_t *l, uint8_t record_kind, const uint8_t *plaintext,
                                  uint32_t plaintext_len)
{
    const realityserver_tstate_t  *ts = tunnelGetState(t);
    realityserver_lstate_t        *ls = lineGetState(l, t);
    reality_v2_record_descriptor_t descriptor;
    if (! ls->session_keys_ready || ! realityV2SequenceAvailable(ls->s2c_send_seq) ||
        ! realityV2BuildRecordDescriptor(
            ls->tls_capture.binding.tls_version, &ls->record_profile, record_kind, &descriptor))
    {
        return NULL;
    }

    uint64_t        value;
    const uint64_t *explicit_nonce = NULL;
    if (descriptor.profile.profile_id == kRealityV2RecordProfileTls12Gcm)
    {
        switch (ls->server_gcm_nonce_policy)
        {
        case kRealityServerGcmNoncePolicySequence:
            if (! realityV2AddTlsRecordSequence(ls->server_tls_sequence_base, ls->s2c_send_seq, &value))
                return NULL;
            explicit_nonce = &value;
            break;
        case kRealityServerGcmNoncePolicyCounter:
            if (ls->server_gcm_counter_next == UINT64_MAX)
                return NULL;
            explicit_nonce = &ls->server_gcm_counter_next;
            break;
        case kRealityServerGcmNoncePolicyRandom:
            break;
        default:
            return NULL;
        }
    }

    const reality_v2_record_context_t context = {
        .algorithm  = ts->algorithm,
        .direction  = kRealityV2DirectionServerToClient,
        .sequence   = ls->s2c_send_seq,
        .session_id = ls->session_id,
        .key        = ls->s2c_key,
        .iv         = ls->s2c_iv,
    };
    sbuf_t *frame =
        realityV2SealRecord(&context, &descriptor, lineGetBufferPool(l), explicit_nonce, plaintext, plaintext_len);
    if (frame == NULL)
        return NULL;

    ++ls->s2c_send_seq;
    if (descriptor.profile.profile_id == kRealityV2RecordProfileTls12Gcm &&
        ls->server_gcm_nonce_policy == kRealityServerGcmNoncePolicyCounter)
    {
        ++ls->server_gcm_counter_next;
    }
    return frame;
}

bool realityserverDecryptFrame(const realityserver_tstate_t *ts, realityserver_lstate_t *ls, sbuf_t *buf,
                               reality_v2_record_descriptor_t descriptor, uint8_t *alert)
{
    if (! ls->session_keys_ready || ! realityV2SequenceAvailable(ls->c2s_recv_seq))
        return false;

    if (descriptor.profile.profile_id == kRealityV2RecordProfileTls12Gcm)
    {
        uint64_t expected_tls_sequence;
        if (ls->mode == kRealityServerModePending)
        {
            if (! ls->client_record_tracker.last_record_was_protected)
            {
                return false;
            }
            expected_tls_sequence = ls->client_record_tracker.last_record_sequence;
        }
        else if (! realityV2AddTlsRecordSequence(
                     ls->client_tls_sequence_base, ls->c2s_recv_seq, &expected_tls_sequence))
        {
            return false;
        }

        if (realityV2ReadBe64(sbufGetRawPtr(buf) + kRealityServerTlsHeaderSize) != expected_tls_sequence)
        {
            return false;
        }
    }

    const reality_v2_record_context_t context = {
        .algorithm  = ts->algorithm,
        .direction  = kRealityV2DirectionClientToServer,
        .sequence   = ls->c2s_recv_seq,
        .session_id = ls->session_id,
        .key        = ls->c2s_key,
        .iv         = ls->c2s_iv,
    };
    if (! realityV2OpenRecord(&context, descriptor, buf, alert))
        return false;

    ++ls->c2s_recv_seq;
    return true;
}
