#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_progress.h"

typedef enum realityserver_read_result_e
{
    kRealityFrameNeedMore = 0,
    kRealityFrameOk       = 1,
    kRealityFrameInvalid  = -1,
    kRealityFrameFailed   = -2,
} realityserver_read_result_t;

static bool realityserverDeriveSessionKeys(realityserver_tstate_t *ts, realityserver_lstate_t *ls)
{
    assert(! ls->session_keys_ready);
    assert(ls->tls_capture.client_ready && ls->tls_capture.server_ready);

    reality_v2_record_profile_t profile = {0};
    if (! realityV2SelectRecordProfile(
            ls->tls_capture.binding.tls_version, ls->tls_capture.binding.cipher_suite, &profile))
    {
        return false;
    }

    if (ls->tls_capture.binding.tls_version == kRealityV2Tls12 &&
        (! realityserverTls12RecordTrackerSetProfile(&ls->client_record_tracker, &profile) ||
         ! realityserverTls12RecordTrackerSetProfile(&ls->server_record_tracker, &profile)))
    {
        return false;
    }

    reality_v2_session_material_t material = {0};
    if (! realityV2DeriveSessionMaterial(ts->root_key, &ls->tls_capture.binding, &material))
    {
        memoryZero(&material, sizeof(material));
        return false;
    }

    memoryCopy(ls->session_id, material.session_id, sizeof(ls->session_id));
    memoryCopy(ls->c2s_key, material.c2s_key, sizeof(ls->c2s_key));
    memoryCopy(ls->s2c_key, material.s2c_key, sizeof(ls->s2c_key));
    memoryCopy(ls->c2s_iv, material.c2s_iv, sizeof(ls->c2s_iv));
    memoryCopy(ls->s2c_iv, material.s2c_iv, sizeof(ls->s2c_iv));
    ls->record_profile = profile;
    memoryZero(&material, sizeof(material));
    ls->tls13_pre_request_cover_records_remaining =
        ls->tls_capture.binding.tls_version == kRealityV2Tls13 ? kRealityServerTls13PreRequestCoverRecordAllowance : 0;
    ls->session_keys_ready = true;
    return true;
}

static realityserver_read_result_t realityserverTryReadTlsRecord(stream_input_t *stream, sbuf_t **record)
{
    const size_t available_length = streamAvailable(stream);
    if (! available_length)
        return kRealityFrameNeedMore;
    const size_t   prefix_length = min(available_length, kRealityServerTlsHeaderSize);
    const uint8_t *header        = streamPeek(stream, prefix_length);
    if (! header)
        return kRealityFrameFailed;

    enum realityserver_tls_record_prefix_e prefix_result = realityserverClassifyTlsRecordPrefix(header, prefix_length);
    if (prefix_result == kRealityServerTlsRecordPrefixInvalid)
    {
        return kRealityFrameInvalid;
    }
    if (prefix_result == kRealityServerTlsRecordPrefixNeedMore)
    {
        return kRealityFrameNeedMore;
    }

    uint32_t body_len  = ((uint32_t) header[3] << 8) | (uint32_t) header[4];
    uint32_t frame_len = kRealityServerTlsHeaderSize + body_len;
    if (available_length < frame_len)
    {
        return kRealityFrameNeedMore;
    }

    *record = streamTakeBytes(stream, frame_len);
    return *record ? kRealityFrameOk : kRealityFrameFailed;
}

bool realityserverForwardToDestination(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    line_t                 *visitor = ls->peer;
    if (visitor == NULL || ! lineCanStartWork(visitor, t) || ! tunnelCanSend(t, visitor, true))
    {
        lineReuseBuffer(l, buf);
        return false;
    }
    tunnelNextUpstreamPayload(t, visitor, buf);
    return true;
}

bool realityserverFlushBufferedToDestination(tunnel_t *t, line_t *l)
{
    input_t        *input  = tunnelInput(t, l, true);
    stream_input_t *stream = inputStream(input);
    while (inputHasItem(input))
    {
        const size_t count   = min(streamAvailable(stream), kTunnelPayloadHandoffBytes);
        sbuf_t      *pending = count ? streamTakeBytes(stream, count) : inputTake(input);
        if (! pending || ! realityserverForwardToDestination(t, l, pending))
            return false;
    }
    return true;
}

static bool realityserverSwitchToVisitor(tunnel_t *t, line_t *l, realityserver_lstate_t *ls)
{
    ls->mode = kRealityServerModeVisitor;
    return realityserverFlushBufferedToDestination(t, l);
}

/* A visitor callback cannot borrow the frontend cursor. Publish the choice
 * now. Its next turn, arrival or Finish can flush the prefix in order. */
static bool switchFromVisitorReply(tunnel_t *t, line_t *l, realityserver_lstate_t *ls)
{
    ls->mode = kRealityServerModeVisitor;
    if (! tunnelInputHasItem(t, l, true) || tunnelRequestTurn(t, l, true, false))
        return true;
    tunnelFailLine(t, l);
    return false;
}

bool realityserverObserveDownstreamHandshake(tunnel_t *t, line_t *l, const uint8_t *data, size_t len)
{
    realityserver_tstate_t *ts = tunnelGetState(t);
    realityserver_lstate_t *ls = lineGetState(l, t);

    if (ls->mode != kRealityServerModePending)
    {
        return true;
    }

    /* Parse first so a ServerHello completed here installs the profile before
     * the tracker sees any protected records later in this same callback. */
    if (! ls->session_keys_ready && ! realityserverTlsParserFeed(&ls->server_hello_parser, data, len, &ls->tls_capture))
    {
        return switchFromVisitorReply(t, l, ls);
    }

    if (! ls->session_keys_ready && ls->tls_capture.client_ready && ls->tls_capture.server_ready)
    {
        if (! realityserverDeriveSessionKeys(ts, ls))
        {
            return switchFromVisitorReply(t, l, ls);
        }
    }

    /* Consume each chunk once in fixed-size state. A pre-profile failure is
     * sticky, but only matters if negotiation selects TLS 1.2, not TLS 1.3. */
    bool tracked = realityserverTls12RecordTrackerFeed(&ls->server_record_tracker, data, len);
    if (ls->session_keys_ready && ls->tls_capture.binding.tls_version == kRealityV2Tls12 && ! tracked)
    {
        return switchFromVisitorReply(t, l, ls);
    }
    return true;
}

bool realityserverForwardFailedCandidate(tunnel_t *t, line_t *l, sbuf_t *record)
{
    const realityserver_tstate_t *ts = tunnelGetState(t);
    realityserver_lstate_t       *ls = lineGetState(l, t);
    assert(ls->mode == kRealityServerModePending);
    if (ls->failed_candidates < UINT32_MAX)
        ++ls->failed_candidates;
    const bool exhausted = ls->failed_candidates >= ts->max_sniffing_attempts;

    if (! realityserverForwardToDestination(t, l, record))
        return false;

    if (exhausted)
        return realityserverSwitchToVisitor(t, l, ls);
    return true;
}

static bool realityserverDeliverPlaintext(tunnel_t *t, line_t *l, sbuf_t *buf, uint8_t alert)
{
    if (alert != kRealityV2AlertInvalid)
    {
        lineReuseBuffer(l, buf);
        realityserverHandlePeerAlert(t, l, alert);
        return false;
    }
    tunnelNextUpstreamPayload(t, l, buf);
    return true;
}

static bool realityserverHandleAuthorizedRecord(tunnel_t *t, line_t *l, sbuf_t *record)
{
    realityserver_lstate_t        *ls = lineGetState(l, t);
    reality_v2_record_descriptor_t descriptor;
    uint8_t                        alert;
    /* After authorization there is no fallback. The parser owns the entire
     * record and can decrypt it in place, even when it came from a split. */
    if (! realityV2ClassifyRecord(
            ls->tls_capture.binding.tls_version, &ls->record_profile, sbufGetRawPtr(record), &descriptor) ||
        ! realityserverDecryptFrame(tunnelGetState(t), ls, record, descriptor, &alert))
    {
        LOGW("RealityServer: invalid protected Reality record");
        lineReuseBuffer(l, record);
        realityserverFailAuthenticated(t, l);
        return false;
    }
    return realityserverDeliverPlaintext(t, l, record, alert);
}

static bool realityserverCommitVisitor(tunnel_t *t, line_t *l, sbuf_t *record)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    ls->mode                   = kRealityServerModeVisitor;
    return realityserverForwardToDestination(t, l, record) && realityserverFlushBufferedToDestination(t, l);
}

static bool realityserverHandleTls12PendingRecord(tunnel_t *t, line_t *l, sbuf_t *record)
{
    realityserver_tstate_t *ts   = tunnelGetState(t);
    realityserver_lstate_t *ls   = lineGetState(l, t);
    buffer_pool_t          *pool = lineGetBufferPool(l);
    const uint32_t          len  = sbufGetLength(record);
    if (! realityserverTls12RecordTrackerFeed(&ls->client_record_tracker, sbufGetRawPtr(record), len))
        return realityserverCommitVisitor(t, l, record);

    reality_v2_record_descriptor_t descriptor;
    if (! realityV2ClassifyRecord(kRealityV2Tls12, &ls->record_profile, sbufGetRawPtr(record), &descriptor))
        return realityserverForwardToDestination(t, l, record);

    /* A failed trial must still forward the untouched TLS 1.2 record. */
    sbuf_t *trial = bufferpoolGetBestFit(pool, len, bufferpoolGetLargeBufferPadding(pool));
    sbufWriteBuf(trial, record, len);
    sbufSetLength(trial, len);
    uint8_t alert;
    if (! realityserverDecryptFrame(ts, ls, trial, descriptor, &alert))
    {
        bufferpoolReuseBuffer(pool, trial);
        return realityserverForwardFailedCandidate(t, l, record);
    }
    if (! realityserverFreezeTlsCamouflage(ts, ls))
    {
        bufferpoolReuseBuffer(pool, trial);
        return realityserverCommitVisitor(t, l, record);
    }

    bufferpoolReuseBuffer(pool, record);
    if (! realityserverStartProtected(t, l))
    {
        bufferpoolReuseBuffer(pool, trial);
        return false;
    }
    return realityserverDeliverPlaintext(t, l, trial, alert);
}

static bool realityserverHandleRecord(tunnel_t *t, line_t *l, sbuf_t *record)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    switch (ls->mode)
    {
    case kRealityServerModePending:
        if (! ls->session_keys_ready)
            return realityserverForwardToDestination(t, l, record);
        if (ls->tls_capture.binding.tls_version == kRealityV2Tls13)
            return realityserverHandleTls13PendingRecord(t, l, record);
        return realityserverHandleTls12PendingRecord(t, l, record);
    case kRealityServerModeHandoffAwaitBoundary:
    case kRealityServerModeHandoffAwaitConfirm:
        return realityserverHandleTls13HandoffRecord(t, l, record);
    case kRealityServerModeAuthorized:
        return realityserverHandleAuthorizedRecord(t, l, record);
    default:
        assert(false);
        lineReuseBuffer(l, record);
        realityserverCloseLineBidirectional(t, l);
        return false;
    }
}

bool realityserverProcessUpstream(tunnel_t *t, line_t *l, stream_input_t *stream)
{
    realityserver_tstate_t *ts = tunnelGetState(t);
    realityserver_lstate_t *ls = lineGetState(l, t);

    /* The handshake parser spans records already sent to the visitor.
     * Feed only this arrival, independently of any incomplete record. */
    const sbuf_t *buf = streamArrival(stream);
    if (sbufGetLength(buf) && ls->mode == kRealityServerModePending && ! ls->client_hello_parser.complete &&
        ! realityserverTlsParserFeed(
            &ls->client_hello_parser, sbufGetRawPtr(buf), sbufGetLength(buf), &ls->tls_capture))
    {
        ls->mode = kRealityServerModeVisitor;
    }
    streamDiscardEmpty(stream);

    /* ServerHello can arrive before ClientHello is complete. */
    if (ls->mode == kRealityServerModePending && ! ls->session_keys_ready && ls->tls_capture.client_ready &&
        ls->tls_capture.server_ready && ! realityserverDeriveSessionKeys(ts, ls))
        return realityserverSwitchToVisitor(t, l, ls);

    while (ls->mode != kRealityServerModeVisitor)
    {
        sbuf_t                           *record = NULL;
        const realityserver_read_result_t result = realityserverTryReadTlsRecord(stream, &record);
        if (result == kRealityFrameNeedMore)
            return true;
        if (result == kRealityFrameFailed)
            return false;
        if (result == kRealityFrameInvalid)
        {
            if (ls->mode == kRealityServerModePending)
                return realityserverSwitchToVisitor(t, l, ls);

            if (ls->mode == kRealityServerModeAuthorized)
                realityserverFailAuthenticated(t, l);
            else
                realityserverCloseLineBidirectional(t, l);
            return false;
        }
        if (! realityserverHandleRecord(t, l, record))
            return false;
    }
    return realityserverFlushBufferedToDestination(t, l);
}
