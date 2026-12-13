#include "structure.h"

#include "loggers/network_logger.h"

typedef enum realityserver_read_result_e
{
    kRealityFrameNeedMore = 0,
    kRealityFrameOk       = 1,
    kRealityFrameInvalid  = -1,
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

static realityserver_read_result_t realityserverTryReadTlsRecord(buffer_stream_t *stream, sbuf_t **record)
{
    size_t  available_length                    = bufferstreamGetLength(stream);
    uint8_t header[kRealityServerTlsHeaderSize] = {0};
    size_t  prefix_length                       = min(available_length, sizeof(header));
    if (prefix_length > 0)
    {
        bufferstreamCopyBytesAt(stream, 0, header, prefix_length);
    }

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

    *record = bufferstreamReadExact(stream, frame_len);
    return kRealityFrameOk;
}

bool realityserverForwardToDestination(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityserver_tstate_t *ts = tunnelGetState(t);
    realityserver_lstate_t *ls = lineGetState(l, t);
    return lineCallWithRefWithBuf(l, tunnelUpStreamPayload, ts->destination_tunnel, buf) && ls->destination_init_sent;
}

static bool realityserverFlushBufferedToDestination(tunnel_t *t, line_t *l, realityserver_lstate_t *ls)
{
    sbuf_t *pending = bufferstreamFullRead(&ls->read_stream);
    if (pending == NULL)
    {
        return true;
    }

    return realityserverForwardToDestination(t, l, pending);
}

static bool realityserverSwitchToVisitor(tunnel_t *t, line_t *l, realityserver_lstate_t *ls)
{
    ls->mode = kRealityServerModeVisitor;
    return realityserverFlushBufferedToDestination(t, l, ls);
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
        return realityserverSwitchToVisitor(t, l, ls);
    }

    if (! ls->session_keys_ready && ls->tls_capture.client_ready && ls->tls_capture.server_ready)
    {
        if (! realityserverDeriveSessionKeys(ts, ls))
        {
            return realityserverSwitchToVisitor(t, l, ls);
        }
    }

    /* Consume each chunk once in fixed-size state. A pre-profile failure is
     * sticky, but only matters if negotiation selects TLS 1.2, not TLS 1.3. */
    bool tracked = realityserverTls12RecordTrackerFeed(&ls->server_record_tracker, data, len);
    if (ls->session_keys_ready && ls->tls_capture.binding.tls_version == kRealityV2Tls12 && ! tracked)
    {
        return realityserverSwitchToVisitor(t, l, ls);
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

    /* The visitor can synchronously reenter with input that changes branches. */
    if (exhausted && ls->mode == kRealityServerModePending)
        return realityserverSwitchToVisitor(t, l, ls);
    return true;
}

static bool realityserverDeliverPlaintext(tunnel_t *t, line_t *l, sbuf_t *buf, uint8_t alert)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    if (alert != kRealityV2AlertInvalid)
    {
        lineReuseBuffer(l, buf);
        bufferstreamEmpty(&ls->read_stream);
        realityserverHandlePeerAlert(t, l, alert);
        return false;
    }
    return lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, buf) && ls->protected_init_sent;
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
        bufferstreamEmpty(&ls->read_stream);
        realityserverFailAuthenticated(t, l);
        return false;
    }
    return realityserverDeliverPlaintext(t, l, record, alert);
}

static bool realityserverCommitVisitor(tunnel_t *t, line_t *l, sbuf_t *record)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    ls->mode                   = kRealityServerModeVisitor;
    return realityserverForwardToDestination(t, l, record) && realityserverFlushBufferedToDestination(t, l, ls);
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

static bool realityserverStageStartupInput(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    /* Only count input that must wait for protected startup. Charge before
     * coalescing so even tiny arrivals have a finite storage bound. */
    buffer_budget_t admission = {
        .limits = {kRealityServerPendingBytes, kRealityServerPendingCharge},
        .used   = ls->startup_input,
    };
    buffer_budget_cost_t cost;
    if (! bufferbudgetTryGetCost(buf, &cost) || ! bufferbudgetTryAcquire(&admission, cost) ||
        sbufGetLength(buf) > UINT32_MAX - bufferstreamGetLength(&ls->read_stream))
    {
        lineReuseBuffer(l, buf);
        realityserverCloseLineBidirectional(t, l);
        return false;
    }
    ls->startup_input = admission.used;
    bufferstreamPush(&ls->read_stream, buf);
    return true;
}

bool realityserverProcessUpstream(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityserver_tstate_t *ts = tunnelGetState(t);
    realityserver_lstate_t *ls = lineGetState(l, t);

    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        return true;
    }
    if (ls->starting_protected)
        return realityserverStageStartupInput(t, l, buf);

    if (ls->mode == kRealityServerModePending && ! ls->client_hello_parser.complete &&
        ! realityserverTlsParserFeed(
            &ls->client_hello_parser, sbufGetRawPtr(buf), sbufGetLength(buf), &ls->tls_capture))
    {
        ls->mode = kRealityServerModeVisitor;
    }
    bufferstreamPush(&ls->read_stream, buf);

    /* ServerHello can arrive before ClientHello is complete. */
    if (ls->mode == kRealityServerModePending && ! ls->session_keys_ready && ls->tls_capture.client_ready &&
        ls->tls_capture.server_ready && ! realityserverDeriveSessionKeys(ts, ls))
        return realityserverSwitchToVisitor(t, l, ls);

    while (ls->mode != kRealityServerModeVisitor)
    {
        sbuf_t                           *record = NULL;
        const realityserver_read_result_t result = realityserverTryReadTlsRecord(&ls->read_stream, &record);
        if (result == kRealityFrameNeedMore)
            return true;
        if (result == kRealityFrameInvalid)
        {
            if (ls->mode == kRealityServerModePending)
                return realityserverSwitchToVisitor(t, l, ls);

            bufferstreamEmpty(&ls->read_stream);
            if (ls->mode == kRealityServerModeAuthorized)
                realityserverFailAuthenticated(t, l);
            else
                realityserverCloseLineBidirectional(t, l);
            return false;
        }
        if (! realityserverHandleRecord(t, l, record))
            return false;
    }
    return realityserverFlushBufferedToDestination(t, l, ls);
}
