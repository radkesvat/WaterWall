#include "structure.h"

#include "loggers/network_logger.h"

input_result_t realityclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t                 *buf = inputTake(incoming);
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kRealityClientPhaseTerminal)
    {
        lineReuseBuffer(l, buf);
        return kInputReady;
    }
    assert(ls->phase == kRealityClientPhaseRealityActive);
    assert(ls->tls_version != kRealityV2Tls13 || ls->handoff_confirm_sent);

    /* A delivered input runs in one protected frame. Dispatch keeps the
     * next input behind it and settles any wire feedback between replays. */
    while (sbufGetLength(buf) != 0)
    {
        const uint32_t chunk = (uint32_t) min(sbufGetLength(buf), (size_t) kRealityV2MaxPlaintextFragment);
        sbuf_t *frame = realityclientEncryptFrame(t, l, kRealityV2RecordKindApplicationData, sbufGetRawPtr(buf), chunk);
        if (UNLIKELY(frame == NULL))
        {
            lineReuseBuffer(l, buf);
            LOGW("RealityClient: failed to encrypt application payload");
            tunnelFailLine(t, l);
            return kInputReady;
        }
        sbufShiftRight(buf, chunk);
        tunnelNextUpstreamPayload(t, l, frame);
    }
    lineReuseBuffer(l, buf);
    return kInputReady;
}
