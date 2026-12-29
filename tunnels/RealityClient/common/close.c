#include "structure.h"

void realityclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard reason;
    realityclientLinestateDestroy(lineGetState(l, t));
}

void realityclientCloseLineBidirectional(tunnel_t *t, line_t *l)
{
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kRealityClientPhaseTerminal)
        return;
    ls->phase = kRealityClientPhaseTerminal;
    /* The private TLS ready callback is still executing on the TLS slot.
     * Report rejection there and let TLS initiate its own close. */
    if (! ls->preparing_takeover)
        tunnelCloseFrom(t, l);
}

void realityclientFailAuthenticated(tunnel_t *t, line_t *l)
{
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kRealityClientPhaseRealityActive)
    {
        realityclientCloseLineBidirectional(t, l);
        return;
    }

    /* Publish terminal state before submitting the single permitted alert. */
    ls->phase = kRealityClientPhaseTerminal;
    uint8_t alert_bytes[kRealityV2AlertMessageSize];
    sbuf_t *frame = NULL;
    if (realityV2SerializeAlert(kRealityV2AlertBadRecordMac, alert_bytes))
    {
        frame = realityclientEncryptFrame(t, l, kRealityV2RecordKindAlert, alert_bytes, sizeof(alert_bytes));
    }
    memoryZero(alert_bytes, sizeof(alert_bytes));

    if (frame != NULL)
        tunnelNextUpstreamPayload(t, l, frame);
    tunnelCloseFrom(t, l);
}

void realityclientHandlePeerAlert(tunnel_t *t, line_t *l, uint8_t alert)
{
    /* Neither a peer close_notify nor a fatal alert gets a reply. */
    discard alert;
    realityclientCloseLineBidirectional(t, l);
}

void realityclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (tunnelInputHasItem(t, l, false))
        tunnelFailLine(t, l);
}
