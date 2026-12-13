#include "structure.h"

/* A local close finishes the borrowing TLS side first, then the line owner. */
static void realityclientFinishBoth(tunnel_t *t, line_t *l, realityclient_lstate_t *ls)
{
    realityclientLinestateDestroy(ls);
    if (lineCallWithRef(l, tunnelNextUpStreamFinish, t))
    {
        tunnelPrevDownStreamFinish(t, l);
    }
}

void realityclientCloseLineBidirectional(tunnel_t *t, line_t *l)
{
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kRealityClientPhaseTerminal)
    {
        realityclientFinishBoth(t, l, ls);
    }
}

void realityclientFailAuthenticated(tunnel_t *t, line_t *l)
{
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kRealityClientPhaseRealityActive)
    {
        realityclientCloseLineBidirectional(t, l);
        return;
    }

    /* Only a local failure after takeover sends a fatal alert. A nested
     * Finish settles the line in its own callback and clears the phase. */
    ls->phase = kRealityClientPhaseTerminal;
    uint8_t alert_bytes[kRealityV2AlertMessageSize];
    sbuf_t *frame = NULL;
    if (realityV2SerializeAlert(kRealityV2AlertBadRecordMac, alert_bytes))
    {
        frame = realityclientEncryptFrame(t, l, kRealityV2RecordKindAlert, alert_bytes, sizeof(alert_bytes));
    }
    memoryZero(alert_bytes, sizeof(alert_bytes));

    if (frame != NULL &&
        (! lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, frame) || ls->phase != kRealityClientPhaseTerminal))
    {
        return;
    }

    realityclientFinishBoth(t, l, ls);
}

void realityclientHandlePeerAlert(tunnel_t *t, line_t *l, uint8_t alert)
{
    /* Neither a peer close_notify nor a fatal alert gets a reply. */
    discard alert;
    realityclientCloseLineBidirectional(t, l);
}
