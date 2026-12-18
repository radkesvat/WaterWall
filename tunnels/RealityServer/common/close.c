#include "structure.h"

void realityserverCleanup(tunnel_t *t, line_t *l)
{
    realityserverRetireVisitor(t, l);
    realityserverLinestateDestroy(lineGetState(l, t));
}

static void realityserverSendAlert(tunnel_t *t, line_t *l, uint8_t alert)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    if (alert == kRealityV2AlertInvalid || ls->mode != kRealityServerModeAuthorized || ! ls->session_keys_ready)
        return;
    uint8_t alert_bytes[kRealityV2AlertMessageSize];
    sbuf_t *frame = NULL;
    if (realityV2SerializeAlert(alert, alert_bytes))
        frame = realityserverEncryptFrame(t, l, kRealityV2RecordKindAlert, alert_bytes, sizeof(alert_bytes));
    memoryZero(alert_bytes, sizeof(alert_bytes));
    if (frame != NULL)
        tunnelPrevDownStreamPayload(t, l, frame);
}

static void realityserverTerminalClose(tunnel_t *t, line_t *l, uint8_t alert)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    if (ls->terminal_closing)
        return;
    ls->terminal_closing = true;
    realityserverSendAlert(t, l, alert);
    tunnelCloseFrom(t, l, realityserverCleanup);
}

void realityserverCloseLineBidirectional(tunnel_t *t, line_t *l)
{
    realityserverTerminalClose(t, l, kRealityV2AlertInvalid);
}

void realityserverFailAuthenticated(tunnel_t *t, line_t *l)
{
    realityserverTerminalClose(t, l, kRealityV2AlertBadRecordMac);
}

void realityserverHandlePeerAlert(tunnel_t *t, line_t *l, uint8_t alert)
{
    if (alert == kRealityV2AlertCloseNotify)
    {
        realityserverTerminalClose(t, l, kRealityV2AlertCloseNotify);
        return;
    }
    realityserverTerminalClose(t, l, kRealityV2AlertInvalid);
}

void realityserverHandleUpstreamFinish(tunnel_t *t, line_t *l)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    ls->terminal_closing       = true;
    if (ls->mode == kRealityServerModePending && ls->peer != NULL)
    {
        sbuf_t *pending = bufferstreamFullRead(&ls->read_stream);
        if (pending != NULL)
            discard realityserverForwardToDestination(t, l, pending);
    }
    const bool protected = ls->protected_init_sent;
    realityserverCleanup(t, l);
    if (protected)
        tunnelNextUpStreamFinish(t, l);
}

void realityserverHandleDownstreamFinish(tunnel_t *t, line_t *l)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    if (! ls->terminal_closing)
    {
        ls->terminal_closing = true;
        realityserverSendAlert(t, l, kRealityV2AlertCloseNotify);
    }
    realityserverCleanup(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
