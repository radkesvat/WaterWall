#include "structure.h"

static void realityserverFinishOpenSides(tunnel_t *t, line_t *l, realityserver_lstate_t *ls)
{
    realityserver_tstate_t *ts = tunnelGetState(t);
    bool close_protected = ls->mode == kRealityServerModeAuthorized && ls->protected_init_sent && ! ls->next_finished;
    bool close_destination =
        ls->destination_init_sent && ! ls->destination_up_finished && ls->mode != kRealityServerModeAuthorized;
    bool close_prev = ! ls->prev_finished;

    realityserverLinestateDestroy(ls);
    if (close_protected)
    {
        tunnelNextUpStreamFinish(t, l);
    }
    else if (close_destination)
    {
        tunnelUpStreamFin(ts->destination_tunnel, l);
    }
    if (close_prev)
    {
        tunnelPrevDownStreamFinish(t, l);
    }
}

static void realityserverTerminalClose(tunnel_t *t, line_t *l, uint8_t alert, bool received_prev_finish,
                                       bool received_next_finish)
{
    assert(lineIsAlive(l));
    assert(alert == kRealityV2AlertInvalid || ! received_prev_finish);
    realityserver_tstate_t *ts = tunnelGetState(t);
    realityserver_lstate_t *ls = lineGetState(l, t);
    if (received_prev_finish)
    {
        ls->prev_finished = true;
    }
    if (received_next_finish)
    {
        ls->next_finished = true;
        if (ls->mode != kRealityServerModeAuthorized)
        {
            ls->destination_up_finished = true;
        }
    }
    if (ls->terminal_closing)
    {
        /* Finish during final Payload must settle the remaining branch before the owner can destroy the line. */
        if (received_prev_finish || received_next_finish)
        {
            realityserverFinishOpenSides(t, l, ls);
        }
        return;
    }
    ls->terminal_closing = true;

    if (received_prev_finish && ls->mode == kRealityServerModePending && ls->destination_init_sent &&
        ! ls->destination_up_finished)
    {
        sbuf_t *pending = bufferstreamFullRead(&ls->read_stream);
        if (pending != NULL && (! lineCallWithRefWithBuf(l, tunnelUpStreamPayload, ts->destination_tunnel, pending) ||
                                ! ls->terminal_closing))
        {
            return;
        }
    }

    if (alert != kRealityV2AlertInvalid && ls->mode == kRealityServerModeAuthorized && ls->session_keys_ready)
    {
        uint8_t alert_bytes[kRealityV2AlertMessageSize];
        sbuf_t *frame = NULL;
        if (realityV2SerializeAlert(alert, alert_bytes))
            frame = realityserverEncryptFrame(t, l, kRealityV2RecordKindAlert, alert_bytes, sizeof(alert_bytes));
        memoryZero(alert_bytes, sizeof(alert_bytes));
        if (frame != NULL &&
            (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, frame) || ! ls->terminal_closing))
        {
            return;
        }
    }

    realityserverFinishOpenSides(t, l, ls);
}

void realityserverCloseLineBidirectional(tunnel_t *t, line_t *l)
{
    realityserverTerminalClose(t, l, kRealityV2AlertInvalid, false, false);
}

void realityserverFailAuthenticated(tunnel_t *t, line_t *l)
{
    realityserverTerminalClose(t, l, kRealityV2AlertBadRecordMac, false, false);
}

void realityserverHandlePeerAlert(tunnel_t *t, line_t *l, uint8_t alert)
{
    if (alert == kRealityV2AlertCloseNotify)
    {
        realityserverTerminalClose(t, l, kRealityV2AlertCloseNotify, false, false);
        return;
    }
    realityserverTerminalClose(t, l, kRealityV2AlertInvalid, false, false);
}

void realityserverHandleUpstreamFinish(tunnel_t *t, line_t *l)
{
    realityserverTerminalClose(t, l, kRealityV2AlertInvalid, true, false);
}

void realityserverHandleDownstreamFinish(tunnel_t *t, line_t *l)
{
    realityserverTerminalClose(t, l, kRealityV2AlertCloseNotify, false, true);
}
