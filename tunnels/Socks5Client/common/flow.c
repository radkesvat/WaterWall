#include "internal.h"

#include "loggers/network_logger.h"

static void tryBypass(tunnel_t *t, line_t *l)
{
    /* A successful source-pressure update leaves this line and its state live. */
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (ls->kind != kSocks5ClientLineKindDirect || ls->phase != kSocks5ClientPhaseEstablished || ls->input_draining ||
        ls->draining_up || ls->source_pause_sent || bufferqueueGetEntryCount(&ls->pending_up) != 0 ||
        bufferqueueGetEntryCount(&ls->pending_down) != 0)
        return;
    assert(bufferstreamIsEmpty(&ls->in_stream) && ! ls->greeting_due);
    socks5clientLinestateDestroy(ls);
    tunnelBypassLine(t, l);
}

bool socks5clientMaybeSendGreeting(tunnel_t *t, line_t *l)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (! ls->greeting_due || ls->next_paused)
        return true;
    ls->greeting_due = false;
    return socks5clientSendGreeting(t, l, ls);
}

static bool backlogNeedsPause(const socks5client_tstate_t *ts, const socks5client_lstate_t *ls)
{
    const size_t count = bufferqueueGetEntryCount(&ls->pending_up);
    if (ls->kind != kSocks5ClientLineKindUdpApplication || ls->phase == kSocks5ClientPhaseEstablished)
        return ls->draining_up || count != 0;

    /* A paused UDP listener drops subsequent datagrams. Admit a small startup
     * burst, but limit retained storage even for tiny or empty datagrams. */
    return count != 0 &&
           (count >= ts->udp_startup_datagrams || bufferqueueGetLength(&ls->pending_up) >= ts->udp_startup_bytes ||
            bufferqueueGetCharge(&ls->pending_up) >= kSocks5ClientUdpStartupCharge);
}

static bool updateSourcePressure(tunnel_t *t, line_t *l, bool repeat)
{
    socks5client_lstate_t *ls     = lineGetState(l, t);
    const bool             local  = backlogNeedsPause(tunnelGetState(t), ls);
    const bool             paused = ls->next_paused || local;
    if (ls->source_pause_sent == paused && (! repeat || local))
        return true;
    ls->source_pause_sent = paused;
    const bool alive =
        paused ? lineCallWithRef(l, tunnelPrevDownStreamPause, t) : lineCallWithRef(l, tunnelPrevDownStreamResume, t);
    return alive && socks5clientHasLineState(t, l);
}

bool socks5clientQueuePayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (UNLIKELY(! bufferqueueTryPushBack(&ls->pending_up, &buf)))
    {
        const buffer_budget_cost_t usage           = bufferbudgetGetUsage(&ls->pending_budget);
        const buffer_budget_cost_t limits          = bufferbudgetGetLimits(&ls->pending_budget);
        const size_t               incoming_bytes  = sbufGetLength(buf);
        const size_t               incoming_charge = sbufGetQueueCharge(buf);
        LOGW("Socks5Client: closing connection: pending application data refused: %s "
             "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, limit_charge_bytes=%zu)",
             incoming_bytes > limits.bytes - usage.bytes      ? "byte budget exceeded"
             : incoming_charge > limits.charge - usage.charge ? "storage charge budget exceeded"
                                                              : "queue admission failed",
             usage.bytes,
             incoming_bytes,
             limits.bytes,
             usage.charge,
             incoming_charge,
             limits.charge);
        lineReuseBuffer(l, buf);
        socks5clientCloseLineBidirectional(t, l);
        return false;
    }
    return updateSourcePressure(t, l, false);
}

bool socks5clientDrainPending(tunnel_t *t, line_t *l)
{
    /* Source pressure callbacks can complete negotiation and retire this state. */
    if (! tunnelIsActiveForLine(t, l))
        return true;
    if (! socks5clientHasLineState(t, l))
        return false;
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (ls->draining_up || ls->phase != kSocks5ClientPhaseEstablished)
        return true;
    lineRef(l);
    ls->draining_up = true;
    while (lineIsAlive(l) && socks5clientHasLineState(t, l) &&
           (ls->kind == kSocks5ClientLineKindDirect || ! ls->next_paused) &&
           bufferqueueGetEntryCount(&ls->pending_up) != 0)
    {
        sbuf_t *buf = bufferqueuePopFront(&ls->pending_up);
        if (ls->kind == kSocks5ClientLineKindUdpApplication)
        {
            if (UNLIKELY(! socks5clientForwardUdpPayloadToRelay(t, l, ls, buf)))
                break;
        }
        else
            tunnelNextUpStreamPayload(t, l, buf);
    }
    bool alive = lineIsAlive(l) && socks5clientHasLineState(t, l);
    if (alive)
    {
        ls->draining_up = false;
        alive           = updateSourcePressure(t, l, false);
        if (alive)
            tryBypass(t, l);
    }
    lineUnref(l);
    return alive;
}

void socks5clientSetNextPaused(tunnel_t *t, line_t *l, bool paused)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kSocks5ClientPhaseClosing)
        return;
    if (ls->kind == kSocks5ClientLineKindDirect)
    {
        ls->next_paused = paused;
        if (updateSourcePressure(t, l, true))
            tryBypass(t, l);
        return;
    }
    assert(ls->kind == kSocks5ClientLineKindUdpControl || ls->kind == kSocks5ClientLineKindUdpRelay);
    ls->next_paused = paused;
    if (! paused && ! socks5clientMaybeSendGreeting(t, l))
        return;
    line_t *application = ls->application_line;
    if (application == NULL)
        return;
    socks5client_lstate_t *application_ls = lineGetState(application, t);
    socks5client_lstate_t *control =
        application_ls->control_line ? lineGetState(application_ls->control_line, t) : NULL;
    socks5client_lstate_t *relay = application_ls->udp_line ? lineGetState(application_ls->udp_line, t) : NULL;
    application_ls->next_paused  = (control && control->next_paused) || (relay && relay->next_paused);
    if (application_ls->next_paused)
    {
        discard updateSourcePressure(t, application, false);
        return;
    }
    if (UNLIKELY(! socks5clientDrainPending(t, application)))
        return;
    discard updateSourcePressure(t, application, false);
}
