#include "internal.h"

#include "loggers/network_logger.h"

static void tryMakeTransparent(tunnel_t *t, line_t *l)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (ls->kind != kSocks5ClientLineKindDirect || ls->phase != kSocks5ClientPhaseEstablished ||
        ls->source_pause_sent || bufferqueueGetEntryCount(&ls->pending_up) != 0)
        return;
    assert(bufferstreamIsEmpty(&ls->in_stream));
    tunnelMakeTransparent(t, l, socks5clientCleanup);
}

static bool backlogNeedsPause(const socks5client_tstate_t *ts, const socks5client_lstate_t *ls)
{
    const size_t count = bufferqueueGetEntryCount(&ls->pending_up);
    if (ls->kind != kSocks5ClientLineKindUdpApplication || ls->phase == kSocks5ClientPhaseEstablished)
        return count != 0;

    /* A paused UDP listener drops subsequent datagrams. Admit a small startup
     * burst, but limit retained storage even for tiny or empty datagrams. */
    return count != 0 &&
           (count >= ts->udp_startup_datagrams || bufferqueueGetLength(&ls->pending_up) >= ts->udp_startup_bytes ||
            bufferqueueGetCharge(&ls->pending_up) >= kSocks5ClientUdpStartupCharge);
}

static void updateSourcePressure(tunnel_t *t, line_t *l, bool repeat)
{
    socks5client_lstate_t *ls     = lineGetState(l, t);
    const bool             local  = backlogNeedsPause(tunnelGetState(t), ls) || wloopDeferPending(&ls->wake);
    const bool             paused = ls->next_paused || local;
    if (ls->source_pause_sent == paused && (! repeat || local))
        return;
    ls->source_pause_sent = paused;
    if (paused)
        tunnelPrevDownStreamPause(t, l);
    else
        tunnelPrevDownStreamResume(t, l);
}

void socks5clientQueuePayload(tunnel_t *t, line_t *l, sbuf_t *buf)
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
        return;
    }
    updateSourcePressure(t, l, false);
    socks5clientDrainPending(t, l);
}

static void replay(void *userdata);

static void scheduleReplay(socks5client_lstate_t *ls)
{
    /* The borrowed application stays attached through the wake. Its
     * owner settles the group if worker quiescence cancels delivery. */
    discard wloopDefer(getCurrentWorkerLoop(), &ls->wake, replay, ls);
}

/* Application datagrams are independently paced by both transports.
 * Recheck their queued feedback before each handoff and again before
 * releasing the last hold. Direct TCP only waits for pressure settlement. */
static void replay(void *userdata)
{
    socks5client_lstate_t *ls = userdata;
    line_t                *l  = ls->line;
    tunnel_t              *t  = ls->tunnel;
    if (! lineCanStartWork(l, t))
        return;

    const bool udp = ls->kind == kSocks5ClientLineKindUdpApplication;
    if (udp && (! lineCanStartWork(ls->control_line, t) || ! lineCanStartWork(ls->udp_line, t)))
        return;
    unsigned remaining = 64;
    for (;;)
    {
        if (remaining-- == 0 || ! tunnelDispatchCanStartBatch(l) ||
            (udp && (! tunnelDispatchCanStartBatch(ls->control_line) || ! tunnelDispatchCanStartBatch(ls->udp_line))))
        {
            scheduleReplay(ls);
            return;
        }
        if (! udp || ls->next_paused || bufferqueueGetEntryCount(&ls->pending_up) == 0)
        {
            if (udp)
            {
                updateSourcePressure(t, l, false);
                return;
            }
            /* A same-direction signal can still enter the idle direct
             * slot during Resume and complete its transparent handoff. */
            lineRef(l);
            updateSourcePressure(t, l, false);
            if (lineCanStartWork(l, t))
                tryMakeTransparent(t, l);
            lineUnref(l);
            return;
        }
        /* Any call back to the application or control waits for the
         * relay traversal and this wake. A local framing error closes. */
        if (! socks5clientForwardUdpPayloadToRelay(t, l, ls, bufferqueuePopFront(&ls->pending_up)))
            return;
    }
}

/* Only flow handlers call this. Cross-line UDP replay waits for its own wake. */
void socks5clientDrainPending(tunnel_t *t, line_t *l)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kSocks5ClientPhaseEstablished)
        return;
    if (ls->kind == kSocks5ClientLineKindUdpApplication)
    {
        if (! ls->next_paused && (ls->source_pause_sent || bufferqueueGetEntryCount(&ls->pending_up) != 0))
            scheduleReplay(ls);
        return;
    }
    assert(ls->kind == kSocks5ClientLineKindDirect);
    sbuf_t *buf;
    while ((buf = bufferqueuePopFront(&ls->pending_up)) != NULL)
        tunnelNextUpStreamPayload(t, l, buf);
    if (ls->source_pause_sent && tunnelDispatchHasFeedback(l))
    {
        scheduleReplay(ls);
        return;
    }
    updateSourcePressure(t, l, false);
    tryMakeTransparent(t, l);
}

void socks5clientSetNextPaused(tunnel_t *t, line_t *l, bool paused)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kSocks5ClientPhaseClosing)
        return;
    if (ls->kind == kSocks5ClientLineKindDirect)
    {
        ls->next_paused = paused;
        updateSourcePressure(t, l, true);
        tryMakeTransparent(t, l);
        return;
    }
    assert(ls->kind == kSocks5ClientLineKindUdpControl || ls->kind == kSocks5ClientLineKindUdpRelay);
    ls->next_paused = paused;
    line_t *application = ls->application_line;
    if (application == NULL)
        return;
    socks5client_lstate_t *application_ls = lineGetState(application, t);
    socks5client_lstate_t *control =
        application_ls->control_line ? lineGetState(application_ls->control_line, t) : NULL;
    socks5client_lstate_t *relay = application_ls->udp_line ? lineGetState(application_ls->udp_line, t) : NULL;
    application_ls->next_paused  = (control && control->next_paused) || (relay && relay->next_paused);
    if (application_ls->next_paused || application_ls->phase != kSocks5ClientPhaseEstablished)
        updateSourcePressure(t, application, false);
    else
        socks5clientDrainPending(t, application);
}
