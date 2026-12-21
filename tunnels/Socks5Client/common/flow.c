#include "internal.h"

#include "loggers/network_logger.h"

static bool backlogNeedsPause(const socks5client_tstate_t *ts, const socks5client_lstate_t *ls)
{
    const size_t count = bufferqueueGetEntryCount(&ls->pending_up);
    assert(ls->kind == kSocks5ClientLineKindUdpApplication);
    if (ls->phase == kSocks5ClientPhaseEstablished)
        return count != 0;

    /* A paused UDP listener drops subsequent datagrams. Admit a small startup
     * burst, but limit retained storage even for tiny or empty datagrams. */
    return count != 0 &&
           (count >= ts->udp_startup_datagrams || bufferqueueGetLength(&ls->pending_up) >= ts->udp_startup_bytes ||
            bufferqueueGetCharge(&ls->pending_up) >= kSocks5ClientUdpStartupCharge);
}

static void updateSourcePressure(tunnel_t *t, line_t *l)
{
    socks5client_lstate_t *ls     = lineGetState(l, t);
    const bool             local  = backlogNeedsPause(tunnelGetState(t), ls) || wloopDeferPending(&ls->wake) ||
                       tunnelFeedbackPending(&ls->relay_ready);
    const bool             paused = ls->next_paused || local;
    if (ls->source_pause_sent == paused)
        return;
    ls->source_pause_sent = paused;
    if (paused)
        tunnelPrevDownstreamPause(t, l);
    else
        tunnelPrevDownstreamResume(t, l);
}

void socks5clientQueueDatagram(tunnel_t *t, line_t *l, sbuf_t *buf)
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
    updateSourcePressure(t, l);
    socks5clientDrainDatagrams(t, l);
}

static void replay(void *userdata);

static void scheduleReplay(socks5client_lstate_t *ls)
{
    /* The borrowed application stays attached through the wake. Its
     * owner settles the group if worker quiescence cancels delivery. */
    if (! tunnelFeedbackPending(&ls->relay_ready))
        discard wloopDefer(getCurrentWorkerLoop(), &ls->wake, replay, ls);
}

/* Application datagrams are independently paced by both transports.
 * Recheck their queued feedback before each handoff and again before
 * releasing the last hold. */
static void replay(void *userdata)
{
    socks5client_lstate_t *ls = userdata;
    line_t                *l  = ls->line;
    tunnel_t              *t  = ls->tunnel;
    if (! lineCanStartWork(l, t))
        return;

    if (! lineCanStartWork(ls->control_line, t) || ! lineCanStartWork(ls->udp_line, t))
        return;
    unsigned remaining = 64;
    size_t   bytes     = 0;
    for (;;)
    {
        if (tunnelDeliveryPending(ls->udp_line, true))
        {
            if (! tunnelAfterLinkedPayload(l, ls->udp_line, true, &ls->relay_ready, replay, ls))
                socks5clientCloseLineBidirectional(t, l);
            return;
        }
        if (remaining-- == 0 || bytes >= kTunnelPayloadHandoffBytes || ! tunnelDispatchCanStartBatch(l) ||
            ! tunnelDispatchCanStartBatch(ls->control_line))
        {
            scheduleReplay(ls);
            return;
        }
        if (ls->next_paused || bufferqueueGetEntryCount(&ls->pending_up) == 0)
        {
            updateSourcePressure(t, l);
            return;
        }
        /* Any call back to the application or control waits for the
         * relay traversal and this wake. A local framing error closes. */
        sbuf_t *buf = bufferqueuePopFront(&ls->pending_up);
        bytes += sbufGetLength(buf);
        if (! socks5clientForwardUdpPayloadToRelay(t, l, ls, buf))
            return;
    }
}

/* Only flow handlers call this. Cross-line UDP replay waits for its own wake. */
void socks5clientDrainDatagrams(tunnel_t *t, line_t *l)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kSocks5ClientLineKindUdpApplication);
    if (ls->phase == kSocks5ClientPhaseEstablished && ! ls->next_paused &&
        (ls->source_pause_sent || bufferqueueGetEntryCount(&ls->pending_up) != 0))
        scheduleReplay(ls);
}

void socks5clientSetNextPaused(tunnel_t *t, line_t *l, bool paused)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kSocks5ClientPhaseClosing)
        return;
    if (ls->kind == kSocks5ClientLineKindDirect)
    {
        tunnelStartupPressure(&ls->startup, t, l, paused);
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
        updateSourcePressure(t, application);
    else
        socks5clientDrainDatagrams(t, application);
}
