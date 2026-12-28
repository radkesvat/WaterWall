#include "../../Internals/paired_streams.h"
#include "internal.h"
#include "tunnel_dispatch.h"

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
    const bool             local  = backlogNeedsPause(tunnelGetState(t), ls) || socks5clientReplayPending(ls);
    /* A datagram may arrive between a transport hold and its notification.
     * Refresh both observations before applying a level to the source.
     * Otherwise a release on this same turn could strand the FIFO. */
    const bool control = pairedConsumerPaused(t, ls->control_line, true);
    const bool relay   = ls->udp_line && pairedConsumerPaused(t, ls->udp_line, true);
    if (local || control || relay)
        tunnelHoldPressure(t, l, true);
    else
        tunnelReleaseUpstreamInput(t, l);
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
        tunnelCloseFrom(t, l);
        return;
    }
    socks5clientDrainDatagrams(t, l);
}

static void replay(socks5client_lstate_t *ls);

/* The loop wake needs admission on the application that owns the FIFO. */
static void wakeApplication(void *userdata)
{
    socks5client_lstate_t *ls = userdata;
    if (tunnelDispatchAdmitCallback(ls->line, ls->tunnel))
        replay(ls);
}

static void scheduleReplay(socks5client_lstate_t *ls)
{
    /* The borrowed application stays attached through the wake. Its
     * owner settles the group if worker quiescence cancels delivery. */
    if (! socks5clientReplayPending(ls))
        discard wloopDefer(getCurrentWorkerLoop(), &ls->wake, wakeApplication, ls);
}

/* Application datagrams are independently paced by both transports.
 * Recheck their queued feedback before each handoff and again before
 * releasing the last hold. */
static void replay(socks5client_lstate_t *ls)
{
    line_t                *l  = ls->line;
    tunnel_t              *t  = ls->tunnel;
    if (ls->phase == kSocks5ClientPhaseClosing || ! lineCanStartWork(ls->control_line, t) ||
        ! lineCanStartWork(ls->udp_line, t))
        return;
    unsigned remaining = 64;
    size_t   bytes     = 0;
    for (;;)
    {
        if (! tunnelCanSend(t, ls->control_line, true) || ! tunnelCanSend(t, ls->udp_line, true))
            return;
        /* One outstanding datagram leaves the FIFO on the application.
         * Neither the next datagram nor the final release can overtake it. */
        if (tunnelPayloadPending(ls->udp_line, true))
        {
            if (! tunnelNotifyCapacity(t, ls->udp_line, true, false, 1))
                tunnelFailLine(t, l);
            return;
        }
        if (remaining-- == 0 || bytes >= kTunnelPayloadHandoffBytes)
        {
            scheduleReplay(ls);
            return;
        }
        if (socks5clientTransportsPaused(ls) || bufferqueueGetEntryCount(&ls->pending_up) == 0)
        {
            updateSourcePressure(t, l);
            return;
        }
        /* Check the first receiver before taking a private datagram.
         * Keep its datagram and charge here until the relay accepts it. */
        if (pairedWaitWritable(t, ls->udp_line, true))
            return;
        /* Any call back to the application or control waits for the
         * relay traversal and this wake. A local framing error closes. */
        sbuf_t *buf = bufferqueuePopFront(&ls->pending_up);
        bytes += sbufGetLength(buf);
        if (! socks5clientForwardUdpPayloadToRelay(t, l, ls, buf))
            return;
    }
}

/* Cross-line UDP replay waits for its own wake. */
void socks5clientDrainDatagrams(tunnel_t *t, line_t *l)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kSocks5ClientLineKindUdpApplication);
    if (ls->phase == kSocks5ClientPhaseEstablished && ! socks5clientTransportsPaused(ls) &&
        bufferqueueGetEntryCount(&ls->pending_up) != 0)
        scheduleReplay(ls);
    updateSourcePressure(t, l);
}

/* Only the relay carries application replies. */
void socks5clientWatchReplyPressure(socks5client_lstate_t *app)
{
    tunnel_t              *t   = app->tunnel;
    if (! app->udp_line)
        return;
    bool paused = pairedConsumerPaused(t, app->line, false);
    pairedSourcePressure(t, app->udp_line, false, paused);
}

void socks5clientProgress(tunnel_t *t, line_t *line)
{
    socks5client_lstate_t *ls = lineGetState(line, t);
    if (ls->kind == kSocks5ClientLineKindUdpApplication)
    {
        if (tunnelNotified(t, line, false, kNotifyPressure))
            socks5clientWatchReplyPressure(ls);
        if (tunnelNotified(t, line, true, kNotifyTurn))
            replay(ls);
        return;
    }
    line_t *application = ls->application_line;
    if (! application || ! tunnelDispatchAdmitCallback(application, t))
        return;
    // A queued relay handoff belongs to the application's replay cursor.
    if (tunnelNotified(t, line, true, kNotifyCapacity | kNotifyWritable) &&
        ! tunnelRequestTurn(t, application, true, false))
    {
        tunnelFailLine(t, application);
        return;
    }
    if (tunnelNotified(t, line, true, kNotifyPressure))
        socks5clientDrainDatagrams(t, application);
}
