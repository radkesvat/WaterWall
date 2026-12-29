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

/* Replay always runs on the application. The relay is another line,
 * so each accepted datagram queues until this turn returns. */
static void replay(void *userdata)
{
    socks5client_lstate_t *ls = userdata;
    line_t                *l  = ls->line;
    tunnel_t              *t  = ls->tunnel;
    if (ls->phase == kSocks5ClientPhaseClosing || ! lineCanStartWork(ls->control_line, t) ||
        ! lineCanStartWork(ls->udp_line, t) || ! tunnelCanSend(t, ls->control_line, true) ||
        ! tunnelCanSend(t, ls->udp_line, true))
        return;
    if (! tunnelPayloadPending(ls->udp_line, true))
    {
        if (socks5clientTransportsPaused(ls) || bufferqueueGetEntryCount(&ls->pending_up) == 0)
        {
            updateSourcePressure(t, l);
            return;
        }
        if (pairedWaitWritable(t, ls->udp_line, true))
            return;
        sbuf_t *buf = bufferqueuePopFront(&ls->pending_up);
        if (! socks5clientForwardUdpPayloadToRelay(t, l, ls, buf))
            return;
    }
    // Neither the next datagram nor the final release may pass this handoff.
    if (! tunnelNotifyCapacity(t, ls->udp_line, true, false, 1))
        tunnelFailLine(t, l);
}

/* Cross-line UDP replay waits for its own wake. */
void socks5clientDrainDatagrams(tunnel_t *t, line_t *l)
{
    socks5client_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kSocks5ClientLineKindUdpApplication);
    if (ls->phase == kSocks5ClientPhaseEstablished && ! socks5clientTransportsPaused(ls) &&
        bufferqueueGetEntryCount(&ls->pending_up) != 0 && ! socks5clientReplayPending(ls) &&
        ! tunnelDefer(t, l, &ls->wake, kTunnelWakeOrdinary, replay, ls))
    {
        tunnelFailLine(t, l);
        return;
    }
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
