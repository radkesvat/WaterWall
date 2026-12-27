#include "structure.h"

#include "loggers/network_logger.h"

static void failSelection(void *userdata)
{
    connectionfisherclient_lstate_t *ls = userdata;
    LOGW("ConnectionFisherClient: timed out waiting for a valid child line after %u ms",
         (unsigned int) kConnectionFisherTimeoutMs);
    tunnelFailLine(ls->owner, ls->line);
}

static void selectionTimeout(wtimer_t *timer)
{
    connectionfisherclient_lstate_t *ls = weventGetUserdata(timer);
    assert(ls->selection_timer == timer);
    ls->selection_timer = NULL;
    weventSetUserData(timer, NULL);
    if (tunnelFinishIsDeferred(ls->owner, ls->line))
        discard tunnelRunDrain(&ls->selection_timeout, failSelection, ls);
    else if (lineCanStartWork(ls->line, ls->owner))
        failSelection(ls);
}

void connectionfisherclientTunnelUpstreamInit(tunnel_t *t, line_t *main_line)
{
    address_context_t *destination = lineGetDestinationAddressContext(main_line);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, main_line);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);

    connectionfisherclient_tstate_t *ts = tunnelGetState(t);
    connectionfisherclient_lstate_t *ls = lineGetState(main_line, t);
    if (! connectionfisherclientLinestateInitializeMain(t, main_line, ts->simultaneous_tries_perline))
    {
        tunnelFailLine(t, main_line);
        return;
    }

    /* Each fresh child has its own line. Init and the probe queue in
     * order and cannot run until this main-line handler returns. */
    for (uint32_t i = 0; i < ls->child_count; ++i)
    {
        line_t *child = lineCreateForTunnel(t, lineGetWID(main_line));
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(child), IP_PROTO_TCP);
        connectionfisherclientLinestateInitializeChild(t, child, main_line, i);
        ls->child_lines[i] = child;
        ++ls->open_child_count;
    }
    ls->selection_deadline_ms = getHRTimeUs() / 1000U + kConnectionFisherTimeoutMs;
    for (uint32_t i = 0; i < ls->child_count; ++i)
    {
        line_t *child = ls->child_lines[i];
        tunnelNextUpstreamInit(t, child);
        connectionfisherclientSendPing(t, child);
    }

    wloop_t *loop       = getCurrentWorkerLoop();
    ls->selection_timer = wtimerAddDeadline(loop, selectionTimeout, kConnectionFisherTimeoutMs);
    if (ls->selection_timer == NULL)
    {
        tunnelFailLine(t, main_line);
        return;
    }
    weventSetUserData(ls->selection_timer, ls);
}
