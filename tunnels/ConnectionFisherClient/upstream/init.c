#include "structure.h"

#include "loggers/network_logger.h"

static void selectionTimeout(wtimer_t *timer)
{
    connectionfisherclient_lstate_t *main_ls = weventGetUserdata(timer);
    assert(main_ls->selection_timer == timer);
    main_ls->selection_timer = NULL;
    weventSetUserData(timer, NULL);
    LOGW("ConnectionFisherClient: timed out waiting for a valid child line after %u ms",
         (unsigned int) kConnectionFisherTimeoutMs);
    connectionfisherclientCloseMainLine(main_ls->owner, main_ls->line);
}

/* An onward pool can mark a line established during Init without a new
 * transport event. Observe that bit after queued Init, never gate a probe on it. */
static void checkEstablished(void *userdata)
{
    connectionfisherclient_lstate_t *ls = userdata;
    tunnel_t                        *t  = ls->owner;
    if (! lineCanStartWork(ls->line, t) || ls->main_est_forwarded || ls->selected_child != NULL)
        return;

    bool pending = false;
    for (uint32_t i = 0; i < ls->child_count; ++i)
    {
        line_t *child = ls->child_lines[i];
        if (child == NULL || ! lineCanStartWork(child, t))
            continue;
        if (! tunnelDispatchCanStartBatch(child))
            pending = true;
        else if (lineIsEstablished(child))
        {
            connectionfisherclientReportEst(t, child);
            return;
        }
    }
    if (pending)
        discard wloopDefer(getCurrentWorkerLoop(), &ls->wake, checkEstablished, ls);
}

void connectionfisherclientTunnelUpStreamInit(tunnel_t *t, line_t *main_line)
{
    address_context_t *destination = lineGetDestinationAddressContext(main_line);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, main_line, NULL);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);

    connectionfisherclient_tstate_t *ts = tunnelGetState(t);
    connectionfisherclient_lstate_t *ls = lineGetState(main_line, t);
    if (! connectionfisherclientLinestateInitializeMain(t, main_line, ts->simultaneous_tries_perline))
    {
        connectionfisherclientCloseMainLine(t, main_line);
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
    for (uint32_t i = 0; i < ls->child_count; ++i)
    {
        line_t *child = ls->child_lines[i];
        tunnelNextUpStreamInit(t, child);
        connectionfisherclientSendPing(t, child);
    }

    wloop_t *loop       = getCurrentWorkerLoop();
    ls->selection_timer = wtimerAddDeadline(loop, selectionTimeout, kConnectionFisherTimeoutMs);
    if (ls->selection_timer == NULL)
    {
        connectionfisherclientCloseMainLine(t, main_line);
        return;
    }
    weventSetUserData(ls->selection_timer, ls);
    discard wloopDefer(loop, &ls->wake, checkEstablished, ls);
}
