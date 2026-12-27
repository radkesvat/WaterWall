#include "structure.h"
#include "wloop_internal.h"

#include "loggers/network_logger.h"

void ptcDetachTcpPcbLocked(ptc_lstate_t *ls)
{
    struct tcp_pcb *pcb = ls->tcp_pcb;

    if (pcb == NULL)
    {
        return;
    }

    tcp_arg(pcb, NULL);
    tcp_recv(pcb, NULL);
    tcp_sent(pcb, NULL);
    tcp_poll(pcb, NULL, 0);
    tcp_err(pcb, NULL);
    ls->write_poll_armed   = false;
    ls->write_retry_queued = false;
    ls->tcp_pcb            = NULL;
    ls->route_ctx          = NULL;
}

void ptcDetachUdpFlowLocked(ptc_lstate_t *ls)
{
    interface_route_context_t *route_ctx = ls->route_ctx;

    if (route_ctx == NULL)
    {
        ls->udp_pcb = NULL;
        return;
    }

    ptc_udp_flow_map_t_iter it = ptc_udp_flow_map_t_find(&route_ctx->udp_flows, ls->udp_flow_key);
    if (it.ref != ptc_udp_flow_map_t_end(&route_ctx->udp_flows).ref && it.ref->second == ls->line)
    {
        ptc_udp_flow_map_t_erase_at(&route_ctx->udp_flows, it);
    }

    if (ls->udp_pcb != NULL)
    {
        assert(route_ctx->udp_pcb != ls->udp_pcb);
        udp_recv(ls->udp_pcb, NULL, NULL);
        udp_remove(ls->udp_pcb);
    }

    ls->route_ctx = NULL;
    ls->udp_pcb   = NULL;
}

void ptcOwnedLineRegister(ptc_lstate_t *ls)
{
    ptc_tstate_t *state = tunnelGetState(ls->tunnel);
    const wid_t   wid   = lineGetWID(ls->line);
    assert(currentThreadOwnsWorker(wid));

    if (UNLIKELY(state->owned_lines == NULL || wid >= state->owned_worker_count || ls->owned_registered))
    {
        LOGF("PacketsToConnection: invalid owned-line registration state");
        abortProgramNow(1);
    }

    line_t *head   = state->owned_lines[wid];
    ls->owned_prev = NULL;
    ls->owned_next = head;
    if (head != NULL)
    {
        ptc_lstate_t *head_state = lineGetState(head, ls->tunnel);
        head_state->owned_prev   = ls->line;
    }
    state->owned_lines[wid] = ls->line;
    ls->owned_registered    = true;
}

void ptcOwnedLineUnregister(ptc_lstate_t *ls)
{
    if (UNLIKELY(! ls->owned_registered))
    {
        LOGF("PacketsToConnection: attempted to unregister a line absent from the owned-line registry");
        abortProgramNow(1);
    }

    ptc_tstate_t *state = tunnelGetState(ls->tunnel);
    const wid_t   wid   = lineGetWID(ls->line);
    assert(currentThreadOwnsWorker(wid));

    if (UNLIKELY(state->owned_lines == NULL || wid >= state->owned_worker_count))
    {
        LOGF("PacketsToConnection: invalid owned-line registry state during unregister");
        abortProgramNow(1);
    }

    if (ls->owned_prev != NULL)
    {
        ptc_lstate_t *previous = lineGetState(ls->owned_prev, ls->tunnel);
        previous->owned_next   = ls->owned_next;
    }
    else
    {
        assert(state->owned_lines[wid] == ls->line);
        state->owned_lines[wid] = ls->owned_next;
    }
    if (ls->owned_next != NULL)
    {
        ptc_lstate_t *next = lineGetState(ls->owned_next, ls->tunnel);
        next->owned_prev   = ls->owned_prev;
    }
    ls->owned_prev       = NULL;
    ls->owned_next       = NULL;
    ls->owned_registered = false;
}

bool ptcRequiredControlRefusedLocked(ptc_lstate_t *ls, const char *operation)
{
    bool aborted = false;

    assert(lineIsOnCurrentWorker(ls->line));
    assert(wwLwipEngineCurrent() == ls->engine);
    /* The caller is executing inside the owner engine. Stop the exact producer before
     * publishing the allocation-free owner-worker reconciliation. */
    if (ls->kind == kPtcLineKindTcp)
    {
        struct tcp_pcb *pcb = ls->tcp_pcb;
        ptcDetachTcpPcbLocked(ls);
        if (pcb != NULL)
        {
            tcp_abort(pcb);
            aborted = true;
        }
    }
    else if (ls->kind == kPtcLineKindUdp)
    {
        ptcDetachUdpFlowLocked(ls);
    }

    ls->terminal_required = true;

    LOGE("PacketsToConnection: required owner control '%s' was refused; flow detached", operation);
    if (! signalmanagerRequestShutdownPreservingAcceptedStatus(1))
    {
        LOGF("PacketsToConnection: required owner control '%s' was refused; flow detached, orderly shutdown unavailable",
             operation);
        abortProgramNow(1);
    }
    return aborted;
}

/* An independent lwIP callback can still find a PCB whose line is retiring.
 * Skip that notification. On a required post failure report whether the
 * caller must tell lwIP that the PCB was aborted. */
bool ptcScheduleTcpControlLocked(ptc_lstate_t *ls, LineTaskFnNoBuf task, const char *operation)
{
    if (ls->feedback_credit.retry_write != NULL)
    {
        wwLwipBridgeWakeWriter(&ls->feedback_credit, ls->tunnel, ls->line);
        return false;
    }
    if (! tunnelDispatchAdmitCallback(ls->line, ls->tunnel))
        return false;

    const line_task_submit_result_e result = lineScheduleTask(ls->line, task, ls->tunnel, NULL);
    if (result == kLineTaskSubmitRejectedSettled)
        return ptcRequiredControlRefusedLocked(ls, operation);
    assert(result == kLineTaskSubmitAcceptedAsync);
    return false;
}

void ptcCleanupLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard       reason;
    ptc_lstate_t *ls = lineGetState(l, t);
    // A successful TCP handoff has already detached its callbacks. Abort,
    // a refused handoff and worker Stop reset any PCB still held here.
    if (ls->tcp_pcb != NULL || ls->kind == kPtcLineKindUdp)
    {
        ww_lwip_engine_t *previous;
        const bool        entered = wwLwipEngineEnter(ls->engine, &previous);
        assert(entered);
        discard entered;
        if (ls->kind == kPtcLineKindTcp)
        {
            struct tcp_pcb *pcb = ls->tcp_pcb;
            ptcDetachTcpPcbLocked(ls);
            tcp_abort(pcb);
        }
        else
            ptcDetachUdpFlowLocked(ls);
        wwLwipEngineLeave(ls->engine, previous);
    }
    ptcLinestateDestroy(ls);
}

void ptcCloseLineForStop(tunnel_t *t, line_t *l)
{
    tunnelFailLine(t, l);
}

void ptcDrainOwnedLinesOnCurrentWorker(tunnel_t *t, wid_t wid)
{
    ptc_tstate_t *state = tunnelGetState(t);

    assert(currentThreadOwnsWorker(wid));
    if (state->owned_lines == NULL || wid >= state->owned_worker_count)
    {
        return;
    }

    while (state->owned_lines[wid] != NULL)
        ptcCloseLineForStop(t, state->owned_lines[wid]);
}

void ptcDrainTerminalLinesOnCurrentWorker(tunnel_t *t, wid_t wid)
{
    ptc_tstate_t *state = tunnelGetState(t);

    assert(currentThreadOwnsWorker(wid));
    if (state->owned_lines == NULL || wid >= state->owned_worker_count)
    {
        return;
    }

    // This pass runs after stack input, still inside the packet callback.
    // A requested Abort may leave the line linked until that root returns.
    wloopEnterOperation();
    for (line_t *line = state->owned_lines[wid]; line != NULL;)
    {
        ptc_lstate_t *ls = lineGetState(line, t);
        if (ls->terminal_required)
        {
            ls->terminal_required = false;
            tunnelFailLine(t, line);
        }
        line = ls->owned_next;
    }
    wloopLeaveOperation(getWorkerLoop(wid));
}
