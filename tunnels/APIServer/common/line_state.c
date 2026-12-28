#include "APIServer/structure.h"
#include "loggers/network_logger.h"
#include "tunnel_progress.h"

bool apiserverReserve(apiserver_lstate_t *ls, size_t charge)
{
    apiserver_tstate_t *ts = tunnelGetState(ls->tunnel);
    if (! ls->authenticated && ! nodeApiDomainTryReserve(ts->unauthenticated_domain, charge))
        return false;
    if (! nodeApiDomainTryReserve(ts->domain, charge))
    {
        if (! ls->authenticated)
            nodeApiDomainRelease(ts->unauthenticated_domain, charge);
        return false;
    }
    if (! bufferbudgetTryAcquire(&ls->budget, (buffer_budget_cost_t) {.charge = charge}))
    {
        LOGW("APIServer: refusing session storage: per-line memory budget exceeded "
             "(retained_charge_bytes=%zu, incoming_charge_bytes=%zu, max_line_memory=%zu)",
             bufferbudgetGetUsage(&ls->budget).charge,
             charge,
             ts->limits.max_line_memory);
        nodeApiDomainRelease(ts->domain, charge);
        if (! ls->authenticated)
            nodeApiDomainRelease(ts->unauthenticated_domain, charge);
        return false;
    }
    return true;
}

void apiserverRelease(apiserver_lstate_t *ls, size_t charge)
{
    apiserver_tstate_t *ts = tunnelGetState(ls->tunnel);
    bufferbudgetReleaseCharge(&ls->budget, charge);
    nodeApiDomainRelease(ts->domain, charge);
    if (! ls->authenticated)
        nodeApiDomainRelease(ts->unauthenticated_domain, charge);
}

void apiserverMarkAuthenticated(apiserver_lstate_t *ls)
{
    if (ls->authenticated)
        return;
    apiserver_tstate_t *ts = tunnelGetState(ls->tunnel);
    nodeApiDomainRelease(ts->unauthenticated_domain, bufferbudgetGetUsage(&ls->budget).charge);
    ls->authenticated = true;
}

void apiserverAbandonJob(apiserver_lstate_t *ls)
{
    if (ls->job)
    {
        node_api_job_t *job = ls->job;
        ls->job             = NULL;
        nodeApiJobAbandon(job);
        nodeApiJobRelease(job);
    }
}

void apiserverCancelWakeups(apiserver_lstate_t *ls)
{
    tunnelCancelNotify(ls->tunnel, ls->line, false, kNotifyDelivery);
    tunnelCancelDownstreamRetry(ls->tunnel, ls->line);
    if (wloopDeferPending(&ls->continuation))
        discard wloopDeferCancel(getWorkerLoop(lineGetWID(ls->line)), &ls->continuation);
    wtimerDeleteAndClear(&ls->timer);
}

void apiserverCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    discard             reason;
    apiserver_lstate_t *ls = lineGetState(line, t);
    if (! ls->previous)
        return; // A transport or session refusal preceded publication.
    apiserver_tstate_t *ts = tunnelGetState(t);
    apiserverCancelWakeups(ls);
    apiserverAbandonJob(ls);
    while (ls->input_head)
    {
        api_input_t *input = ls->input_head;
        ls->input_head     = input->next;
        memorySecureZero(sbufGetMutablePtr(input->buffer), sbufGetLength(input->buffer));
        lineReuseBuffer(ls->line, input->buffer);
        apiserverRelease(ls, input->charge);
        memoryFree(input);
    }
    while (ls->requests)
        apiserverReleaseRequest(ls);
    if (ls->frame)
    {
        apiserverRelease(ls, ls->frame_capacity);
        memorySecureZero(ls->frame, ls->frame_used);
        memoryFree(ls->frame);
    }
    if (ls->output)
    {
        apiserverRelease(ls, ls->output_size);
        memorySecureZero(ls->output, ls->output_size);
        memoryFree(ls->output);
    }
    *ls->previous = ls->next;
    if (ls->next)
        ls->next->previous = ls->previous;
    atomicSub(&ts->session_count, 1);
    apiserverRelease(ls, sizeof(*ls));
    bufferbudgetAssertEmpty(&ls->budget);
    lineZeroState(ls, sizeof(*ls));
}

uint64_t apiserverNextToken(apiserver_tstate_t *ts)
{
    uint64_t previous = atomicIncU64(&ts->serial);
    if (previous == UINT64_MAX)
    {
        LOGF("APIServer: session/request token exhausted");
        abortProgramNow(1);
    }
    return previous + 1;
}

bool apiserverLinestateInitialize(tunnel_t *t, line_t *line)
{
    apiserver_tstate_t *ts = tunnelGetState(t);
    apiserver_lstate_t *ls = lineGetState(line, t);
    *ls                    = (apiserver_lstate_t) {.tunnel = t, .line = line};
    bufferbudgetInit(&ls->budget, (buffer_budget_cost_t) {.charge = ts->limits.max_line_memory});
    size_t                count    = atomicLoad(&ts->session_count);
    bool                  admitted = false;
    while (count < ts->limits.max_sessions && ! atomicLoad(&ts->stopping) && nodeApiAdmissionIsOpen())
        if (atomicCompareExchangeWeakSizeExplicit(
                &ts->session_count, &count, count + 1, memory_order_seq_cst, memory_order_seq_cst))
        {
            admitted = true;
            break;
        }
    if (! admitted || ! apiserverReserve(ls, sizeof(*ls)))
    {
        if (! admitted && count >= ts->limits.max_sessions)
            LOGW("APIServer: rejecting session: session limit reached "
                 "(observed_sessions=%zu, max_sessions=%zu)",
                 count,
                 ts->limits.max_sessions);
        if (admitted)
            atomicSub(&ts->session_count, 1);
        lineZeroState(ls, sizeof(*ls));
        return false;
    }
    wid_t wid         = lineGetWID(line);
    ls->session_token = apiserverNextToken(ts);
    ls->previous      = &ts->sessions[wid];
    ls->next          = ts->sessions[wid];
    if (ls->next)
        ls->next->previous = &ls->next;
    ts->sessions[wid] = ls;
    ls->idle_deadline = nodeApiNowMs() + ts->limits.idle_timeout_ms;
    return true;
}
