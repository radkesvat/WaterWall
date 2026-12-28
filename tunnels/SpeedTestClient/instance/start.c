#include "structure.h"

#include "loggers/network_logger.h"

static void speedtestclientStartHello(tunnel_t *t, line_t *l, speedtestclient_lstate_t *ls)
{
    speedtestclient_tstate_t *state = tunnelGetState(t);
    if (atomicLoadRelaxed(&state->stopping) || ! tunnelCanSend(t, l, true) || ! speedtestclientScheduleSend(t, l, ls))
        return;

    // A surviving paused stream still needs its original watchdog.
    const line_task_submit_result_e result =
        lineScheduleDelayedTask(l, speedtestclientWatchdogTask, state->timeout_ms, t, NULL);
    if (UNLIKELY(result == kLineTaskSubmitRejectedSettled))
    {
        speedtestclientFailLine(t, l, "failed to arm watchdog");
    }
    else
    {
        assert((state->timeout_ms == 0 && result == kLineTaskSubmitAcceptedAsync) ||
               (state->timeout_ms > 0 && result == kLineTaskSubmitTimerArmed));
    }
}

static void speedtestclientStartStream(void *worker, void *arg1, void *arg2, void *arg3)
{
    worker_t                 *real_worker   = worker;
    tunnel_t                 *t             = arg1;
    uint32_t                 *stream_id_ptr = arg2;
    uint32_t                  stream_id     = *stream_id_ptr;
    speedtestclient_tstate_t *state         = tunnelGetState(t);

    discard arg3;
    memoryFree(stream_id_ptr);

    if (atomicLoadRelaxed(&state->stopping))
    {
        return;
    }

    line_t                   *l  = lineCreateForTunnel(t, real_worker->wid);
    speedtestclient_lstate_t *ls = lineGetState(l, t);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l),
                                  state->mode == kSpeedTestClientModeUdp ? IP_PROTO_UDP : IP_PROTO_TCP);

    speedtestclientLinestateInitialize(ls, t, l, stream_id);
    assert(state->owned_lines[stream_id] == NULL);
    state->owned_lines[stream_id] = l;
    // Refusal seals the edge even if Finish runs on a later turn.
    tunnelNextUpstreamInit(t, l);
    speedtestclientStartHello(t, l, ls);
}

static void speedtestclientCleanupStartStream(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard arg1;
    discard arg3;
    discard reason;
    memoryFree(arg2);
}

void speedtestclientTunnelOnStart(tunnel_t *t)
{
    tunnel_chain_t           *chain = tunnelGetChain(t);
    speedtestclient_tstate_t *state = tunnelGetState(t);

    for (uint32_t stream_id = 0; stream_id < state->connection_count; ++stream_id)
    {
        uint32_t *stream_id_ptr = memoryAllocate(sizeof(*stream_id_ptr));
        *stream_id_ptr = stream_id;

        wid_t wid = (wid_t) (stream_id % chain->workers_count);
        if (UNLIKELY(sendWorkerMessageTimedRetainOnRefusal(wid,
                                                           speedtestclientStartStream,
                                                           speedtestclientCleanupStartStream,
                                                           state->start_delay_ms,
                                                           t,
                                                           stream_id_ptr,
                                                           NULL) != kWorkerMessageSubmitAccepted))
        {
            memoryFree(stream_id_ptr);
            if (! atomicLoadRelaxed(&state->stopping))
            {
                startupFailureRecord(1);
            }
            return;
        }
    }
}
