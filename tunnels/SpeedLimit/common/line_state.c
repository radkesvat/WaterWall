#include "structure.h"

void speedlimitInitShaper(speedlimit_direction_t *direction)
{
    speedlimit_lstate_t *state = direction->state;
    trafficshaperInit(direction->upstream ? &state->up : &state->down,
                      state->line,
                      state->tunnel,
                      direction->upstream,
                      state->packet_line ? (direction->upstream ? &state->packet_up_budget : &state->packet_down_budget)
                                         : NULL,
                      &speedlimitShaperOps,
                      direction,
                      kTrafficShaperStream,
                      kSpeedLimitImmediateMs,
                      false);
}

void speedlimitLinestateInitialize(speedlimit_lstate_t *state, tunnel_t *tunnel, line_t *line)
{
    speedlimit_tstate_t *settings = tunnelGetState(tunnel);

    *state = (speedlimit_lstate_t) {
        .tunnel      = tunnel,
        .line        = line,
        .line_bucket = {.tokens_units = settings->bucket_capacity_units},
    };
    state->up_context   = (speedlimit_direction_t) {state, true};
    state->down_context = (speedlimit_direction_t) {state, false};
    state->packet_line  = tunnelchainIsWorkerPacketLine(tunnel->chain, line);
    if (state->packet_line)
    {
        const buffer_budget_cost_t limits = {kSpeedLimitPacketQueueBytes, kSpeedLimitPacketQueueCharge};
        bufferbudgetInit(&state->packet_up_budget, limits);
        bufferbudgetInit(&state->packet_down_budget, limits);
    }
    speedlimitInitShaper(&state->up_context);
    speedlimitInitShaper(&state->down_context);
    speedlimit_lstate_t **head = &settings->worker_buckets[lineGetWID(line)].active_lines;
    state->active_next         = *head;
    if (*head != NULL)
        (*head)->active_prev = state;
    *head = state;
}

void speedlimitLinestateDestroy(tunnel_t *tunnel, line_t *line, line_cleanup_reason_t reason)
{
    discard              reason;
    speedlimit_lstate_t *state = lineGetState(line, tunnel);
    if (state->line == NULL)
        return; // Transport refusal before linking the worker inventory.
    speedlimit_tstate_t *settings = tunnelGetState(tunnel);
    if (state->active_prev != NULL)
        state->active_prev->active_next = state->active_next;
    else
        settings->worker_buckets[lineGetWID(state->line)].active_lines = state->active_next;
    if (state->active_next != NULL)
        state->active_next->active_prev = state->active_prev;

    trafficshaperDestroy(&state->up);
    trafficshaperDestroy(&state->down);
    if (state->packet_line)
    {
        bufferbudgetAssertEmpty(&state->packet_up_budget);
        bufferbudgetAssertEmpty(&state->packet_down_budget);
    }
    lineZeroState(state, sizeof(*state));
}

void speedlimitFinish(tunnel_t *tunnel, line_t *line, bool upstream)
{
    speedlimit_lstate_t *state = lineGetState(line, tunnel);
    assert(state->line == line);
    traffic_shaper_t *output = upstream ? &state->up : &state->down;
    if (! state->packet_line)
    {
        if (! tunnelInputHasItem(tunnel, line, upstream))
            return;
        trafficshaperStartFinish(output, upstream ? &state->down : &state->up);
        input_t *input = tunnelInput(tunnel, line, upstream);
        while (inputHasItem(input) && tunnelCanSend(tunnel, line, upstream))
        {
            sbuf_t *buffer = trafficshaperTakeForFinish(output, input, kTunnelPayloadHandoffBytes);
            if (buffer == NULL ||
                tunnelSubmitPayload(tunnel, line, upstream, buffer, NULL, NULL) == kTunnelPayloadRefused)
            {
                tunnelFailLine(tunnel, line);
                return;
            }
        }
        return;
    }
    speedlimitLinestateDestroy(tunnel, line, kLineCleanupNormal);
    if (upstream)
        tunnelNextUpstreamFinish(tunnel, line);
    else
        tunnelPrevDownstreamFinish(tunnel, line);
}

void speedlimitTunnelWorkerQuiesce(tunnel_t *tunnel, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    speedlimit_tstate_t *settings = tunnelGetState(tunnel);
    for (speedlimit_lstate_t *state = settings->worker_buckets[wid].active_lines; state != NULL;
         state                      = state->active_next)
    {
        trafficshaperQuiesce(&state->up);
        trafficshaperQuiesce(&state->down);
    }
}

void speedlimitTunnelWorkerStop(tunnel_t *tunnel, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    speedlimit_tstate_t *settings = tunnelGetState(tunnel);
    /* Normal lines are drained by their owners. A worker packet line lives
     * until chain destruction and only its local queues need to be released. */
    for (speedlimit_lstate_t *state = settings->worker_buckets[wid].active_lines; state != NULL;
         state                      = state->active_next)
    {
        if (tunnelchainIsWorkerPacketLine(tunnel->chain, state->line))
        {
            speedlimitLinestateDestroy(tunnel, state->line, kLineCleanupNormal);
            return;
        }
    }
}
