#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_progress.h"

static void keepaliveclientProbeExpired(local_idle_item_t *item);

static local_idle_item_t *keepaliveclientCreateIdleItem(tunnel_t *t, line_t *l, local_idle_item_t **slot,
                                                        uint64_t age_ms)
{
    assert(lineIsOnCurrentWorker(l));
    assert(*slot == NULL);
    keepaliveclient_tstate_t *ts    = tunnelGetState(t);
    local_idle_table_t       *table = ts->worker_states[lineGetWID(l)].idle_table;
    local_idle_item_t        *item  = localidletableCreateItem(
        table, (hash_t) (uintptr_t) slot, lineGetState(l, t), keepaliveclientProbeExpired, age_ms);
    if (UNLIKELY(item == NULL))
    {
        LOGF("KeepAliveClient: duplicate idle item for a line");
        abortProgramNow(1);
    }
    return item;
}

static void keepaliveclientRemoveIdleItem(local_idle_item_t **slot)
{
    local_idle_item_t *item = *slot;
    if (item == NULL)
        return;
    *slot              = NULL;
    const bool removed = localidletableRemoveIdleItem(item->table, item);
    assert(removed);
    discard removed;
}

static void keepaliveclientStopProbes(keepaliveclient_lstate_t *ls)
{
    keepaliveclientRemoveIdleItem(&ls->ping_item);
    keepaliveclientRemoveIdleItem(&ls->pong_deadline_item);
    ls->awaiting_pong    = false;
    ls->pong_deadline_ms = 0;
}

/* Either adapter can have accepted writes ahead of its ordered EOF.
 * The line deadline bounds those writes. A probe cannot help them drain. */
static bool keepaliveclientStopIfClosing(keepaliveclient_lstate_t *ls)
{
    if (! tunnelOutputSealed(ls->tunnel, ls->line, true) && ! tunnelOutputSealed(ls->tunnel, ls->line, false))
        return false;
    keepaliveclientStopProbes(ls);
    return true;
}

static bool keepaliveclientCheckPongDeadline(tunnel_t *t, line_t *l, uint64_t now)
{
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    if (ls->awaiting_pong && now >= ls->pong_deadline_ms)
    {
        keepaliveclient_tstate_t *ts = tunnelGetState(t);
        LOGW("KeepAliveClient: pong timed out (tolerance=%u ms), closing connection", ts->tolerance_ms);
        tunnelFailLine(t, l);
        return false;
    }
    return true;
}

void keepaliveclientConsumeDownstreamFrames(tunnel_t *t, line_t *l, input_t *input)
{
    keepaliveclient_tstate_t *ts = tunnelGetState(t);
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    stream_input_t           *stream = inputStream(input);
    streamDiscardEmpty(stream);
    sbuf_t *body;
    uint8_t kind;
    while ((kind = keepaliveRead(t, l, &ls->reader, stream, &body)) != 0)
    {
        if (kind == kKeepAliveFrameKindNormal)
            tunnelPrevDownstreamPayload(t, l, body);
        else if (kind == kKeepAliveFrameKindPing)
            keepaliveSendControl(t, l, kKeepAliveFrameKindPong, true);
        else if (ts->sensitive_mode && ls->awaiting_pong && ! keepaliveclientStopIfClosing(ls))
        {
            /* The final Pong bytes can wait in the worker FIFO while
             * another due line refreshes the loop's monotonic clock. */
            if (! keepaliveclientCheckPongDeadline(t, l, tunnelPayloadTimeMS(t, l)))
                return;
            keepaliveclientRemoveIdleItem(&ls->pong_deadline_item);
            ls->awaiting_pong    = false;
            ls->pong_deadline_ms = 0;
        }
    }
}

void keepaliveclientTrackLine(tunnel_t *t, line_t *l)
{
    assert(lineIsOnCurrentWorker(l));
    keepaliveclient_tstate_t       *ts    = tunnelGetState(t);
    keepaliveclient_lstate_t       *ls    = lineGetState(l, t);
    keepaliveclient_worker_state_t *state = &ts->worker_states[lineGetWID(l)];

    assert(state->active_lines < SIZE_MAX);
    ls->tunnel = t;
    ++state->active_lines;
}

void keepaliveclientUntrackLine(tunnel_t *t, line_t *l)
{
    assert(lineIsOnCurrentWorker(l));
    keepaliveclient_tstate_t       *ts    = tunnelGetState(t);
    keepaliveclient_lstate_t       *ls    = lineGetState(l, t);
    keepaliveclient_worker_state_t *state = &ts->worker_states[lineGetWID(l)];

    keepaliveclientStopProbes(ls);
    assert(state->active_lines != 0);
    --state->active_lines;
    if (state->quiesced && state->active_lines == 0 && state->idle_table != NULL)
    {
        /* Owner drain may run after this tunnel's lifecycle hook. */
        localidletableDestroy(state->idle_table);
        state->idle_table = NULL;
    }
}

static bool keepaliveclientSendPingFrame(tunnel_t *t, line_t *l)
{
    if (! tunnelDispatchCanStartBatch(l) || tunnelPayloadPending(l, true) || tunnelNeighborPayloadBlocked(t, l, true))
        return true;
    keepaliveclient_tstate_t *ts = tunnelGetState(t);
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->established && ! ts->worker_states[lineGetWID(l)].quiesced);
    const uint64_t now = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)));
    if (ts->sensitive_mode)
    {
        if (! keepaliveclientCheckPongDeadline(t, l, now))
            return false;
        if (ls->awaiting_pong)
            return true;
    }
    if (now < ls->next_ping_at_ms)
        return true;
    ls->next_ping_at_ms = now + ts->ping_interval_ms;
    if (ts->sensitive_mode)
    {
        /* Publish the deadline before handing off the ping. */
        ls->awaiting_pong      = true;
        ls->pong_deadline_ms   = now + ts->tolerance_ms;
        ls->pong_deadline_item = keepaliveclientCreateIdleItem(t, l, &ls->pong_deadline_item, ts->tolerance_ms);
    }
    keepaliveSendControl(t, l, kKeepAliveFrameKindPing, true);
    return ! l->aborting;
}

static void keepaliveclientPingExpired(void *userdata)
{
    local_idle_item_t        *item = userdata;
    keepaliveclient_lstate_t *ls = item->userdata;
    if (keepaliveclientStopIfClosing(ls) || ! keepaliveclientSendPingFrame(ls->tunnel, ls->line))
        return;
    const uint64_t now = wloopNowMonotonicMS(getCurrentWorkerLoop());
    const uint64_t age = ls->next_ping_at_ms > now ? ls->next_ping_at_ms - now : kKeepAlivePingRetryMs;
    /* Retry without moving the due time or an outstanding reply deadline. */
    localidletableKeepIdleItemForAtleast(item->table, item, age);
    ls->ping_item = item;
}

static void keepaliveclientPongDeadlineExpired(void *userdata)
{
    local_idle_item_t        *item = userdata;
    keepaliveclient_lstate_t *ls = item->userdata;
    assert(ls->awaiting_pong);
    if (keepaliveclientStopIfClosing(ls))
        return;
    keepaliveclient_tstate_t *ts = tunnelGetState(ls->tunnel);
    LOGW("KeepAliveClient: pong timed out (tolerance=%u ms), closing connection", ts->tolerance_ms);
    tunnelFailLine(ls->tunnel, ls->line);
}

static void keepaliveclientProbeExpired(local_idle_item_t *item)
{
    keepaliveclient_lstate_t *ls   = item->userdata;
    const bool                ping = item == ls->ping_item;
    local_idle_item_t       **slot = ping ? &ls->ping_item : &ls->pong_deadline_item;
    assert(*slot == item);
    // Expiry owns the item even if admission is denied. Only a renewed ping is published again.
    *slot = NULL;
    discard tunnelRunRoot(
        ls->tunnel, ls->line, ping ? keepaliveclientPingExpired : keepaliveclientPongDeadlineExpired, item);
}

void keepaliveclientTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    keepaliveclient_tstate_t *ts = tunnelGetState(t);
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    if (! ls->established && ! keepaliveclientStopIfClosing(ls))
    {
        keepaliveclient_worker_state_t *state = &ts->worker_states[lineGetWID(l)];
        wloop_t                        *loop  = getWorkerLoop(lineGetWID(l));
        if (! state->quiesced && state->idle_table == NULL)
        {
            /* A synchronous lifecycle callback may deliver Est after timer creation closes. */
            state->idle_table = localIdleTableTryCreate(loop);
            if (UNLIKELY(state->idle_table == NULL && ! wloopIsQuiescing(loop)))
            {
                LOGF("KeepAliveClient: failed to create idle timer with loop admission open");
                abortProgramNow(1);
            }
        }
        /* Table creation refreshes the loop clock while installing its timer. */
        ls->established     = true;
        ls->next_ping_at_ms = wloopNowMonotonicMS(loop) + ts->ping_interval_ms;
        if (! state->quiesced && state->idle_table != NULL)
            ls->ping_item = keepaliveclientCreateIdleItem(t, l, &ls->ping_item, ts->ping_interval_ms);
    }
    tunnelPrevDownstreamEst(t, l);
}
