#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_progress.h"

static void keepaliveclientPingExpired(local_idle_item_t *item);
static void keepaliveclientPongDeadlineExpired(local_idle_item_t *item);

static local_idle_item_t *keepaliveclientCreateIdleItem(tunnel_t *t, line_t *l, local_idle_item_t **slot,
                                                        LocalIdleExpireCallBack callback, uint64_t age_ms)
{
    assert(lineIsOnCurrentWorker(l));
    assert(*slot == NULL);
    keepaliveclient_tstate_t *ts    = tunnelGetState(t);
    local_idle_table_t       *table = ts->worker_states[lineGetWID(l)].idle_table;
    local_idle_item_t        *item =
        localidletableCreateItem(table, (hash_t) (uintptr_t) slot, lineGetState(l, t), callback, age_ms);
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

static void keepaliveclientSendFrame(tunnel_t *t, line_t *l, sbuf_t *buf, uint8_t kind)
{
    const uint32_t length = sbufGetLength(buf);
    assert(length <= kKeepAliveMaxPayloadChunkSize);
    assert(t->node->required_padding_left >= kKeepAliveFramePrefixSize);
    buf = sbufEnsureHeadroom(lineGetBufferPool(l), buf, kKeepAliveFramePrefixSize);
    /* Only the real left padding is written, including for a private-pipe body. */
    uint8_t *header         = sbufShiftLeft(buf, kKeepAliveFramePrefixSize);
    uint32_t network_length = htonl(length + kKeepAliveFrameTypeSize);
    sbufByteCopy(header, &network_length, sizeof(network_length));
    header[kKeepAliveFrameLengthSize] = kind;
    tunnelNextUpstreamPayload(t, l, buf);
}

static void keepaliveclientSendControlFrame(tunnel_t *t, line_t *l, uint8_t kind)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
    sbufSetLength(buf, 0);
    keepaliveclientSendFrame(t, l, buf, kind);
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

void keepaliveclientSendNormalFrameUpstream(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    buffer_pool_t *pool = lineGetBufferPool(l);
    while (sbufGetLength(buf) > kKeepAliveMaxPayloadChunkSize)
    {
        const uint32_t bytes = kKeepAliveMaxPayloadChunkSize;
        sbuf_t        *frame = sbufIsSplice(buf) ? bufferpoolGetSpliceBuffer(pool) : NULL;
        frame                = sbufMoveRangeTo(pool, buf, frame, bytes, bytes, bufferpoolGetLargeBufferPadding(pool));
        keepaliveclientSendFrame(t, l, frame, kKeepAliveFrameKindNormal);
    }
    keepaliveclientSendFrame(t, l, buf, kKeepAliveFrameKindNormal);
}

void keepaliveclientConsumeDownstreamFrames(tunnel_t *t, line_t *l)
{
    keepaliveclient_tstate_t *ts = tunnelGetState(t);
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    for (;;)
    {
        const uint8_t *header = spliceframereaderPeekHeader(&ls->input);
        if (header == NULL)
            break;
        uint32_t network_length;
        sbufByteCopy(&network_length, header, sizeof(network_length));
        const uint32_t body_length = ntohl(network_length);
        const uint8_t  kind        = header[kKeepAliveFrameLengthSize];
        if (! spliceframereaderFrameActive(&ls->input))
        {
            if (body_length < kKeepAliveFrameTypeSize || body_length > kKeepAliveMaxFrameBodyLength)
            {
                LOGW("KeepAliveClient: closing connection: invalid frame body length "
                     "(body_bytes=%u, minimum_bytes=%u, protocol_limit_bytes=%u)",
                     body_length,
                     (unsigned) kKeepAliveFrameTypeSize,
                     (unsigned) kKeepAliveMaxFrameBodyLength);
                tunnelFailLine(t, l);
                return;
            }
            spliceframereaderBeginFrame(&ls->input, body_length - kKeepAliveFrameTypeSize);
        }
        const uint32_t bytes    = spliceframereaderFrameAvailable(&ls->input);
        const bool     finished = bytes == spliceframereaderFrameRemaining(&ls->input);
        if (bytes == 0 && ! finished)
            break;
        if (kind == kKeepAliveFrameKindNormal && bytes != 0)
        {
            sbuf_t *body = spliceframereaderTakeChunk(&ls->input, bytes);
            tunnelPrevDownstreamPayload(t, l, body);
        }
        else
        {
            spliceframereaderDiscardChunk(&ls->input, bytes);
            if (! finished)
                continue;
            if (kind == kKeepAliveFrameKindPing)
                keepaliveclientSendControlFrame(t, l, kKeepAliveFrameKindPong);
            else if (kind == kKeepAliveFrameKindPong && body_length == kKeepAliveFrameTypeSize && ts->sensitive_mode &&
                     ls->awaiting_pong && ! keepaliveclientStopIfClosing(ls))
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
    /* Draining leaves an incomplete validated frame; retained capacity still needs a bound. */
    assert(spliceframereaderLength(&ls->input) < kKeepAliveMaxPayloadChunkSize + kKeepAliveFramePrefixSize);
    if (! spliceframereaderEndDrain(&ls->input))
    {
        LOGW("KeepAliveClient: closing connection: incomplete frame storage charge exceeded "
             "(retained_charge_bytes=%zu, limit_charge_bytes=%u)",
             spliceframereaderCharge(&ls->input),
             (unsigned) kKeepAliveReadChargeLimit);
        tunnelFailLine(t, l);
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
        ls->pong_deadline_item = keepaliveclientCreateIdleItem(
            t, l, &ls->pong_deadline_item, keepaliveclientPongDeadlineExpired, ts->tolerance_ms);
    }
    keepaliveclientSendControlFrame(t, l, kKeepAliveFrameKindPing);
    return lineCanStartWork(l, t);
}

static void keepaliveclientPingExpired(local_idle_item_t *item)
{
    keepaliveclient_lstate_t *ls = item->userdata;
    line_t                   *l  = ls->line;
    tunnel_t                 *t  = ls->tunnel;
    assert(lineIsOnCurrentWorker(l));
    assert(ls->ping_item == item);
    /* A local timeout retires this slot. A peer Finish waits for the
     * whole idle sweep and removes the recurring item during cleanup. */
    if (! tunnelDispatchAdmitCallback(l, t) || keepaliveclientStopIfClosing(ls) || ! keepaliveclientSendPingFrame(t, l))
    {
        // Abort runs after the sweep. The table owns this expiring item.
        ls->ping_item = NULL;
        return;
    }
    const uint64_t now = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)));
    const uint64_t age = ls->next_ping_at_ms > now ? ls->next_ping_at_ms - now : kKeepAlivePingRetryMs;
    /* Retry without moving the due time or an outstanding reply deadline. */
    localidletableKeepIdleItemForAtleast(item->table, item, age);
}

static void keepaliveclientPongDeadlineExpired(local_idle_item_t *item)
{
    keepaliveclient_lstate_t *ls = item->userdata;
    tunnel_t                 *t  = ls->tunnel;
    line_t                   *l  = ls->line;
    assert(lineIsOnCurrentWorker(l));
    assert(ls->awaiting_pong && ls->pong_deadline_item == item);
    keepaliveclientRemoveIdleItem(&ls->pong_deadline_item);
    if (! tunnelDispatchAdmitCallback(l, t) || keepaliveclientStopIfClosing(ls))
        return;
    keepaliveclient_tstate_t *ts = tunnelGetState(t);
    LOGW("KeepAliveClient: pong timed out (tolerance=%u ms), closing connection", ts->tolerance_ms);
    tunnelFailLine(t, l);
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
            ls->ping_item =
                keepaliveclientCreateIdleItem(t, l, &ls->ping_item, keepaliveclientPingExpired, ts->ping_interval_ms);
    }
    tunnelPrevDownstreamEst(t, l);
}
