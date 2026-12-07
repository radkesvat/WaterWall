#include "structure.h"

#include "loggers/network_logger.h"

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

static bool keepaliveclientSendFrame(tunnel_t *t, line_t *l, sbuf_t *buf, uint8_t kind)
{
    const uint32_t length = sbufGetLength(buf);
    assert(length <= kKeepAliveMaxPayloadChunkSize);
    assert(sbufGetHeadroom(buf) >= kKeepAliveFramePrefixSize);
    /* Only the real left padding is written, including for a private-pipe body. */
    uint8_t *header         = sbufShiftLeft(buf, kKeepAliveFramePrefixSize);
    uint32_t network_length = htonl(length + kKeepAliveFrameTypeSize);
    sbufByteCopy(header, &network_length, sizeof(network_length));
    header[kKeepAliveFrameLengthSize] = kind;
    return lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, buf);
}

static bool keepaliveclientSendControlFrame(tunnel_t *t, line_t *l, uint8_t kind)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
    sbufSetLength(buf, 0);
    return keepaliveclientSendFrame(t, l, buf, kind);
}

static bool keepaliveclientCheckPongDeadline(tunnel_t *t, line_t *l, uint64_t now)
{
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    if (ls->awaiting_pong && now >= ls->pong_deadline_ms)
    {
        keepaliveclient_tstate_t *ts = tunnelGetState(t);
        LOGW("KeepAliveClient: pong timed out (tolerance=%u ms), closing connection", ts->tolerance_ms);
        keepaliveclientCloseLineFromProtocolError(t, l);
        return false;
    }
    return true;
}

void keepaliveclientSendNormalFrameUpstream(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    assert(spliceframereaderIsAttached(&ls->reader));
    const uint32_t length = sbufGetLength(buf);
    if (length == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (ls->write_draining)
    {
        const size_t pending =
            bufferqueueGetLength(&ls->write_reentry) + (ls->write_active != NULL ? sbufGetLength(ls->write_active) : 0);
        const size_t active_charge = ls->write_active != NULL ? sbufGetQueueCharge(ls->write_active) : 0;
        const size_t queued_charge = bufferqueueGetCharge(&ls->write_reentry);
        if (pending > kKeepAliveMaxReentryBytes || length > kKeepAliveMaxReentryBytes - pending ||
            active_charge > kKeepAliveMaxReentryCharge || queued_charge > kKeepAliveMaxReentryCharge - active_charge ||
            sbufGetQueueCharge(buf) > kKeepAliveMaxReentryCharge - active_charge - queued_charge ||
            ! bufferqueueTryPushBack(&ls->write_reentry, &buf))
        {
            const bool byte_limit = pending > kKeepAliveMaxReentryBytes || length > kKeepAliveMaxReentryBytes - pending;
            const bool charge_limit =
                active_charge > kKeepAliveMaxReentryCharge ||
                queued_charge > kKeepAliveMaxReentryCharge - active_charge ||
                sbufGetQueueCharge(buf) > kKeepAliveMaxReentryCharge - active_charge - queued_charge;
            LOGW("KeepAliveClient: closing connection: nested output %s "
                 "(pending_bytes=%zu, incoming_bytes=%u, byte_limit=%u, active_charge_bytes=%zu, "
                 "queued_charge_bytes=%zu, incoming_charge_bytes=%zu, charge_limit_bytes=%u)",
                 byte_limit     ? "byte limit exceeded"
                 : charge_limit ? "storage charge limit exceeded"
                                : "queue admission failed",
                 pending,
                 length,
                 (unsigned) kKeepAliveMaxReentryBytes,
                 active_charge,
                 queued_charge,
                 sbufGetQueueCharge(buf),
                 (unsigned) kKeepAliveMaxReentryCharge);
            lineReuseBuffer(l, buf);
            keepaliveclientCloseLineFromProtocolError(t, l);
            return;
        }
        return;
    }

    buffer_pool_t *pool = lineGetBufferPool(l);
    ls->write_draining  = true;
    ls->write_active    = buf;
    while (ls->write_active != NULL)
    {
        sbuf_t        *source = ls->write_active;
        const uint32_t bytes  = min(sbufGetLength(source), (uint32_t) kKeepAliveMaxPayloadChunkSize);
        sbuf_t        *frame;
        if (bytes == sbufGetLength(source))
        {
            frame            = source;
            ls->write_active = NULL;
        }
        else
        {
            sbuf_t *destination = sbufIsSplice(source) ? bufferpoolGetSpliceBuffer(pool) : NULL;
            frame = sbufMoveRangeTo(pool, source, destination, bytes, bytes, bufferpoolGetLargeBufferPadding(pool));
        }
        /* The untransferred suffix is published before any reentrant callback. */
        if (! keepaliveclientSendFrame(t, l, frame, kKeepAliveFrameKindNormal) ||
            ! spliceframereaderIsAttached(&ls->reader))
            return;
        if (ls->write_active == NULL)
            ls->write_active = bufferqueuePopFront(&ls->write_reentry);
    }
    ls->write_draining = false;
}

void keepaliveclientConsumeDownstreamFrames(tunnel_t *t, line_t *l)
{
    keepaliveclient_tstate_t *ts = tunnelGetState(t);
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    for (;;)
    {
        const uint8_t *header = spliceframereaderPeekHeader(&ls->reader);
        if (header == NULL)
            break;
        uint32_t network_length;
        sbufByteCopy(&network_length, header, sizeof(network_length));
        const uint32_t body_length = ntohl(network_length);
        const uint8_t  kind        = header[kKeepAliveFrameLengthSize];
        if (! spliceframereaderFrameActive(&ls->reader))
        {
            if (body_length < kKeepAliveFrameTypeSize || body_length > kKeepAliveMaxFrameBodyLength)
            {
                LOGW("KeepAliveClient: closing connection: invalid frame body length "
                     "(body_bytes=%u, minimum_bytes=%u, protocol_limit_bytes=%u)",
                     body_length,
                     (unsigned) kKeepAliveFrameTypeSize,
                     (unsigned) kKeepAliveMaxFrameBodyLength);
                keepaliveclientCloseLineFromProtocolError(t, l);
                return;
            }
            spliceframereaderBeginFrame(&ls->reader, body_length - kKeepAliveFrameTypeSize);
        }
        const uint32_t bytes    = spliceframereaderFrameAvailable(&ls->reader);
        const bool     finished = bytes == spliceframereaderFrameRemaining(&ls->reader);
        if (bytes == 0 && ! finished)
            break;
        bool alive = true;
        if (kind == kKeepAliveFrameKindNormal && bytes != 0)
        {
            /* Commit frame progress before forwarding: nested input joins this drain. */
            sbuf_t *body = spliceframereaderTakeChunk(&ls->reader, bytes);
            alive = lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, body);
        }
        else
        {
            spliceframereaderDiscardChunk(&ls->reader, bytes);
            if (! finished)
                continue;
            if (kind == kKeepAliveFrameKindPing)
                alive = keepaliveclientSendControlFrame(t, l, kKeepAliveFrameKindPong);
            else if (kind == kKeepAliveFrameKindPong && body_length == kKeepAliveFrameTypeSize && ts->sensitive_mode &&
                     ls->awaiting_pong)
            {
                const uint64_t now = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)));
                alive              = keepaliveclientCheckPongDeadline(t, l, now);
                if (alive)
                {
                    keepaliveclientRemoveIdleItem(&ls->pong_deadline_item);
                    ls->awaiting_pong    = false;
                    ls->pong_deadline_ms = 0;
                }
            }
        }
        if (! alive || ! spliceframereaderIsAttached(&ls->reader))
            return;
    }
    /* Draining leaves an incomplete validated frame; retained capacity still needs a bound. */
    assert(spliceframereaderLength(&ls->reader) < kKeepAliveMaxPayloadChunkSize + kKeepAliveFramePrefixSize);
    if (! spliceframereaderEndDrain(&ls->reader))
    {
        LOGW("KeepAliveClient: closing connection: incomplete frame storage charge exceeded "
             "(retained_charge_bytes=%zu, limit_charge_bytes=%u)",
             spliceframereaderCharge(&ls->reader),
             (unsigned) kKeepAliveReadChargeLimit);
        keepaliveclientCloseLineFromProtocolError(t, l);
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

    keepaliveclientRemoveIdleItem(&ls->ping_item);
    keepaliveclientRemoveIdleItem(&ls->pong_deadline_item);
    assert(state->active_lines != 0);
    --state->active_lines;
    if (state->quiesced && state->active_lines == 0 && state->idle_table != NULL)
    {
        /* Owner drain may run after this tunnel's lifecycle hook. */
        localidletableDestroy(state->idle_table);
        state->idle_table = NULL;
    }
}

bool keepaliveclientSendPingFrame(tunnel_t *t, line_t *l)
{
    keepaliveclient_tstate_t *ts = tunnelGetState(t);
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    if (! ls->established || ts->worker_states[lineGetWID(l)].quiesced)
        return true;
    const uint64_t now = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)));
    if (ts->sensitive_mode)
    {
        if (! keepaliveclientCheckPongDeadline(t, l, now))
            return false;
        if (ls->awaiting_pong)
            return true;
    }
    if (now < ls->next_ping_at_ms || ls->write_draining)
        return true;
    ls->next_ping_at_ms = now + ts->ping_interval_ms;
    if (ts->sensitive_mode)
    {
        /* Publish before sending: the callback can deliver its pong inline. */
        ls->awaiting_pong      = true;
        ls->pong_deadline_ms   = now + ts->tolerance_ms;
        ls->pong_deadline_item = keepaliveclientCreateIdleItem(
            t, l, &ls->pong_deadline_item, keepaliveclientPongDeadlineExpired, ts->tolerance_ms);
    }
    return keepaliveclientSendControlFrame(t, l, kKeepAliveFrameKindPing);
}

static void keepaliveclientPingExpired(local_idle_item_t *item)
{
    keepaliveclient_lstate_t *ls = item->userdata;
    line_t                   *l  = ls->line;
    tunnel_t                 *t  = ls->tunnel;
    assert(lineIsOnCurrentWorker(l));
    /* The payload callback may close this line or another due table item. */
    lineRef(l);
    if (! keepaliveclientSendPingFrame(t, l))
    {
        lineUnref(l);
        return;
    }
    if (spliceframereaderIsAttached(&ls->reader))
    {
        const uint64_t now = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)));
        const uint64_t age = ls->next_ping_at_ms > now ? ls->next_ping_at_ms - now : kKeepAlivePingRetryMs;
        /* Retry without moving the due time or an outstanding reply deadline. */
        localidletableKeepIdleItemForAtleast(item->table, item, age);
    }
    lineUnref(l);
}

static void keepaliveclientPongDeadlineExpired(local_idle_item_t *item)
{
    keepaliveclient_lstate_t *ls = item->userdata;
    tunnel_t                 *t  = ls->tunnel;
    line_t                   *l  = ls->line;
    assert(lineIsOnCurrentWorker(l));
    assert(ls->awaiting_pong);
    keepaliveclient_tstate_t *ts = tunnelGetState(t);
    LOGW("KeepAliveClient: pong timed out (tolerance=%u ms), closing connection", ts->tolerance_ms);
    keepaliveclientCloseLineFromProtocolError(t, l);
}

void keepaliveclientTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    keepaliveclient_tstate_t *ts = tunnelGetState(t);
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    if (! ls->established)
    {
        keepaliveclient_worker_state_t *state = &ts->worker_states[lineGetWID(l)];
        wloop_t                        *loop  = getWorkerLoop(lineGetWID(l));
        if (! state->quiesced && state->idle_table == NULL)
        {
            /* An admitted callback can deliver Est after the loop closes timer admission. */
            state->idle_table = localIdleTableTryCreate(loop);
            if (UNLIKELY(state->idle_table == NULL && wloopNormalDispatchAllowed(loop)))
            {
                LOGF("KeepAliveClient: failed to create idle timer with loop admission open");
                abortProgramNow(1);
            }
        }
        /* Table creation refreshes the loop clock while installing its timer. */
        ls->established     = true;
        ls->next_ping_at_ms = wloopNowMonotonicMS(loop) + ts->ping_interval_ms;
        if (! state->quiesced && state->idle_table != NULL && wloopNormalDispatchAllowed(loop))
            ls->ping_item =
                keepaliveclientCreateIdleItem(t, l, &ls->ping_item, keepaliveclientPingExpired, ts->ping_interval_ms);
    }
    tunnelPrevDownStreamEst(t, l);
}

void keepaliveclientCloseLineFromUpstream(tunnel_t *t, line_t *l)
{
    keepaliveclientUntrackLine(t, l);
    keepaliveclientLinestateDestroy(lineGetState(l, t));
    tunnelNextUpStreamFinish(t, l);
}

void keepaliveclientCloseLineFromDownstream(tunnel_t *t, line_t *l)
{
    keepaliveclientUntrackLine(t, l);
    keepaliveclientLinestateDestroy(lineGetState(l, t));
    tunnelPrevDownStreamFinish(t, l);
}

void keepaliveclientCloseLineFromProtocolError(tunnel_t *t, line_t *l)
{
    lineRef(l);
    keepaliveclientUntrackLine(t, l);
    keepaliveclientLinestateDestroy(lineGetState(l, t));
    tunnelNextUpStreamFinish(t, l);
    if (lineIsAlive(l))
        tunnelPrevDownStreamFinish(t, l);
    lineUnref(l);
}
