#include "buffer_queue.h"
#include "codec.h"
#include "loggers/network_logger.h"
#include "settings.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"

typedef struct fec_line_s fec_line_t;

typedef struct fec_worker_s
{
    fec_line_t  *lines;
    fec_codec_t *codec;
    bool         quiescing;
} fec_worker_t;

typedef struct fec_tunnel_s
{
    fec_options_t options;
    fec_worker_t *workers;
    fec_role_t    role;
    atomic_bool   stopping;
} fec_tunnel_t;

/* A borrowed normal line owns these slots. The worker list only inventories
 * callback roots for quiescence. The creator drains the normal line. */
struct fec_line_s
{
    tunnel_t       *tunnel;
    line_t         *line;
    fec_worker_t   *worker;
    fec_line_t     *prev;
    fec_line_t     *next;
    fec_encoder_t  *encoder;
    fec_decoder_t  *decoder;
    wtimer_t       *timer;
    uint64_t        sender;
    uint64_t        peer;
    uint64_t        deadline;
    buffer_budget_t budget;
    buffer_queue_t  wire;
    buffer_queue_t  plain;
    bool            draining;
};

static void fecTimerFired(wtimer_t *timer);

/* Several datagrams can arrive in one busy turn while the loop clock is stale.
 * Use the same monotonic source as the deadline timer at each admission. */
static uint64_t fecNowMs(void)
{
    return getHRTimeUs() / 1000U;
}

static void cancelTimer(fec_line_t *ls)
{
    wtimerDeleteAndClear(&ls->timer);
    ls->deadline = 0;
}

static void armTimer(fec_line_t *ls)
{
    const uint64_t send    = fecEncoderDeadline(ls->encoder);
    const uint64_t receive = fecDecoderDeadline(ls->decoder);
    const uint64_t next    = send && receive ? min(send, receive) : max(send, receive);
    if (ls->deadline == next)
        return;

    if (! next || ls->worker->quiescing)
    {
        cancelTimer(ls);
        return;
    }
    /* Arming starts a relative delay. Deduct time spent coding the block. */
    const uint64_t now   = fecNowMs();
    const uint32_t delay = next > now ? (uint32_t) (next - now) : 1;
    if (ls->timer == NULL)
    {
        ls->timer = wtimerAddDeadline(getWorkerLoop(lineGetWID(ls->line)), fecTimerFired, delay);
        if (! ls->timer)
            return; /* Loop admission has closed. Finish still owns the partial blocks. */
        weventSetUserData(ls->timer, ls);
    }
    else if (! wtimerReset(ls->timer, delay))
        return;
    ls->deadline = next;
}

static void cancelWriters(fec_line_t *ls)
{
    tunnelCancelUpstreamRetry(ls->tunnel, ls->line);
    tunnelCancelDownstreamRetry(ls->tunnel, ls->line);
}

static void discardQueue(fec_line_t *ls, buffer_queue_t *output)
{
    sbuf_t *buf;
    while ((buf = bufferqueuePopFront(output)) != NULL)
        lineReuseBuffer(ls->line, buf);
}

/* The codec owns its rows until it returns. Stage complete datagrams before
 * any callback that could synchronously close the line or generate a reply. */
static void stageDatagram(void *user, const fec_header_t *header, const uint8_t *data, size_t length)
{
    fec_line_t         *ls   = user;
    const fec_tunnel_t *ts   = tunnelGetState(ls->tunnel);
    buffer_pool_t      *pool = lineGetBufferPool(ls->line);
    const size_t        size = length + (header ? kFecHeaderSize : 0);
    sbuf_t *buf = bufferpoolTryGetBestFit(pool, max(size, (size_t) 1), bufferpoolGetLargeBufferPadding(pool));
    if (! buf)
        return;

    uint8_t *dest = sbufGetMutablePtr(buf);
    if (header)
    {
        fec_header_t wire = *header;
        wire.reply_to     = ts->role == kFecServer ? ls->peer : 0;
        fecWriteHeader(dest, &ts->options, &wire, (uint16_t) length);
        dest += kFecHeaderSize;
    }
    if (length)
        memoryCopyLarge(dest, data, length);
    sbufSetLength(buf, size);
    buffer_queue_t *output = header ? &ls->wire : &ls->plain;
    /* UDP admission is per datagram. Drop a refused packet whole. */
    if (! bufferqueueTryPushBack(output, &buf))
        bufferpoolReuseBuffer(pool, buf);
}

static void deliverDatagrams(fec_line_t *ls, bool independent);

static void deliverWritable(tunnel_t *t, line_t *line)
{
    deliverDatagrams(lineGetState(line, t), false);
}

static bool hasOutput(fec_line_t *ls, const buffer_queue_t *output, bool upstream)
{
    return (bufferqueueGetEntryCount(output) || tunnelInputHeld(ls->tunnel, ls->line, upstream)) &&
           ! tunnelRetryPending(ls->tunnel, ls->line, upstream);
}

static buffer_queue_t *outputFor(fec_line_t *ls, bool upstream)
{
    const fec_tunnel_t *ts = tunnelGetState(ls->tunnel);
    return upstream == (ts->role == kFecClient) ? &ls->wire : &ls->plain;
}

static bool stopWriter(fec_line_t *ls, buffer_queue_t *output, bool upstream)
{
    // Expiry, quiescence and retirement leave cleanup with the owner.
    // A sealed UDP output can discard obsolete whole datagrams while
    // the opposite writer still needs its input and deadline.
    if (! tunnelOutputSealed(ls->tunnel, ls->line, upstream))
        return false;
    tunnelCancelRetry(ls->tunnel, ls->line, upstream);
    discardQueue(ls, output);
    if (output == &ls->wire && fecEncoderDeadline(ls->encoder))
    {
        fecEncoderDiscardPending(ls->encoder);
        armTimer(ls); // Preserve only the reverse decoder's expiry.
    }
    tunnelReleaseInput(ls->tunnel, ls->line, upstream);
    return true;
}

static void handoff(fec_line_t *ls, buffer_queue_t *output, bool upstream)
{
    lineDeliverPayload(ls->line,
                       upstream ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload,
                       ls->tunnel,
                       bufferqueuePopFront(output));
}

static void deliverDatagrams(fec_line_t *ls, bool independent)
{
    /* A timer has no active flow slot. Same-direction input can append a
     * new original inline. Keep the existing batch ahead of that input. */
    if (ls->draining)
        return;
    tunnel_t           *t    = ls->tunnel;
    line_t             *line = ls->line;
    const fec_tunnel_t *ts   = tunnelGetState(t);
    ls->draining             = true;
    unsigned packets         = 0;
    size_t   bytes           = 0;
    while (! ls->worker->quiescing && ! atomicLoadRelaxed(&ts->stopping))
    {
        const bool wire_up = ts->role == kFecClient;
        const bool wire    = hasOutput(ls, &ls->wire, wire_up);
        if (! wire && ! hasOutput(ls, &ls->plain, ! wire_up))
            break;
        buffer_queue_t *output   = wire ? &ls->wire : &ls->plain;
        const bool    upstream = wire == wire_up;
        /* A parity or recovery burst can exceed the normal-line limit.
         * Keep each unsent datagram charged in the output queue. A
         * suspended wire must still allow decoded traffic to progress. */
        // Give a queued peer change or Finish one turn before another
        // timer handoff. The writer then waits only on its output path.
        // Each submitted repair already carries the original peer ID.
        const bool defer = (independent && tunnelDispatchHasRunnableEntries(line)) || packets == 64 ||
                           bytes >= kTunnelPayloadHandoffBytes;
        const tunnel_progress_t progress =
            defer ? tunnelYieldWriter(t, line, upstream) : tunnelWrite(t, line, upstream);
        if (progress == kTunnelFlowStopped)
        {
            if (! stopWriter(ls, output, upstream))
                break;
        }
        else if (progress == kTunnelFlowWaiting)
        {
            // A voluntary yield alone does not stop the producer. Keep
            // queued input behind a writer blocked by pressure or a gate.
            if (tunnelConsumerPaused(t, line, upstream) || tunnelNeighborPayloadBlocked(t, line, upstream))
                tunnelHoldInput(t, line, upstream);
        }
        else if (bufferqueueGetEntryCount(output))
        {
            bytes += sbufGetLength(bufferqueueFront(output));
            ++packets;
            handoff(ls, output, upstream);
        }
        else
            tunnelReleaseInput(t, line, upstream);
        /* An earlier relay can reject nested input. Its same-direction
         * Finish reaches the idle timer slot even while this receiver runs. */
        if (independent && ! lineCanStartWork(line, t))
            return;
    }
    ls->draining = false;
}

static void processDeadlines(fec_line_t *ls, uint64_t now)
{
    if (ls->decoder)
        fecDecoderExpire(ls->decoder, now);
    const uint64_t deadline = fecEncoderDeadline(ls->encoder);
    if (deadline && now >= deadline)
        fecEncoderFlush(ls->encoder, stageDatagram, ls);
}

static void fecTimerFired(wtimer_t *timer)
{
    fec_line_t *ls = weventGetUserdata(timer);
    assert(ls && ls->timer == timer);
    ls->timer                = NULL; /* The loop reclaims the executing one-shot. */
    ls->deadline             = 0;
    const fec_tunnel_t *ts   = tunnelGetState(ls->tunnel);
    line_t             *line = ls->line;
    if (ls->worker->quiescing || atomicLoadRelaxed(&ts->stopping) || ! tunnelDispatchAdmitCallback(line, ls->tunnel))
        return;
    processDeadlines(ls, fecNowMs());
    armTimer(ls);
    /* An inline Finish can retire the slot before the next admission check. */
    lineRef(line);
    deliverDatagrams(ls, true);
    lineUnref(line);
}

static void encode(fec_line_t *ls, const sbuf_t *buf, uint64_t now)
{
    const fec_tunnel_t *ts     = tunnelGetState(ls->tunnel);
    const size_t        length = sbufGetLength(buf);
    if (length > ts->options.max_payload)
        return;
    if (! ls->encoder)
    {
        do
        {
            ls->sender = fastRand64();
        } while (ls->sender == 0);
        ls->encoder = fecEncoderCreate(ls->worker->codec, ls->sender);
    }
    fecEncodePacket(ls->encoder, sbufGetRawPtr(buf), length, now, stageDatagram, ls);
}

static bool selectPeer(fec_line_t *ls, const fec_header_t *header, fec_role_t role)
{
    /* The client can initiate without a handshake. Once it has sent data,
     * only responses addressed to this exact client generation are valid. */
    const uint64_t expected = role == kFecClient ? ls->sender : 0;
    if (header->reply_to != expected)
        return false;

    if (! ls->decoder)
        ls->decoder = fecDecoderCreate(ls->worker->codec);
    if (ls->peer == header->sender)
        return true;
    if (! fecDecoderSelectSender(ls->decoder, header))
        return false;

    /* A UDP peer can restart on the same address. Never include a previous
     * client's reply in a block bound to the new client. */
    if (ls->peer != 0 || role == kFecServer)
    {
        fecEncoderDiscardPending(ls->encoder);
        cancelWriters(ls);
        discardQueue(ls, &ls->wire);
        discardQueue(ls, &ls->plain);
    }
    ls->peer = header->sender;
    return true;
}

static void decode(fec_line_t *ls, const sbuf_t *buf, uint64_t now)
{
    const fec_tunnel_t *ts = tunnelGetState(ls->tunnel);
    fec_header_t        header;
    if (! fecReadHeader(sbufGetRawPtr(buf), sbufGetLength(buf), &ts->options, &header) ||
        ! selectPeer(ls, &header, ts->role))
        return;
    fecDecodePacket(ls->decoder,
                    &header,
                    sbufGetRawPtr(buf) + kFecHeaderSize,
                    sbufGetLength(buf) - kFecHeaderSize,
                    now,
                    stageDatagram,
                    ls);
}

static void fecPayload(tunnel_t *t, line_t *line, sbuf_t *buf, bool upstream)
{
    fec_line_t         *ls = lineGetState(line, t);
    const fec_tunnel_t *ts = tunnelGetState(t);
    if (ls->worker->quiescing || atomicLoadRelaxed(&ts->stopping))
    {
        lineReuseBuffer(line, buf);
        return;
    }

    /* A packet can arrive just before a due timer is dispatched. Expire
     * first so the packet cannot revive a block or postpone a flush. */
    const uint64_t now = fecNowMs();
    processDeadlines(ls, now);
    if (upstream == (ts->role == kFecClient))
        encode(ls, buf, now);
    else
        decode(ls, buf, now);
    lineReuseBuffer(line, buf);
    armTimer(ls);
    deliverDatagrams(ls, false);
}

static input_result_t fecUpstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    fecPayload(t, line, buf, true);
    return kInputReady;
}

static input_result_t fecDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    fecPayload(t, line, buf, false);
    return kInputReady;
}

static bool openLine(tunnel_t *t, line_t *line)
{
    fec_tunnel_t *ts     = tunnelGetState(t);
    fec_worker_t *worker = &ts->workers[lineGetWID(line)];
    fec_line_t   *ls     = lineGetState(line, t);
    lineZeroState(ls, sizeof(*ls));
    if (worker->quiescing || atomicLoadRelaxed(&ts->stopping))
        return false;
    address_context_t *destination = lineGetDestinationAddressContext(line);
    if (! addresscontextSelectTransport(destination, kAddressContextTransportUdp))
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportUdp);
        return false;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportUdp);

    if (! worker->codec)
        worker->codec = fecCodecCreate(&ts->options);
    ls->worker = worker;
    ls->line   = line;
    ls->tunnel = t;
    ls->next   = worker->lines;
    if (ls->next)
        ls->next->prev = ls;
    worker->lines = ls;

    const size_t limit = ts->options.byte_limit;
    bufferbudgetInit(&ls->budget, (buffer_budget_cost_t) {.bytes = limit, .charge = 4U * limit});
    bufferqueueInitEmpty(&ls->wire);
    bufferqueueInitEmpty(&ls->plain);
    bufferqueueAttachBudget(&ls->wire, &ls->budget);
    bufferqueueAttachBudget(&ls->plain, &ls->budget);
    return true;
}

static void closeLine(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    discard     reason;
    fec_line_t *ls = lineGetState(line, t);
    if (! ls->worker)
        return; // Transport refused before registration.
    if (ls->prev)
        ls->prev->next = ls->next;
    else
        ls->worker->lines = ls->next;
    if (ls->next)
        ls->next->prev = ls->prev;

    cancelTimer(ls);
    bufferqueueDestroy(&ls->wire);
    bufferqueueDestroy(&ls->plain);
    bufferbudgetAssertEmpty(&ls->budget);
    fecEncoderDestroy(ls->encoder);
    fecDecoderDestroy(ls->decoder);
    lineZeroState(ls, sizeof(*ls));
}

static void fecUpstreamInit(tunnel_t *t, line_t *line)
{
    if (openLine(t, line))
        tunnelNextUpstreamInit(t, line);
    else
        tunnelCloseFrom(t, line);
}

static void finish(tunnel_t *t, line_t *line, bool upstream)
{
    fec_line_t   *ls     = lineGetState(line, t);
    buffer_queue_t *output = outputFor(ls, upstream);
    /* A timer already in a handoff can receive Finish at this idle slot.
     * Cancel its suffix. Never generate new repairs or wait during close. */
    while (! ls->draining && ! tunnelConsumerPaused(t, line, upstream) && bufferqueueGetEntryCount(output) &&
           tunnelCanSend(t, line, upstream) && ! tunnelNeighborPayloadBlocked(t, line, upstream))
        handoff(ls, output, upstream);
}

static void fecUpstreamFinish(tunnel_t *t, line_t *line)
{
    finish(t, line, true);
}

static void fecDownstreamFinish(tunnel_t *t, line_t *line)
{
    finish(t, line, false);
}

static void fecQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard       context;
    fec_tunnel_t *ts = tunnelGetState(t);
    atomicStoreRelaxed(&ts->stopping, true);
}

static void fecWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    fec_tunnel_t *ts     = tunnelGetState(t);
    fec_worker_t *worker = &ts->workers[wid];
    worker->quiescing    = true;
    for (fec_line_t *ls = worker->lines; ls; ls = ls->next)
    {
        cancelWriters(ls);
        cancelTimer(ls);
    }
}

static void fecDestroyTunnel(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard       context;
    fec_tunnel_t *ts = tunnelGetState(t);
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        if (UNLIKELY(ts->workers[wid].lines != NULL))
        {
            LOGF("FEC: live borrowed lines remain on worker %u during destruction", (unsigned) wid);
            abortProgramNow(1);
        }
        fecCodecDestroy(ts->workers[wid].codec);
    }
    memoryFree(ts->workers);
    tunnelDestroy(t);
}

tunnel_t *fecTunnelCreate(node_t *node, fec_role_t role)
{
    fec_options_t options;
    if (! fecParseSettings(node, &options))
        return NULL;
    tunnel_t *t = tunnelCreate(node, sizeof(fec_tunnel_t), sizeof(fec_line_t));
    if (! t)
        return NULL;

    fec_tunnel_t *ts = tunnelGetState(t);
    ts->options      = options;
    ts->role         = role;
    ts->workers      = memoryAllocateZero(sizeof(*ts->workers) * getWorkersCount());
    atomic_init(&ts->stopping, false);
    t->fnInitU           = fecUpstreamInit;
    t->fnPayloadU        = fecUpstreamPayload;
    t->fnPayloadD        = fecDownstreamPayload;
    t->fnFinishU         = fecUpstreamFinish;
    t->fnFinishD         = fecDownstreamFinish;
    t->onLineCleanup     = closeLine;
    t->onRetryUpstream   = deliverWritable;
    t->onRetryDownstream = deliverWritable;
    t->onQuiesceRequest  = fecQuiesceRequest;
    t->onWorkerQuiesce   = fecWorkerQuiesce;
    t->onDestroy         = fecDestroyTunnel;
    return t;
}
