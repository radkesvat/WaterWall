#include "buffer_queue.h"
#include "codec.h"
#include "datagram_peer.h"
#include "loggers/network_logger.h"
#include "routed_payload.h"
#include "settings.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_pressure.h"

#define i_type fec_route_queue_t
#define i_key  routing_context_t *
#include "stc/deque.h"

typedef struct fec_output_s
{
    buffer_queue_t         packets;
    fec_route_queue_t      routes;
    tunnel_feedback_wait_t writable;
    tunnel_feedback_wait_t release;
    bool                   paused, held;
} fec_output_t;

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
    fec_output_t       wire;
    fec_output_t       plain;
    routing_context_t *repair_route;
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

/* A later transform can select TCP for the carrier after FEC selected UDP.
 * Staged datagrams still need both endpoints, including borrowed names. */
static routing_context_t *captureRoute(fec_line_t *ls, const routing_context_t *source)
{
    const buffer_budget_cost_t cost = {.charge = routingcontextSnapshotCharge(source)};
    if (! bufferbudgetTryAcquire(&ls->budget, cost))
        return NULL;
    routing_context_t *route = memoryAllocate(sizeof(*route));
    *route                   = routingcontextSnapshot(source);
    return route;
}

static routing_context_t *releaseRoute(fec_line_t *ls, routing_context_t *route)
{
    bufferbudgetReleaseCharge(&ls->budget, routingcontextSnapshotCharge(route));
    return route;
}

static void discardRepairRoute(fec_line_t *ls)
{
    if (ls->repair_route != NULL)
    {
        lineDiscardPayloadRoute(releaseRoute(ls, ls->repair_route));
        ls->repair_route = NULL;
    }
}

static void discardQueue(fec_line_t *ls, fec_output_t *output)
{
    tunnelCancelFeedback(&output->writable);
    tunnelCancelFeedback(&output->release);
    sbuf_t *buf;
    while ((buf = bufferqueuePopFront(&output->packets)) != NULL)
    {
        lineReuseBuffer(ls->line, buf);
        lineDiscardPayloadRoute(releaseRoute(ls, fec_route_queue_t_pull_front(&output->routes)));
    }
}

static void destroyQueue(fec_line_t *ls, fec_output_t *output)
{
    discardQueue(ls, output);
    fec_route_queue_t_drop(&output->routes);
    bufferqueueDestroy(&output->packets);
}

typedef struct fec_stage_s
{
    fec_line_t   *line;
    const sbuf_t *original;
} fec_stage_t;

/* The codec owns its rows until it returns. Stage complete datagrams before
 * any callback that could synchronously close the line or generate a reply. */
static void stageDatagram(void *user, const fec_header_t *header, const uint8_t *data, size_t length)
{
    fec_stage_t        *stage = user;
    fec_line_t         *ls    = stage->line;
    const fec_tunnel_t *ts   = tunnelGetState(ls->tunnel);
    buffer_pool_t      *pool = lineGetBufferPool(ls->line);
    const size_t        size = length + (header ? kFecHeaderSize : 0);
    /* A direct original always stages first. Consume the association even
     * on refusal so parity and reconstructed rows cannot inherit its peer. */
    const sbuf_t *original = stage->original;
    stage->original        = NULL;
    uint16_t padding       = bufferpoolGetLargeBufferPadding(pool);
    if (original != NULL && (original->flags & kSbufFlagDatagramPeer) != 0)
        padding = max(padding, (uint16_t) sizeof(datagram_peer_t));
    sbuf_t *buf = bufferpoolTryGetBestFit(pool, max(size, (size_t) 1), padding);
    if (! buf)
        return;
    if (original != NULL)
        datagramPeerCopy(original, buf);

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
    fec_output_t            *output = header ? &ls->wire : &ls->plain;
    const routing_context_t *source =
        header != NULL && header->actual != 0 ? ls->repair_route : lineGetRoutingContext(ls->line);
    routing_context_t *route = captureRoute(ls, source);
    if (route == NULL || ! bufferqueueTryPushBack(&output->packets, &buf))
    {
        /* UDP admission is per datagram. Never keep a partial packet or
         * close unrelated work when a nested burst fills the queue. */
        if (route != NULL)
            lineDiscardPayloadRoute(releaseRoute(ls, route));
        bufferpoolReuseBuffer(pool, buf);
        return;
    }
    fec_route_queue_t_push_back(&output->routes, route);
}

static void deliverDatagrams(fec_line_t *ls, bool independent);

static void deliverReady(void *userdata)
{
    // The decision owns the slot for this writer turn.
    deliverDatagrams(userdata, false);
}

static bool hasOutput(const fec_output_t *output)
{
    return ! output->paused && ! tunnelFeedbackPending(&output->writable) &&
           ((output->held && ! tunnelFeedbackPending(&output->release)) ||
            bufferqueueGetEntryCount(&output->packets) != 0);
}

static fec_output_t *outputFor(fec_line_t *ls, bool upstream)
{
    const fec_tunnel_t *ts = tunnelGetState(ls->tunnel);
    return upstream == (ts->role == kFecClient) ? &ls->wire : &ls->plain;
}

static void signalSource(fec_line_t *ls, bool upstream, bool pause)
{
    if (upstream)
        tunnelPrevDownstreamPressure(ls->tunnel, ls->line, pause);
    else
        tunnelNextUpstreamPressure(ls->tunnel, ls->line, pause);
}

static void gateInput(fec_line_t *ls, bool upstream, bool block)
{
    if (upstream)
        (block ? tunnelBlockUpstreamPayload : tunnelUnblockUpstreamPayload)(ls->tunnel, ls->line);
    else
        (block ? tunnelBlockDownstreamPayload : tunnelUnblockDownstreamPayload)(ls->tunnel, ls->line);
}

static bool waitWritable(fec_line_t *ls, fec_output_t *output, bool upstream)
{
    // A gate may reopen silently. Wait only for this direction's next
    // handoff and return pressure, never for input held by this writer.
    return tunnelDecide(
        ls->tunnel, ls->line, upstream, kTunnelDecisionWritable, false, &output->writable, deliverReady, ls);
}

/* Preserve repeated notifications on the ordinary relay path. A delayed
 * repair can become ready under Pause, before the next original arrives. */
static void pressure(tunnel_t *t, line_t *line, bool upstream, bool pause)
{
    fec_line_t   *ls     = lineGetState(line, t);
    fec_output_t *output = outputFor(ls, upstream);
    const bool    was_paused = output->paused;
    output->paused       = pause;
    if (pause)
    {
        tunnelCancelFeedback(&output->release);
        gateInput(ls, upstream, true);
    }
    // A due repair can be waiting behind repeated Resume notifications.
    // Only an actual hold needs to delay release through the writer.
    if (! pause && (output->held || (was_paused && bufferqueueGetEntryCount(&output->packets))))
    {
        output->held = true;
        discard waitWritable(ls, output, upstream); // Quiescence leaves queued datagrams with the owner.
    }
    else if (! output->held)
    {
        if (! pause)
            gateInput(ls, upstream, false);
        signalSource(ls, upstream, pause);
    }
}

static void fecUpstreamPause(tunnel_t *t, line_t *line)
{
    pressure(t, line, false, true);
}
static void fecUpstreamResume(tunnel_t *t, line_t *line)
{
    pressure(t, line, false, false);
}
static void fecDownstreamPause(tunnel_t *t, line_t *line)
{
    pressure(t, line, true, true);
}
static void fecDownstreamResume(tunnel_t *t, line_t *line)
{
    pressure(t, line, true, false);
}

static void handoff(fec_line_t *ls, fec_output_t *output, bool upstream)
{
    sbuf_t            *buf   = bufferqueuePopFront(&output->packets);
    routing_context_t *route = releaseRoute(ls, fec_route_queue_t_pull_front(&output->routes));
    lineDeliverRoutedPayload(
        ls->line, upstream ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload, ls->tunnel, buf, route);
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
        const bool wire = hasOutput(&ls->wire);
        if (! wire && ! hasOutput(&ls->plain))
            break;
        fec_output_t      *output   = wire ? &ls->wire : &ls->plain;
        const bool         upstream = wire == (ts->role == kFecClient);
        /* A parity or recovery burst can exceed the normal-line limit.
         * Keep each unsent datagram and its route charged together. A
         * suspended wire must still allow decoded traffic to progress. */
        const bool blocked = tunnelNeighborPayloadBlocked(t, line, upstream);
        // Give a queued peer change or Finish one turn before another
        // timer handoff. The writer then waits only on its output path.
        // Each submitted repair already carries the original peer ID.
        const bool defer = independent && tunnelDispatchHasRunnableEntries(line);
        if (blocked || defer || packets == 64 || bytes >= kTunnelPayloadHandoffBytes ||
            tunnelPressurePending(t, line, upstream))
        {
            if (! waitWritable(ls, output, upstream))
                break;
            if (! blocked)
                continue;
            tunnelCancelFeedback(&output->release);
            gateInput(ls, upstream, true);
            if (output->held)
                continue;
            output->held = true;
            signalSource(ls, upstream, true);
        }
        else if (bufferqueueGetEntryCount(&output->packets))
        {
            bytes += sbufGetLength(bufferqueueFront(&output->packets));
            ++packets;
            handoff(ls, output, upstream);
        }
        else
        {
            gateInput(ls, upstream, false);
            // Replay can produce another block of parity and close the
            // writer again. A release wait must never park that writer.
            if (tunnelReceiverPayloadPending(t, line, upstream))
            {
                if (! tunnelDecide(
                        t, line, upstream, kTunnelDecisionInputDrained, false, &output->release, deliverReady, ls))
                    break;
                continue;
            }
            tunnelCancelFeedback(&output->release);
            output->held = false;
            signalSource(ls, upstream, false);
        }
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
    {
        fec_stage_t stage = {.line = ls};
        fecEncoderFlush(ls->encoder, stageDatagram, &stage);
        discardRepairRoute(ls);
    }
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
    /* Route restoration still needs the allocation after an inline Finish. */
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
    /* The first original fixes the route and deadline of the repair block. */
    if (ls->repair_route == NULL)
    {
        ls->repair_route = captureRoute(ls, lineGetRoutingContext(ls->line));
        if (ls->repair_route == NULL)
            return;
    }
    if (! ls->encoder)
    {
        do
        {
            ls->sender = fastRand64();
        } while (ls->sender == 0);
        ls->encoder = fecEncoderCreate(ls->worker->codec, ls->sender);
    }
    fec_stage_t stage = {.line = ls, .original = buf};
    fecEncodePacket(ls->encoder, sbufGetRawPtr(buf), length, now, stageDatagram, &stage);
    if (fecEncoderDeadline(ls->encoder) == 0)
        discardRepairRoute(ls);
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
        discardRepairRoute(ls);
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
    fec_stage_t stage = {.line = ls, .original = header.actual == 0 ? buf : NULL};
    fecDecodePacket(ls->decoder,
                    &header,
                    sbufGetRawPtr(buf) + kFecHeaderSize,
                    sbufGetLength(buf) - kFecHeaderSize,
                    now,
                    stageDatagram,
                    &stage);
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
    tunnelSnapshotPayloadRoute(t, line, NULL);
    deliverDatagrams(ls, false);
}

static void fecUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    fecPayload(t, line, buf, true);
}

static void fecDownstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    fecPayload(t, line, buf, false);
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
    bufferqueueInitEmpty(&ls->wire.packets);
    bufferqueueInitEmpty(&ls->plain.packets);
    bufferqueueAttachBudget(&ls->wire.packets, &ls->budget);
    bufferqueueAttachBudget(&ls->plain.packets, &ls->budget);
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
    discardRepairRoute(ls);
    destroyQueue(ls, &ls->wire);
    destroyQueue(ls, &ls->plain);
    bufferbudgetAssertEmpty(&ls->budget);
    fecEncoderDestroy(ls->encoder);
    fecDecoderDestroy(ls->decoder);
    lineZeroState(ls, sizeof(*ls));
}

static void fecUpstreamInit(tunnel_t *t, line_t *line)
{
    if (openLine(t, line))
    {
        tunnelSnapshotPayloadRoute(t, line, NULL);
        tunnelNextUpstreamInit(t, line);
    }
    else
        tunnelCloseFrom(t, line);
}

static void finish(tunnel_t *t, line_t *line, bool upstream)
{
    fec_line_t   *ls     = lineGetState(line, t);
    fec_output_t *output = outputFor(ls, upstream);
    /* A timer already in a handoff can receive Finish at this idle slot.
     * Cancel its suffix. Never generate new repairs or wait during close. */
    while (! ls->draining && ! output->paused && bufferqueueGetEntryCount(&output->packets) &&
           tunnelCanSend(t, line, upstream) && ! tunnelNeighborPayloadBlocked(t, line, upstream) &&
           ! tunnelPressurePending(t, line, upstream))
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
        tunnelCancelFeedback(&ls->wire.writable);
        tunnelCancelFeedback(&ls->plain.writable);
        tunnelCancelFeedback(&ls->wire.release);
        tunnelCancelFeedback(&ls->plain.release);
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
    t->fnInitU          = fecUpstreamInit;
    t->fnPayloadU       = fecUpstreamPayload;
    t->fnPayloadD       = fecDownstreamPayload;
    t->fnFinishU        = fecUpstreamFinish;
    t->fnFinishD        = fecDownstreamFinish;
    t->onLineCleanup    = closeLine;
    t->fnPauseU         = fecUpstreamPause;
    t->fnResumeU        = fecUpstreamResume;
    t->fnPauseD         = fecDownstreamPause;
    t->fnResumeD        = fecDownstreamResume;
    t->onQuiesceRequest = fecQuiesceRequest;
    t->onWorkerQuiesce  = fecWorkerQuiesce;
    t->onDestroy        = fecDestroyTunnel;
    return t;
}
