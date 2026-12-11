#include "capture_linux_nfqueue.h"
#include "capture_linux_private.h"
#include "devices/device_flow_affinity.h"
#include "global_state.h"
#include "loggers/internal_logger.h"
#include "worker_messages.h"
#include "wproc.h"
#include "wtime.h"
#include <linux/netfilter.h>
#include <netinet/in.h>
#include <unistd.h>

typedef struct capture_reader_generation_s capture_reader_generation_t;
typedef struct capture_worker_reader_s
{
    capture_reader_generation_t *generation;
    wid_t                        wid;
    wio_t                       *io;
    wtimer_t                    *verdict_timer;
    atomic_bool                  scheduled;
    atomic_bool                  waiting;
    netfilter_batch_workspace_t *workspace;
    netfilter_packet_record_t   *records;
    uint16_t                     capacity;
    uint16_t                     record_count;
    uint16_t                     record_first;
    uint16_t                     verdict_first;
    bool                         verdict_pending;
    uint64_t                     verdict_deadline_us;
    int                          receive_error;
    sbuf_t                      *pending_bufs[kDeviceFragAffinityMaxStagedPerEntry + 1];
    wid_t                        pending_wid;
    unsigned                     pending_first;
    unsigned                     pending_count;
    bool                         pending_scalar;
    bool                         fragment_barrier;
    sbuf_t                      *dispatch_bufs[kCaptureDispatchBatchCapacity];
    wid_t                        dispatch_wid;
    unsigned                     dispatch_first;
    unsigned                     dispatch_count;
    size_t                       dispatch_charge;
    size_t                       dispatch_bytes;
    bool                         dispatch_scalar;
    log_rate_limiter_t           discard_log;
    log_rate_limiter_t           stale_verdict_log;
    uint64_t                     received;
} capture_worker_reader_t;

struct capture_reader_generation_s
{
    atomic_uint              references;
    atomic_uint              attached;
    quiescence_gate_t        gate;
    capture_device_t        *device;
    device_reader_session_t *session;
    uint16_t                 count;
    uint16_t                 service_next;
    /* Only the serialized lifecycle coordinator accesses these fields. */
    bool                    coordinator_owned;
    proc_command_progress_t command_progress;
    capture_worker_reader_t lanes[];
};

static void captureReaderUnref(capture_reader_generation_t *generation)
{
    if (atomicSubExplicit(&generation->references, 1, memory_order_acq_rel) == 1)
    {
        assert(quiescenceGateIsClosedAndQuiesced(&generation->gate));
        assert(atomicLoadRelaxed(&generation->attached) == 0);
        deviceReaderSessionUnref(generation->session);
        memoryFree(generation);
    }
}

static void captureReaderDetach(capture_worker_reader_t *lane)
{
    assert(currentThreadOwnsWorker(lane->wid));
    if (lane->verdict_timer != NULL)
    {
        wtimerDelete(lane->verdict_timer);
        lane->verdict_timer = NULL;
    }
    if (lane->io != NULL)
    {
        wio_t *io = lane->io;
        lane->io  = NULL;
        weventSetUserData(io, NULL);
        wioReleaseNoClose(io);
        atomicSubExplicit(&lane->generation->attached, 1, memory_order_release);
        captureReaderUnref(lane->generation);
    }
}

static void captureReaderMessage(worker_t *worker, void *arg1, void *arg2, void *arg3);
static void captureReaderCancel(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard                  arg3;
    capture_worker_reader_t *lane = arg1;
    if (arg2 != NULL &&
        (reason == kWorkerMessageCancelEnqueueFailure ||
         (reason == kWorkerMessageCancelTargetUnavailable && quiescenceGateIsActive(&lane->generation->gate))))
    {
        LOGF("CaptureDevice: required receive notification could not reach its worker");
        abortProgramNow(1);
    }
    atomicStoreExplicit(&lane->scheduled, false, memory_order_release);
    captureReaderUnref(lane->generation);
}

static bool captureReaderSchedule(capture_worker_reader_t *lane, bool required)
{
    if (atomicExchangeExplicit(&lane->scheduled, true, memory_order_acq_rel))
        return true;
    atomicIncExplicit(&lane->generation->references, memory_order_relaxed);
    return sendWorkerMessageForceQueueWithCleanup(lane->wid,
                                                  (WorkerMessageCallback) captureReaderMessage,
                                                  captureReaderCancel,
                                                  lane,
                                                  required ? lane : NULL,
                                                  NULL) == kWorkerMessageSubmitAccepted;
}

void captureReaderCapacityReady(void *context)
{
    capture_device_t            *device = context;
    capture_reader_generation_t *generation = atomicLoadPtrExplicit(&device->reader_notify, memory_order_acquire);
    if (generation == NULL)
        return;
    /* Session notification admission pins the device and reader generation. */
    for (uint16_t i = 0; i < generation->count; ++i)
        if (atomicLoadExplicit(&generation->lanes[i].waiting, memory_order_acquire))
            discard captureReaderSchedule(&generation->lanes[i], true);
}

/* Private pointers are owned by this lane, then by the exclusive coordinator
 * after reader quiescence. Neither cleanup path borrows a worker buffer pool. */
static void captureReaderDiscardPrivate(capture_worker_reader_t *lane)
{
    for (unsigned i = lane->dispatch_first; i < lane->dispatch_count; ++i)
    {
        sbufDestroy(lane->dispatch_bufs[i]);
        lane->dispatch_bufs[i] = NULL;
    }
    for (unsigned i = lane->pending_first; i < lane->pending_count; ++i)
    {
        sbufDestroy(lane->pending_bufs[i]);
        lane->pending_bufs[i] = NULL;
    }
    lane->dispatch_first = lane->dispatch_count = 0;
    lane->dispatch_charge = lane->dispatch_bytes = 0;
    lane->dispatch_scalar                        = false;
    lane->pending_first = lane->pending_count = 0;
    lane->pending_scalar = lane->fragment_barrier = false;
    atomicStoreExplicit(&lane->waiting, false, memory_order_release);
}

static bool captureReaderCanPublish(const capture_reader_generation_t *generation)
{
    const capture_device_t *device = generation->device;
    return captureLifecycleIsActive(captureLifecycleLoad(&device->lifecycle)) &&
           atomicLoadRelaxed(&device->capture_active) &&
           atomicLoadExplicit(&generation->session->producer_admission, memory_order_acquire);
}

/* Settled completes the requested step. A collection-only step may leave
 * ordinary packets staged for a later flush. */
typedef enum capture_flush_result_e
{
    kCaptureFlushSettled,
    kCaptureFlushWaitingForCapacity,
    kCaptureFlushStopped
} capture_flush_result_e;

/* Submit fitting prefixes of one already-selected destination group. A refused
 * group falls back to one packet at a time for the rest of its lifetime: one
 * free credit must make progress, and a refused singleton ends this attempt.
 * Accepted and Closed both consume the entire attempted prefix synchronously. */
static capture_flush_result_e captureReaderSubmit(capture_worker_reader_t *lane, wid_t wid, sbuf_t **bufs,
                                                  unsigned *first, unsigned count, bool *scalar,
                                                  size_t *remaining_charge, size_t *remaining_bytes)
{
    device_reader_session_t *session = lane->generation->session;
    while (*first < count)
    {
        const unsigned limit  = min(min(count - *first, *scalar ? 1U : kCaptureDispatchBatchCapacity),
                                   min((unsigned) session->batch_capacity, session->output_packet_limit));
        unsigned       prefix = 0;
        size_t         charge = 0;
        size_t         bytes  = 0;
        while (prefix < limit)
        {
            const sbuf_t *buffer      = bufs[*first + prefix];
            const size_t  next_charge = sbufGetAllocationCharge(buffer);
            const size_t  next_bytes  = sbufGetLength(buffer);
            if (next_charge > session->output_charge_limit - charge ||
                (prefix != 0 &&
                 (bytes >= kDeviceReaderWorkerByteQuantum || next_bytes > kDeviceReaderWorkerByteQuantum - bytes)))
                break;
            charge += next_charge;
            bytes += next_bytes;
            ++prefix;
        }
        if (UNLIKELY(prefix == 0))
        {
            LOGF("CaptureDevice: retained output cannot fit the configured dispatch budget");
            abortProgramNow(1);
        }
        atomicStoreExplicit(&lane->waiting, true, memory_order_release);
        const device_reader_post_result_e post = deviceReaderSessionTryPost(session, wid, bufs + *first, prefix);
        if (post == kDeviceReaderPostCapacity)
        {
            if (prefix == 1)
                return kCaptureFlushWaitingForCapacity;
            *scalar = true;
            continue;
        }
        /* Buffer bytes and allocation charges were captured before ownership
         * transfer. Even a Closed result may already have freed every buffer. */
        for (unsigned i = 0; i < prefix; ++i)
            bufs[*first + i] = NULL;
        *first += prefix;
        if (remaining_charge != NULL)
            *remaining_charge -= charge;
        if (remaining_bytes != NULL)
            *remaining_bytes -= bytes;
        atomicStoreExplicit(&lane->waiting, false, memory_order_release);
        /* A refused destination wake also consumes the prefix. The lane owner
         * holds this generation through the turn and can continue its suffix
         * while capture admission is open, including other destinations. */
        if (post == kDeviceReaderPostClosed && ! captureReaderCanPublish(lane->generation))
            return kCaptureFlushStopped;
    }
    return kCaptureFlushSettled;
}

static capture_flush_result_e captureReaderFlush(capture_worker_reader_t *lane)
{
    const capture_flush_result_e result = captureReaderSubmit(lane,
                                                              lane->dispatch_wid,
                                                              lane->dispatch_bufs,
                                                              &lane->dispatch_first,
                                                              lane->dispatch_count,
                                                              &lane->dispatch_scalar,
                                                              &lane->dispatch_charge,
                                                              &lane->dispatch_bytes);
    if (result == kCaptureFlushSettled)
    {
        lane->dispatch_first = lane->dispatch_count = 0;
        lane->dispatch_scalar                       = false;
        assert(lane->dispatch_charge == 0 && lane->dispatch_bytes == 0);
    }
    return result;
}

static bool captureReaderFits(capture_worker_reader_t *lane, sbuf_t *buffer, wid_t wid)
{
    const device_reader_session_t *session = lane->generation->session;
    const unsigned                 count   = lane->dispatch_count - lane->dispatch_first;
    if (UNLIKELY(session->batch_capacity == 0 || session->output_packet_limit == 0 ||
                 sbufGetAllocationCharge(buffer) > session->output_charge_limit))
    {
        LOGF("CaptureDevice: retained output cannot fit the configured dispatch budget");
        abortProgramNow(1);
    }
    if (count == 0)
        return true;
    return lane->dispatch_wid == wid && count < kCaptureDispatchBatchCapacity && count < session->batch_capacity &&
           count < session->output_packet_limit &&
           sbufGetAllocationCharge(buffer) <= session->output_charge_limit - lane->dispatch_charge &&
           lane->dispatch_bytes < kDeviceReaderWorkerByteQuantum &&
           sbufGetLength(buffer) <= kDeviceReaderWorkerByteQuantum - lane->dispatch_bytes;
}

/* Ordinary packets accumulate only within the current prefetched native batch.
 * Every fragment offer is a barrier, including offers with no output. A retained
 * pending packet already owns its WID and must never be selected or offered again. */
static capture_flush_result_e captureReaderPost(capture_worker_reader_t *lane, bool flush)
{
    const bool have_private = lane->dispatch_first < lane->dispatch_count ||
                              lane->pending_first < lane->pending_count || lane->fragment_barrier;
    if (have_private && ! captureReaderCanPublish(lane->generation))
    {
        captureReaderDiscardPrivate(lane);
        return kCaptureFlushStopped;
    }
    capture_flush_result_e result = kCaptureFlushSettled;
    if (lane->fragment_barrier || atomicLoadExplicit(&lane->waiting, memory_order_acquire))
    {
        result = captureReaderFlush(lane);
        if (result != kCaptureFlushSettled)
            goto finish;
    }
    if (lane->fragment_barrier)
    {
        if (lane->pending_first < lane->pending_count)
        {
            result = captureReaderSubmit(lane,
                                         lane->pending_wid,
                                         lane->pending_bufs,
                                         &lane->pending_first,
                                         lane->pending_count,
                                         &lane->pending_scalar,
                                         NULL,
                                         NULL);
            if (result != kCaptureFlushSettled)
                goto finish;
        }
        lane->pending_first = lane->pending_count = 0;
        lane->pending_scalar = lane->fragment_barrier = false;
    }
    else if (lane->pending_first < lane->pending_count)
    {
        assert(lane->pending_count - lane->pending_first == 1);
        const unsigned i      = lane->pending_first;
        sbuf_t        *buffer = lane->pending_bufs[i];
        const wid_t    wid    = lane->pending_wid;
        if (! captureReaderFits(lane, buffer, wid))
        {
            result = captureReaderFlush(lane);
            if (result != kCaptureFlushSettled)
                goto finish;
        }
        assert(lane->dispatch_first == 0 && lane->dispatch_count < kCaptureDispatchBatchCapacity);
        lane->dispatch_wid                          = wid;
        lane->dispatch_bufs[lane->dispatch_count++] = buffer;
        lane->dispatch_charge += sbufGetAllocationCharge(buffer);
        lane->dispatch_bytes += sbufGetLength(buffer);
        lane->pending_bufs[i] = NULL;
        lane->pending_first = lane->pending_count = 0;
    }
    if (flush)
        result = captureReaderFlush(lane);
finish:
    if (result == kCaptureFlushStopped)
        captureReaderDiscardPrivate(lane);
    return result;
}

static void captureReaderPrepare(capture_worker_reader_t *lane, sbuf_t *buffer)
{
    assert(lane->pending_count == 0 && ! lane->fragment_barrier);
    device_frag_affinity_result_t       fragment;
    const device_frag_affinity_action_t action = deviceFragAffinityOffer(
        lane->generation->session->frag_affinity, sbufGetRawPtr(buffer), sbufGetLength(buffer), buffer, &fragment);
    lane->fragment_barrier = action != kDeviceFragAffinityNotFragment;
    if (action == kDeviceFragAffinityConsumedDrop || action == kDeviceFragAffinityStaged)
        return;
    if (action == kDeviceFragAffinityDispatch)
    {
        lane->pending_wid = fragment.wid;
        for (unsigned i = 0; i < fragment.released_count; ++i)
            lane->pending_bufs[lane->pending_count++] = fragment.released[i];
    }
    else
    {
        if (action == kDeviceFragAffinityComplete)
            buffer = fragment.completed;
        /* Receive steering is a locality choice. Flow owners are selected by
         * consumers after any transformations that expose their transport tuple. */
        lane->pending_wid =
            deviceReaderSelectWID(lane->generation->session, lane->wid, lane->generation->count, buffer);
    }
    lane->pending_bufs[lane->pending_count++] = buffer;
}

static void captureReaderDiscard(capture_worker_reader_t *lane, const netfilter_packet_record_t *record)
{
    const log_rate_limiter_report_t report = logRateLimiterRecord(&lane->discard_log, kCaptureDiscardReportIntervalMs);
    if (report.should_log && record->discard_has_copy_length)
        LOGW("CaptureDevice: queue %u discarded %llu captured packet(s) "
             "(last_reason=%s, last_packet_bytes=%zu, last_copied_packet_bytes=%u, policy_limit_bytes=%u, total=%llu)",
             lane->generation->device->queues[lane->wid].number,
             LLU(report.events),
             record->discard_reason,
             record->discarded_bytes,
             record->copied_packet_bytes,
             (unsigned) kMaxAllowedPacketLength,
             LLU(report.total));
    else if (report.should_log)
        LOGW("CaptureDevice: queue %u discarded %llu captured packet(s) "
             "(last_reason=%s, last_%s_bytes=%zu, %s_limit_bytes=%u, total=%llu)",
             lane->generation->device->queues[lane->wid].number,
             LLU(report.events),
             record->discard_reason != NULL ? record->discard_reason : "unclassified_capture_rejection",
             record->discard_is_datagram ? "datagram" : "packet",
             record->discarded_bytes,
             record->discard_is_datagram ? "receive_capacity" : "policy",
             record->discard_is_datagram ? (unsigned) kNetfilterReadBufferSize : (unsigned) kMaxAllowedPacketLength,
             LLU(report.total));
}

/* The kernel rejected a verdict because the packet id was no longer queued
 * (it already settled the packet, e.g. when a netfilter hook was removed).
 * The reply owes no new verdict. Count rejected messages, not lost packets. */
static void captureReaderNoteStaleVerdict(capture_worker_reader_t *lane)
{
    const log_rate_limiter_report_t report =
        logRateLimiterRecord(&lane->stale_verdict_log, kCaptureDiscardReportIntervalMs);
    if (report.should_log)
        LOGW("CaptureDevice: queue %u: kernel rejected %llu verdict message(s) for packets no longer queued "
             "(total=%llu)",
             lane->generation->device->queues[lane->wid].number,
             LLU(report.events),
             LLU(report.total));
}

static bool captureReaderRecordNeedsVerdict(const netfilter_packet_record_t *record)
{
    return record->result == kNetfilterPacketReady || record->result == kNetfilterPacketDiscarded ||
           record->result == kNetfilterPacketMalformedDiscarded;
}

/* Records retain their exact receive order until verdict and publication have
 * both settled. Stop changes only unsent verdicts to ACCEPT; sent DROP records
 * can be discarded, but must never be accepted a second time. */
static netfilter_verdict_result_t captureReaderVerdict(capture_worker_reader_t *lane, bool active)
{
    capture_linux_queue_t *queue = &lane->generation->device->queues[lane->wid];
    while (lane->verdict_first < lane->record_count &&
           ! captureReaderRecordNeedsVerdict(&lane->records[lane->verdict_first]))
        ++lane->verdict_first;
    if (lane->verdict_first == lane->record_count)
    {
        lane->verdict_pending = false;
        return kNetfilterVerdictSent;
    }
    if ((uint64_t) getHRTimeUs() >= lane->verdict_deadline_us)
    {
        errno = ETIMEDOUT;
        return kNetfilterVerdictError;
    }
    netfilter_packet_record_t *records     = &lane->records[lane->verdict_first];
    const uint32_t             verdict     = active ? records[0].verdict : NF_ACCEPT;
    uint16_t                   count       = 0;
    bool                       consecutive = true;
    while (lane->verdict_first + count < lane->record_count && captureReaderRecordNeedsVerdict(&records[count]) &&
           (! active || records[count].verdict == verdict))
    {
        if (count != 0 && ntohl(records[count].packet_id) != (uint32_t) (ntohl(records[count - 1].packet_id) + 1U))
            consecutive = false;
        records[count].verdict = verdict;
        ++count;
    }
    uint16_t                   sent = 0;
    netfilter_verdict_result_t result;
    if (queue->batch_verdicts && consecutive && lane->receive_error == 0 && count > 1)
    {
        /* The sole reader has consumed this FIFO prefix, and no newer batch is
         * read until it retires. Consecutive IDs keep the prefix inside the
         * kernel's signed sequence window even after notification loss. Use
         * the last wire ID, including across wrap. */
        result = netfilterTrySendCumulativeVerdict(queue->fd, queue->number, records[count - 1].packet_id, verdict);
        if (result == kNetfilterVerdictSent)
            sent = count;
    }
    else
        result = netfilterTrySendVerdictBatch(queue->fd, queue->number, lane->workspace, records, count, &sent);
    if (result != kNetfilterVerdictSent)
        return result;
    lane->verdict_first += sent;
    lane->verdict_pending = lane->verdict_first < lane->record_count;
    return result;
}

static void captureReaderConsume(capture_worker_reader_t *lane, bool active)
{
    assert(lane->record_first < lane->verdict_first);
    netfilter_packet_record_t *record = &lane->records[lane->record_first++];
    if (active && record->verdict == NF_DROP && record->result == kNetfilterPacketReady)
    {
        sbuf_t *buffer = record->buffer;
        record->buffer = NULL;
        captureReaderPrepare(lane, buffer);
    }
    else if (active && record->verdict == NF_DROP && captureReaderRecordNeedsVerdict(record))
        captureReaderDiscard(lane, record);
}

static netfilter_packet_result_t captureReaderReceive(capture_worker_reader_t *lane, buffer_pool_t *pool, bool active,
                                                      bool batch)
{
    assert(lane->record_first == lane->record_count && ! lane->verdict_pending);
    assert(lane->dispatch_count == 0 && lane->pending_count == 0 && ! lane->fragment_barrier);
    lane->record_first = lane->record_count = lane->verdict_first = 0;
    assert(lane->receive_error == 0);
    const uint16_t capacity = batch ? lane->capacity : 1;
    for (uint16_t i = 0; i < capacity; ++i)
    {
        netfilter_packet_record_t *record = &lane->records[i];
        if (record->buffer == NULL)
            record->buffer = pool != NULL ? bufferpoolGetBestFit(pool, kNetfilterReadBufferSize, 0)
                                          : sbufCreateWithPadding(kNetfilterReadBufferSize,
                                                                  bufferpoolGetSmallBufferPadding(
                                                                      lane->generation->device->reader_buffer_pool));
        sbufReset(record->buffer);
    }
    const int                 fd = lane->generation->device->queues[lane->wid].fd;
    netfilter_packet_result_t result;
    if (batch)
        result = netfilterReceiveBatch(fd, lane->workspace, lane->records, capacity, &lane->record_count);
    else
    {
        netfilter_packet_record_t *record = &lane->records[0];
        result = record->result = netfilterReceivePacketRecord(fd, record);
        if (captureReaderRecordNeedsVerdict(record))
            lane->record_count = 1;
        else if (result == kNetfilterPacketStaleVerdict)
        {
            // Count consumed control datagrams against the coordinator's
            // residual drain budget, just as the batch receive path does.
            ++lane->received;
            captureReaderNoteStaleVerdict(lane);
        }
    }
    if (lane->record_count != 0)
    {
        for (uint16_t i = 0; i < lane->record_count; ++i)
        {
            netfilter_packet_record_t *record = &lane->records[i];
            record->verdict                   = active ? NF_DROP : NF_ACCEPT;
            if (record->result == kNetfilterPacketStaleVerdict)
                captureReaderNoteStaleVerdict(lane);
            if (record->result == kNetfilterPacketError || record->result == kNetfilterPacketEof)
            {
                if (lane->receive_error == 0)
                    lane->receive_error = record->result == kNetfilterPacketEof ? EIO : record->error;
            }
        }
        lane->verdict_pending     = true;
        lane->verdict_deadline_us = (uint64_t) getHRTimeUs() + (uint64_t) kNetfilterIoDeadlineMs * 1000;
        lane->received += lane->record_count;
    }
    return result;
}

static void captureReaderRun(capture_worker_reader_t *lane, worker_t *worker);
static void captureReaderOnReady(wio_t *io)
{
    capture_worker_reader_t *lane = weventGetUserdata(io);
    if (lane != NULL)
        captureReaderRun(lane, getCurrentWorker());
}

static void captureReaderTimeout(wtimer_t *timer)
{
    capture_worker_reader_t *lane = weventGetUserdata(timer);
    lane->verdict_timer           = NULL;
    captureReaderRun(lane, getCurrentWorker());
}

static bool captureReaderRead(capture_worker_reader_t *lane, worker_t *worker)
{
    capture_device_t *device          = lane->generation->device;
    unsigned          bytes           = 0;
    unsigned          packets         = 0;
    unsigned          calls           = 0;
    bool              verdict_blocked = false;
    while (calls < 256 && packets < kDeviceReaderWorkerPacketQuantum && bytes < kDeviceReaderWorkerByteQuantum)
    {
        if (! captureLifecycleIsActive(captureLifecycleLoad(&device->lifecycle)))
        {
            captureReaderDiscardPrivate(lane);
            return true;
        }
        /* Try pending verdicts before any admission that may wait for FIFO
         * credits. Native refusal can still leave its committed prefix ready. */
        if (lane->verdict_pending && ! verdict_blocked)
        {
            ++calls;
            const netfilter_verdict_result_t result =
                captureReaderVerdict(lane, atomicLoadRelaxed(&device->capture_active));
            if (result == kNetfilterVerdictError)
            {
                captureReaderDiscardPrivate(lane);
                return false;
            }
            if (result == kNetfilterVerdictYield)
                discard captureReaderSchedule(lane, true);
            verdict_blocked = result != kNetfilterVerdictSent;
            continue;
        }
        if (captureReaderPost(lane, false) != kCaptureFlushSettled)
            return true;
        if (lane->record_first < lane->verdict_first)
        {
            bytes += sbufGetLength(lane->records[lane->record_first].buffer);
            ++packets;
            captureReaderConsume(lane, atomicLoadRelaxed(&device->capture_active));
            continue;
        }
        /* After EAGAIN/Yield, the committed prefix may still publish. Retry
         * unsent verdicts only through writable readiness or the continuation. */
        if (lane->verdict_pending)
        {
            discard captureReaderPost(lane, true);
            return true;
        }
        if (lane->receive_error != 0)
        {
            captureReaderDiscardPrivate(lane);
            errno = lane->receive_error;
            return false;
        }
        /* Do not collect across native prefetches, even if the next receive
         * would complete immediately. Sparse packets never wait for a fill. */
        if (captureReaderPost(lane, true) != kCaptureFlushSettled)
            return true;
        ++calls;
        const netfilter_packet_result_t result =
            captureReaderReceive(lane, worker->buffer_pool, atomicLoadRelaxed(&device->capture_active), true);
        if (result == kNetfilterPacketError || result == kNetfilterPacketEof)
        {
            captureReaderDiscardPrivate(lane);
            return false;
        }
        if (result == kNetfilterPacketYield)
            discard captureReaderSchedule(lane, true);
        if (result == kNetfilterPacketWouldBlock || result == kNetfilterPacketYield)
            return true;
    }
    if (lane->receive_error != 0 && lane->record_first == lane->record_count)
    {
        captureReaderDiscardPrivate(lane);
        errno = lane->receive_error;
        return false;
    }
    if (captureReaderPost(lane, true) == kCaptureFlushStopped)
        return true;
    /* A byte/packet-limited turn can leave already-read records while the
     * native descriptor is empty. Readiness alone cannot resume those records. */
    if ((lane->verdict_pending && ! verdict_blocked) ||
        (lane->record_first < lane->verdict_first && ! atomicLoadExplicit(&lane->waiting, memory_order_acquire)))
        discard captureReaderSchedule(lane, true);
    return true;
}

static void captureReaderRun(capture_worker_reader_t *lane, worker_t *worker)
{
    capture_reader_generation_t *generation = lane->generation;
    assert(worker->wid == lane->wid);
    if (! quiescenceGateEnter(&generation->gate))
    {
        captureReaderDetach(lane);
        return;
    }
    capture_device_t *device = generation->device;
    bool              failed = false;
    if (lane->io == NULL)
    {
        const int fd = device->queues[lane->wid].fd;
        wio_t    *io = wioGet(worker->loop, fd);
        if (io == NULL || wioGetFD(io) != fd)
        {
            if (io != NULL)
                wioReleaseNoClose(io);
            failed = true;
        }
        else
        {
            lane->io = io;
            atomicIncExplicit(&generation->references, memory_order_relaxed);
            atomicIncExplicit(&generation->attached, memory_order_relaxed);
            weventSetUserData(io, lane);
        }
    }
    if (! failed)
    {
        device_reader_burst_t burst;
        const bool            local = deviceReaderSessionTryBeginBurst(generation->session, worker, &burst);
        failed                      = ! captureReaderRead(lane, worker);
        if (local)
            deviceReaderSessionEndBurst(&burst);
        const bool verdict_active = lane->verdict_pending && ! failed &&
                                    captureLifecycleIsActive(captureLifecycleLoad(&device->lifecycle)) &&
                                    quiescenceGateIsActive(&generation->gate);
        if (! verdict_active && lane->verdict_timer != NULL)
        {
            wtimerDelete(lane->verdict_timer);
            lane->verdict_timer = NULL;
        }
        if (verdict_active && lane->verdict_timer == NULL)
        {
            const uint64_t now = (uint64_t) getHRTimeUs();
            const uint32_t delay =
                lane->verdict_deadline_us > now ? (uint32_t) ((lane->verdict_deadline_us - now + 999) / 1000) : 1;
            lane->verdict_timer = wtimerAdd(worker->loop, captureReaderTimeout, delay, 1);
            if (lane->verdict_timer == NULL)
                failed = true;
            else
                weventSetUserData(lane->verdict_timer, lane);
        }
        wioDel(lane->io, WW_READ | WW_WRITE);
        if (! failed && (lane->verdict_pending || ! atomicLoadExplicit(&lane->waiting, memory_order_acquire)) &&
            captureLifecycleIsActive(captureLifecycleLoad(&device->lifecycle)) &&
            quiescenceGateIsActive(&generation->gate))
            failed = wioAdd(lane->io, captureReaderOnReady, lane->verdict_pending ? WW_WRITE : WW_READ) != 0;
        if (failed && lane->verdict_timer != NULL)
        {
            wtimerDelete(lane->verdict_timer);
            lane->verdict_timer = NULL;
        }
    }
    capture_lifecycle_state_t from;
    const bool                transitioned = failed && captureLifecycleTransitionToFailed(&device->lifecycle, &from);
    if (transitioned)
    {
        atomicStoreRelaxed(&device->up, false);
        atomicStoreRelaxed(&device->capture_active, false);
        deviceReaderSessionEndRequest(generation->session);
    }
    const bool shutdown = transitioned && from == kCaptureLifecycleUp;
    quiescenceGateLeave(&generation->gate);
    if (shutdown)
    {
        const int error = errno;
        LOGE("CaptureDevice: worker %u receive/verdict failure: %s", (unsigned) worker->wid, strerror(error));
        if (! requestProgramShutdown(1))
        {
            LOGF("CaptureDevice: worker %u receive/verdict failure: %s; orderly shutdown unavailable",
                 (unsigned) worker->wid, strerror(error));
            abortProgramNow(1);
        }
    }
}

static void captureReaderMessage(worker_t *worker, void *arg1, void *arg2, void *arg3)
{
    discard                      arg2;
    discard                      arg3;
    capture_worker_reader_t     *lane       = arg1;
    capture_reader_generation_t *generation = lane->generation;
    atomicStoreExplicit(&lane->scheduled, false, memory_order_release);
    captureReaderRun(lane, worker);
    captureReaderUnref(generation);
}

void captureReaderOpen(capture_device_t *device)
{
    assert(device->reader == NULL && device->queue_count > 0);
    buffer_pool_fit_t fit;
    const bool        fits = bufferpoolQueryBestFit(device->reader_buffer_pool, kNetfilterReadBufferSize, 0, &fit);
    assert(fits);
    discard fits;
    /* Bound prepared packet storage across the device, rather than multiplying
     * a 256-buffer allowance by every configured worker. Preserve at least the
     * existing one-buffer-per-queue baseline even for unusually large padding. */
    const uint16_t capacity = (uint16_t) min(
        (size_t) kNetfilterBatchCapacity,
        max((size_t) 1, (size_t) kCaptureReaderChargeLimit / device->queue_count / fit.allocation_charge));
    capture_reader_generation_t *generation =
        memoryAllocateZero(sizeof(*generation) + device->queue_count * sizeof(generation->lanes[0]));
    generation->device            = device;
    generation->session           = device->reader_session;
    generation->count             = device->queue_count;
    generation->coordinator_owned = true;
    atomicStoreRelaxed(&generation->references, 1);
    deviceReaderSessionRef(generation->session);
    quiescenceGateInit(&generation->gate);
    device->reader = generation;
    for (uint16_t i = 0; i < generation->count; ++i)
    {
        generation->lanes[i].generation = generation;
        generation->lanes[i].wid        = (wid_t) i;
        generation->lanes[i].capacity   = capacity;
        generation->lanes[i].records    = memoryAllocateZero((size_t) capacity * sizeof(netfilter_packet_record_t));
        generation->lanes[i].workspace  = netfilterBatchWorkspaceCreate(capacity);
    }
    atomicStorePtrExplicit(&device->reader_notify, generation, memory_order_release);
    generation->command_progress = (proc_command_progress_t) {.callback = captureReaderService, .context = device};
    procCommandProgressRegister(&generation->command_progress);
}

bool captureReaderStart(capture_device_t *device)
{
    capture_reader_generation_t *generation = device->reader;
    assert(generation != NULL);
    if (! quiescenceGateOpen(&generation->gate))
        return false;
    generation->coordinator_owned = false;
    for (uint16_t i = 0; i < generation->count; ++i)
        if (! captureReaderSchedule(&generation->lanes[i], false))
            return false;
    return true;
}

void captureReaderCloseRequest(capture_device_t *device)
{
    capture_reader_generation_t *generation = device->reader;
    if (generation == NULL)
        return;
    quiescenceGateClose(&generation->gate);
    for (uint16_t i = 0; i < generation->count; ++i)
        discard captureReaderSchedule(&generation->lanes[i], true);
}

void capturedeviceWorkerQuiesce(capture_device_t *device, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));
    if (device->reader != NULL && wid < device->reader->count)
        captureReaderDetach(&device->reader->lanes[wid]);
}

static void captureReaderTakeCoordinatorOwnership(capture_reader_generation_t *generation)
{
    if (generation->coordinator_owned)
        return;
    generation->coordinator_owned = true;
    /* Worker watchers and admitted callbacks have surrendered native ownership.
     * Keep unsent verdicts for coordinator NF_ACCEPT service during rule cleanup. */
    for (uint16_t i = 0; i < generation->count; ++i)
    {
        capture_worker_reader_t *lane = &generation->lanes[i];
        captureReaderDiscardPrivate(lane);
        if (lane->verdict_pending)
            lane->verdict_deadline_us = (uint64_t) getHRTimeUs() + (uint64_t) kNetfilterIoDeadlineMs * 1000;
    }
}

void captureReaderCloseWait(capture_device_t *device)
{
    capture_reader_generation_t *generation = device->reader;
    if (generation == NULL)
        return;
    quiescenceGateWaitQuiesced(&generation->gate, quiescenceGateYieldThread, NULL);
    worker_t *worker = tryGetCurrentWorker();
    if (worker != NULL && worker->wid < generation->count)
        captureReaderDetach(&generation->lanes[worker->wid]);
    while (atomicLoadExplicit(&generation->attached, memory_order_acquire) != 0)
        quiescenceGateYieldThread(NULL);
    captureReaderTakeCoordinatorOwnership(generation);
}

static bool captureReaderServicePass(capture_device_t *device)
{
    capture_reader_generation_t *generation = device->reader;
    if (generation == NULL)
        return true;
    /* Before startup releases workers_run_flag, the coordinator remains the
     * sole native reader even after activation messages were queued. Otherwise
     * closed/quiesced admission plus detached watchers proves the handoff. */
    assert(generation->coordinator_owned || ! atomicLoadExplicit(&GSTATE.workers_run_flag, memory_order_acquire));
    assert(atomicLoadRelaxed(&generation->attached) == 0);
    /* Bound the whole device's work, including malformed input and EINTR.
     * Round robin prevents an active queue from starving another queue. */
    bool     quiet = true;
    unsigned bytes = 0;
    for (unsigned attempts = 0; attempts < 256 && bytes < 256U * 1024U; ++attempts)
    {
        capture_worker_reader_t *lane = &generation->lanes[generation->service_next];
        generation->service_next      = (uint16_t) ((generation->service_next + 1U) % generation->count);
        capture_linux_queue_t *queue  = &device->queues[lane->wid];
        if (queue->fd < 0)
            continue;
        /* An activated device must keep capturing while later startup commands
         * run. Detached buffers enter the session FIFO; no tunnel callback runs
         * until its worker starts. Inactive and stopped devices accept instead. */
        const bool active = atomicLoadRelaxed(&device->capture_active);
        bool       failed = false;
        /* Another lane can fail while active startup service has retained
         * this lane's DROP outputs. Inactive service retires them before it
         * accepts residual native packets or declares the device drained. */
        if (! active)
            captureReaderDiscardPrivate(lane);
        if (lane->verdict_pending)
        {
            quiet  = false;
            failed = captureReaderVerdict(lane, active) == kNetfilterVerdictError;
        }
        else if (active && captureReaderPost(lane, true) != kCaptureFlushSettled)
        {
            quiet = false;
            continue;
        }
        else if (lane->record_first < lane->verdict_first)
        {
            quiet = false;
            bytes += sbufGetLength(lane->records[lane->record_first].buffer);
            captureReaderConsume(lane, active);
            /* Coordinator service never aggregates ordinary packets across
             * passes or borrows a worker's burst scope. Capacity may retain
             * its singleton until a later pass can submit or retire it. */
            if (active)
                discard captureReaderPost(lane, true);
        }
        else if (lane->receive_error != 0)
        {
            errno  = lane->receive_error;
            failed = true;
        }
        else
        {
            const netfilter_packet_result_t result = captureReaderReceive(lane, NULL, active, false);
            quiet &= result == kNetfilterPacketWouldBlock;
            failed = result == kNetfilterPacketError || result == kNetfilterPacketEof;
        }
        if (failed)
        {
            captureReaderDiscardPrivate(lane);
            LOGE("CaptureDevice: coordinator queue %u failed: %s", queue->number, strerror(errno));
            close(queue->fd);
            queue->fd                 = -1;
            device->queue_restartable = false;
            lane->verdict_pending     = false;
            capture_lifecycle_state_t previous;
            if (captureLifecycleTransitionToFailed(&device->lifecycle, &previous))
            {
                atomicStoreRelaxed(&device->capture_active, false);
                atomicStoreRelaxed(&device->up, false);
                deviceReaderSessionEndRequest(generation->session);
                if (previous == kCaptureLifecycleUp)
                    startupFailureRecord(1);
            }
        }
    }
    return quiet;
}

void captureReaderService(void *context)
{
    capture_device_t            *device     = context;
    capture_reader_generation_t *generation = device->reader;
    if (generation == NULL)
        return;
    if (! generation->coordinator_owned)
    {
        if (quiescenceGateIsClosedAndQuiesced(&generation->gate) &&
            atomicLoadExplicit(&generation->attached, memory_order_acquire) == 0)
            captureReaderTakeCoordinatorOwnership(generation);
        else if (atomicLoadExplicit(&GSTATE.workers_run_flag, memory_order_acquire))
            return;
    }
    discard captureReaderServicePass(device);
}

bool captureReaderDrain(capture_device_t *device)
{
    if (device->reader == NULL)
        return true;
    const uint64_t deadline = (uint64_t) getHRTimeUs() + (uint64_t) kNetfilterIoDeadlineMs * 1000;
    uint64_t       initial  = 0;
    for (uint16_t i = 0; i < device->reader->count; ++i)
        initial += device->reader->lanes[i].received;
    /* A complete quiet pass must actually read EAGAIN from every lane; merely
     * completing a pending verdict does not prove its queue empty. */
    for (;;)
    {
        if (captureReaderServicePass(device))
            return device->queue_restartable;
        /* A verdict-stalled device must not strand other detached queues while
         * its own residual drain waits for kernel send capacity. */
        discard  procCommandProgressRun();
        uint64_t received = 0;
        for (uint16_t i = 0; i < device->reader->count; ++i)
            received += device->reader->lanes[i].received;
        if (received - initial >= kNetfilterResidualPacketBudget || (uint64_t) getHRTimeUs() >= deadline)
        {
            const uint64_t now = (uint64_t) getHRTimeUs();
            LOGE("CaptureDevice: stopping residual queue drain for %s: %s bound reached "
                 "(received_packets=%llu, packet_limit=%u, elapsed_ms=%llu, timeout_ms=%u)",
                 device->name,
                 received - initial >= kNetfilterResidualPacketBudget ? "packet" : "time",
                 LLU(received - initial),
                 (unsigned) kNetfilterResidualPacketBudget,
                 LLU((now - (deadline - (uint64_t) kNetfilterIoDeadlineMs * 1000)) / 1000),
                 (unsigned) kNetfilterIoDeadlineMs);
            break;
        }
        /* Only the exclusive lifecycle coordinator may wait. Normal reads and
         * supervisor progress callbacks never sleep or poll for capacity. */
        wwSleepMS(1);
    }
    return false;
}

void captureReaderDestroy(capture_device_t *device)
{
    capture_reader_generation_t *generation = device->reader;
    if (generation == NULL)
        return;
    assert(quiescenceGateIsClosedAndQuiesced(&generation->gate));
    assert(atomicLoadRelaxed(&generation->attached) == 0);
    for (uint16_t i = 0; i < generation->count; ++i)
    {
        capture_worker_reader_t *lane = &generation->lanes[i];
        for (uint16_t j = 0; j < lane->capacity; ++j)
            if (lane->records[j].buffer != NULL)
                sbufDestroy(lane->records[j].buffer);
        netfilterBatchWorkspaceDestroy(lane->workspace);
        memoryFree(lane->records);
        captureReaderDiscardPrivate(lane);
    }
    procCommandProgressUnregister(&generation->command_progress);
    atomicStorePtrExplicit(&device->reader_notify, NULL, memory_order_release);
    device->reader = NULL;
    captureReaderUnref(generation);
}
