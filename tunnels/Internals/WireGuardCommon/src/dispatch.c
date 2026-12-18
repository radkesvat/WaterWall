#include "WireGuardCommon/dispatch.h"

typedef struct wireguard_job_s
{
    wireguard_dispatch_t *dispatch;
    tunnel_t             *t;
    sbuf_t               *packet;
    void                 *argument;
    wireguard_dispatch_fn run;
    void (*release)(void *);
    size_t charge;
} wireguard_job_t;

void wireguardDispatchInit(wireguard_dispatch_t *dispatch)
{
    atomic_init(&dispatch->open, true);
    atomic_init(&dispatch->bytes, 0);
    atomic_init(&dispatch->count, 0);
}

static bool computeDispatchCharge(const sbuf_t *packet, size_t *charge)
{
    const size_t allocation_charge = sbufGetAllocationCharge(packet);
    if (UNLIKELY(allocation_charge > kWireGuardDispatchMaxBytes - sizeof(wireguard_job_t)))
        return false;
    *charge = allocation_charge + sizeof(wireguard_job_t);
    return true;
}

bool wireguardDispatchHasCapacity(const wireguard_dispatch_t *dispatch)
{
    return atomicLoad(&dispatch->open) && atomicLoad(&dispatch->count) < kWireGuardDispatchMaxMessages &&
           (size_t) atomicLoad(&dispatch->bytes) < kWireGuardDispatchMaxBytes;
}

bool wireguardDispatchCanFitPacket(const wireguard_dispatch_t *dispatch, const sbuf_t *packet)
{
    size_t charge;
    if (UNLIKELY(! computeDispatchCharge(packet, &charge)))
        return false;
    return atomicLoad(&dispatch->open) && atomicLoad(&dispatch->count) < kWireGuardDispatchMaxMessages &&
           (size_t) atomicLoad(&dispatch->bytes) <= kWireGuardDispatchMaxBytes - charge;
}

/* The queue owns the reservation until dequeue or cancellation. The running
 * callback owns the packet and can hand it off again with its new allocation. */
void wireguardDispatchRelease(wireguard_dispatch_t *dispatch, size_t charge)
{
    atomicSub(&dispatch->bytes, charge);
    atomicSub(&dispatch->count, 1);
}

static void finishJob(wireguard_job_t *job)
{
    if (job->release != NULL)
        job->release(job->argument);
    memoryFree(job);
}

static void cancel(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard          arg2;
    discard          arg3;
    discard          reason;
    wireguard_job_t *job = arg1;
    wireguardDispatchRelease(job->dispatch, job->charge);
    sbufDestroy(job->packet);
    finishJob(job);
}

static void execute(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard          worker;
    discard          arg2;
    discard          arg3;
    wireguard_job_t *job = arg1;
    wireguardDispatchRelease(job->dispatch, job->charge);
    if (LIKELY(atomicLoad(&job->dispatch->open)))
        job->run(job->t, job->packet, job->argument);
    else
        sbufDestroy(job->packet);
    finishJob(job);
}

bool wireguardDispatchReserve(wireguard_dispatch_t *dispatch, size_t charge)
{
    if (UNLIKELY(! atomicLoad(&dispatch->open) || charge > kWireGuardDispatchMaxBytes))
        return false;
    if (UNLIKELY(atomicAdd(&dispatch->count, 1) >= kWireGuardDispatchMaxMessages))
    {
        atomicSub(&dispatch->count, 1);
        return false;
    }
    const size_t previous_bytes = atomicAdd(&dispatch->bytes, charge);
    if (UNLIKELY(previous_bytes > kWireGuardDispatchMaxBytes - charge))
    {
        atomicSub(&dispatch->bytes, charge);
        atomicSub(&dispatch->count, 1);
        return false;
    }
    return true;
}

bool wireguardDispatch(wireguard_dispatch_t *dispatch, wid_t worker, tunnel_t *t, sbuf_t *packet, void *argument,
                       wireguard_dispatch_fn run, void (*release)(void *))
{
    size_t charge;
    if (UNLIKELY(! computeDispatchCharge(packet, &charge) || ! wireguardDispatchReserve(dispatch, charge)))
        goto refuse;
    wireguard_job_t *job = memoryAllocate(sizeof(*job));
    *job                 = (wireguard_job_t) {dispatch, t, packet, argument, run, release, charge};
    const worker_message_submit_result_e result =
        sendWorkerMessageForceQueueWithCleanup(worker, execute, cancel, job, NULL, NULL);
    assert(result != kWorkerMessageSubmitRejectedCallerRetains);
    return result == kWorkerMessageSubmitAccepted;
refuse:
    /* In-place transforms can also submit a buffer received from another worker. */
    sbufDestroy(packet);
    if (release != NULL)
        release(argument);
    return false;
}
