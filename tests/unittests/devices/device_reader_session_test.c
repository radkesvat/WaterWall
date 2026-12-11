/*
 * Covers: device reader session; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Real implementation entry points with the explicit substituted OS/allocation/timer boundary
 * shown below.
 * Cases: testQueuedCleanupOutlivesDeviceReference, testClosedAndStaleDeliveriesAreDropped,
 * testSingleAndBatchedMessagesRoundTrip, testFailedPostBalancesReference,
 * testTrackedSingletonSettlement, testOversizedBatchIsRejectedAndRecycled,
 * testEndWaitsForEnteredDelivery, testTrackedEnvelopeStaleAfterReopenIsRejected; the driver lists the
 * remaining cases
 * Checks: Assertion labels include: captured-message queue overflow; reader session was destroyed with
 * output packet reservations; ordinary packet overtook unfinished worker work; prepared output did not
 * reach its selected event worker
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.device_reader_session_unit
 * Organization: Queued delivery, output budgets and worker continuations share one session-generation
 * fixture and buffer/refcount oracle. Stale delivery and cancellation are transitions of that session.
 */
#include "wwapi.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#include "devices/device_flow_affinity.h"
#include "devices/device_reader_private.h"
#include "devices/device_reader_session.h"
#include "loggers/internal_logger.h"
#include "net/packet_batch.h"

#include "wloop_internal.h"
#include "worker_messages.h"

#include <poll.h>
#include <pthread.h>

#if defined(OS_UNIX)
#include "fixtures/worker_registry_fixture.h"
#include <sys/wait.h>
#include <unistd.h>

/*
 * Fake worker table for the stubbed GSTATE below. Without it the identity
 * predicates correctly report "not an event worker" and the checked
 * current-worker accessors reject this test.
 */
static test_worker_registry_t g_test_worker_registry;
#endif

enum
{
    kCapturedMessageMax = 128
};

typedef struct captured_message_s
{
    wid_t                        wid;
    WorkerMessageCallback        callback;
    WorkerMessageCleanupCallback cleanup;
    void                        *arg1;
    void                        *arg2;
    void                        *arg3;
} captured_message_t;

typedef struct reader_probe_s
{
    unsigned int        delivered;
    unsigned int        prepared;
    sbuf_t             *last_prepared;
    bool                check_prepare_order;
    const unsigned int *required_work_steps;
    unsigned int        expected_work_steps;
    unsigned int                 work_required_after;
    bool                         check_packet_order;
    unsigned int                 next_packet_id;
    wloop_t                     *stop_loop;
    atomic_bool         block_delivery;
    atomic_bool         delivery_entered;
    atomic_bool         release_delivery;
    struct packet_batch_probe_s *packet_batch;
} reader_probe_t;

typedef struct packet_batch_entry_s
{
    packet_batch_participant_t   participant;
    struct packet_batch_probe_s *probe;
    unsigned int                 begins, ends, first_delivery, delivered[2];
} packet_batch_entry_t;

typedef struct packet_batch_probe_s
{
    reader_probe_t      *reader;
    packet_batch_entry_t entries[2];
} packet_batch_probe_t;

static void beginPacketBatch(void *context)
{
    packet_batch_entry_t *entry = context;
    require(entry->begins == entry->ends, "packet batch began twice without ending");
    entry->first_delivery = entry->probe->reader->delivered;
    ++entry->begins;
}

static void endPacketBatch(void *context)
{
    packet_batch_entry_t *entry = context;
    require(entry->begins == entry->ends + 1 && entry->ends < ARRAY_SIZE(entry->delivered),
            "packet batch ended without beginning or exceeded its test quantum count");
    for (unsigned int i = 0; i < ARRAY_SIZE(entry->probe->entries); ++i)
    {
        packet_batch_participant_t *participant = &entry->probe->entries[i].participant;
        require(participant->batch == NULL && ! packetBatchJoin(participant),
                "packet batch flushed before clearing every membership or admitted a participant during flush");
    }
    entry->delivered[entry->ends++] = entry->probe->reader->delivered - entry->first_delivery;
}

static void initializePacketBatchProbe(packet_batch_probe_t *probe, reader_probe_t *reader)
{
    memoryZero(probe, sizeof(*probe));
    probe->reader = reader;
    for (unsigned int i = 0; i < ARRAY_SIZE(probe->entries); ++i)
    {
        packet_batch_entry_t *entry = &probe->entries[i];
        entry->probe                = probe;
        entry->participant =
            (packet_batch_participant_t) {.begin = beginPacketBatch, .end = endPacketBatch, .context = entry};
    }
}

typedef struct end_wait_probe_s
{
    device_reader_session_t *session;
    atomic_uint              hook_calls;
    atomic_bool              first_hook_entered;
    atomic_bool              first_hook_release;
    atomic_bool              second_hook_entered;
    atomic_bool              second_hook_release;
    atomic_bool              completed;
} end_wait_probe_t;

typedef struct test_env_s
{
    master_pool_t *large_master;
    master_pool_t *small_master;
    master_pool_t *medium_master;
    master_pool_t *splice_master;
    buffer_pool_t *worker_buffer_pool;
    buffer_pool_t *second_worker_buffer_pool;
    buffer_pool_t *buffer_pools[2];
    wloop_t       *loops[2];
} test_env_t;

static captured_message_t       captured_messages[kCapturedMessageMax];
static unsigned int             captured_message_count;
static bool                     fail_post;
static bool                     use_real_worker_messages;
static device_reader_session_t *tracked_session;
static master_pool_t           *tracked_message_pool;
static unsigned int             tracked_session_free_count;
static unsigned int             tracked_pool_destroy_count;
static buffer_pool_t           *tracked_reuse_pool;
static sbuf_t                  *tracked_reuse_buffer;
static unsigned int             tracked_reuse_count;
static reader_probe_t          *active_prepare_probe;
static device_reader_session_t *active_prepare_session;

worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3);
worker_message_submit_result_e __real_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3);
void                           __real_memoryFree(void *ptr);
void                           __wrap_memoryFree(void *ptr);
void                           __real_masterpoolDestroy(master_pool_t *pool);
void                           __wrap_masterpoolDestroy(master_pool_t *pool);
void                           __real_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buf);
void                           __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buf);


worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3)
{
    if (use_real_worker_messages)
        return __real_sendWorkerMessageForceQueueWithCleanup(wid, callback, cleanup, arg1, arg2, arg3);
    if (fail_post)
    {
        cleanup(arg1, arg2, arg3, kWorkerMessageCancelEnqueueFailure);
        return false;
    }

    require(captured_message_count < kCapturedMessageMax, "captured-message queue overflow");
    captured_messages[captured_message_count++] = (captured_message_t) {
        .wid      = wid,
        .callback = callback,
        .cleanup  = cleanup,
        .arg1     = arg1,
        .arg2     = arg2,
        .arg3     = arg3,
    };
    return true;
}

void __wrap_memoryFree(void *ptr)
{
    if (tracked_session != NULL && ptr == tracked_session)
    {
        require(atomic_load_explicit(&tracked_session->output_charge, memory_order_acquire) == 0,
                "reader session was destroyed with output allocation charge reserved");
        require(atomic_load_explicit(&tracked_session->output_packets, memory_order_acquire) == 0,
                "reader session was destroyed with output packet reservations");
        tracked_session_free_count++;
    }
    __real_memoryFree(ptr);
}

void __wrap_masterpoolDestroy(master_pool_t *pool)
{
    if (pool == tracked_message_pool)
    {
        tracked_pool_destroy_count++;
    }
    __real_masterpoolDestroy(pool);
}

void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buf)
{
    if (pool == tracked_reuse_pool && (tracked_reuse_buffer == NULL || buf == tracked_reuse_buffer))
    {
        tracked_reuse_count++;
    }
    __real_bufferpoolReuseBuffer(pool, buf);
}

static void deliverPacket(void *device, sbuf_t *buf, wid_t wid)
{
    reader_probe_t *probe = device;
    if (probe->packet_batch != NULL)
    {
        for (unsigned int i = 0; i < ARRAY_SIZE(probe->packet_batch->entries); ++i)
        {
            packet_batch_entry_t *entry  = &probe->packet_batch->entries[i];
            const bool            joined = entry->participant.batch != NULL;
            require(packetBatchJoin(&entry->participant) == ! joined && entry->begins == entry->ends + 1,
                    "packet delivery lacked an active batch or rejoined an existing participant");
        }
    }
    if (probe->check_packet_order)
    {
        require(sbufGetLength(buf) >= sizeof(uint32_t) && GET_BE32(sbufGetRawPtr(buf)) == probe->next_packet_id++,
                "ordinary FIFO batch changed packet order or delivered a packet twice");
    }
    if (probe->required_work_steps != NULL && probe->delivered >= probe->work_required_after)
    {
        require(*probe->required_work_steps == probe->expected_work_steps,
                "ordinary packet overtook unfinished worker work");
    }
    if (probe->check_prepare_order)
    {
        require(currentThreadOwnsWorker(wid), "prepared output did not reach its selected event worker");
        require(probe->last_prepared == buf && probe->prepared == probe->delivered + 1 &&
                    ((const uint8_t *) sbufGetRawPtr(buf))[0] == 0xA5,
                "output reached the device before its worker-side prepare callback");
    }
    probe->delivered++;
    if (probe->stop_loop != NULL && probe->delivered == 1)
    {
        require(wloopRequestQuiesce(probe->stop_loop), "could not wake the loop for the stop request");
    }

    if (atomicLoadRelaxed(&probe->block_delivery))
    {
        atomicStoreExplicit(&probe->delivery_entered, true, memory_order_release);
        while (! atomicLoadExplicit(&probe->release_delivery, memory_order_acquire))
        {
            YIELD_THREAD();
        }
        sbufDestroy(buf);
        return;
    }
    bufferpoolReuseBuffer(getWorkerBufferPool(wid), buf);
}

static void prepareReaderOutput(sbuf_t *buf)
{
    require(active_prepare_probe != NULL && active_prepare_session != NULL, "prepare callback lost its test owner");
    require(currentThreadOwnsWorker(0), "prepare callback ran outside the receiving event worker");
    require(atomic_load_explicit(&active_prepare_session->output_packets, memory_order_acquire) > 0 &&
                atomic_load_explicit(&active_prepare_session->output_charge, memory_order_acquire) > 0,
            "prepare callback ran after its output reservation was released");
    require(((const uint8_t *) sbufGetRawPtr(buf))[0] == 0x5A,
            "prepare callback saw changed reader-owned output bytes");
    ((uint8_t *) sbufGetMutablePtr(buf))[0] = 0xA5;
    active_prepare_probe->last_prepared     = buf;
    active_prepare_probe->prepared++;
}

static void writeIpv4Checksum(uint8_t *packet)
{
    uint32_t sum = 0;
    PUT_BE16(packet + 10, 0);
    for (uint32_t offset = 0; offset < 20; offset += 2)
    {
        sum += GET_BE16(packet + offset);
    }
    while ((sum >> 16U) != 0)
    {
        sum = (sum & UINT32_C(0xFFFF)) + (sum >> 16U);
    }
    PUT_BE16(packet + 10, (uint16_t) ~sum);
}

static sbuf_t *makeCompletePacket(device_reader_session_t *session, buffer_pool_t *pool, uint16_t id)
{
    device_frag_affinity_result_t result;
    for (unsigned part = 0; part < 2; ++part)
    {
        sbuf_t  *buf   = bufferpoolGetSmallBuffer(pool);
        uint8_t *bytes = sbufGetMutablePtr(buf);
        memoryZero(bytes, 84);
        bytes[0] = 0x45;
        bytes[8] = 64;
        bytes[9] = 17;
        PUT_BE16(bytes + 2, 84);
        PUT_BE16(bytes + 4, id);
        PUT_BE16(bytes + 6, part ? 8 : 0x2000);
        PUT_BE32(bytes + 12, 0x0a000001);
        PUT_BE32(bytes + 16, 0xc0000201);
        writeIpv4Checksum(bytes);
        sbufSetLength(buf, 84);
        require(deviceFragAffinityOffer(session->frag_affinity, bytes, 84, buf, &result) ==
                    (part ? kDeviceFragAffinityComplete : kDeviceFragAffinityStaged),
                "normalized offer failed");
    }
    return result.completed;
}

static void envSetup(test_env_t *env)
{
    memoryZero(env, sizeof(*env));
    env->large_master              = masterpoolCreateWithCapacity(16);
    env->small_master              = masterpoolCreateWithCapacity(16);
    env->medium_master             = masterpoolCreateWithCapacity(16);
    env->splice_master             = masterpoolCreateWithCapacity(16);
    env->worker_buffer_pool        = bufferpoolCreate(env->large_master,
                                               env->medium_master,
                                               env->small_master,
                                               16,
                                               8192,
                                               MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                               4096,
                                               8192,
                                               8192);
    env->second_worker_buffer_pool = bufferpoolCreate(env->large_master,
                                                      env->medium_master,
                                                      env->small_master,
                                                      16,
                                                      8192,
                                                      MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                                      4096,
                                                      8192,
                                                      8192);
    env->buffer_pools[0]           = env->worker_buffer_pool;
    env->buffer_pools[1]           = env->second_worker_buffer_pool;
    env->loops[0]                  = wloopCreate(0, env->worker_buffer_pool, 0);
    env->loops[1]                  = wloopCreate(0, env->second_worker_buffer_pool, 1);
    require(env->loops[0] != NULL && env->loops[1] != NULL, "failed to create reader-session worker loops");

    GSTATE.shortcut_buffer_pools          = env->buffer_pools;
    GSTATE.shortcut_loops                 = env->loops;
    GSTATE.masterpool_buffer_pools_large  = env->large_master;
    GSTATE.masterpool_buffer_pools_small  = env->small_master;
    GSTATE.masterpool_buffer_pools_medium = env->medium_master;

    GSTATE.workers_count = 2;
    testWorkerRegistryInstall(&g_test_worker_registry);
    testWorkerBindWID(0);
}

static void envTeardown(test_env_t *env)
{
    wloopDestroy(&env->loops[0]);
    wloopDestroy(&env->loops[1]);
    GSTATE.shortcut_buffer_pools          = NULL;
    GSTATE.shortcut_loops                 = NULL;
    GSTATE.masterpool_buffer_pools_large  = NULL;
    GSTATE.masterpool_buffer_pools_small  = NULL;
    GSTATE.masterpool_buffer_pools_medium = NULL;

    GSTATE.workers_count = 0;
    testWorkerRegistryRestore(&g_test_worker_registry);

    bufferpoolDestroy(env->worker_buffer_pool);
    bufferpoolDestroy(env->second_worker_buffer_pool);
    masterpoolMakeEmpty(env->large_master);
    masterpoolMakeEmpty(env->small_master);
    masterpoolMakeEmpty(env->medium_master);
    masterpoolMakeEmpty(env->splice_master);
    masterpoolDestroy(env->large_master);
    masterpoolDestroy(env->small_master);
    masterpoolDestroy(env->medium_master);
    masterpoolDestroy(env->splice_master);
}

static device_reader_session_t *createSession(test_env_t *env, reader_probe_t *probe, uint16_t batch_capacity)
{
    return deviceReaderSessionCreate(
        4, batch_capacity, probe, deliverPacket, env->worker_buffer_pool, kDeviceFragmentReassemble);
}

static void testOpaqueModePersistsAcrossGenerations(test_env_t *env)
{
    reader_probe_t           probe = {0};
    device_reader_session_t *first = createSession(env, &probe, 1);
    device_reader_session_t *other = createSession(env, &probe, 1);
    require(first->opaque_flow_mode == kDeviceOpaqueFlowPrefix && other->opaque_flow_mode == kDeviceOpaqueFlowPrefix,
            "new reader sessions did not default to prefix");
    const device_opaque_flow_mode_t modes[] = {kDeviceOpaqueFlowPeer, kDeviceOpaqueFlowSpread, kDeviceOpaqueFlowPrefix};
    for (unsigned i = 0; i < ARRAY_SIZE(modes); ++i)
    {
        deviceReaderSessionSetOpaqueFlowMode(first, modes[i]);
        for (unsigned generation = 0; generation < 2; ++generation)
        {
            require(deviceReaderSessionBegin(first) != 0, "mode fixture failed to start a generation");
            require(first->opaque_flow_mode == modes[i] && other->opaque_flow_mode == kDeviceOpaqueFlowPrefix,
                    "reader generation changed its mode or another device's mode");
            deviceReaderSessionEnd(first);
        }
    }
    deviceReaderSessionUnref(other);
    deviceReaderSessionUnref(first);
}

static void resetCapturedMessages(void)
{
    memoryZero(captured_messages, sizeof(captured_messages));
    captured_message_count = 0;
    fail_post              = false;
    tracked_reuse_pool     = NULL;
    tracked_reuse_buffer   = NULL;
    tracked_reuse_count    = 0;
}

static void deliverMessage(unsigned int index)
{
    captured_message_t *message  = &captured_messages[index];
    worker_t            receiver = {.wid = message->wid, .loop = getWorkerLoop(message->wid)};
    message->callback(&receiver, message->arg1, message->arg2, message->arg3);
}

static void cleanupMessage(unsigned int index)
{
    captured_message_t *message = &captured_messages[index];
    message->cleanup(message->arg1, message->arg2, message->arg3, kWorkerMessageCancelQuiesced);
}

static void *deliverFirstMessageRoutine(void *userdata)
{
    discard userdata;
    testWorkerBindWID(0);
    deliverMessage(0);
    testWorkerUnbindWID();
    return NULL;
}

static void waitForEndWaitFlag(const atomic_bool *flag, const char *message)
{
    const uint64_t deadline_us = getHRTimeUs() + UINT64_C(2000000);
    while (! atomicLoadExplicit(flag, memory_order_acquire))
    {
        require(getHRTimeUs() < deadline_us, message);
        YIELD_THREAD();
    }
}

static void waitForSecondEndWaitHook(const end_wait_probe_t *probe, const char *message)
{
    const uint64_t deadline_us = getHRTimeUs() + UINT64_C(2000000);
    while (! atomicLoadExplicit(&probe->second_hook_entered, memory_order_acquire))
    {
        require(! atomicLoadExplicit(&probe->completed, memory_order_acquire),
                "reader-session EndWait completed before its second non-quiesced observation");
        require(getHRTimeUs() < deadline_us, message);
        YIELD_THREAD();
    }
}

static void readerSessionEndWaitYieldHook(device_reader_session_t *session, void *context)
{
    end_wait_probe_t *probe = context;
    require(session == probe->session, "reader EndWait seam reported the wrong session");
    const unsigned int hook_call = atomicAddExplicit(&probe->hook_calls, 1, memory_order_relaxed);
    if (hook_call == 0)
    {
        atomicStoreExplicit(&probe->first_hook_entered, true, memory_order_release);
        waitForEndWaitFlag(&probe->first_hook_release, "reader-session EndWait first hook was never released");
        return;
    }
    if (hook_call == 1)
    {
        atomicStoreExplicit(&probe->second_hook_entered, true, memory_order_release);
        waitForEndWaitFlag(&probe->second_hook_release, "reader-session EndWait second hook was never released");
        return;
    }
    require(false, "reader-session EndWait hook ran more than twice while the test held admission");
}

static void *endWaitRoutine(void *userdata)
{
    end_wait_probe_t *probe = userdata;
    deviceReaderSessionEndWait(probe->session);
    atomicStoreExplicit(&probe->completed, true, memory_order_release);
    return NULL;
}

static void testQueuedCleanupOutlivesDeviceReference(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createSession(env, &probe, 1);

    tracked_session            = session;
    tracked_message_pool       = session->message_pool;
    tracked_session_free_count = 0;
    tracked_pool_destroy_count = 0;

    deviceReaderSessionBegin(session);
    sbuf_t *buf = sbufCreate(64);
    deviceReaderSessionPost(session, 0, &buf, 1);
    require(captured_message_count == 1, "singleton post did not queue exactly one message");
    require(atomicLoadExplicit(&session->refcount, memory_order_acquire) == 2,
            "posting did not retain the reader session");

    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
    require(tracked_session_free_count == 0 && tracked_pool_destroy_count == 0,
            "dropping the device reference destroyed a queued-message session");

    cleanupMessage(0);
    require(tracked_session_free_count == 1, "queued cleanup did not free the session exactly once");
    require(tracked_pool_destroy_count == 1, "queued cleanup did not destroy the message pool exactly once");

    tracked_session      = NULL;
    tracked_message_pool = NULL;
}

static void testClosedAndStaleDeliveriesAreDropped(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createSession(env, &probe, 1);
    deviceReaderSessionBegin(session);

    sbuf_t *closed_buf = bufferpoolGetSmallBuffer(env->worker_buffer_pool);
    sbuf_t *stale_buf  = bufferpoolGetSmallBuffer(env->worker_buffer_pool);
    deviceReaderSessionPost(session, 0, &closed_buf, 1);
    deviceReaderSessionPost(session, 0, &stale_buf, 1);
    require(captured_message_count == 2, "singleton posts did not queue both deliveries");

    deviceReaderSessionEnd(session);
    deliverMessage(0);
    require(probe.delivered == 0, "a closed-session message reached the device");

    deviceReaderSessionBegin(session);
    deliverMessage(1);
    require(probe.delivered == 0, "a stale-generation message reached the device");

    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

static void testSingleAndBatchedMessagesRoundTrip(test_env_t *env)
{
    const uint16_t capacities[] = {1, 4};
    for (unsigned int capacity_index = 0; capacity_index < ARRAY_SIZE(capacities); capacity_index++)
    {
        resetCapturedMessages();
        reader_probe_t           probe    = {0};
        const uint16_t           capacity = capacities[capacity_index];
        device_reader_session_t *session  = createSession(env, &probe, capacity);
        sbuf_t                  *bufs[4];

        for (uint16_t i = 0; i < capacity; i++)
        {
            bufs[i] = bufferpoolGetSmallBuffer(env->worker_buffer_pool);
        }

        deviceReaderSessionBegin(session);
        deviceReaderSessionPost(session, 0, bufs, capacity);
        require(captured_message_count == 1, "round-trip post did not queue exactly one message");
        deliverMessage(0);
        require(probe.delivered == capacity, "round-trip delivery lost a single or batched buffer");

        deviceReaderSessionEnd(session);
        deviceReaderSessionUnref(session);
    }
}

static void testFailedPostBalancesReference(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createSession(env, &probe, 1);
    deviceReaderSessionBegin(session);

    fail_post   = true;
    sbuf_t *buf = sbufCreate(64);
    deviceReaderSessionPost(session, 0, &buf, 1);
    require(captured_message_count == 0, "a failed post remained queued");
    require(atomicLoadExplicit(&session->refcount, memory_order_acquire) == 1,
            "a failed post leaked or over-released its session reference");

    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
    fail_post = false;
}

static void testTrackedSingletonSettlement(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createSession(env, &probe, 1);
    require(deviceReaderSessionBegin(session) != 0, "failed to begin tracked singleton session");

    sbuf_t *buf = makeCompletePacket(session, env->worker_buffer_pool, 30001);
    require(deviceReaderSessionPost(session, 0, &buf, 1), "tracked singleton post was unexpectedly refused");
    require(captured_message_count == 1, "tracked singleton did not queue a message");
    deliverMessage(0);
    require(probe.delivered == 1, "normalized packet was not delivered");
    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

static void testOversizedBatchIsRejectedAndRecycled(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createSession(env, &probe, 1);
    sbuf_t                  *bufs[2] = {
        bufferpoolGetSmallBuffer(env->worker_buffer_pool),
        bufferpoolGetSmallBuffer(env->worker_buffer_pool),
    };

    tracked_reuse_pool  = env->worker_buffer_pool;
    tracked_reuse_count = 0;
    deviceReaderSessionBegin(session);
    deviceReaderSessionPost(session, 0, bufs, ARRAY_SIZE(bufs));
    tracked_reuse_pool = NULL;

    require(captured_message_count == 0, "an oversized batch was queued");
    require(tracked_reuse_count == ARRAY_SIZE(bufs), "an oversized batch did not recycle every buffer");
    require(atomicLoadExplicit(&session->refcount, memory_order_acquire) == 1,
            "an oversized batch changed the reader-session reference count");

    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

static void closeAndJoinEnteredDelivery(device_reader_session_t *session, reader_probe_t *probe,
                                        pthread_t delivery_thread)
{
    deviceReaderSessionEndRequest(session);
    require(! quiescenceGateIsActive(&session->delivery_gate), "reader EndRequest left delivery admission open");
    require(! quiescenceGateIsClosedAndQuiesced(&session->delivery_gate),
            "reader EndRequest quiesced while a delivery callback was still active");

    end_wait_probe_t end_probe = {.session = session};
    pthread_t        end_thread;
    deviceReaderSessionInstallEndWaitYieldHook(readerSessionEndWaitYieldHook, &end_probe);
    require(pthread_create(&end_thread, NULL, endWaitRoutine, &end_probe) == 0,
            "failed to create reader-session end thread");
    waitForEndWaitFlag(&end_probe.first_hook_entered, "reader-session EndWait did not enter its first hook");
    require(! atomicLoadExplicit(&end_probe.completed, memory_order_acquire),
            "reader-session EndWait returned during active delivery");
    require(! quiescenceGateIsClosedAndQuiesced(&session->delivery_gate),
            "reader EndWait first observation saw a quiesced gate during active delivery");

    atomicStoreExplicit(&end_probe.first_hook_release, true, memory_order_release);
    waitForSecondEndWaitHook(&end_probe, "reader-session EndWait did not make a second observation");
    require(! atomicLoadExplicit(&end_probe.completed, memory_order_acquire),
            "reader-session EndWait returned at its second active-delivery observation");
    require(! quiescenceGateIsClosedAndQuiesced(&session->delivery_gate),
            "reader EndWait second observation saw a quiesced gate during active delivery");

    atomicStoreExplicit(&probe->release_delivery, true, memory_order_release);
    require(pthread_join(delivery_thread, NULL) == 0, "failed to join blocking delivery thread");
    require(quiescenceGateIsClosedAndQuiesced(&session->delivery_gate),
            "reader delivery did not quiesce before releasing EndWait's second hook");
    atomicStoreExplicit(&end_probe.second_hook_release, true, memory_order_release);
    require(pthread_join(end_thread, NULL) == 0, "failed to join reader-session end thread");
    deviceReaderSessionInstallEndWaitYieldHook(NULL, NULL);
    require(atomicLoadExplicit(&end_probe.completed, memory_order_acquire),
            "reader-session EndWait did not complete after delivery left");
}

static void testEndWaitsForEnteredDelivery(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t probe = {
        .block_delivery = true,
    };
    device_reader_session_t *session = createSession(env, &probe, 1);
    require(deviceReaderSessionBegin(session) != 0, "failed to begin blocking reader session");

    sbuf_t *buf = bufferpoolGetSmallBuffer(env->worker_buffer_pool);
    deviceReaderSessionPost(session, 0, &buf, 1);

    pthread_t delivery_thread;
    testWorkerUnbindWID();
    require(pthread_create(&delivery_thread, NULL, deliverFirstMessageRoutine, NULL) == 0,
            "failed to create blocking delivery thread");
    waitForEndWaitFlag(&probe.delivery_entered, "blocking reader delivery did not enter");

    closeAndJoinEnteredDelivery(session, &probe, delivery_thread);
    testWorkerBindWID(0);
    deviceReaderSessionUnref(session);
}

static void testTrackedEnvelopeStaleAfterReopenIsRejected(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createSession(env, &probe, 1);
    require(deviceReaderSessionBegin(session) != 0, "failed to begin tracked stale-generation session");

    sbuf_t *buf = makeCompletePacket(session, env->worker_buffer_pool, 30002);
    require(deviceReaderSessionPost(session, 0, &buf, 1), "tracked stale-generation post was unexpectedly refused");
    require(captured_message_count == 1, "tracked stale-generation singleton was not queued");

    deviceReaderSessionEnd(session);
    require(deviceReaderSessionBegin(session) != 0, "failed to reopen tracked stale-generation session");
    deliverMessage(0);
    require(probe.delivered == 0, "stale tracked envelope reached the device after reopen");

    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

static void testReferenceOverflowFailsBeforeWrap(test_env_t *env)
{
#if defined(OS_UNIX)
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createSession(env, &probe, 1);
    atomicStoreRelaxed(&session->refcount, W_ATOMIC_UINT_VALUE_MAX);

    const pid_t child = fork();
    require(child >= 0, "failed to fork reader-reference overflow test");
    if (child == 0)
    {
        deviceReaderSessionRef(session);
        _Exit(0);
    }

    int status;
    require(waitpid(child, &status, 0) == child, "failed to wait for reader-reference overflow child");
    require(WIFEXITED(status) && WEXITSTATUS(status) != 0,
            "reader-reference overflow returned or wrapped instead of aborting");

    atomicStoreRelaxed(&session->refcount, 1);
    deviceReaderSessionUnref(session);
#else
    discard env;
#endif
}

static void requireOutputBudgetEmpty(const device_reader_session_t *session)
{
    require(atomic_load_explicit(&session->output_charge, memory_order_acquire) == 0,
            "output budget leaked allocation charge");
    require(atomic_load_explicit(&session->output_packets, memory_order_acquire) == 0,
            "output budget leaked packet count");
}

static void requireOutputWake(device_reader_session_t *session)
{
    const int fd = deviceReaderSessionOutputWakeFd(session);
    require(fd >= 0, "configured output budget lacks a wake descriptor");
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    require(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN), "settlement did not wake the blocked reader");
    deviceReaderSessionDrainOutputWake(session);
    pfd.revents = 0;
    require(poll(&pfd, 1, 0) == 0, "output wake was not fully drained");
}

static void testOutputBudgetStalledDeliveryAndCancellation(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createSession(env, &probe, 1);
    buffer_pool_fit_t        fit;
    require(bufferpoolQueryBestFit(env->worker_buffer_pool, 64, 0, &fit), "failed to query output packet charge");
    const size_t charge = fit.allocation_charge;
    require(deviceReaderSessionConfigureOutputBudget(session, 2 * charge, 2), "failed to configure output budget");
    require(deviceReaderSessionBegin(session) != 0, "failed to begin budgeted reader session");

    for (unsigned int i = 0; i < 2; ++i)
    {
        require(deviceReaderSessionTryReserveOutput(session, charge), "failed to reserve initial output packet");
        sbuf_t *buf = bufferpoolGetBestFit(env->worker_buffer_pool, 64, 0);
        require(sbufGetAllocationCharge(buf) == charge, "pre-allocation charge did not match actual buffer");
        require(deviceReaderSessionPostReserved(session, 0, &buf, &charge, 1, NULL), "initial budgeted post failed");
    }
    require(atomic_load_explicit(&session->output_charge, memory_order_acquire) == 2 * charge,
            "stalled messages exceeded or lost the output charge budget");
    require(atomic_load_explicit(&session->output_packets, memory_order_acquire) == 2,
            "stalled messages exceeded or lost the output packet budget");
    require(! deviceReaderSessionTryReserveOutput(session, charge), "stalled worker did not backpressure the reader");

    cleanupMessage(0);
    requireOutputWake(session);
    require(deviceReaderSessionTryReserveOutput(session, charge), "cancelled delivery did not return one credit");
    sbuf_t *third = bufferpoolGetBestFit(env->worker_buffer_pool, 64, 0);
    require(deviceReaderSessionPostReserved(session, 0, &third, &charge, 1, NULL), "post after credit return failed");
    require(! deviceReaderSessionTryReserveOutput(session, charge), "repeated output exceeded the bounded budget");

    deliverMessage(1);
    requireOutputWake(session);
    deliverMessage(2);
    require(probe.delivered == 2, "budgeted delivery count was incorrect");
    requireOutputBudgetEmpty(session);
    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

static void testOutputBudgetLocalAndRejectedSettlement(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createSession(env, &probe, 1);
    buffer_pool_fit_t        fit;
    require(bufferpoolQueryBestFit(env->worker_buffer_pool, 64, 0, &fit), "failed to query output packet charge");
    const size_t charge = fit.allocation_charge;
    require(deviceReaderSessionConfigureOutputBudget(session, 3 * charge, 1),
            "failed to configure packet-count budget");
    require(deviceReaderSessionBegin(session) != 0, "failed to begin packet-count budget session");
    require(deviceReaderSessionTryReserveOutput(session, charge), "failed to reserve local output");
    require(! deviceReaderSessionTryReserveOutput(session, charge), "packet-count budget allowed a second output");
    deviceReaderSessionReleaseOutput(session, charge);
    requireOutputWake(session);
    requireOutputBudgetEmpty(session);

    require(deviceReaderSessionTryReserveOutput(session, charge), "failed to reserve refused-post output");
    sbuf_t *buf = bufferpoolGetBestFit(env->worker_buffer_pool, 64, 0);
    fail_post   = true;
    require(! deviceReaderSessionPostReserved(session, 0, &buf, &charge, 1, NULL),
            "refused budgeted post reported acceptance");
    fail_post = false;
    requireOutputBudgetEmpty(session);
    require(atomic_load_explicit(&session->refcount, memory_order_acquire) == 1,
            "refused budgeted post leaked the session reference");

    require(deviceReaderSessionTryReserveOutput(session, charge), "failed to reserve stale-generation output");
    buf = bufferpoolGetBestFit(env->worker_buffer_pool, 64, 0);
    require(deviceReaderSessionPostReserved(session, 0, &buf, &charge, 1, NULL), "stale-generation setup post failed");
    deviceReaderSessionEnd(session);
    require(deviceReaderSessionBegin(session) != 0, "failed to reopen budgeted session");
    deliverMessage(0);
    require(probe.delivered == 0, "stale budgeted delivery reached the device");
    requireOutputBudgetEmpty(session);
    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

static void testOutputBudgetCancellationOutlivesDevice(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createSession(env, &probe, 1);
    buffer_pool_fit_t        fit;
    require(bufferpoolQueryBestFit(env->worker_buffer_pool, 64, 0, &fit), "failed to query output packet charge");
    const size_t charge = fit.allocation_charge;
    require(deviceReaderSessionConfigureOutputBudget(session, charge, 1), "failed to configure retained budget");
    require(deviceReaderSessionBegin(session) != 0, "failed to begin retained budget session");
    require(deviceReaderSessionTryReserveOutput(session, charge), "failed to reserve retained output");
    sbuf_t *buf = bufferpoolGetBestFit(env->worker_buffer_pool, 64, 0);
    require(deviceReaderSessionPostReserved(session, 0, &buf, &charge, 1, NULL), "failed to queue retained output");

    tracked_session            = session;
    tracked_message_pool       = session->message_pool;
    tracked_session_free_count = 0;
    tracked_pool_destroy_count = 0;
    deviceReaderSessionEnd(session);
    deviceReaderSessionRetireProducerBuffers(session);
    deviceReaderSessionUnref(session);
    require(tracked_session_free_count == 0, "queued output did not retain its budget and session");
    cleanupMessage(0);
    require(tracked_session_free_count == 1 && tracked_pool_destroy_count == 1,
            "queued output cancellation did not settle and destroy its session once");
    tracked_session      = NULL;
    tracked_message_pool = NULL;
}

static void testPreparedOutputRunsOnlyOnLiveWorkerDelivery(test_env_t *env, bool fifo)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {.check_prepare_order = true};
    device_reader_session_t *session = createSession(env, &probe, 2);
    buffer_pool_fit_t        fit;
    require(bufferpoolQueryBestFit(env->worker_buffer_pool, 64, 0, &fit), "failed to query prepared output charge");
    const size_t charge = fit.allocation_charge;
    require(deviceReaderSessionConfigureOutputBudget(session, 2 * charge, 2),
            "failed to configure prepared output budget");
    if (fifo)
        require(deviceReaderSessionEnableWorkerQueue(session), "failed to enable prepared output FIFO");
    require(deviceReaderSessionBegin(session) != 0, "failed to begin prepared output session");
    active_prepare_probe   = &probe;
    active_prepare_session = session;

    sbuf_t      *bufs[2];
    const size_t charges[2] = {charge, charge};
    for (unsigned int i = 0; i < ARRAY_SIZE(bufs); ++i)
    {
        require(deviceReaderSessionTryReserveOutput(session, charge), "failed to reserve prepared output");
        bufs[i] = bufferpoolGetBestFit(env->worker_buffer_pool, 64, 0);
        sbufSetLength(bufs[i], 1);
        ((uint8_t *) sbufGetMutablePtr(bufs[i]))[0] = 0x5A;
    }
    testWorkerUnbindWID();
    require(deviceReaderSessionPostReserved(session, 0, bufs, charges, 2, prepareReaderOutput),
            "prepared output batch was refused");
    require(probe.prepared == 0 && probe.delivered == 0, "prepared output ran during producer-side posting");
    testWorkerBindWID(0);
    deliverMessage(0);
    require(probe.prepared == 2 && probe.delivered == 2, "worker did not prepare both batched outputs in order");
    requireOutputBudgetEmpty(session);

    require(deviceReaderSessionTryReserveOutput(session, charge), "failed to reserve stale prepared output");
    sbuf_t *buf = bufferpoolGetBestFit(env->worker_buffer_pool, 64, 0);
    sbufSetLength(buf, 1);
    ((uint8_t *) sbufGetMutablePtr(buf))[0] = 0x5A;
    require(deviceReaderSessionPostReserved(session, 0, &buf, &charge, 1, prepareReaderOutput),
            "failed to queue stale prepared output");
    deviceReaderSessionEnd(session);
    require(deviceReaderSessionBegin(session) != 0, "failed to reopen prepared output session");
    deliverMessage(1);
    require(probe.prepared == 2 && probe.delivered == 2, "stale generation ran output preparation");
    requireOutputBudgetEmpty(session);

    require(deviceReaderSessionTryReserveOutput(session, charge), "failed to reserve cancelled prepared output");
    buf = bufferpoolGetBestFit(env->worker_buffer_pool, 64, 0);
    sbufSetLength(buf, 1);
    ((uint8_t *) sbufGetMutablePtr(buf))[0] = 0x5A;
    require(deviceReaderSessionPostReserved(session, 0, &buf, &charge, 1, prepareReaderOutput),
            "failed to queue cancelled prepared output");
    cleanupMessage(2);
    require(probe.prepared == 2 && probe.delivered == 2, "cancelled output ran preparation");
    requireOutputBudgetEmpty(session);

    require(deviceReaderSessionTryReserveOutput(session, charge), "failed to reserve refused prepared output");
    buf = bufferpoolGetBestFit(env->worker_buffer_pool, 64, 0);
    sbufSetLength(buf, 1);
    ((uint8_t *) sbufGetMutablePtr(buf))[0] = 0x5A;
    fail_post                               = true;
    require(! deviceReaderSessionPostReserved(session, 0, &buf, &charge, 1, prepareReaderOutput),
            "refused prepared output reported acceptance");
    fail_post = false;
    require(probe.prepared == 2 && probe.delivered == 2, "refused output ran preparation");
    requireOutputBudgetEmpty(session);

    active_prepare_probe   = NULL;
    active_prepare_session = NULL;
    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

/* Generic work models an aggregate that stays at the queue head while its
 * bounded worker steps execute. TUN-specific segment bytes are checked by the
 * Linux lifetime fixture; this fixture exercises FIFO and ownership settlement. */
typedef struct worker_work_probe_s
{
    unsigned int steps;
    unsigned int target_steps;
    unsigned int cleanups;
    uint32_t     step_bytes;
    wid_t        target_wid;
    const unsigned int *required_deliveries;
    unsigned int        expected_deliveries;
} worker_work_probe_t;

static bool stepWorkerWork(device_reader_session_t *session, void *context, wid_t wid,
                           device_reader_work_budget_t *budget)
{
    worker_work_probe_t *probe = context;
    require(wid == probe->target_wid && currentThreadOwnsWorker(wid),
            "aggregate work ran outside its selected event worker");
    require(atomic_load_explicit(&session->output_charge, memory_order_acquire) > 0 &&
                atomic_load_explicit(&session->output_packets, memory_order_acquire) >= 2,
            "aggregate work ran without its retained input and output allowance");
    if (probe->required_deliveries != NULL)
        require(*probe->required_deliveries == probe->expected_deliveries,
                "worker work overtook an unfinished ordinary FIFO batch");
    require(probe->steps < probe->target_steps && probe->cleanups == 0,
            "aggregate work ran after completion or cleanup");
    const uint32_t bytes = probe->step_bytes != 0 ? probe->step_bytes : 1;
    if (budget->bytes < bytes)
    {
        return false;
    }
    require(budget->packets > 0, "aggregate work ran without callback packet capacity");
    --budget->packets;
    budget->bytes -= bytes;
    return ++probe->steps == probe->target_steps;
}

static void cleanupWorkerWork(void *context)
{
    worker_work_probe_t *probe = context;
    require(++probe->cleanups == 1, "aggregate work cleanup ran more than once");
}

static device_reader_session_t *createWorkerQueueSession(test_env_t *env, reader_probe_t *probe)
{
    device_reader_session_t *session = createSession(env, probe, 4);
    require(deviceReaderSessionConfigureOutputBudget(session, 1024 * 1024, 8),
            "failed to configure worker-queue budget");
    require(deviceReaderSessionEnableWorkerQueue(session), "failed to enable ordered worker queue");
    require(deviceReaderSessionBegin(session) != 0, "failed to begin ordered worker queue");
    return session;
}

static bool postWorkerWork(device_reader_session_t *session, worker_work_probe_t *probe)
{
    const size_t charge = 256;
    require(deviceReaderSessionTryReserveWork(session, charge, 2), "failed to reserve aggregate work");
    return deviceReaderSessionPostWork(session, probe->target_wid, probe, stepWorkerWork, cleanupWorkerWork, charge, 2);
}

static void deliverWorkerQueueMessage(unsigned int index)
{
    captured_message_t *message = &captured_messages[index];
    testWorkerBindWID(message->wid);
    worker_t receiver = {.wid = message->wid,
                         .loop =
                             getCurrentWorker()->loop != NULL ? getCurrentWorker()->loop : getWorkerLoop(message->wid)};
    message->callback(&receiver, message->arg1, message->arg2, message->arg3);
    testWorkerBindWID(0);
}

static sbuf_t *makeOrderedPacket(uint32_t length, uint32_t id)
{
    sbuf_t *buf = sbufCreate(length);
    sbufSetLength(buf, length);
    PUT_BE32(sbufGetMutablePtr(buf), id);
    return buf;
}

static void requireWorkerQueueSettled(device_reader_session_t *session)
{
    requireOutputBudgetEmpty(session);
    require(atomicLoadRelaxed(&session->refcount) == 1 && session->worker_queues[0].head == NULL &&
                session->worker_queues[0].tail == NULL && ! session->worker_queues[0].scheduled,
            "settled ordinary FIFO retained a message, token, or session reference");
}

static void testOrdinaryBatchConcurrentCloseAndReopen(test_env_t *env)
{
    /* The lifecycle thread closes while the owner is inside packet one. In
     * the second case the byte quantum preserves an old tail across reopen. */
    for (unsigned int retain_tail = 0; retain_tail < 2; ++retain_tail)
    {
        resetCapturedMessages();
        reader_probe_t           probe   = {.block_delivery = true, .check_packet_order = true};
        device_reader_session_t *session = createWorkerQueueSession(env, &probe);
        sbuf_t                  *packets[3];
        size_t                   total_charge = 0;
        for (unsigned int i = 0; i < ARRAY_SIZE(packets); ++i)
        {
            packets[i] = makeOrderedPacket(retain_tail && i < 2 ? 140000 : 64, i);
            total_charge += sbufGetAllocationCharge(packets[i]);
        }
        const size_t first_charge = sbufGetAllocationCharge(packets[0]);
        require(deviceReaderSessionTryPost(session, 0, packets, ARRAY_SIZE(packets)) == kDeviceReaderPostAccepted &&
                    captured_message_count == 1 && atomicLoadRelaxed(&session->refcount) == 3,
                "three-buffer closure fixture did not retain one message and one drain token");

        pthread_t delivery_thread;
        testWorkerUnbindWID();
        require(pthread_create(&delivery_thread, NULL, deliverFirstMessageRoutine, NULL) == 0,
                "failed to create batched FIFO delivery thread");
        waitForEndWaitFlag(&probe.delivery_entered, "batched FIFO delivery did not enter its first packet");
        closeAndJoinEnteredDelivery(session, &probe, delivery_thread);
        testWorkerBindWID(0);
        require(probe.delivered == 1 && probe.next_packet_id == 1,
                "closing a batched FIFO admitted a later packet through its first packet's gate");

        if (retain_tail)
        {
            device_reader_message_t *head = session->worker_queues[0].head;
            require(captured_message_count == 2 && head != NULL && head->count == 3 && head->consumed == 1 &&
                        atomicLoadRelaxed(&session->refcount) == 3 &&
                        atomicLoadRelaxed(&session->output_packets) == 2 &&
                        atomicLoadRelaxed(&session->output_charge) == total_charge - first_charge,
                    "byte-limited closure lost the old tail, its exact credits, or token ownership");
            require(deviceReaderSessionBegin(session) != 0 &&
                        head->generation != atomicLoadRelaxed(&session->generation),
                    "failed to reopen with an old ordinary batch tail");
            atomicStoreRelaxed(&probe.block_delivery, false);
            probe.next_packet_id = 3;
            sbuf_t *fresh        = makeOrderedPacket(64, 3);
            require(deviceReaderSessionTryPost(session, 0, &fresh, 1) == kDeviceReaderPostAccepted &&
                        captured_message_count == 2 && atomicLoadRelaxed(&session->refcount) == 4,
                    "new generation bypassed the retained FIFO token");
            deliverWorkerQueueMessage(1);
            require(probe.delivered == 2 && probe.next_packet_id == 4,
                    "stale ordinary tail entered the reopened generation or blocked fresh output");
        }
        else
        {
            require(captured_message_count == 1, "closed small ordinary batch scheduled an unnecessary continuation");
        }
        requireWorkerQueueSettled(session);
        deviceReaderSessionEnd(session);
        deviceReaderSessionUnref(session);
    }
}

static void testOrdinaryBatchPartialHeadAndQuanta(test_env_t *env)
{
    const unsigned int counts[] = {257, 3};
    const unsigned int first[]  = {256, 1};
    for (unsigned int test = 0; test < ARRAY_SIZE(counts); ++test)
    {
        resetCapturedMessages();
        reader_probe_t probe = {
            .check_packet_order = true, .work_required_after = counts[test], .expected_work_steps = 1};
        worker_work_probe_t work = {
            .target_steps = 1, .required_deliveries = &probe.delivered, .expected_deliveries = counts[test]};
        probe.required_work_steps = &work.steps;
        packet_batch_probe_t batches;
        initializePacketBatchProbe(&batches, &probe);
        probe.packet_batch               = &batches;
        device_reader_session_t *session = createSession(env, &probe, (uint16_t) counts[test]);
        require(deviceReaderSessionConfigureOutputBudget(session, 1024 * 1024, 512) &&
                    deviceReaderSessionEnableWorkerQueue(session) && deviceReaderSessionBegin(session) != 0,
                "failed to configure ordinary FIFO quantum fixture");

        sbuf_t *packets[257];
        size_t  prefix_charge = 0;
        for (unsigned int i = 0; i < counts[test]; ++i)
        {
            packets[i] = makeOrderedPacket(test == 1 && i < 2 ? 140000 : 64, i);
            if (i < first[test])
                prefix_charge += sbufGetAllocationCharge(packets[i]);
        }
        require(deviceReaderSessionTryPost(session, 0, packets, counts[test]) == kDeviceReaderPostAccepted &&
                    postWorkerWork(session, &work),
                "ordinary batch or its following work was refused");
        sbuf_t *last = makeOrderedPacket(64, counts[test]);
        require(deviceReaderSessionTryPost(session, 0, &last, 1) == kDeviceReaderPostAccepted &&
                    captured_message_count == 1 && atomicLoadRelaxed(&session->refcount) == 5,
                "mixed ordinary/work FIFO scheduled more than one token");
        device_reader_message_t *head            = session->worker_queues[0].head;
        const size_t             retained_charge = atomicLoadRelaxed(&session->output_charge);
        deliverWorkerQueueMessage(0);
        require(probe.delivered == first[test] && work.steps == 0 && work.cleanups == 0 &&
                    captured_message_count == 2 && session->worker_queues[0].head == head &&
                    head->consumed == first[test] && atomicLoadRelaxed(&session->refcount) == 5 &&
                    atomicLoadRelaxed(&session->output_packets) == counts[test] + 3 - first[test] &&
                    atomicLoadRelaxed(&session->output_charge) == retained_charge - prefix_charge,
                "ordinary FIFO quantum lost its partial head, exact charges, references, or ordering");
        for (unsigned int i = 0; i < ARRAY_SIZE(batches.entries); ++i)
            require(batches.entries[i].begins == 1 && batches.entries[i].ends == 1 &&
                        batches.entries[i].delivered[0] == first[test],
                    "ordinary batch failed to flush packet participants before its continuation");

        deliverWorkerQueueMessage(1);
        require(probe.delivered == counts[test] + 1 && probe.next_packet_id == counts[test] + 1 && work.steps == 1 &&
                    work.cleanups == 1 && captured_message_count == 2,
                "partial ordinary head or trailing work/packet lost FIFO order");
        for (unsigned int i = 0; i < ARRAY_SIZE(batches.entries); ++i)
            require(batches.entries[i].begins == 2 && batches.entries[i].ends == 2 &&
                        batches.entries[i].delivered[1] == counts[test] + 1 - first[test],
                    "ordinary and work entries split or leaked their shared packet scope");
        requireWorkerQueueSettled(session);
        deviceReaderSessionEnd(session);
        deviceReaderSessionUnref(session);
    }
}

static void testOrdinaryBatchPrefixCancellation(test_env_t *env)
{
    for (unsigned int delayed = 0; delayed < 2; ++delayed)
    {
        resetCapturedMessages();
        reader_probe_t           probe   = {.check_packet_order = true};
        device_reader_session_t *session = createWorkerQueueSession(env, &probe);
        worker_work_probe_t      work    = {.target_steps = 1};
        sbuf_t *packets[3] = {makeOrderedPacket(140000, 0), makeOrderedPacket(140000, 1), makeOrderedPacket(64, 2)};
        require(deviceReaderSessionTryPost(session, 0, packets, ARRAY_SIZE(packets)) == kDeviceReaderPostAccepted &&
                    postWorkerWork(session, &work),
                "failed to queue ordinary prefix-cancellation fixture");
        sbuf_t *last = makeOrderedPacket(64, 3);
        require(deviceReaderSessionTryPost(session, 0, &last, 1) == kDeviceReaderPostAccepted,
                "failed to queue packet after cancellable ordinary batch");
        tracked_session            = session;
        tracked_message_pool       = session->message_pool;
        tracked_session_free_count = 0;
        tracked_pool_destroy_count = 0;
        fail_post                  = ! delayed;
        deliverWorkerQueueMessage(0);
        fail_post = false;
        require(probe.delivered == 1 && probe.next_packet_id == 1 && work.steps == 0,
                "prefix cancellation delivered its retained suffix or trailing work");
        if (delayed)
        {
            require(captured_message_count == 2 && session->worker_queues[0].head->consumed == 1 &&
                        atomicLoadRelaxed(&session->refcount) == 5 && atomicLoadRelaxed(&session->output_packets) == 5,
                    "delayed cancellation lost the partial ordinary message");
            deviceReaderSessionEnd(session);
            deviceReaderSessionRetireProducerBuffers(session);
            deviceReaderSessionUnref(session);
            require(tracked_session_free_count == 0 && tracked_pool_destroy_count == 0,
                    "device release destroyed an ordinary suffix retained by its message/token");
            testWorkerUnbindWID();
            cleanupMessage(1);
            testWorkerBindWID(0);
        }
        else
        {
            require(captured_message_count == 1, "refused continuation remained queued");
            requireWorkerQueueSettled(session);
            deviceReaderSessionEnd(session);
            deviceReaderSessionUnref(session);
        }
        require(work.cleanups == 1 && tracked_session_free_count == 1 && tracked_pool_destroy_count == 1,
                "ordinary prefix cancellation failed to settle message, work, token, or session exactly once");
        tracked_session      = NULL;
        tracked_message_pool = NULL;
    }
}

static void testOrdinaryBatchStopAtLoopCheckpoint(test_env_t *env)
{
    resetCapturedMessages();
    worker_t *worker = getCurrentWorker();
    wloop_t  *loop   = wloopCreate(0, env->worker_buffer_pool, worker->wid);
    require(loop != NULL, "failed to create checkpoint fixture loop");
    master_pool_t             *wio_master   = masterpoolCreateWithCapacity(16);
    threadsafe_generic_pool_t *wio_pools[2] = {
        threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(wio_master, sizeof(wio_t), 16), NULL};
    GSTATE.shortcut_wios_pools = wio_pools;
    worker->loop               = loop;
    mutexInit(&worker->control_mutex);
    workerMessagesInit(worker);
    require(workerMessagesOpenAdmission(worker), "could not open worker message admission");
    use_real_worker_messages = true;

    reader_probe_t       probe = {.check_packet_order = true, .stop_loop = loop};
    packet_batch_probe_t batches;
    initializePacketBatchProbe(&batches, &probe);
    probe.packet_batch                 = &batches;
    device_reader_session_t *session   = createWorkerQueueSession(env, &probe);
    sbuf_t                  *packets[] = {makeOrderedPacket(64, 0), makeOrderedPacket(64, 1), makeOrderedPacket(64, 2)};
    /* Packet zero requests loop stop. The following packets and work step
     * fit the admitted quantum. Only the last packet needs a continuation. */
    worker_work_probe_t work = {.target_steps        = 1,
                                .step_bytes          = kDeviceReaderWorkerByteQuantum - 3 * 64,
                                .required_deliveries = &probe.delivered,
                                .expected_deliveries = 3};
    require(deviceReaderSessionTryPost(session, 0, packets, ARRAY_SIZE(packets)) == kDeviceReaderPostAccepted &&
                postWorkerWork(session, &work),
            "failed to enqueue the checkpoint batch and work");
    sbuf_t *last = makeOrderedPacket(64, 3);
    require(deviceReaderSessionTryPost(session, 0, &last, 1) == kDeviceReaderPostAccepted,
            "failed to enqueue the continuation packet");
    require(wloopProcessEvents(loop, 0) > 0 && wloopQuiesceRequested(loop) && ! wloopIsQuiescing(loop),
            "the first packet did not request stop inside the admitted loop turn");
    require(probe.delivered == 3 && work.steps == 1 && work.cleanups == 1 && session->worker_queues[0].scheduled &&
                atomicLoadRelaxed(&session->output_packets) == 1,
            "a mid-turn loop stop interrupted the admitted quantum or lost its continuation");
    for (unsigned int i = 0; i < ARRAY_SIZE(batches.entries); ++i)
        require(batches.entries[i].begins == 1 && batches.entries[i].ends == 1 && batches.entries[i].delivered[0] == 3,
                "the admitted quantum did not flush its packet batch");

    require(wloopProcessEvents(loop, 0) == 0 && wloopIsQuiescing(loop),
            "the next checkpoint did not close loop admission");
    workerMessagesCleanupPending(worker);
    require(probe.delivered == 3, "the deferred packet ran after its loop checkpoint closed");
    requireWorkerQueueSettled(session);
    use_real_worker_messages = false;
    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
    workerMessagesDestroy(worker);
    mutexDestroy(&worker->control_mutex);
    wloopDestroy(&loop);
    GSTATE.shortcut_wios_pools = NULL;
    threadsafegenericpoolDestroy(wio_pools[0]);
    masterpoolMakeEmpty(wio_master);
    masterpoolDestroy(wio_master);
}

static void testWorkerQueueContinuationAndOrdinaryFifo(test_env_t *env)
{
    resetCapturedMessages();
    worker_work_probe_t      first   = {.target_steps = 3, .target_wid = 0};
    worker_work_probe_t      other   = {.target_steps = 1, .target_wid = 1};
    reader_probe_t           probe   = {.required_work_steps = &first.steps, .expected_work_steps = 3};
    device_reader_session_t *session = createWorkerQueueSession(env, &probe);
    require(postWorkerWork(session, &first), "first aggregate work was refused");
    require(postWorkerWork(session, &other), "other-worker aggregate work was refused");
    sbuf_t *ordinary = bufferpoolGetSmallBuffer(env->worker_buffer_pool);
    require(deviceReaderSessionPost(session, 0, &ordinary, 1), "ordinary packet behind aggregate was refused");
    require(captured_message_count == 2 && first.steps == 0 && other.steps == 0,
            "posting expanded work or scheduled duplicate FIFO drain tokens");
    const size_t retained_charge = atomic_load_explicit(&session->output_charge, memory_order_acquire);
    require(retained_charge > 512 && atomic_load_explicit(&session->output_packets, memory_order_acquire) == 5,
            "ordinary backlog was not included in the aggregate queue budget");
    require(! deviceReaderSessionTryReserveWork(session, 128, 4),
            "stalled workers exceeded the aggregate packet budget");

    deliverWorkerQueueMessage(0);
    require(first.steps == 1 && first.cleanups == 0 && probe.delivered == 0,
            "one drain callback did not yield after one bounded aggregate step");
    require(atomic_load_explicit(&session->output_charge, memory_order_acquire) == retained_charge,
            "partial aggregate released its ownership reservation");
    deliverWorkerQueueMessage(1);
    require(other.steps == 1 && other.cleanups == 1 && first.steps == 1,
            "unfinished aggregate prevented another worker from progressing");
    for (unsigned int i = 2; i < captured_message_count; ++i)
    {
        deliverWorkerQueueMessage(i);
    }
    require(first.steps == 3 && first.cleanups == 1 && probe.delivered == 1,
            "continuation failed to finish aggregate and its following ordinary packet");
    requireOutputBudgetEmpty(session);
    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

static void testWorkerQueueBatchesCompletedAggregates(test_env_t *env)
{
    /* Small records share one callback, but combined packet and byte limits
     * still force a continuation. This also catches yielding once per record. */
    const unsigned int counts[]          = {3, 257, 2};
    const uint32_t     sizes[]           = {100, 100, 140000};
    const unsigned int first_completed[] = {3, 256, 1};
    for (unsigned int test = 0; test < ARRAY_SIZE(counts); ++test)
    {
        resetCapturedMessages();
        reader_probe_t           probe   = {0};
        device_reader_session_t *session = createSession(env, &probe, 4);
        require(deviceReaderSessionConfigureOutputBudget(session, 1024 * 1024, 1024) &&
                    deviceReaderSessionEnableWorkerQueue(session) && deviceReaderSessionBegin(session) != 0,
                "failed to initialize aggregate batching fixture");
        worker_work_probe_t work[257] = {0};
        for (unsigned int i = 0; i < counts[test]; ++i)
        {
            work[i].target_steps = 1;
            work[i].step_bytes   = sizes[test];
            require(postWorkerWork(session, &work[i]), "small aggregate admission failed");
        }
        sbuf_t *ordinary = bufferpoolGetSmallBuffer(env->worker_buffer_pool);
        sbufSetLength(ordinary, 100);
        require(deviceReaderSessionPost(session, 0, &ordinary, 1), "trailing ordinary admission failed");
        require(captured_message_count == 1, "aggregate admission scheduled duplicate drain tokens");
        deliverWorkerQueueMessage(0);
        for (unsigned int i = 0; i < counts[test]; ++i)
        {
            const unsigned int expected = i < first_completed[test] ? 1 : 0;
            require(work[i].steps == expected && work[i].cleanups == expected,
                    "callback failed to batch small work or exceeded its combined quantum");
        }
        require(probe.delivered == (test == 0 ? 1U : 0U),
                "ordinary packet overtook work or failed to share remaining callback capacity");
        require(captured_message_count == (test == 0 ? 1U : 2U),
                "FIFO scheduled an unnecessary continuation or failed to yield at its bound");
        if (test != 0)
        {
            deliverWorkerQueueMessage(1);
        }
        require(probe.delivered == 1 && captured_message_count == (test == 0 ? 1U : 2U),
                "continuation failed to drain the remaining aggregate and ordinary packet");
        requireOutputBudgetEmpty(session);
        deviceReaderSessionEnd(session);
        deviceReaderSessionUnref(session);
    }
}

static void testWorkerQueueStaleContinuationAndRefusal(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createWorkerQueueSession(env, &probe);
    worker_work_probe_t      stale   = {.target_steps = 3};
    require(postWorkerWork(session, &stale), "stale aggregate setup failed");
    deliverWorkerQueueMessage(0);
    require(stale.steps == 1 && captured_message_count == 2, "aggregate failed to retain continuation");
    deviceReaderSessionEnd(session);
    require(deviceReaderSessionBegin(session) != 0, "failed to reopen queue with stale continuation");
    worker_work_probe_t fresh = {.target_steps = 1};
    require(postWorkerWork(session, &fresh), "fresh generation aggregate was refused");
    for (unsigned int i = 1; i < captured_message_count; ++i)
    {
        deliverWorkerQueueMessage(i);
    }
    require(stale.steps == 1 && stale.cleanups == 1 && fresh.steps == 1 && fresh.cleanups == 1,
            "stale continuation reached new generation or blocked new work");
    requireOutputBudgetEmpty(session);

    worker_work_probe_t refused = {.target_steps = 1};
    fail_post                   = true;
    require(! postWorkerWork(session, &refused), "initial queue refusal reported acceptance");
    fail_post = false;
    require(refused.steps == 0 && refused.cleanups == 1, "refused work ran or lost its cleanup");
    requireOutputBudgetEmpty(session);

    worker_work_probe_t cancelled = {.target_steps = 3};
    const unsigned int  next      = captured_message_count;
    require(postWorkerWork(session, &cancelled), "continuation-refusal setup failed");
    sbuf_t *ordinary = bufferpoolGetSmallBuffer(env->worker_buffer_pool);
    require(deviceReaderSessionPost(session, 0, &ordinary, 1), "continuation-refusal ordinary setup failed");
    fail_post = true;
    deliverWorkerQueueMessage(next);
    fail_post = false;
    require(cancelled.steps == 1 && cancelled.cleanups == 1 && probe.delivered == 0,
            "refused continuation ran later output or leaked pending FIFO ownership");
    requireOutputBudgetEmpty(session);
    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

static void testWorkerQueueCancellationOutlivesDevice(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createWorkerQueueSession(env, &probe);
    worker_work_probe_t      work    = {.target_steps = 3};
    require(postWorkerWork(session, &work), "retained aggregate setup failed");
    deliverWorkerQueueMessage(0);
    sbuf_t *ordinary = bufferpoolGetSmallBuffer(env->worker_buffer_pool);
    require(deviceReaderSessionPost(session, 0, &ordinary, 1), "retained ordinary setup failed");
    tracked_session            = session;
    tracked_message_pool       = session->message_pool;
    tracked_session_free_count = 0;
    tracked_pool_destroy_count = 0;
    deviceReaderSessionEnd(session);
    deviceReaderSessionRetireProducerBuffers(session);
    deviceReaderSessionUnref(session);
    require(tracked_session_free_count == 0, "partial aggregate failed to retain its session");
    testWorkerUnbindWID();
    cleanupMessage(1);
    testWorkerBindWID(0);
    require(work.steps == 1 && work.cleanups == 1 && probe.delivered == 0,
            "foreign cancellation delivered work or failed to settle retained input");
    require(tracked_session_free_count == 1 && tracked_pool_destroy_count == 1,
            "foreign cancellation failed to destroy the retired session exactly once");
    tracked_session      = NULL;
    tracked_message_pool = NULL;
}

typedef struct ordinary_wait_probe_s
{
    device_reader_session_t *session;
    buffer_pool_t           *reader_pool;
    atomic_bool              completed;
    bool                     accepted;
} ordinary_wait_probe_t;

static void *postOrdinaryWhileFull(void *context)
{
    ordinary_wait_probe_t *probe = context;
    require(! currentThreadIsWorker(), "ordinary producer fixture unexpectedly owns an event worker");
    sbuf_t *buf = bufferpoolGetSmallBuffer(probe->reader_pool);
    sbufSetLength(buf, 64);
    probe->accepted = deviceReaderSessionPost(probe->session, 0, &buf, 1);
    atomic_store_explicit(&probe->completed, true, memory_order_release);
    return NULL;
}

static void testWorkerQueueStopWakesOrdinaryCapacityWait(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           delivered   = {0};
    buffer_pool_t           *reader_pool = bufferpoolCreate(env->large_master,
                                                  env->medium_master,
                                                  env->small_master,
                                                  4,
                                                  8192,
                                                  MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                                  4096,
                                                  8192,
                                                  8192);
    device_reader_session_t *session =
        deviceReaderSessionCreate(4, 1, &delivered, deliverPacket, reader_pool, kDeviceFragmentReassemble);
    require(deviceReaderSessionConfigureOutputBudget(session, 1024 * 1024, 2) &&
                deviceReaderSessionEnableWorkerQueue(session) && deviceReaderSessionBegin(session) != 0,
            "failed to initialize ordinary capacity-wait fixture");
    worker_work_probe_t aggregate = {.target_steps = 3};
    require(postWorkerWork(session, &aggregate), "failed to fill ordinary capacity-wait budget");
    tracked_reuse_pool             = reader_pool;
    ordinary_wait_probe_t producer = {.session = session, .reader_pool = reader_pool};
    pthread_t             thread;
    require(pthread_create(&thread, NULL, postOrdinaryWhileFull, &producer) == 0,
            "failed to start blocked ordinary producer");
    waitForEndWaitFlag(&session->output_waiting, "ordinary producer never waited for aggregate capacity");
    require(! atomic_load_explicit(&producer.completed, memory_order_acquire) && captured_message_count == 1 &&
                atomic_load_explicit(&session->output_packets, memory_order_acquire) == 2,
            "ordinary producer exceeded budget instead of waiting behind stalled worker");

    deviceReaderSessionEndRequest(session);
    waitForEndWaitFlag(&producer.completed, "stop did not wake ordinary capacity waiter");
    require(pthread_join(thread, NULL) == 0, "failed to join stopped ordinary producer");
    deviceReaderSessionEndWait(session);
    require(! producer.accepted && tracked_reuse_count == 1 && delivered.delivered == 0,
            "stopped ordinary post was accepted, delivered, or failed to recycle exactly once");
    tracked_reuse_pool = NULL;
    cleanupMessage(0);
    require(aggregate.steps == 0 && aggregate.cleanups == 1,
            "stopping ordinary capacity wait incorrectly ran or lost retained aggregate");
    requireOutputBudgetEmpty(session);
    bufferpoolResetThreadOwnership(reader_pool);
    deviceReaderSessionRetireProducerBuffers(session);
    deviceReaderSessionUnref(session);
    bufferpoolDestroy(reader_pool);
}

static void recordCapacityNotification(void *context)
{
    atomic_uint *notifications = context;
    atomicAddExplicit(notifications, 1, memory_order_relaxed);
}

typedef struct capacity_notify_probe_s
{
    device_reader_session_t *session;
    atomic_bool              entered;
    atomic_bool              release;
} capacity_notify_probe_t;

static void blockCapacityNotification(void *context)
{
    capacity_notify_probe_t *probe = context;
    atomicStoreExplicit(&probe->entered, true, memory_order_release);
    waitForEndWaitFlag(&probe->release, "capacity notification was never released");
}

static void *releaseCapacityFromForeignThread(void *context)
{
    capacity_notify_probe_t *probe = context;
    deviceReaderSessionReleaseWork(probe->session, 256, 1);
    return NULL;
}

static void testEndWaitQuiescesCapacityNotification(test_env_t *env)
{
    reader_probe_t           delivered = {0};
    device_reader_session_t *session   = createSession(env, &delivered, 1);
    capacity_notify_probe_t  notify    = {.session = session};
    require(deviceReaderSessionConfigureOutputBudget(session, 256, 1), "failed to configure notification fixture");
    deviceReaderSessionConfigureCapacityNotify(session, blockCapacityNotification, &notify);
    require(deviceReaderSessionBegin(session) != 0 && deviceReaderSessionTryReserveWork(session, 256, 1) &&
                ! deviceReaderSessionTryReserveWork(session, 256, 1),
            "failed to arm capacity notification");
    pthread_t release_thread;
    require(pthread_create(&release_thread, NULL, releaseCapacityFromForeignThread, &notify) == 0,
            "failed to create foreign capacity release thread");
    waitForEndWaitFlag(&notify.entered, "foreign capacity notification never entered");
    deviceReaderSessionEndRequest(session);
    end_wait_probe_t end_probe = {.session = session};
    pthread_t        end_thread;
    deviceReaderSessionInstallEndWaitYieldHook(readerSessionEndWaitYieldHook, &end_probe);
    require(pthread_create(&end_thread, NULL, endWaitRoutine, &end_probe) == 0,
            "failed to create notification end thread");
    waitForEndWaitFlag(&end_probe.first_hook_entered, "EndWait failed to wait for active notification");
    atomicStoreExplicit(&end_probe.first_hook_release, true, memory_order_release);
    waitForSecondEndWaitHook(&end_probe, "EndWait failed to keep waiting for active notification");
    require(! atomicLoadExplicit(&end_probe.completed, memory_order_acquire),
            "EndWait returned before the capacity callback quiesced");
    atomicStoreExplicit(&notify.release, true, memory_order_release);
    require(pthread_join(release_thread, NULL) == 0, "failed to join capacity release thread");
    atomicStoreExplicit(&end_probe.second_hook_release, true, memory_order_release);
    require(pthread_join(end_thread, NULL) == 0, "failed to join notification end thread");
    deviceReaderSessionInstallEndWaitYieldHook(NULL, NULL);
    requireOutputBudgetEmpty(session);
    deviceReaderSessionUnref(session);
}

static void testNonblockingBatchCapacityAndRetainedOwnership(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe         = {0};
    device_reader_session_t *session       = createSession(env, &probe, 2);
    atomic_uint              notifications = 0;
    sbuf_t                  *bufs[2]       = {sbufCreate(64), sbufCreate(64)};
    const size_t             charge        = sbufGetAllocationCharge(bufs[0]);
    require(deviceReaderSessionConfigureOutputBudget(session, 2 * charge, 2) &&
                deviceReaderSessionEnableWorkerQueue(session),
            "failed to configure nonblocking batch fixture");
    deviceReaderSessionConfigureCapacityNotify(session, recordCapacityNotification, &notifications);
    require(deviceReaderSessionBegin(session) != 0, "failed to begin nonblocking batch fixture");
    require(deviceReaderSessionTryReserveWork(session, charge, 1), "failed to occupy batch capacity");
    sbufSetLength(bufs[0], 1);
    sbufSetLength(bufs[1], 1);
    sbufWriteUI8(bufs[0], 11);
    sbufWriteUI8(bufs[1], 22);
    require(deviceReaderSessionTryPost(session, 0, bufs, 2) == kDeviceReaderPostCapacity,
            "full device budget did not retain the whole batch");
    require(sbufReadUI8(bufs[0]) == 11 && sbufReadUI8(bufs[1]) == 22 && captured_message_count == 0 &&
                atomicLoadRelaxed(&session->output_charge) == charge &&
                atomicLoadRelaxed(&session->output_packets) == 1,
            "capacity refusal changed buffers, partially reserved, or queued part of the batch");
    /* A second producer can fit while the first producer's larger batch waits. */
    require(deviceReaderSessionTryReserveWork(session, charge, 1), "second producer failed to use remaining credit");
    deviceReaderSessionReleaseWork(session, charge, 1);
    require(atomicLoadRelaxed(&notifications) == 1,
            "successful second producer cleared the first producer's capacity notification");
    deviceReaderSessionReleaseWork(session, charge, 1);
    require(deviceReaderSessionTryPost(session, 0, bufs, 2) == kDeviceReaderPostAccepted,
            "whole batch did not resume after capacity returned");
    require(captured_message_count == 1, "nonblocking batch scheduled duplicate FIFO tokens");
    deliverWorkerQueueMessage(0);
    require(probe.delivered == 2, "resumed batch lost buffers");
    requireOutputBudgetEmpty(session);

    sbuf_t *late = sbufCreate(64);
    require(deviceReaderSessionTryPost(session, 0, &late, 1) == kDeviceReaderPostAccepted,
            "failed to queue late-cancellation packet");
    require(! deviceReaderSessionTryReserveWork(session, 2 * charge, 2), "failed to arm late capacity notification");
    deviceReaderSessionEnd(session);
    testWorkerUnbindWID();
    cleanupMessage(1);
    late = sbufCreate(64);
    require(deviceReaderSessionTryPost(session, 0, &late, 1) == kDeviceReaderPostClosed,
            "closed nonblocking session accepted a packet");
    testWorkerBindWID(0);
    require(atomicLoadRelaxed(&notifications) == 1, "late cancellation called a retired capacity notification context");
    requireOutputBudgetEmpty(session);
    deviceReaderSessionUnref(session);
}

typedef struct normal_post_probe_s
{
    device_reader_session_t *session;
    sbuf_t                  *buf;
} normal_post_probe_t;

static void postFromNormalCallback(void *context)
{
    normal_post_probe_t *probe = context;
    require(deviceReaderSessionTryPost(probe->session, 0, &probe->buf, 1) == kDeviceReaderPostAccepted,
            "normal callback packet was refused");
}

static void testSameWorkerPostsKeepExistingFifo(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createSession(env, &probe, 2);
    require(deviceReaderSessionConfigureOutputBudget(session, 1024 * 1024, 8) &&
                deviceReaderSessionEnableWorkerQueue(session),
            "failed to configure same-worker FIFO fixture");
    require(deviceReaderSessionBegin(session) != 0, "failed to begin same-worker FIFO fixture");
    wloop_t *loop = wloopCreate(0, env->worker_buffer_pool, 0);
    require(loop != NULL, "failed to create normal callback loop");
    getCurrentWorker()->loop      = loop;
    normal_post_probe_t post      = {.session = session, .buf = sbufCreate(64)};
    require(wloopInvokeNormalCallback(loop, postFromNormalCallback, &post), "normal callback was refused");
    require(probe.delivered == 0 && captured_message_count == 1, "same-worker packet bypassed its deferred owner FIFO");
    deliverWorkerQueueMessage(0);
    require(probe.delivered == 1, "same-worker packet was not delivered by its owner FIFO");

    worker_work_probe_t work = {.target_steps = 2};
    require(postWorkerWork(session, &work), "failed to queue preceding worker work");
    probe.required_work_steps = &work.steps;
    probe.expected_work_steps = 2;
    post.buf                  = sbufCreate(64);
    require(wloopInvokeNormalCallback(loop, postFromNormalCallback, &post), "ordered normal callback was refused");
    require(probe.delivered == 1 && captured_message_count == 2,
            "same-worker packet overtook already-scheduled work or scheduled another FIFO token");
    deliverWorkerQueueMessage(1);
    require(work.steps == 1 && probe.delivered == 1 && captured_message_count == 3,
            "unfinished aggregate lost priority over same-worker input");
    deliverWorkerQueueMessage(2);
    require(work.steps == 2 && probe.delivered == 2, "FIFO failed to resume deferred same-worker input");

    probe.required_work_steps = NULL;
    post.buf                  = sbufCreate(64);
    postFromNormalCallback(&post);
    require(probe.delivered == 2 && captured_message_count == 4,
            "worker identity alone bypassed normal callback scheduling");
    deliverWorkerQueueMessage(3);
    requireOutputBudgetEmpty(session);
    getCurrentWorker()->loop = NULL;
    wloopDestroy(&loop);
    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

typedef struct burst_post_probe_s
{
    device_reader_session_t *session;
    reader_probe_t          *delivered;
    worker_work_probe_t     *head_work;
    unsigned int             packets;
    uint32_t                 packet_length;
    wid_t                    target_wid;
    bool                     close_before_end;
    bool                     refuse_continuation;
    bool                     check_capacity;
} burst_post_probe_t;

static void postFromReceiveBurst(void *context)
{
    burst_post_probe_t   *probe = context;
    device_reader_burst_t burst;
    require(deviceReaderSessionTryBeginBurst(probe->session, getCurrentWorker(), &burst),
            "admitted worker could not begin its receive burst");
    const unsigned int delivered_before = probe->delivered->delivered;
    const unsigned int messages_before  = captured_message_count;
    if (probe->head_work != NULL)
        require(postWorkerWork(probe->session, probe->head_work), "burst aggregate admission failed");
    for (unsigned int i = 0; i < probe->packets; ++i)
    {
        sbuf_t *buf = sbufCreate(probe->packet_length);
        sbufSetLength(buf, probe->packet_length);
        require(deviceReaderSessionTryPost(probe->session, probe->target_wid, &buf, 1) == kDeviceReaderPostAccepted,
                "receive burst packet admission failed");
        require(probe->delivered->delivered == delivered_before,
                "same-worker packet was delivered before its explicit receive burst ended");
    }
    if (probe->check_capacity)
    {
        sbuf_t *retained = sbufCreate(probe->packet_length);
        sbufSetLength(retained, 1);
        sbufWriteUI8(retained, 0xa5);
        require(deviceReaderSessionTryPost(probe->session, 0, &retained, 1) == kDeviceReaderPostCapacity &&
                    sbufReadUI8(retained) == 0xa5,
                "burst capacity refusal lost caller ownership or changed its retained packet");
        sbufDestroy(retained);
    }
    require(captured_message_count == messages_before + (probe->target_wid != 0 ? 1U : 0U),
            "same-worker receive burst posted a drain token before its boundary");
    if (probe->close_before_end)
        deviceReaderSessionEndRequest(probe->session);
    fail_post = probe->refuse_continuation;
    deviceReaderSessionEndBurst(&burst);
    fail_post = false;
}

static void testReceiveBurstBoundsAndSettlement(test_env_t *env)
{
    /* One bounded inline drain replaces the self-notification, while packet,
     * byte, oversized-singleton and refused-continuation rules stay intact. */
    const unsigned int counts[]  = {6, 257, 2, 1, 257};
    const uint32_t     lengths[] = {100, 100, 140000, 280000, 100};
    const unsigned int first[]   = {6, 256, 1, 1, 256};
    for (unsigned int test = 0; test < ARRAY_SIZE(counts); ++test)
    {
        resetCapturedMessages();
        reader_probe_t           delivered = {0};
        device_reader_session_t *session   = createSession(env, &delivered, 1);
        require(deviceReaderSessionConfigureOutputBudget(session, 1024 * 1024, 512) &&
                    deviceReaderSessionEnableWorkerQueue(session) && deviceReaderSessionBegin(session) != 0,
                "failed to configure bounded receive-burst fixture");
        wloop_t *loop = wloopCreate(0, env->worker_buffer_pool, 0);
        require(loop != NULL, "failed to create receive-burst callback loop");
        getCurrentWorker()->loop      = loop;
        burst_post_probe_t burst      = {.session             = session,
                                         .delivered           = &delivered,
                                         .packets             = counts[test],
                                         .packet_length       = lengths[test],
                                         .refuse_continuation = test == 4};
        require(wloopInvokeNormalCallback(loop, postFromReceiveBurst, &burst), "receive-burst callback was refused");
        const bool continuation = first[test] != counts[test] && ! burst.refuse_continuation;
        require(delivered.delivered == first[test] && captured_message_count == (continuation ? 1U : 0U),
                "receive burst exceeded its quantum or sent an unnecessary self-notification");
        for (unsigned int i = 0; i < captured_message_count; ++i)
            deliverWorkerQueueMessage(i);
        require(delivered.delivered == (burst.refuse_continuation ? first[test] : counts[test]),
                "receive-burst continuation lost a packet or ran after synchronous refusal");
        requireOutputBudgetEmpty(session);
        require(atomicLoadRelaxed(&session->refcount) == 1, "receive burst leaked its drain-token session reference");
        getCurrentWorker()->loop = NULL;
        wloopDestroy(&loop);
        deviceReaderSessionEnd(session);
        deviceReaderSessionUnref(session);
    }
}

static void testReceiveBurstPreservesQueuedAndForeignWork(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           delivered = {0};
    device_reader_session_t *session   = createWorkerQueueSession(env, &delivered);
    wloop_t                 *loop      = wloopCreate(0, env->worker_buffer_pool, 0);
    require(loop != NULL, "failed to create ordered receive-burst loop");
    getCurrentWorker()->loop      = loop;
    worker_work_probe_t work      = {.target_steps = 2};
    require(postWorkerWork(session, &work), "failed to queue work preceding the receive burst");
    delivered.required_work_steps = &work.steps;
    delivered.expected_work_steps = 2;
    burst_post_probe_t burst      = {.session = session, .delivered = &delivered, .packets = 1, .packet_length = 100};
    require(wloopInvokeNormalCallback(loop, postFromReceiveBurst, &burst), "ordered receive burst was refused");
    require(work.steps == 0 && delivered.delivered == 0 && captured_message_count == 1,
            "receive burst stole an existing queued token or overtook older aggregate work");
    deliverWorkerQueueMessage(0);
    require(work.steps == 1 && delivered.delivered == 0 && captured_message_count == 2,
            "receive burst bypassed an unfinished aggregate head");
    deliverWorkerQueueMessage(1);
    require(work.steps == 2 && work.cleanups == 1 && delivered.delivered == 1,
            "queued aggregate continuation lost the trailing burst packet");

    worker_work_probe_t local_work = {.target_steps = 2};
    delivered.required_work_steps  = &local_work.steps;
    burst.head_work                = &local_work;
    require(wloopInvokeNormalCallback(loop, postFromReceiveBurst, &burst), "local aggregate burst was refused");
    require(local_work.steps == 1 && delivered.delivered == 1 && captured_message_count == 3,
            "inline receive burst failed to retain and reschedule its unfinished aggregate head");
    deliverWorkerQueueMessage(2);
    require(local_work.steps == 2 && local_work.cleanups == 1 && delivered.delivered == 2,
            "inline aggregate continuation lost FIFO priority over its burst packet");

    delivered.required_work_steps = NULL;
    burst.head_work               = NULL;
    burst.target_wid              = 1;
    require(wloopInvokeNormalCallback(loop, postFromReceiveBurst, &burst), "foreign-target burst was refused");
    require(delivered.delivered == 2 && captured_message_count == 4 && captured_messages[3].wid == 1,
            "receive burst ran a foreign worker inline or lost its queued notification");
    deliverWorkerQueueMessage(3);
    require(delivered.delivered == 3, "foreign receive-burst packet was not delivered on its target worker");
    requireOutputBudgetEmpty(session);
    getCurrentWorker()->loop = NULL;
    wloopDestroy(&loop);
    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

static void testReceiveBurstCapacityAndClosedGeneration(test_env_t *env)
{
    resetCapturedMessages();
    reader_probe_t           delivered = {0};
    device_reader_session_t *session   = createSession(env, &delivered, 1);
    require(deviceReaderSessionConfigureOutputBudget(session, 1024 * 1024, 1) &&
                deviceReaderSessionEnableWorkerQueue(session) && deviceReaderSessionBegin(session) != 0,
            "failed to configure closing receive-burst fixture");
    wloop_t *loop = wloopCreate(0, env->worker_buffer_pool, 0);
    require(loop != NULL, "failed to create closing receive-burst loop");
    getCurrentWorker()->loop = loop;
    device_reader_burst_t inactive;
    require(! deviceReaderSessionTryBeginBurst(session, getCurrentWorker(), &inactive),
            "worker identity alone admitted an inline receive burst");
    burst_post_probe_t burst = {.session          = session,
                                .delivered        = &delivered,
                                .packets          = 1,
                                .packet_length    = 100,
                                .close_before_end = true,
                                .check_capacity   = true};
    require(wloopInvokeNormalCallback(loop, postFromReceiveBurst, &burst), "closing receive burst was refused");
    require(delivered.delivered == 0 && captured_message_count == 0,
            "closed receive burst delivered stale input or queued an unnecessary token");
    requireOutputBudgetEmpty(session);
    require(atomicLoadRelaxed(&session->refcount) == 1, "closed receive burst retained its session reference");
    deviceReaderSessionEnd(session);
    require(deviceReaderSessionBegin(session) != 0, "settled receive burst prevented the session from reopening");
    burst.close_before_end = false;
    burst.check_capacity   = false;
    require(wloopInvokeNormalCallback(loop, postFromReceiveBurst, &burst), "reopened receive burst was refused");
    require(delivered.delivered == 1 && captured_message_count == 0,
            "reopened receive burst retained stale queue ownership");
    requireOutputBudgetEmpty(session);
    getCurrentWorker()->loop = NULL;
    wloopDestroy(&loop);
    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

static void testGenericPacketBatchParticipants(test_env_t *env)
{
    reader_probe_t       reader = {0};
    packet_batch_probe_t probe;
    initializePacketBatchProbe(&probe, &reader);
    require(! packetBatchJoin(&probe.entries[0].participant), "participant joined without a packet scope");
    packet_batch_t batch;
    packetBatchBegin(&batch);
    packetBatchEnd(&batch);
    require(probe.entries[0].begins == 0 && probe.entries[1].begins == 0,
            "empty packet scope activated unrelated consumers");
    packetBatchBegin(&batch);
    for (unsigned int i = 0; i < ARRAY_SIZE(probe.entries); ++i)
    {
        require(packetBatchJoin(&probe.entries[i].participant), "packet scope refused a new participant");
        require(! packetBatchJoin(&probe.entries[i].participant), "packet scope admitted the same participant twice");
    }
    packetBatchEnd(&batch);
    require(probe.entries[0].ends == 1 && probe.entries[1].ends == 1 &&
                ! packetBatchJoin(&probe.entries[0].participant),
            "packet scope lost a participant or remained active after ending");

    /* Both the FIFO and legacy message path expose the same bounded scope.
     * Participants join lazily on delivery and can rejoin the next quantum. */
    const unsigned int counts[]  = {257, 2, 1};
    const uint32_t     lengths[] = {100, 140000, 280000};
    const unsigned int first[]   = {256, 1, 1};
    for (unsigned int fifo = 0; fifo < 2; ++fifo)
    {
        for (unsigned int test = 0; test < ARRAY_SIZE(counts); ++test)
        {
            resetCapturedMessages();
            reader = (reader_probe_t) {0};
            initializePacketBatchProbe(&probe, &reader);
            reader.packet_batch              = &probe;
            device_reader_session_t *session = createSession(env, &reader, 512);
            if (fifo)
                require(deviceReaderSessionConfigureOutputBudget(session, 1024 * 1024, 512) &&
                            deviceReaderSessionEnableWorkerQueue(session),
                        "failed to configure packet scope FIFO");
            require(deviceReaderSessionBegin(session) != 0, "failed to begin packet scope fixture");
            sbuf_t *packets[257];
            for (unsigned int i = 0; i < counts[test]; ++i)
            {
                packets[i] = sbufCreate(lengths[test]);
                sbufSetLength(packets[i], lengths[test]);
            }
            require(deviceReaderSessionPost(session, 0, packets, counts[test]), "packet scope post failed");
            require(probe.entries[0].begins == 0 && reader.delivered == 0 && captured_message_count == 1,
                    "packet scope began before queued delivery");
            for (unsigned int i = 0; i < captured_message_count; ++i)
                deliverWorkerQueueMessage(i);
            const unsigned int quanta = counts[test] == first[test] ? 1 : 2;
            for (unsigned int i = 0; i < ARRAY_SIZE(probe.entries); ++i)
            {
                packet_batch_entry_t *entry = &probe.entries[i];
                require(entry->begins == quanta && entry->ends == quanta && entry->delivered[0] == first[test] &&
                            (quanta == 1 || entry->delivered[1] == counts[test] - first[test]),
                        "packet scope lost a participant, callback order, or packet/byte quantum boundary");
            }
            require(reader.delivered == counts[test], "packet scope lost a delivered packet");
            requireOutputBudgetEmpty(session);
            deviceReaderSessionEnd(session);
            deviceReaderSessionUnref(session);
        }
    }
}

typedef struct concurrent_reserve_probe_s
{
    device_reader_session_t *session;
    atomic_bool             *start;
} concurrent_reserve_probe_t;

static void *reserveFromConcurrentProducer(void *context)
{
    concurrent_reserve_probe_t *probe = context;
    waitForEndWaitFlag(probe->start, "concurrent budget test did not start");
    for (unsigned int i = 0; i < 2000; ++i)
    {
        while (! deviceReaderSessionTryReserveWork(probe->session, 256, 2))
            YIELD_THREAD();
        require(atomicLoadRelaxed(&probe->session->output_charge) == 256 &&
                    atomicLoadRelaxed(&probe->session->output_packets) == 2,
                "concurrent producer exceeded all-or-none device admission");
        deviceReaderSessionReleaseWork(probe->session, 256, 2);
    }
    return NULL;
}

static void testConcurrentProducerBudget(test_env_t *env)
{
    reader_probe_t           probe   = {0};
    device_reader_session_t *session = createSession(env, &probe, 2);
    require(deviceReaderSessionConfigureOutputBudget(session, 256, 2) && deviceReaderSessionBegin(session) != 0,
            "failed to configure concurrent producer budget");
    atomic_bool                start    = false;
    concurrent_reserve_probe_t producer = {.session = session, .start = &start};
    pthread_t                  threads[2];
    for (unsigned int i = 0; i < ARRAY_SIZE(threads); ++i)
        require(pthread_create(&threads[i], NULL, reserveFromConcurrentProducer, &producer) == 0,
                "failed to start concurrent producer");
    atomicStoreExplicit(&start, true, memory_order_release);
    for (unsigned int i = 0; i < ARRAY_SIZE(threads); ++i)
        require(pthread_join(threads[i], NULL) == 0, "failed to join concurrent producer");
    requireOutputBudgetEmpty(session);
    deviceReaderSessionEnd(session);
    deviceReaderSessionUnref(session);
}

/* Exercise the actual nonblocking affinity -> FIFO path with only five
 * ordinary packets. The consumer is held by the captured scheduler, so no
 * network traffic or resource-exhaustion workload is involved. */
static char   overflow_diagnostic[4096];
static size_t overflow_diagnostic_length;

static void captureOverflowDiagnostic(int level, const char *bytes, int length)
{
    discard level;
    if (length <= 0)
        return;
    const size_t copied = min((size_t) length, sizeof(overflow_diagnostic) - overflow_diagnostic_length - 1);
    memoryCopy(overflow_diagnostic + overflow_diagnostic_length, bytes, copied);
    overflow_diagnostic_length += copied;
    overflow_diagnostic[overflow_diagnostic_length] = '\0';
}

static void testBoundedAffinityDispatch(test_env_t *env)
{
    logger_t  *logger       = getInternalLogger();
    const bool owned_logger = logger == NULL;
    if (owned_logger)
    {
        logger = loggerCreate();
        setInternalLogger(logger);
    }
    const logger_handler previous_handler = loggerGetHandle(logger);
    loggerSetHandler(logger, captureOverflowDiagnostic);
    for (unsigned int mode = 0; mode < 3; ++mode)
    {
        resetCapturedMessages();
        testWorkerBindWID(0);
        reader_probe_t           probe   = {0};
        device_reader_session_t *session = createSession(env, &probe, 4);
        sbuf_t                  *buffers[5];
        for (unsigned int i = 0; i < ARRAY_SIZE(buffers); ++i)
        {
            buffers[i] = bufferpoolGetSmallBuffer(env->worker_buffer_pool);
            memoryZero(sbufGetMutablePtr(buffers[i]), 20);
            sbufSetLength(buffers[i], 20);
            uint8_t *bytes = sbufGetMutablePtr(buffers[i]);
            bytes[0]       = 0x45;
            bytes[8]       = 64;
            bytes[9]       = 253;
            PUT_BE16(bytes + 2, 20);
            PUT_BE32(bytes + 12, 0x0a000001);
            PUT_BE32(bytes + 16, 0xc0000201);
            writeIpv4Checksum(bytes);
        }
        const size_t charge = sbufGetAllocationCharge(buffers[0]);
        /* Exercise packet and allocation-byte ceilings independently, and a
         * legal read buffer larger than the entire configured byte budget. */
        const size_t byte_limit = mode == 0 ? charge * 5 : (mode == 1 ? charge * 2 : charge - 1);
        require(deviceReaderSessionConfigureOutputBudget(session, byte_limit, mode == 0 ? 2 : 5) &&
                    deviceReaderSessionEnableWorkerQueue(session) && deviceReaderSessionBegin(session) != 0,
                "could not configure bounded affinity fixture");
        tracked_reuse_pool = env->worker_buffer_pool;
        deviceReaderDistributeBatchDroppingOverflow(session, buffers, ARRAY_SIZE(buffers));
        if (mode == 0)
        {
            char expected[160];
            snprintf(expected, sizeof(expected), "allocation_limit_bytes=%zu, packet_limit=2", byte_limit);
            require(strstr(overflow_diagnostic, "dropping unadmitted input: device dispatch budget exceeded") != NULL &&
                        strstr(overflow_diagnostic, "last_reason=queue_capacity") != NULL &&
                        strstr(overflow_diagnostic, "last_dropped_dispatch_packets=3") != NULL &&
                        strstr(overflow_diagnostic, "queued_packets_snapshot=2") != NULL &&
                        strstr(overflow_diagnostic, expected) != NULL,
                    "nonblocking dispatch overflow lost drop action, observed remainder, effective limits or snapshot "
                    "label");
        }
        const unsigned int accepted = mode == 2 ? 0 : 2;
        require(atomicLoadRelaxed(&session->output_packets) == accepted &&
                    atomic_load_explicit(&session->output_charge, memory_order_relaxed) == accepted * charge &&
                    tracked_reuse_count == ARRAY_SIZE(buffers) - accepted,
                "bounded affinity did not settle excess packets or exceeded its limit");
        require(probe.delivered == 0 && captured_message_count == (accepted != 0 ? 1U : 0U),
                "bounded affinity blocked or bypassed the queued consumer");
        if (accepted != 0)
        {
            deliverWorkerQueueMessage(0);
            require(probe.delivered == accepted, "admitted affinity packet was lost");
            requireOutputBudgetEmpty(session);
            testWorkerBindWID(0);
            sbuf_t *next = bufferpoolGetSmallBuffer(env->worker_buffer_pool);
            sbufSetLength(next, 0);
            deviceReaderDistributeBatchDroppingOverflow(session, &next, 1);
            require(captured_message_count == 2, "freed capacity did not admit another batch");
            deviceReaderSessionEnd(session);
            testWorkerUnbindWID();
            cleanupMessage(1);
            testWorkerBindWID(0);
            requireOutputBudgetEmpty(session);
            require(probe.delivered == accepted, "closed generation delivered queued input");
        }
        else
            deviceReaderSessionEnd(session);
        tracked_reuse_pool = NULL;
        deviceReaderSessionUnref(session);
    }
    if (owned_logger)
        internaloggerDestroy();
    else
        loggerSetHandler(logger, previous_handler);
}

int main(void)
{
    testCaseSet("device_reader_session_test");
    test_env_t env;
    envSetup(&env);
    testOpaqueModePersistsAcrossGenerations(&env);
    testQueuedCleanupOutlivesDeviceReference(&env);
    testClosedAndStaleDeliveriesAreDropped(&env);
    testSingleAndBatchedMessagesRoundTrip(&env);
    testFailedPostBalancesReference(&env);
    testTrackedSingletonSettlement(&env);
    testOversizedBatchIsRejectedAndRecycled(&env);
    testEndWaitsForEnteredDelivery(&env);
    testTrackedEnvelopeStaleAfterReopenIsRejected(&env);
    testReferenceOverflowFailsBeforeWrap(&env);
    testOutputBudgetStalledDeliveryAndCancellation(&env);
    testOutputBudgetLocalAndRejectedSettlement(&env);
    testOutputBudgetCancellationOutlivesDevice(&env);
    testPreparedOutputRunsOnlyOnLiveWorkerDelivery(&env, false);
    testPreparedOutputRunsOnlyOnLiveWorkerDelivery(&env, true);
    testOrdinaryBatchConcurrentCloseAndReopen(&env);
    testOrdinaryBatchPartialHeadAndQuanta(&env);
    testOrdinaryBatchPrefixCancellation(&env);
    testOrdinaryBatchStopAtLoopCheckpoint(&env);
    testWorkerQueueContinuationAndOrdinaryFifo(&env);
    testWorkerQueueBatchesCompletedAggregates(&env);
    testWorkerQueueStaleContinuationAndRefusal(&env);
    testWorkerQueueCancellationOutlivesDevice(&env);
    testWorkerQueueStopWakesOrdinaryCapacityWait(&env);
    testEndWaitQuiescesCapacityNotification(&env);
    testNonblockingBatchCapacityAndRetainedOwnership(&env);
    testBoundedAffinityDispatch(&env);
    testSameWorkerPostsKeepExistingFifo(&env);
    testReceiveBurstBoundsAndSettlement(&env);
    testReceiveBurstPreservesQueuedAndForeignWork(&env);
    testReceiveBurstCapacityAndClosedGeneration(&env);
    testGenericPacketBatchParticipants(&env);
    testConcurrentProducerBudget(&env);
    envTeardown(&env);
    puts("device reader session tests passed");
    return 0;
}
