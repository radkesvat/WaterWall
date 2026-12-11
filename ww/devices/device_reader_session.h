#pragma once

/*
 * Refcounted lifetime for device-reader messages queued to worker threads.
 */

#include "buffer_pool.h"
#include "devices/device_frag_affinity.h"
#include "devices/device_opaque_flow_mode.h"
#include "master_pool.h"
#include "quiescence_gate.h"
#include "worker.h"

/*
 * Hands one packet to the packet chain. After this callback takes ownership,
 * the packet follows ordinary buffer lifecycle semantics.
 */
typedef void (*DeviceReaderDeliverFn)(void *device, sbuf_t *buf, wid_t wid);

/* Finishes a privately prepared packet on the admitted destination worker,
 * immediately before delivery. It may modify bytes but must not transfer or
 * retain the buffer, call the packet chain, or depend on reader-owned state.
 * It is never invoked for refused, cancelled, or stale-generation messages. */
typedef void (*DeviceReaderPrepareFn)(sbuf_t *buf);

typedef struct device_reader_session_s device_reader_session_t;
struct device_reader_worker_queue_s;

/* A capacity notification may run on any settling thread. It may only post or
 * coalesce producer wakeups, never read a worker-owned queue or pool. EndWait
 * quiesces these calls before the notification context may be reclaimed. */
typedef void (*DeviceReaderCapacityNotifyFn)(void *context);

typedef enum device_reader_post_result_e
{
    kDeviceReaderPostAccepted,
    kDeviceReaderPostCapacity,
    kDeviceReaderPostClosed
} device_reader_post_result_e;

/* Raw producers use the same limits to keep collection within one delivery quantum. */
enum
{
    kDeviceReaderWorkerPacketQuantum = 256,
    kDeviceReaderWorkerByteQuantum   = 256 * 1024
};

/* Remaining delivery work for this FIFO callback, shared across aggregates. */
typedef struct device_reader_work_budget_s
{
    unsigned int packets;
    uint32_t     bytes;
} device_reader_work_budget_t;

/* One bounded step of privately owned work on its selected event worker. Return
 * true when finished; false retains the FIFO head for a later callback. The
 * step consumes the supplied packet/byte budget; completed small work can share
 * this callback with later FIFO entries. The session's delivery gate is held,
 * so the step may call session->deliver. */
typedef bool (*DeviceReaderWorkFn)(device_reader_session_t *session, void *context, wid_t wid,
                                   device_reader_work_budget_t *budget);
/* Frees only context-owned storage; may run on any thread, without admission. */
typedef void (*DeviceReaderWorkCleanupFn)(void *context);

/* Stack-owned, synchronous producer scope. Fields are private to dispatch;
 * callers must not copy an active scope or let it survive its callback. */
typedef struct device_reader_burst_s
{
    struct device_reader_worker_queue_s *queue;
    worker_t                            *worker;
    bool                                 owns_drain;
} device_reader_burst_t;

struct device_reader_session_s
{
    atomic_uint           refcount;
    atomic_uint           generation;
    atomic_bool           producer_admission;
    /* Per-device receive distribution; independent of consumer flow ownership. */
    atomic_u32_t              distribution_next;
    device_opaque_flow_mode_t opaque_flow_mode;
    quiescence_gate_t     delivery_gate;
    master_pool_t        *message_pool;
    uint16_t              batch_capacity;
    void                 *device;
    DeviceReaderDeliverFn deliver;
    buffer_pool_t        *reader_buffer_pool;

    /* Optional device-wide dispatch budget. Concurrent producers may reserve;
     * queued worker deliveries and cancellation may settle on any thread. */
    atomic_size_t output_charge;
    atomic_uint   output_packets;
    atomic_bool   output_waiting;
    size_t        output_charge_limit;
    uint32_t      output_packet_limit;
    int           output_wake_fd;
    wmutex_t                     output_budget_lock;
    quiescence_gate_t            capacity_notify_gate;
    DeviceReaderCapacityNotifyFn capacity_notify;
    void                        *capacity_notify_context;

    /* Optional ordered worker dispatch. Each scheduled lane token owns a
     * session reference until its entire FIFO is drained or cancelled. */
    struct device_reader_worker_queue_s *worker_queues;
    uint16_t                             worker_queue_count;

    /* Reader-owned assembly/raw staging. The mutex serializes generation
     * transitions; only the reader (or the joined-reader lifecycle owner) may
     * access its pool and release retained storage. */
    device_frag_affinity_table_t *frag_affinity;
};

device_reader_session_t *deviceReaderSessionCreate(uint32_t pool_capacity, uint16_t batch_capacity, void *device,
                                                   DeviceReaderDeliverFn deliver, buffer_pool_t *reader_buffer_pool,
                                                   device_fragment_policy_t policy);
void                     deviceReaderSessionRef(device_reader_session_t *session);
void                     deviceReaderSessionUnref(device_reader_session_t *session);

/* Set the resolved receive policy while the session is inactive and quiesced.
 * It remains fixed throughout each admitted generation. New sessions use prefix. */
void deviceReaderSessionSetOpaqueFlowMode(device_reader_session_t *session, device_opaque_flow_mode_t mode);

/*
 * Opens a new delivery generation after the previous reader producer was
 * joined. Generation zero is invalid; zero therefore reports exhaustion or
 * lifecycle misuse and leaves delivery closed.
 */
uint32_t deviceReaderSessionBegin(device_reader_session_t *session);
void     deviceReaderSessionEnd(device_reader_session_t *session);
void     deviceReaderSessionEndRequest(device_reader_session_t *session);
void     deviceReaderSessionEndWait(device_reader_session_t *session);

#ifdef DEVICE_READER_SESSION_TEST_HOOKS
/* Unit-only synchronization seam for deterministic EndWait race coverage. */
typedef void (*DeviceReaderSessionEndWaitYieldHook)(device_reader_session_t *session, void *context);
void deviceReaderSessionInstallEndWaitYieldHook(DeviceReaderSessionEndWaitYieldHook hook, void *context);
#endif

/*
 * Called after End and producer join, and after the reader pool's thread
 * ownership was reset, while that pool is still alive. It returns the staged
 * fragments End deliberately left in place - End runs on the lifecycle thread
 * while the reader still owns the pool, so it must not touch it - and keeps the
 * local poison state a reopened generation needs.
 */
void deviceReaderSessionRetireGenerationBuffers(device_reader_session_t *session);

/*
 * Called after End and producer join, while the device-owned reader pool is
 * still alive. It releases staged fragments and makes delayed final unref safe.
 */
void deviceReaderSessionRetireProducerBuffers(device_reader_session_t *session);

/*
 * Takes ownership of all `count` buffers. Invalid batch sizes are logged and
 * returned to the reader pool instead of overflowing the message allocation.
 * The posting thread must already own a live session reference. A queued
 * message acquires an additional reference and keeps it through delivery or
 * cleanup. Budgeted sessions using capacity callbacks must use TryPost instead.
 */
bool deviceReaderSessionPost(device_reader_session_t *session, wid_t target_wid, sbuf_t **bufs, unsigned int count);

/* Configure once before Begin. A failed configuration leaves the ordinary
 * session usable so optional TUN offload can fall back. The charge limit must
 * accommodate at least one largest possible output allocation. */
bool deviceReaderSessionConfigureOutputBudget(device_reader_session_t *session, size_t max_charge,
                                              uint32_t max_packets);

/* Configure once after OutputBudget and before Begin. Failure leaves the
 * session usable without ordered dispatch. Ordinary Post calls then reserve
 * their actual charges and may wait for capacity on the reader thread. */
bool deviceReaderSessionEnableWorkerQueue(device_reader_session_t *session);

/* Configure before Begin. Notify fans capacity changes out to all producers.
 * Producers publish their waiting flag before trying reservation and clear it
 * on success: notification can race the failed reservation's return. The
 * session closes and quiesces this root. */
void deviceReaderSessionConfigureCapacityNotify(device_reader_session_t *session, DeviceReaderCapacityNotifyFn notify,
                                                void *context);

/* Optional same-worker receive-burst scope. The caller holds a live session
 * reference through EndBurst and must not nest scopes for the same queue.
 * False means this is not the supplied worker's admitted normal callback;
 * ordinary queued delivery remains in effect and EndBurst must not be called.
 * A successful scope defers newly claimed local delivery until EndBurst, which
 * drains one bounded quantum inline. Existing queued tokens and foreign claims
 * keep queued ownership. End every successful scope on every callback exit, without
 * yielding; it can deliver packets and invoke ordinary downstream callbacks. */
bool deviceReaderSessionTryBeginBurst(device_reader_session_t *session, worker_t *worker, device_reader_burst_t *burst);
void deviceReaderSessionEndBurst(device_reader_burst_t *burst);

/* Nonblocking whole-batch admission for worker-owned producers. Capacity
 * refusal retains every buffer; Accepted and Closed transfer/settle every
 * submitted buffer. Closed can also mean the destination refused its drain
 * token while producer admission is open. Check the session and device lifecycle
 * before discarding other buffers still owned by the producer.
 * The batch must fit the configured byte/packet limits and capacity.
 * Requires an enabled worker FIFO. Delivery stays queued outside a successful
 * receive-burst scope; that scope defers eligible local delivery until EndBurst.
 * The worker finishes its admitted quantum when a loop stop is requested.
 * Each ordinary packet enters the device delivery gate and checks its saved
 * generation. A partially consumed message retains its suffix at the FIFO head.
 * No path borrows the session reader pool. */
device_reader_post_result_e deviceReaderSessionTryPost(device_reader_session_t *session, wid_t target_wid,
                                                       sbuf_t **bufs, unsigned int count);

/* Concurrent reservation of storage and packet slots for a complete work
 * item, including any output allowance needed for progress. Release may run
 * on any thread. A successful reservation must be settled exactly once. */
bool deviceReaderSessionTryReserveWork(device_reader_session_t *session, size_t charge, unsigned int packets);
void deviceReaderSessionReleaseWork(device_reader_session_t *session, size_t charge, unsigned int packets);

/* Transfers context and its reservation on every result. Step runs only on
 * its admitted, matching-generation destination worker; cleanup always frees
 * context after completion, refusal, cancellation, or stale-generation discard.
 * Each step must bound its own work and must not release the reservation. */
bool deviceReaderSessionPostWork(device_reader_session_t *session, wid_t target_wid, void *context,
                                 DeviceReaderWorkFn step, DeviceReaderWorkCleanupFn cleanup, size_t charge,
                                 unsigned int packets);

/* Reserve exact allocation charge before creating each offload output packet.
 * One successful reservation represents one packet. False means capacity is
 * currently exhausted; the reader may poll OutputWakeFd and retry. */
bool deviceReaderSessionTryReserveOutput(device_reader_session_t *session, size_t exact_charge);
void deviceReaderSessionReleaseOutput(device_reader_session_t *session, size_t exact_charge);

/* Takes both buffers and their previously acquired reservations on every
 * result. Charges must equal the buffers' actual allocation charges. Optional
 * prepare runs before delivery while the output reservation is still held;
 * its function must remain valid until message delivery or cleanup. */
bool deviceReaderSessionPostReserved(device_reader_session_t *session, wid_t target_wid, sbuf_t **bufs,
                                     const size_t *charges, unsigned int count, DeviceReaderPrepareFn prepare);

/* Linux-only notification for a reader blocked on output capacity. The fd
 * remains owned by the refcounted session, including after the device joins
 * its reader. Drain only from that reader thread. */
int  deviceReaderSessionOutputWakeFd(const device_reader_session_t *session);
void deviceReaderSessionDrainOutputWake(device_reader_session_t *session);
