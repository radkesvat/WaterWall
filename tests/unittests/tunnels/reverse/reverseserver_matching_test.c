/* CTest: waterwall.reverseserver_matching_unit
 * The two endpoints stand in for the peer listener and the user-facing Bridge.
 * They own normal lines. The real PipeTunnel owns each migrated companion.
 * The main thread steps worker 0 only after the competing requests are queued.
 */
#include "ReverseClient/reverseclient_activation.h"
#include "ReverseClient/reverseclient_handshake.h"
#include "ReverseServer/interface.h"
#include "application_shutdown.h"
#include "fixtures/managed_lines.h"
#include "net/tunnel_progress.h"
#include "wloop_internal.h"
#include "worker_messages.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_QUICK_EXIT, condition, message)

static tunnel_t    *wrapper, *server, *peers, *bridge;
static line_t      *observed[16];
static unsigned     observed_count;
static line_t      *users[2];
static line_t      *waiting_spares[3]; /* One spare per source worker, accessed on its owner. */
static atomic_u32_t activations;

static uint32_t     replay_bytes;
static atomic_u32_t received;

// A 1 MiB boundary changes the pattern's phase. Only the later read contains 0xff.
static uint8_t replayByte(size_t offset)
{
    return offset == replay_bytes ? 0xff : (uint8_t) (offset % 251);
}

static input_result_t receiveReplay(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    require(lineIsOnCurrentWorker(line) && lineGetWID(line) == 1 && line == users[0], "replay reached the wrong user");
    sbuf_t        *buf    = inputTake(input);
    const uint32_t offset = atomicLoadU32Relaxed(&received);
    const size_t   length = sbufGetLength(buf);
    require(! sbufIsSplice(buf) && length && tunnelStreamBufferFits(buf) && length <= replay_bytes + 1 - offset,
            "oversized or repeated replay");
    if (offset < replay_bytes)
    {
        const size_t prefix = offset ? 0 : reverseclientHandshakeLength;
        require(length == MIN_SIZE(replay_bytes - offset, kTunnelPayloadHandoffBytes - prefix),
                "migration used the incoming read boundaries");
        buffer_pool_t    *pool = lineGetBufferPool(line);
        buffer_pool_fit_t fit;
        require(bufferpoolQueryBestFit(pool, length + prefix, bufferpoolGetLargeBufferPadding(pool), &fit) &&
                    sbufGetQueueCharge(buf) <= fit.allocation_charge,
                "replay retained the entire waiting queue behind a short suffix");
    }
    const uint8_t *bytes = sbufGetRawPtr(buf);
    for (size_t i = 0; i < length; ++i)
        require(bytes[i] == replayByte(offset + i), "replay changed byte order");
    lineReuseBuffer(line, buf);
    atomicStoreU32(&received, offset + (uint32_t) length);
    return kInputReady;
}

static void sendMarker(tunnel_t *t, line_t *line)
{
    const tunnel_progress_t progress = tunnelProduceUpstream(t, line);
    require(progress != kTunnelFlowStopped, "spare stopped before the later read");
    if (progress == kTunnelFlowWaiting)
        return;
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufWriteUI8(buf, 0xff);
    sbufSetLength(buf, 1);
    tunnelNextUpstreamPayload(t, line, buf);
}

static void established(tunnel_t *t, line_t *line)
{
    require(lineIsOnCurrentWorker(line) && lineTunnelIsAttached(line, t), "Est missed the owning endpoint");
}

static input_result_t receiveActivation(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    require(lineIsOnCurrentWorker(line), "activation reached a foreign worker");
    const wid_t wid = lineGetWID(line);
    require(waiting_spares[wid] == line, "activation repeated or reached the wrong spare");
    require(! sbufIsSplice(buf) && sbufGetLength(buf) >= kReverseActivationHeaderSize &&
                reverseActivationReadSize(sbufGetRawPtr(buf)) == sbufGetLength(buf),
            "expected one complete activation");
    waiting_spares[wid] = NULL;
    lineReuseBuffer(line, buf);
    atomicIncU32(&activations);
    return kInputReady;
}

static void finishSpare(tunnel_t *t, line_t *line)
{
    discard t;
    require(lineIsOnCurrentWorker(line) && waiting_spares[lineGetWID(line)] == NULL, "spare closed without activation");
}

static void unexpectedUserFinish(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    require(false, "server dropped a user while matching live spares");
}

typedef enum
{
    kOpenSpare,
    kCloseSpare,
    kAbortSpare,
    kOpenUser,
    kCloseUser
} operation_t;

typedef struct
{
    operation_t            operation;
    unsigned               user;
    atomic_bool            done;
} request_t;

static void operationApplied(void *userdata)
{
    request_t *request = userdata;
    atomicStoreExplicit(&request->done, true, memory_order_release);
}

static void handshakeSettled(tunnel_t *t, line_t *line)
{
    request_t **pending = lineGetState(line, t);
    require(*pending && tunnelNotified(t, line, true, kNotifyDelivery), "unexpected handshake notification");
    request_t *request = *pending;
    *pending           = NULL;
    operationApplied(request);
}

static void checkSourceReleased(void *worker, void *arg, void *source, void *unused)
{
    discard worker;
    discard unused;
    require(! lineIsAlive(source), "transfer retained the lost source");
    operationApplied(arg);
}

static void execute(void *worker_ptr, void *arg, void *unused1, void *unused2)
{
    discard    unused1;
    discard    unused2;
    worker_t  *worker  = worker_ptr;
    request_t *request = arg;
    if (request->operation == kCloseSpare || request->operation == kAbortSpare)
    {
        line_t *line = waiting_spares[worker->wid];
        require(line != NULL, "source activated before the target worker ran");
        waiting_spares[worker->wid] = NULL;
        if (request->operation == kAbortSpare)
            tunnelFailLine(peers, line);
        else
            tunnelCloseFrom(peers, line);
        require(sendWorkerMessageForceQueueWithCleanup(worker->wid, checkSourceReleased, NULL, request, line, NULL) ==
                    kWorkerMessageSubmitAccepted,
                "source close check refused");
        return;
    }
    if (request->operation == kCloseUser)
    {
        line_t *line         = users[request->user];
        users[request->user] = NULL;
        require(lineIsOnCurrentWorker(line), "user closed by a foreign worker");
        tunnelCloseFrom(bridge, line);
    }
    else
    {
        line_t *line = twfObservedLine(request->operation == kOpenSpare ? peers : bridge);
        require(observed_count < ARRAY_SIZE(observed), "too many observed matching lines");
        observed[observed_count++] = line;
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
        if (request->operation == kOpenSpare)
        {
            waiting_spares[worker->wid] = line;
            require(lineCallWithRef(line, tunnelNextUpstreamInit, peers), "reverse Init failed");
            sbuf_t *buf = bufferpoolGetSmallBuffer(worker->buffer_pool);
            sbufWrite(buf, reverseclientHandshakeBytes, reverseclientHandshakeLength);
            sbufSetLength(buf, reverseclientHandshakeLength);
            tunnelNextUpstreamPayload(peers, line, buf);
            // The handshake may wait behind Est. Publish readiness only
            // after this worker has submitted its reservation and transfer.
            *(request_t **) lineGetState(line, peers) = request;
            require(tunnelNotifyDelivery(peers, line, true, false), "spare handshake publication refused");
            return;
        }
        else
        {
            users[request->user] = line;
            tunnelSelectUpstreamInit(bridge, line, server);
            require(lineCanStartWork(line, bridge) && lineTunnelIsAttached(line, server), "user Init failed");
        }
    }
    operationApplied(request);
}

/* Wait for this action alone. In particular, do not pump worker 0 while a
 * different worker is publishing requests against the same available count. */
static void runOn(wid_t wid, operation_t operation, unsigned user)
{
    request_t request = {.operation = operation, .user = user};
    atomic_init(&request.done, false);
    if (wid == 0)
    {
        execute(getWorker(0), &request, NULL, NULL);
        require(atomicLoadExplicit(&request.done, memory_order_acquire), "worker 0 retained stack-local work");
        return;
    }
    require(sendWorkerMessageForceQueueWithCleanup(wid, execute, NULL, &request, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "worker refused the test operation");
    for (unsigned i = 0; i < 5000 && ! atomicLoadExplicit(&request.done, memory_order_acquire); ++i)
        wwSleepMS(1);
    require(atomicLoadExplicit(&request.done, memory_order_acquire), "worker did not complete the test operation");
}

static uint32_t awaitCount(const atomic_u32_t *counter, uint32_t count)
{
    for (unsigned i = 0; i < 5000 && atomicLoadU32(counter) < count; ++i)
        discard wloopProcessEvents(getWorkerLoop(0), 1);
    return atomicLoadU32(counter);
}

static void awaitActivations(uint32_t count, const char *failure)
{
    require(awaitCount(&activations, count) == count, failure);
}

static void awaitCleanup(void)
{
    master_pool_t *pool = server->chain->masterpool_line_pool;
    for (unsigned i = 0; i < 5000; ++i)
    {
        bool settled = masterpoolGetCheckedOut(pool) == observed_count;
        for (unsigned n = 0; n < observed_count && settled; ++n)
            settled = atomicLoadU32(&observed[n]->allocation_refs) == 1;
        if (settled)
            break;
        discard wloopProcessEvents(getWorkerLoop(0), 1);
    }
    for (unsigned n = 0; n < observed_count; ++n)
    {
        require(atomicLoadU32(&observed[n]->allocation_refs) == 1 && ! lineIsAlive(observed[n]),
                "matching retained a participant");
        lineUnref(observed[n]);
    }
    observed_count = 0;
    require(masterpoolGetCheckedOut(pool) == 0, "matching retained user, spare or PipeTunnel companion lines");
    atomicStoreU32(&activations, 0);
}

static void testBufferedMigration(uint32_t first, uint32_t second)
{
    // Both reads are already in flight when the handshake holds the spare.
    replay_bytes = first + second;
    atomicStoreU32(&received, 0);
    buffer_pool_t *pool = getCurrentWorkerBufferPool();
    const uint32_t sizes[] = {first, second};
    sbuf_t        *reads[ARRAY_SIZE(sizes)];
    for (size_t n = 0; n < ARRAY_SIZE(reads); ++n)
    {
        reads[n]       = bufferpoolGetBestFit(pool, sizes[n], bufferpoolGetLargeBufferPadding(pool));
        uint8_t *bytes = sbufGetMutablePtr(reads[n]);
        for (size_t i = 0; i < sizes[n]; ++i)
            bytes[i] = replayByte(n * first + i);
        sbufSetLength(reads[n], sizes[n]);
    }
    runOn(0, kOpenSpare, 0);
    line_t *spare = waiting_spares[0];
    for (size_t n = 0; n < ARRAY_SIZE(reads); ++n)
        require(lineCallWithRefWithBuf(spare, tunnelNextUpstreamPayload, peers, reads[n]),
                "spare rejected waiting data");

    // Migration rebuilds the handshake ahead of the waiting FIFO. Let
    // the user free space before sending another byte through the live pipe.
    runOn(1, kOpenUser, 0);
    awaitActivations(1, "buffered spare did not activate");
    require(awaitCount(&received, 1) && lineCanStartWork(spare, peers), "buffered replay did not start");
    sendMarker(peers, spare);
    require(awaitCount(&received, replay_bytes + 1) == replay_bytes + 1, "migration lost buffered or later bytes");
    runOn(1, kCloseUser, 0);
    awaitCleanup();
}

int main(void)
{
    testCaseSet("ReverseServer concurrent matching");
    static char            off[]        = "OFF";
    ww_construction_data_t data         = {.workers_count = 3, .ram_profile = kRamProfileS1Memory, .mtu_size = 1500};
    data.internal_logger_data.log_level = data.core_logger_data.log_level = off;
    data.network_logger_data.log_level = data.dns_logger_data.log_level = off;
    require(wwStartupSucceeded(createGlobalState(data)), "worker startup failed");
    atomicStoreExplicit(&getWorkerLoop(0)->status, WLOOP_STATUS_RUNNING, memory_order_release);
    node_t node      = nodeReverseServerGet();
    wrapper          = node.createHandle(&node);
    peers            = tunnelCreate(NULL, 0, sizeof(request_t *));
    bridge           = tunnelCreate(NULL, 0, 0);
    require(wrapper && peers && bridge, "endpoint construction failed");
    peers->onProtocolProgress = handshakeSettled;
    peers->onRetryUpstream    = sendMarker;
    peers->fnEstD             = established;
    peers->fnPayloadD         = receiveActivation;
    peers->fnFinishD          = finishSpare;
    bridge->fnEstD            = established;
    bridge->fnPayloadD        = receiveReplay;
    bridge->fnFinishD         = unexpectedUserFinish;

    server = pipetunnelGetChild(wrapper);
    tunnelBind(peers, wrapper);
    tunnelBind(wrapper, server);
    tunnel_t       *path[] = {peers, wrapper, server, bridge};
    tunnel_chain_t *chain  = twfChainCreateForWorkers(path, ARRAY_SIZE(path), false, getWorkersCount());
    wrapper->onStart(wrapper);
    server->onStart(server);
    require(applicationShutdownCommitRuntime(), "runtime commit failed");
    atomicStoreExplicit(&GSTATE.workers_run_flag, true, memory_order_release);

    testBufferedMigration(13, kTunnelPayloadHandoffBytes);
    testBufferedMigration(kTunnelPayloadHandoffBytes, kTunnelPayloadHandoffBytes);

    /* Two users see the same first spare before its owner processes either request. */
    runOn(0, kOpenSpare, 0);
    runOn(1, kOpenSpare, 0);
    runOn(2, kOpenUser, 0);
    runOn(2, kOpenUser, 1);
    awaitActivations(2, "two users competed for one spare while another worker had capacity");
    runOn(2, kCloseUser, 0);
    runOn(2, kCloseUser, 1);
    awaitCleanup();

    /* Two sources see one waiting user before its worker processes either offer.
     * Moving both leaves a companion stuck on worker 0, unable to move again. */
    runOn(0, kOpenUser, 0);
    runOn(1, kOpenSpare, 0);
    runOn(2, kOpenSpare, 0);
    awaitActivations(1, "two incoming spares did not activate exactly one waiting user");
    runOn(1, kOpenUser, 1);
    awaitActivations(2, "single waiting user stranded the second spare on its own worker");
    runOn(0, kCloseUser, 0);
    runOn(1, kCloseUser, 1);
    awaitCleanup();

    /* A local spare cannot take a user already claimed by an incoming transfer.
     * Keep the original movable until worker 0 processes the remote handshake. */
    runOn(0, kOpenUser, 0);
    runOn(1, kOpenSpare, 0);
    runOn(0, kOpenSpare, 0);
    awaitActivations(1, "reserved user did not activate its incoming spare");
    runOn(2, kOpenUser, 1);
    awaitActivations(2, "local arrival stranded an already reserved transfer");
    runOn(0, kCloseUser, 0);
    runOn(2, kCloseUser, 1);
    awaitCleanup();

    // Worker 0 does not dispatch the transferred handshake until its
    // original source is already gone. The user must keep its place.
    for (unsigned fail = 0; fail < 2; ++fail)
    {
        runOn(0, kOpenUser, 0);
        runOn(1, kOpenSpare, 0);
        runOn(1, fail ? kAbortSpare : kCloseSpare, 0);
        runOn(2, kOpenSpare, 0);
        awaitActivations(1, "withdrawn transfer lost its user or reservation");
        runOn(0, kCloseUser, 0);
        awaitCleanup();
    }

    /* The first spare disappears before its worker can handle the notification. */
    runOn(0, kOpenSpare, 0);
    runOn(1, kOpenSpare, 0);
    runOn(2, kOpenUser, 0);
    line_t *retiring = waiting_spares[0];
    require(retiring != NULL, "spare activated before worker 0 could process the request");
    waiting_spares[0] = NULL;
    tunnelCloseFrom(peers, retiring);
    awaitActivations(1, "worker did not retry after the first spare closed");
    runOn(2, kCloseUser, 0);
    awaitCleanup();

    require(! applicationShutdownWasRequested() && requestProgramShutdown(0), "unexpected shutdown");
    require(globalstateRunShutdownSequence(), "main thread failed to claim shutdown");
    twfChainDestroy(chain);
    wrapper->onDestroy(wrapper, wwLifecycleProcessShutdown());
    tunnelDestroy(peers);
    tunnelDestroy(bridge);
    memoryFree(node.type);
    destroyGlobalState();
    return 0;
}
