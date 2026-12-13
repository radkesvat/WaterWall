/* CTest: waterwall.reverseserver_matching_unit
 * The two endpoints stand in for the peer listener and the user-facing Bridge.
 * They own normal lines. The real PipeTunnel owns each migrated companion.
 * The main thread steps worker 0 only after the competing requests are queued.
 */
#include "ReverseClient/reverseclient_activation.h"
#include "ReverseClient/reverseclient_handshake.h"
#include "ReverseServer/interface.h"
#include "application_shutdown.h"
#include "wloop_internal.h"
#include "worker_messages.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_QUICK_EXIT, condition, message)

static tunnel_t    *wrapper, *server;
static line_t      *users[2];
static line_t      *waiting_spares[3]; /* One spare per source worker, accessed on its owner. */
static atomic_u32_t activations;

static void established(tunnel_t *t, line_t *line)
{
    discard t;
    lineMarkEstablished(line);
}

static void pressure(tunnel_t *t, line_t *line)
{
    discard t;
    require(lineIsOnCurrentWorker(line), "pressure reached a foreign worker");
}

static void receiveActivation(tunnel_t *t, line_t *line, sbuf_t *buf)
{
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
}

static void finishSpare(tunnel_t *t, line_t *line)
{
    discard t;
    require(lineIsOnCurrentWorker(line) && waiting_spares[lineGetWID(line)] == NULL, "spare closed without activation");
    lineDestroy(line);
}

static void unexpectedUserFinish(tunnel_t *t, line_t *line)
{
    discard t;
    lineDestroy(line);
    require(false, "server dropped a user while matching live spares");
}

typedef enum
{
    kOpenSpare,
    kOpenUser,
    kCloseUser
} operation_t;

typedef struct
{
    operation_t operation;
    unsigned    user;
    atomic_bool done;
} request_t;

static void execute(void *worker_ptr, void *arg, void *unused1, void *unused2)
{
    discard    unused1;
    discard    unused2;
    worker_t  *worker  = worker_ptr;
    request_t *request = arg;
    if (request->operation == kCloseUser)
    {
        line_t *line         = users[request->user];
        users[request->user] = NULL;
        require(lineIsOnCurrentWorker(line), "user closed by a foreign worker");
        tunnelDownStreamFin(server, line);
        lineDestroy(line);
    }
    else
    {
        line_t *line = lineCreateForTunnel(server, worker->wid);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
        if (request->operation == kOpenSpare)
        {
            waiting_spares[worker->wid] = line;
            require(lineCallWithRef(line, tunnelUpStreamInit, wrapper), "reverse Init failed");
            sbuf_t *buf = bufferpoolGetSmallBuffer(worker->buffer_pool);
            sbufWrite(buf, reverseclientHandshakeBytes, reverseclientHandshakeLength);
            sbufSetLength(buf, reverseclientHandshakeLength);
            tunnelUpStreamPayload(wrapper, line, buf);
        }
        else
        {
            users[request->user] = line;
            require(lineCallWithRef(line, tunnelDownStreamInit, server), "user Init failed");
        }
    }
    atomicStoreExplicit(&request->done, true, memory_order_release);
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
        return;
    }
    require(sendWorkerMessageForceQueueWithCleanup(wid, execute, NULL, &request, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "worker refused the test operation");
    for (unsigned i = 0; i < 5000 && ! atomicLoadExplicit(&request.done, memory_order_acquire); ++i)
        wwSleepMS(1);
    require(atomicLoadExplicit(&request.done, memory_order_acquire), "worker did not complete the test operation");
}

static void awaitActivations(uint32_t count, const char *failure)
{
    for (unsigned i = 0; i < 5000 && atomicLoadU32(&activations) < count; ++i)
        discard wloopProcessEvents(getWorkerLoop(0), 1);
    require(atomicLoadU32(&activations) == count, failure);
}

static void awaitCleanup(void)
{
    master_pool_t *pool = server->chain->masterpool_line_pool;
    for (unsigned i = 0; i < 5000 && masterpoolGetCheckedOut(pool) != 0; ++i)
        discard wloopProcessEvents(getWorkerLoop(0), 1);
    require(masterpoolGetCheckedOut(pool) == 0, "matching retained user, spare or PipeTunnel companion lines");
    atomicStoreU32(&activations, 0);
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
    tunnel_t *peers  = tunnelCreate(NULL, 0, 0);
    tunnel_t *bridge = tunnelCreate(NULL, 0, 0);
    require(wrapper && peers && bridge, "endpoint construction failed");
    peers->fnEstD     = established;
    peers->fnPauseD   = pressure;
    peers->fnResumeD  = pressure;
    peers->fnPayloadD = receiveActivation;
    peers->fnFinD     = finishSpare;
    bridge->fnEstU    = established;
    bridge->fnPauseU  = pressure;
    bridge->fnResumeU = pressure;
    bridge->fnFinU    = unexpectedUserFinish;

    tunnel_chain_t *chain = tunnelchainCreate(getWorkersCount());
    wrapper->onChain(wrapper, chain);
    server = wrapper->next;
    tunnelBind(peers, wrapper);
    tunnelBind(server, bridge);
    uint32_t offset = 0;
    wrapper->onIndex(wrapper, 0, &offset);
    server->onIndex(server, 1, &offset);
    tunnelchainFinalize(chain);
    wrapper->onStart(wrapper);
    server->onStart(server);
    require(applicationShutdownCommitRuntime(), "runtime commit failed");
    atomicStoreExplicit(&GSTATE.workers_run_flag, true, memory_order_release);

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

    /* The first spare disappears before its worker can handle the notification. */
    runOn(0, kOpenSpare, 0);
    runOn(1, kOpenSpare, 0);
    runOn(2, kOpenUser, 0);
    line_t *retiring = waiting_spares[0];
    require(retiring != NULL, "spare activated before worker 0 could process the request");
    waiting_spares[0] = NULL;
    tunnelUpStreamFin(wrapper, retiring);
    lineDestroy(retiring);
    awaitActivations(1, "worker did not retry after the first spare closed");
    runOn(2, kCloseUser, 0);
    awaitCleanup();

    require(! applicationShutdownWasRequested() && requestProgramShutdown(0), "unexpected shutdown");
    globalstateRunShutdownSequence();
    wrapper->onDestroy(wrapper, wwLifecycleProcessShutdown());
    tunnelDestroy(peers);
    tunnelDestroy(bridge);
    tunnelchainDestroy(chain);
    memoryFree(node.type);
    destroyGlobalState();
    return 0;
}
