/* Both cross-worker pairing orders, setup replay barriers, opaque direct payload identity and transport-owner Finish.
 * Invoked explicitly before workers close admission, when enabled. CTest: waterwall.worker_context_helpers_unit; see
 * the driver for ordering and CLI. */
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/splice_source.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"
#include "tunnel_dispatch.h"
#include "worker_fixture.h"

#ifdef WW_TEST_HALFDUPLEX_WORKERS
#include "HalfDuplexServer/structure.h"

typedef struct half_worker_fixture_s
{
    tunnel_t       *wrapper, *server, *prev, *next;
    tunnel_t       *peer_wrapper, *peer, *peer_prev;
    tunnel_t       *transport_prev[2];
    tunnel_chain_t *chain;
    line_t         *halves[2], *main;
    sbuf_t         *expected;
    atomic_uint     finishes, payloads, resumes, upload_pauses, upload_resumes;
    bool            download_first;
    bool            in_init;
} half_worker_fixture_t;
static half_worker_fixture_t hw;

static sbuf_t *halfWorkerBytes(const void *data, uint32_t length)
{
#if WW_HAVE_SPLICE
    sbuf_t *buf = sbufCreateSplice(64);
    require(testSpliceSourceInitPipe(buf) == 0, "HalfDuplex private pipe failed");
    require(write(sbufSpliceMetadata(buf).pipefd[1], data, length) == length, "HalfDuplex pipe write failed");
    buf->capacity += length;
    sbufSetLength(buf, length);
    return buf;
#else
    sbuf_t *buf = sbufCreate(length);
    sbufSetLength(buf, length);
    memoryCopy(sbufGetMutablePtr(buf), data, length);
    return buf;
#endif
}
static void halfWorkerFinish(tunnel_t *t, line_t *line)
{
    require(t == hw.transport_prev[lineGetWID(line)], "HalfDuplex Finish used wrong ingress");
    require(lineIsOnCurrentWorker(line), "HalfDuplex transport finish on wrong worker");
    require(! lineCanStartWork(line, t), "HalfDuplex transport admitted work during Finish");
    atomicAddExplicit(&hw.finishes, 1, memory_order_release);
}
static void halfWorkerEst(tunnel_t *t, line_t *line)
{
    require(t == hw.transport_prev[lineGetWID(line)], "HalfDuplex Est used wrong ingress");
    require(lineIsOnCurrentWorker(line), "HalfDuplex Est on wrong worker");
}
static void halfUploadHold(tunnel_t *t, line_t *line)
{
    const unsigned upload = hw.download_first ? 1 : 0;
    require(tunnelConsumerPaused(t, line, true) && tunnelProduceUpstream(t, line) == kTunnelFlowWaiting,
            "HalfDuplex startup failed to throttle upload");
    require(lineIsOnCurrentWorker(line) && t == hw.transport_prev[upload] && line == hw.halves[upload],
            "HalfDuplex local startup hold used the wrong ingress");
    atomicAddExplicit(&hw.upload_pauses, 1, memory_order_release);
}
static void halfUploadResume(tunnel_t *t, line_t *line)
{
    if (tunnelProduceUpstream(t, line) != kTunnelFlowProceed)
        return;
    const unsigned upload = hw.download_first ? 1 : 0;
    require(lineIsOnCurrentWorker(line) && t == hw.transport_prev[upload] && line == hw.halves[upload],
            "HalfDuplex startup Resume used the wrong ingress");
    require(atomicLoadExplicit(&hw.payloads, memory_order_acquire) == 2,
            "HalfDuplex resumed the upload before replay completed");
    atomicAddExplicit(&hw.upload_resumes, 1, memory_order_release);
}
static void halfWorkerInit(tunnel_t *t, line_t *line)
{
    discard t;
    require(lineGetWID(line) == 0 && lineIsOnCurrentWorker(line), "pair did not move to first half worker");
    hw.main                       = line;
    hw.in_init                    = true;
    halfduplexserver_lstate_t *ls = lineGetState(line, hw.server);
    // A companion's uplink is local to this worker. Deliver through the
    // selected server ingress, queued behind the service's Init.
    tunnelUpstreamPayload(ls->upload_tunnel, ls->upload_line, halfWorkerBytes("next", 4));
    require(atomicLoadRelaxed(&hw.payloads) == 0, "HalfDuplex upload nested in service Init");
    hw.in_init = false;
}
static input_result_t halfWorkerPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    require(t == (line == hw.main ? hw.next : hw.transport_prev[lineGetWID(line)]),
            "HalfDuplex payload used wrong ingress or application path");
    require(lineIsOnCurrentWorker(line), "HalfDuplex payload on wrong worker");
    unsigned count = atomicLoadExplicit(&hw.payloads, memory_order_acquire);
    require(! hw.in_init, "remote upload bypassed next Init barrier");
    if (count < 2)
        require(! sbufIsSplice(buf), "remote setup replay was not ordinary");
    else
        require(buf == hw.expected && sbufIsSplice(buf) == (bool) WW_HAVE_SPLICE,
                "remote direct payload lost wrapper identity");
    sbuf_t *ordinary = buf;
    if (sbufIsSplice(buf))
    {
        ordinary = sbufCreate(4);
        sbufSpliceReadToBuffer(buf, ordinary, 4);
        sbufDestroy(buf);
    }
    require(sbufGetLength(ordinary) == 4 && memoryEqual(sbufGetRawPtr(ordinary), count == 1 ? "next" : "body", 4),
            "HalfDuplex worker replay changed bytes");
    sbufDestroy(ordinary);
    atomicAddExplicit(&hw.payloads, 1, memory_order_release);
    return kInputReady;
}
static void halfWorkerResume(tunnel_t *t, line_t *line)
{
    require(t == hw.next && line == hw.main && lineIsOnCurrentWorker(line),
            "HalfDuplex download resume used wrong application");
    if (tunnelProduceDownstream(t, line) == kTunnelFlowProceed)
        atomicAddExplicit(&hw.resumes, 1, memory_order_release);
}
static void halfWorkerReleasePressure(worker_t *worker, void *arg1, void *arg2, void *arg3)
{
    discard arg2;
    discard arg3;
    tunnelReleaseInput(hw.transport_prev[worker->wid], hw.halves[worker->wid], false);
    atomicStoreExplicit((atomic_bool *) arg1, true, memory_order_release);
}
static void halfWorkerCreate(worker_t *worker, void *arg1, void *arg2, void *arg3)
{
    discard        arg2;
    discard        arg3;
    const unsigned index = worker->wid;
    line_t        *line  = twfObservedLine(hw.transport_prev[index]);
    hw.halves[index]     = line;
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(hw.transport_prev[index], line);
    bool download = (index == 0) == hw.download_first;
    if (download)
        tunnelHoldPressure(hw.transport_prev[index], line, false);
    else if (tunnelConsumerPaused(hw.transport_prev[index], line, true))
        halfUploadHold(hw.transport_prev[index], line);
    else
        require(tunnelNotifyPressure(hw.transport_prev[index], line, true, false),
                "failed to observe startup upload pressure");
    uint8_t intro[21] = {0};
    intro[0]          = download ? kHLFDCmdDownload : kHLFDCmdUpload;
    intro[16]         = 73;
    memoryCopy(intro + 17, "body", 4);
    tunnelNextUpstreamPayload(hw.transport_prev[index], line, halfWorkerBytes(intro, download ? 17 : 21));
    atomicStoreExplicit((atomic_bool *) arg1, true, memory_order_release);
}
static void halfWorkerSend(worker_t *worker, void *arg1, void *arg2, void *arg3)
{
    discard  worker;
    discard  arg2;
    discard  arg3;
    unsigned upload_index = hw.download_first ? 1 : 0;
    hw.expected           = halfWorkerBytes("body", 4);
    tunnelNextUpstreamPayload(hw.transport_prev[upload_index], hw.halves[upload_index], hw.expected);
    atomicStoreExplicit((atomic_bool *) arg1, true, memory_order_release);
}
static void halfWorkerWait(atomic_uint *value, unsigned target)
{
    for (unsigned i = 0; i < 5000 && atomicLoadExplicit(value, memory_order_acquire) != target; ++i)
    {
        discard wloopProcessEvents(getWorkerLoop(0), 0);
        wwSleepMS(1);
    }
    require(atomicLoadExplicit(value, memory_order_acquire) == target, "HalfDuplex cross-worker callback missing");
}
/* Keep several turns on the first half while the other worker's PipeTunnel
 * Init and replayed intro arrive. Leave control space for the actual Est. */
enum
{
    kHalfWorkerBacklog = 3 * kTunnelDispatchQuantum + 1
};

static input_result_t halfFillDuringSetup(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    sbufDestroy(buf);
    for (unsigned i = 0; i < kHalfWorkerBacklog + kTunnelDispatchQuantum; ++i)
        tunnelDownstreamEst(t, line);
    return kInputReady;
}

static void halfTeardown(void)
{
    // The Finish counter is published inside the handler. Acquire the owner's
    // release of its initial reference before reading the retired remote slot.
    for (unsigned i = 0; i < 2; ++i)
    {
        require(atomicLoadU32Explicit(&hw.halves[i]->allocation_refs, memory_order_acquire) == 1 &&
                    ! lineIsAlive(hw.halves[i]),
                "HalfDuplex worker still owns a finished transport");
        lineUnref(hw.halves[i]);
    }
    require(masterpoolGetCheckedOut(hw.chain->masterpool_line_pool) == 0, "HalfDuplex worker lines leaked");
    twfChainDestroy(hw.chain);
    pipetunnelDestroy(hw.wrapper, testShutdownContext());
    if (hw.peer_wrapper != NULL)
    {
        pipetunnelDestroy(hw.peer_wrapper, testShutdownContext());
        tunnelDestroy(hw.peer_prev);
    }
    tunnelDestroy(hw.prev);
    tunnelDestroy(hw.next);
}

void testHalfDuplexWorkers(void)
{
    for (unsigned mode = 0; mode < 4; ++mode)
        for (unsigned order = 0; order < 2; ++order)
        {
            memoryZero(&hw, sizeof(hw));
            atomic_init(&hw.finishes, 0);
            atomic_init(&hw.payloads, 0);
            atomic_init(&hw.resumes, 0);
            atomic_init(&hw.upload_pauses, 0);
            atomic_init(&hw.upload_resumes, 0);
            hw.download_first  = order != 0;
            node_t server_node = {.type = (char *) "HalfDuplexServer", .next = (char *) "application"};
            hw.wrapper         = halfduplexserverTunnelCreate(&server_node);
            require(hw.wrapper != NULL, "HalfDuplex wrapper creation failed");
            hw.server = pipetunnelGetChild(hw.wrapper);
            hw.prev   = tunnelCreate(NULL, 0, 0);
            hw.next   = tunnelCreate(NULL, 0, 0);
            tunnelBind(hw.prev, hw.wrapper);
            tunnelBind(hw.wrapper, hw.server);
            tunnelBind(hw.server, hw.next);
            hw.prev->onRetryUpstream    = halfUploadResume;
            hw.prev->onProtocolProgress = halfUploadHold;
            hw.prev->fnEstD      = halfWorkerEst;
            hw.prev->fnFinishD   = halfWorkerFinish;
            hw.prev->fnPayloadD  = halfWorkerPayload;
            hw.next->fnInitU     = halfWorkerInit;
            hw.next->onRetryDownstream  = halfWorkerResume;
            hw.next->fnPayloadU  = halfWorkerPayload;
            hw.transport_prev[0] = hw.transport_prev[1] = hw.prev;
            const bool backlog                          = mode == 3;
            if (backlog)
                hw.prev->fnPayloadU = halfFillDuringSetup;
            else if (mode != 0)
            {
                hw.peer_wrapper = halfduplexserverTunnelCreate(&server_node);
                require(hw.peer_wrapper != NULL, "HalfDuplex peer wrapper creation failed");
                hw.peer                                                        = pipetunnelGetChild(hw.peer_wrapper);
                ((halfduplexserver_tstate_t *) tunnelGetState(hw.peer))->owner = hw.server;
                hw.peer_prev                                                   = tunnelCreate(NULL, 0, 0);
                hw.peer_prev->onRetryUpstream                                  = halfUploadResume;
                hw.peer_prev->onProtocolProgress                               = halfUploadHold;
                hw.peer_prev->fnEstD                                           = halfWorkerEst;
                hw.peer_prev->fnFinishD                                        = halfWorkerFinish;
                hw.peer_prev->fnPayloadD                                       = halfWorkerPayload;
                tunnelBind(hw.peer_prev, hw.peer_wrapper);
                tunnelBind(hw.peer_wrapper, hw.peer);
                hw.transport_prev[mode - 1] = hw.peer_prev;
                hw.peer_wrapper->onStart(hw.peer_wrapper);
            }
            tunnel_t *path[] = {hw.prev, hw.wrapper, hw.server, hw.next, hw.peer_prev, hw.peer_wrapper, hw.peer};
            hw.chain = twfChainCreateForWorkers(path, hw.peer == NULL ? 4 : ARRAY_SIZE(path), false, getWorkersCount());
            hw.wrapper->onStart(hw.wrapper);
            atomic_bool done;
            atomic_init(&done, false);
            halfWorkerCreate(getWorker(0), &done, NULL, NULL);
            atomicStoreExplicit(&done, false, memory_order_release);
            require(sendWorkerMessageForceQueueWithCleanup(
                        1, (WorkerMessageCallback) halfWorkerCreate, NULL, &done, NULL, NULL),
                    "second-half submission failed");
            waitForAtomicBool(&done, "second half not created");
            if (backlog)
            {
                tunnelUpstreamPayload(hw.prev, hw.halves[0], halfWorkerBytes("fill", 4));
                require(lineRunnableEventCount(hw.halves[0]) == kHalfWorkerBacklog &&
                            wloopDeferPending(&getWorker(0)->dispatch.wake),
                        "destination setup did not leave the expected backlog");
            }
            halfWorkerWait(&hw.payloads, 2);
            halfWorkerWait(&hw.upload_pauses, 1);
            halfWorkerWait(&hw.upload_resumes, 1);
            require(tunnelConsumerPaused(hw.next, hw.main, false) &&
                        tunnelProduceDownstream(hw.next, hw.main) == kTunnelFlowWaiting,
                    "HalfDuplex download did not hold the application after Init");
            atomicStoreExplicit(&done, false, memory_order_release);
            if (hw.download_first)
                halfWorkerReleasePressure(getWorker(0), &done, NULL, NULL);
            else
            {
                require(sendWorkerMessageForceQueueWithCleanup(
                            1, (WorkerMessageCallback) halfWorkerReleasePressure, NULL, &done, NULL, NULL),
                        "download Resume submission failed");
                waitForAtomicBool(&done, "download Resume not submitted");
            }
            halfWorkerWait(&hw.resumes, 1);
            atomicStoreExplicit(&done, false, memory_order_release);
            if (hw.download_first)
            {
                require(sendWorkerMessageForceQueueWithCleanup(
                            1, (WorkerMessageCallback) halfWorkerSend, NULL, &done, NULL, NULL),
                        "upload submission failed");
                waitForAtomicBool(&done, "upload not submitted");
            }
            else
                halfWorkerSend(getWorker(0), &done, NULL, NULL);
            halfWorkerWait(&hw.payloads, 3);
            hw.expected = halfWorkerBytes("body", 4);
            tunnelPrevDownstreamPayload(hw.next, hw.main, hw.expected);
            halfWorkerWait(&hw.payloads, 4);
            tunnelCloseFrom(hw.next, hw.main);
            halfWorkerWait(&hw.finishes, 2);
            atomicStoreExplicit(&done, false, memory_order_release);
            require(sendWorkerMessageForceQueueWithCleanup(
                        1, (WorkerMessageCallback) pipeQueueBarrier, NULL, &done, NULL, NULL),
                    "cleanup barrier failed");
            waitForAtomicBool(&done, "cleanup barrier missing");
            discard wloopProcessEvents(getWorkerLoop(0), 0);
            halfTeardown();
        }
}
#endif
