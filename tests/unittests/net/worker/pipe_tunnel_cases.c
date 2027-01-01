/* Cross-worker pipe publication, private-pipe byte/identity transfer, paused receiver replay, cancellation,
 * and exact line settlement. Source lines are fixture-owned; companions are pipe-owned normal lines.
 * CTest: waterwall.worker_context_helpers_unit; see the driver for ordering and CLI. */
#include "close_drain.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/splice_source.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"
#include "worker_fixture.h"

#ifdef WW_WORKER_MESSAGE_LINK_WRAP
#include "fixtures/controlled_clock.h"
#endif

static atomic_bool       g_pipe_stop_in_fast_check_seam;
static atomic_bool       g_pipe_expire_drain;
static atomic_uint       g_pipe_creator_count;
static atomic_uint       g_pipe_init_count;
static atomic_uint       g_pipe_owned_finish_count;
static atomic_uint       g_pipe_borrowed_finish_count;
static atomic_uint       g_pipe_owned_payload_count;
static atomic_uint       g_pipe_borrowed_payload_count;
static atomic_ptr_t      g_pipe_owned_line;
static const line_mark_t kPipeMark = {.bytes = {0xFF, [kLineMarkSize - 1] = 0xAC}};

static line_t *pipeTestCreateSourceLine(tunnel_chain_t *chain)
{
    tunnel_t *owner = chain->tunnels.tuns[0];
    line_t   *line  = twfObservedLine(owner);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportBoth);
    routing_context_t *route = lineGetRoutingContext(line);
    require(addresscontextSetIpAddressPortProtocol(&route->src_ctx, "192.0.2.1", 443, IPPROTO_TCP) &&
                addresscontextSetObservedDomain(&route->src_ctx, (const uint8_t *) "source.test", 11),
            "failed to prepare an observed source name");
    route->local_listener_port = 443;
    route->peer_source_port    = 53000;
    lineAddAuthenticatedCredentials(line, "pipe-user", "test");
    lineSetMark(line, &kPipeMark);
    tunnelNextUpstreamInit(owner, line);
    require(lineCanStartWork(line, owner->next) && lineCanStartWork(line, owner->next->next),
            "pipe source Init did not join both local slots");
    return line;
}

void pipeTunnelAfterFastStopCheckTestSeam(tunnel_t *wrapper, line_t *source_line)
{
    discard source_line;
    if (atomicExchangeExplicit(&g_pipe_stop_in_fast_check_seam, false, memory_order_acq_rel))
    {
        wrapper->onQuiesceRequest(wrapper, testShutdownContext());
    }
}

void pipeTunnelRegisteredTestSeam(tunnel_t *wrapper, line_t *line);
void pipeTunnelRegisteredTestSeam(tunnel_t *wrapper, line_t *line)
{
    require(lineIsOnCurrentWorker(line) && line->creator == wrapper && line->lifetime_holds == 0 &&
                line->slot_count == wrapper->chain->tunnels.len && line->participant_count == 1 &&
                lineCanStartWork(line, wrapper),
            "pipe companion registration missed its destination worker or wrapper");
    require(line->default_budget.limits.charge == wrapper->chain->input_data_limit &&
                line->directions[0].budget == &line->default_budget &&
                line->directions[1].budget == &line->default_budget && ! line->default_budget.used.charge,
            "pipe companion did not inherit a separate, empty chain allowance");
    require(atomicLoadU32Relaxed(&line->allocation_refs) == 2, "registration changed the initial and pair references");
    atomicIncRelaxed(&g_pipe_creator_count);
}

void pipeTunnelDrainStartedTestSeam(close_drain_t *finish);
void pipeTunnelDrainStartedTestSeam(close_drain_t *finish)
{
    if (! atomicExchangeExplicit(&g_pipe_expire_drain, false, memory_order_acq_rel))
        return;
    /* Exercise the real one-shot expiry with the original deadline elapsed. */
    finish->deadline_ms = 1;
    require(wtimerReset(finish->timer, 1), "pipe deadline timer unavailable");
}

static void pipeTestClearChild(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    if (reason == kLineCleanupAbort && line->creator == t->prev)
        atomicAddExplicit(&g_pipe_owned_finish_count, 1, memory_order_relaxed);
    require(*(uint8_t *) lineGetState(line, t) == 1, "pipe child slot not attached exactly once");
    lineZeroState(lineGetState(line, t), t->lstate_size);
}

static void pipeTestClearPrevious(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    discard t;
    require(currentThreadOwnsWorker(lineGetWID(line)), "pipe source cleanup ran off its worker");
    if (reason == kLineCleanupAbort)
        atomicAddExplicit(&g_pipe_borrowed_finish_count, 1, memory_order_relaxed);
}

static void pipeTestInit(tunnel_t *t, line_t *line, uint8_t offer)
{
    require(lineCanStartWork(line, t) && lineCanStartWork(line, t->prev), "pipe child joined without its wrapper");
    require(pipeIsCompanion(t, line) == (line->creator == t->prev), "Init misclassified the local or companion line");
    *(uint8_t *) lineGetState(line, t) = 1;
    if (line->creator != t->prev)
        return; // Local pre-migration child remains attached through Finish.
    require(currentThreadOwnsWorker(lineGetWID(line)), "pipe Init ran outside its target worker");
    require(addresscontextGetTransportOffer(lineGetDestinationAddressContext(line)) == offer,
            "pipe Init changed the source line transport offer");
    const line_mark_t *mark = lineGetMark(line);
    require(mark != NULL && memoryCompare(mark->bytes, kPipeMark.bytes, kLineMarkSize) == 0,
            "cross-worker pipe Init lost the logical connection's mark");
    const routing_context_t *route = lineGetRoutingContext(line);
    require(addresscontextIsIp(&route->src_ctx) && route->src_ctx.domain_resolved && route->src_ctx.domain != NULL &&
                stringCompare(route->src_ctx.domain, "source.test") == 0 && route->local_listener_port == 443 &&
                route->peer_source_port == 53000 && lineHasAuthenticatedCredentials(line, "pipe-user", "test"),
            "pipe Init lost ingress routing or identity");
    atomicStorePtrExplicit(&g_pipe_owned_line, line, memory_order_release);
    atomicAddExplicit(&g_pipe_init_count, 1, memory_order_release);
}

static void pipeTestOwnedInit(tunnel_t *t, line_t *line)
{
    pipeTestInit(t, line, kAddressContextTransportBoth);
}

static void pipeTestStreamInit(tunnel_t *t, line_t *line)
{
    if (line->creator != t->prev)
    {
        require(lineSelectInputTransport(t, line, kAddressContextTransportTcp), "pipe local TCP selection failed");
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    }
    pipeTestInit(t, line, kAddressContextTransportTcp);
}

static void pipeTestDatagramInit(tunnel_t *t, line_t *line)
{
    address_context_t *destination = lineGetDestinationAddressContext(line);
    if (line->creator != t->prev)
    {
        require(lineSelectInputTransport(t, line, kAddressContextTransportUdp), "pipe local UDP selection failed");
        addresscontextDomainSetConstMem(destination, "peer.test", 9);
        destination->port = 5555;
        addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
    }
    else
        require(destination->domain && ! destination->domain_constant &&
                    stringCompare(destination->domain, "peer.test") == 0 && destination->port == 5555,
                "UDP companion did not own the original destination before Init");
    pipeTestInit(t, line, kAddressContextTransportUdp);
}

static void pipeTestFlexibleInit(tunnel_t *t, line_t *line)
{
    // A selector on the companion narrows its own offer. This cannot
    // change the framing of messages crossing the existing pipe.
    if (line->creator == t->prev)
    {
        address_context_t *destination = lineGetDestinationAddressContext(line);
        require(addresscontextGetTransportOffer(destination) == kAddressContextTransportBoth,
                "flexible offer lost before companion Init");
        require(lineSelectInputTransport(t, line, kAddressContextTransportTcp), "companion TCP selection failed");
        addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
    }
    pipeTestInit(t, line, kAddressContextTransportTcp);
}

typedef struct pipe_payload_lifetime_s
{

    atomic_uint releases;
} pipe_payload_lifetime_t;

static sbuf_t *pipeTestPayload(pipe_payload_lifetime_t *lifetime)
{
    uint8_t data[32];
    for (unsigned i = 0; i < sizeof(data); ++i)
        data[i] = (uint8_t) i;
#if WW_HAVE_SPLICE
    sbuf_t *buf = sbufCreateSplice(64);
    require(testSpliceSourceInitPipe(buf) == 0, "failed to create payload private pipe");
    require(write(sbufSpliceMetadata(buf).pipefd[1], data + 8, 24) == 24, "pipe payload write failed");
    buf->capacity += 24;
    sbufSetLength(buf, 24);
    sbufShiftLeft(buf, 8);
    memoryCopy(sbufGetMutablePtr(buf), data, 8);
#else
    sbuf_t *buf = sbufCreate(32);
    sbufSetLength(buf, 32);
    memoryCopy(sbufGetMutablePtr(buf), data, sizeof(data));
#endif
    if (lifetime != NULL)
    {
        atomic_init(&lifetime->releases, 0);
        watchBufferDisposal(buf, &lifetime->releases);
    }
    return buf;
}

static void pipeCheckPayload(sbuf_t *buf)
{
    require(sbufGetLength(buf) == 32, "worker message changed payload length");
#if WW_HAVE_SPLICE
    require(sbufIsSplice(buf) && sbufGetResidentPrefixLength(buf) == 8, "worker message changed splice representation");
    sbuf_t *ordinary = sbufCreate(32);
    sbufSpliceReadToBuffer(buf, ordinary, 32);
#else
    sbuf_t *ordinary = buf;
#endif
    for (unsigned i = 0; i < 32; ++i)
        require(sbufGetRawPtr(ordinary)[i] == i, "worker message changed payload bytes");
#if WW_HAVE_SPLICE
    sbufDestroy(ordinary);
#endif
}

static input_result_t pipeTestOwnedPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    require(currentThreadOwnsWorker(lineGetWID(line)), "pipe owned Payload ran outside its target worker");
    pipeCheckPayload(buf);
    sbufDestroy(buf);
    atomicAddExplicit(&g_pipe_owned_payload_count, 1, memory_order_release);
    return kInputReady;
}

static input_result_t pipeTestBorrowedPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    require(currentThreadOwnsWorker(lineGetWID(line)), "pipe borrowed Payload ran outside its owner worker");
    pipeCheckPayload(buf);
    atomicAddExplicit(&g_pipe_borrowed_payload_count, 1, memory_order_relaxed);
    sbufDestroy(buf);
    return kInputReady;
}

typedef struct pipe_down_call_s
{
    tunnel_t                             *wrapper;
    line_t                               *line;
    sbuf_t                               *payload;
    atomic_bool                          *done;
    worker_message_enqueue_test_failure_e failure;
    bool                                  finish;
} pipe_down_call_t;

static void pipeWaitNextBatch(void *worker, void *done, void *arg2, void *arg3);

static void pipeDownCallOnWorker(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t         *worker = worker_arg;
    discard           arg2;
    discard           arg3;
    pipe_down_call_t *call = arg1;
    require(worker->wid == lineGetWID(call->line), "pipe downstream callback ran on the wrong worker");
#ifdef WW_WORKER_MESSAGE_TEST_SEAM
    if (call->failure != kWorkerMessageEnqueueFailNone)
    {
        workerMessagesEnqueueTestSetFailure(call->failure);
    }
#endif
    if (call->finish)
    {
        tunnelCloseFrom(call->wrapper->next, call->line);
    }
    else
    {
        tunnelPrevDownstreamPayload(call->wrapper->next, call->line, call->payload);
    }
    if (call->done != NULL)
        pipeWaitNextBatch(worker, call->done, NULL, NULL);
}

static void pipeWorkerStopCall(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard arg2;
    discard arg3;
    ((tunnel_t *) arg1)->onWorkerStop(arg1, ((worker_t *) worker)->wid, testShutdownContext());
}

static void pipeTestOwnedFinish(tunnel_t *t, line_t *line)
{
    if (line->creator != t->prev)
        return;
    require(currentThreadOwnsWorker(lineGetWID(line)), "pipe owned Finish ran outside its target worker");
    atomicAddExplicit(&g_pipe_owned_finish_count, 1, memory_order_relaxed);
}

static void pipeTestBorrowedFinish(tunnel_t *t, line_t *line)
{
    discard t;
    require(currentThreadOwnsWorker(lineGetWID(line)), "pipe borrowed Finish ran outside its owner worker");
    atomicAddExplicit(&g_pipe_borrowed_finish_count, 1, memory_order_relaxed);
}

#ifdef WW_WORKER_MESSAGE_LINK_WRAP

static atomic_uint g_pipe_shutdown_requests;

bool __real_wloopPostEvent(wloop_t *loop, wevent_t *event);
bool __wrap_wloopPostEvent(wloop_t *loop, wevent_t *event);
bool __wrap_signalmanagerRequestShutdownPreservingAcceptedStatus(int exit_code);

bool __wrap_signalmanagerRequestShutdownPreservingAcceptedStatus(int exit_code)
{
    require(exit_code == 1, "pipe refusal requested the wrong shutdown status");
    atomicAddExplicit(&g_pipe_shutdown_requests, 1, memory_order_relaxed);
    return true;
}

bool __wrap_wloopPostEvent(wloop_t *loop, wevent_t *event)
{
    if (atomicLoadExplicit(&g_fail_wakeup_post, memory_order_acquire))
    {
        return false;
    }
    return __real_wloopPostEvent(loop, event);
}
#endif

static void pipeOnWorker(wid_t wid, WorkerMessageCallback callback, void *arg1, void *arg2);

static void tryForeignPipeSource(void *worker, void *child, void *source, void *unused)
{
    discard unused;
    require(((worker_t *) worker)->wid == 1 && ! lineIsOnCurrentWorker(source), "expected a foreign pipe caller");
    // Worker 2 is a valid target distinct from both caller and owner.
    require(! pipeTo(child, source, 2), "pipeTo accepted a source line owned by another worker");
}

static void testPipeToRejectsBadWorkers(tunnel_t *child, line_t *source)
{
    // The same attached source must migrate successfully after these refusals.
    // Reaching the publication seam would mean a later check masked a bad WID.
    atomicStoreExplicit(&g_pipe_stop_in_fast_check_seam, true, memory_order_release);
    require(! pipeTo(child, source, 0), "pipeTo accepted the current worker as its target");
    require(! pipeTo(child, source, getWorkersCount()), "pipeTo accepted an out-of-range target worker");
    require(! pipeTo(child, source, kInvalidWID), "pipeTo accepted kInvalidWID as its target");
    pipeOnWorker(1, tryForeignPipeSource, child, source);
    require(atomicExchangeExplicit(&g_pipe_stop_in_fast_check_seam, false, memory_order_acq_rel),
            "an invalid worker reached pipe publication");
    require(atomicLoadU32Relaxed(&source->allocation_refs) == 2 &&
                masterpoolGetCheckedOut(child->chain->masterpool_line_pool) == 1,
            "a rejected pipeTo retained a reference or companion");
}

static void requirePipeLineStateZero(tunnel_t *pipe_tunnel, line_t *line, const char *message)
{
    const uint8_t *state = lineGetState(line, pipe_tunnel);
    for (uint32_t i = 0; i < tunnelGetLineStateSize(pipe_tunnel); ++i)
    {
        require(state[i] == 0, message);
    }
}

void pipeQueueBarrier(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard worker;
    discard arg2;
    discard arg3;
    atomicStoreExplicit((atomic_bool *) arg1, true, memory_order_release);
}

static void pipeDrainReturned(wevent_t *event)
{
    atomic_bool *done = weventGetUserdata(event);
    atomicStoreExplicit(done, true, memory_order_release);
}

/* A worker message can signal while the current drain still accepts posts
 * under its existing wake. In these fixtures one batch covers the preceding
 * work. A custom event behind that wake runs after the drain returns. */
static void pipeWaitForWorkerOneDrain(void)
{
    atomic_bool done;
    atomic_init(&done, false);
    wevent_t event = {.cb = pipeDrainReturned, .userdata = &done};
    require(wloopPostEvent(getWorkerLoop(1), &event), "pipe drain observer refused");
    waitForAtomicBool(&done, "worker 1 did not finish its pipe message drain");
}

static void testIngressContextCopy(tunnel_chain_t *chain)
{
    tunnel_t          *owner   = chain->tunnels.tuns[0];
    line_t            *source  = lineCreate(chain, 0);
    line_t            *child   = lineCreate(chain, 0);
    routing_context_t *ingress = lineGetRoutingContext(source);
    routing_context_t *copy    = lineGetRoutingContext(child);
    require(lineIsAlive(source) && source->creator == NULL && source->lifetime_holds == 1 &&
                ! lineHasParticipants(source) && tunnelIsEnabledForLine(owner, source) &&
                atomicLoadU32Relaxed(&source->allocation_refs) == 1,
            "raw allocation did not start with one reference and a fresh creator slot");
    lineRegisterCreator(source, owner);
    require(source->creator == owner && source->lifetime_holds == 0 && lineCanStartWork(source, owner) &&
                atomicLoadU32Relaxed(&source->allocation_refs) == 1,
            "creator registration changed the physical reference or failed to attach");
    require(lineGetMark(source) == NULL, "fresh line inherited a mark from its pool");
    line_mark_t mark;
    require(lineMarkParseHex("00000000000000000000000000000000", &mark), "all-zero mark failed to parse");
    lineSetMark(source, &mark);
    require(lineGetMark(source) != NULL && memoryCompare(lineGetMark(source)->bytes, mark.bytes, kLineMarkSize) == 0,
            "all-zero mark was treated as absent");
    require(lineMarkParseHex("fF0000000000000000000000000000Ac", &mark) &&
                memoryCompare(mark.bytes, kPipeMark.bytes, kLineMarkSize) == 0,
            "hex parser changed the order or case handling of mark bytes");
    require(! lineMarkParseHex("", &mark) && ! lineMarkParseHex("ff0000000000000000000000000000a", &mark) &&
                ! lineMarkParseHex("ff0000000000000000000000000000acc", &mark) &&
                ! lineMarkParseHex("0000000000000000000000000000000z", &mark) &&
                memoryCompare(mark.bytes, kPipeMark.bytes, kLineMarkSize) == 0,
            "invalid mark length or digits were accepted or partially changed the output");
    lineSetMark(source, &mark);
    addresscontextDomainSetByString(&ingress->src_ctx, "ingress.example");
    addresscontextSetOnlyProtocol(&ingress->src_ctx, IP_PROTO_TCP);
    addresscontextSetPort(&ingress->src_ctx, 8080);
    ingress->local_listener_port = 8080;
    ingress->peer_source_port    = 45123;
    lineAddAuthenticatedCredentials(source, "ingress-user", "ingress-password");
    addresscontextDomainSetByString(&copy->dest_ctx, "child.example");
    addresscontextSetPort(&copy->dest_ctx, 443);

    lineCopyIngressContext(child, source);
    require(lineCanStartWork(source, owner) && child->creator == NULL && child->lifetime_holds == 1 &&
                ! lineHasParticipants(child) && tunnelIsEnabledForLine(owner, child),
            "ingress copy changed creator participation");
    require(addresscontextIsDomain(&copy->src_ctx) && copy->src_ctx.domain != ingress->src_ctx.domain &&
                copy->src_ctx.proto_tcp && copy->src_ctx.port == 8080,
            "ingress copy lost the source endpoint");
    require(copy->local_listener_port == 8080 && copy->peer_source_port == 45123,
            "ingress copy lost the observed ports");
    require(addresscontextIsDomain(&copy->dest_ctx) && stringCompare(copy->dest_ctx.domain, "child.example") == 0 &&
                copy->dest_ctx.port == 443,
            "ingress copy changed the child's selected destination");
    require(lineGetAuthenticatedPassword(child) != lineGetAuthenticatedPassword(source),
            "ingress copy shared owned credential storage");
    require(lineGetMark(child) == NULL, "copying ingress identity marked an independent line");
    line_t *companion = lineCreate(chain, 0);
    addresscontextSetOnlyProtocol(&ingress->dest_ctx, IP_PROTO_TCP);
    lineCopyContext(companion, source);
    require(lineGetMark(source) != NULL && memoryCompare(lineGetMark(source)->bytes, mark.bytes, kLineMarkSize) == 0 &&
                lineGetMark(companion) == NULL &&
                addresscontextGetTransportOffer(lineGetDestinationAddressContext(companion)) ==
                    kAddressContextTransportTcp,
            "copying endpoints must preserve the transport and keep the mark on the original line");
    lineReleaseUnregistered(companion);
    tunnelCloseFrom(owner, source);
    require(stringCompare(copy->src_ctx.domain, "ingress.example") == 0,
            "ingress copy lost its source hostname after source teardown");
    require(lineHasAuthenticatedCredentials(child, "ingress-user", "ingress-password"),
            "ingress copy lost the inherited identity after source teardown");
    lineReleaseUnregistered(child);

    // The source may borrow mutable storage from an accepted socket. An
    // observed IP name is extra metadata, independent of the selected IP.
    for (unsigned observed = 0; observed < 2; ++observed)
    {
        source                    = lineCreate(chain, 0);
        child                     = lineCreate(chain, 0);
        address_context_t *src    = lineGetSourceAddressContext(source);
        address_context_t *saved  = lineGetSourceAddressContext(child);
        char               name[] = "mutable.example";
        if (observed)
        {
            require(addresscontextSetIpAddressPortProtocol(src, "2001:db8::11", 443, IPPROTO_TCP) &&
                        addresscontextSetObservedDomain(src, (const uint8_t *) name, sizeof(name) - 1),
                    "could not set observed source name");
        }
        else
            addresscontextDomainSetConstMem(src, name, sizeof(name) - 1);
        lineCopyIngressContext(child, source);
        require(saved->domain != NULL && saved->domain != src->domain && ! saved->domain_constant &&
                    addresscontextIsIp(saved) == (bool) observed,
                "ingress copy did not own the original name and endpoint");
        if (observed)
            require(saved->domain_resolved && saved->port == 443 && ipAddrCmp(&saved->ip_address, &src->ip_address),
                    "observed source name replaced its IP");
        name[0] = 'X';
        lineReleaseUnregistered(source);
        require(stringCompare(saved->domain, "mutable.example") == 0, "ingress retained mutable source storage");
        lineReleaseUnregistered(child);
    }
}

static void pipeReleaseObserved(line_t *line)
{
    require(! lineIsAlive(line) && lineRunnableEventCount(line) == 0, "pipe participants survived retirement");
    lineUnref(line);
}

void testPipePublicationIsLinearizedWithPreStop(void)
{
    atomicStoreRelaxed(&g_pipe_creator_count, 0);
    atomicStoreRelaxed(&g_pipe_init_count, 0);
    atomicStoreRelaxed(&g_pipe_owned_finish_count, 0);
    atomicStoreRelaxed(&g_pipe_borrowed_finish_count, 0);
    atomicStoreRelaxed(&g_pipe_owned_payload_count, 0);
    atomicStoreRelaxed(&g_pipe_borrowed_payload_count, 0);
    atomicStorePtrExplicit(&g_pipe_owned_line, NULL, memory_order_release);

    tunnel_t *previous = tunnelCreate(NULL, 0, 0);
    tunnel_t *child    = tunnelCreate(NULL, 0, 1);
    require(previous != NULL && child != NULL, "failed to create pipe publication endpoints");
    child->onLineCleanup    = pipeTestClearChild;
    previous->onLineCleanup = pipeTestClearPrevious;
    child->fnInitU       = pipeTestOwnedInit;
    child->fnPayloadU    = pipeTestOwnedPayload;
    child->fnFinishU     = pipeTestOwnedFinish;
    previous->fnPayloadD = pipeTestBorrowedPayload;
    previous->fnFinishD  = pipeTestBorrowedFinish;

    tunnel_t *pipe_tunnel = pipetunnelCreate(child);
    require(pipe_tunnel != NULL, "failed to create pipe publication tunnel");
    tunnelBind(previous, pipe_tunnel);
    tunnelBind(pipe_tunnel, child);
    tunnel_t       *nodes[] = {previous, pipe_tunnel, child};
    tunnel_chain_t *chain   = twfChainCreateForWorkers(nodes, ARRAY_SIZE(nodes), false, getWorkersCount());

    testIngressContextCopy(chain);
    pipe_tunnel->onStart(pipe_tunnel);
    line_t *source = pipeTestCreateSourceLine(chain);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 1,
            "pipe stop-race fixture began with the wrong line count");

    atomicStoreExplicit(&g_pipe_stop_in_fast_check_seam, true, memory_order_release);
    require(! pipeTo(child, source, 1), "pipe publication crossed a completed PreStop transition");
    require(! atomicLoadExplicit(&g_pipe_stop_in_fast_check_seam, memory_order_acquire),
            "pipe fast-check stop seam was not reached");
    require(lineCanStartWork(source, pipe_tunnel) && lineCanStartWork(source, child) &&
                atomicLoadU32Relaxed(&source->allocation_refs) == 2,
            "stop-winning pipeTo changed the borrowed transport or retained a reference");
    // The local slot is still live. Check the return path instead of inspecting structure padding.
    require(pipeCanReply(child, source) && ! pipeIsCompanion(child, source),
            "stop-winning pipeTo changed the local return path");
    require(atomicLoadExplicit(&g_pipe_init_count, memory_order_acquire) == 0, "stop-winning pipeTo emitted Init");
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 1,
            "stop-winning pipeTo retained its staged owned line");

    tunnelCloseFrom(previous, source);
    pipeReleaseObserved(source);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0,
            "stop-winning pipe fixture retained its borrowed source line");
    twfChainDestroy(chain);
    pipetunnelDestroy(pipe_tunnel, testShutdownContext());
    tunnelDestroy(previous);

    previous = tunnelCreate(NULL, 0, 0);
    child    = tunnelCreate(NULL, 0, 1);
    require(previous != NULL && child != NULL, "failed to recreate pipe publication endpoints");
    child->onLineCleanup    = pipeTestClearChild;
    previous->onLineCleanup = pipeTestClearPrevious;
    child->fnInitU       = pipeTestOwnedInit;
    child->fnPayloadU    = pipeTestOwnedPayload;
    child->fnFinishU     = pipeTestOwnedFinish;
    previous->fnPayloadD = pipeTestBorrowedPayload;
    previous->fnFinishD  = pipeTestBorrowedFinish;
    pipe_tunnel          = pipetunnelCreate(child);
    require(pipe_tunnel != NULL, "failed to recreate pipe publication tunnel");
    tunnelBind(previous, pipe_tunnel);
    tunnelBind(pipe_tunnel, child);
    // A cross-worker allocation must also inherit a raised gather allowance.
    child->required_input_upstream = 12U << 20;
    tunnel_t *second_nodes[]       = {previous, pipe_tunnel, child};
    chain = twfChainCreateForWorkers(second_nodes, ARRAY_SIZE(second_nodes), false, getWorkersCount());
    require(chain->input_data_limit > kLinePayloadLimit, "pipe fixture lost its declared gather");
    pipe_tunnel->onStart(pipe_tunnel);

    atomicStoreExplicit(&GSTATE.workers_run_flag, true, memory_order_release);
    for (wid_t wid = 1; wid < getWorkersCount(); ++wid)
    {
        waitForAtomicBool(&getWorker(wid)->message_admission_open,
                          "worker did not open message admission for the live pipe fixture");
    }

    // The identity cases leave a message queued on worker 1 before startup.
    pipeWaitForWorkerOneDrain();

#ifdef WW_WORKER_MESSAGE_LINK_WRAP
    const worker_message_enqueue_test_failure_e pipe_failures[] = {
        kWorkerMessageEnqueueFailWakeupPost,
    };
    atomicStoreRelaxed(&g_pipe_shutdown_requests, 0);
    for (uint32_t failure_index = 0; failure_index < ARRAY_SIZE(pipe_failures); ++failure_index)
    {
        line_t *refused_source = pipeTestCreateSourceLine(chain);
        tunnelHoldPressure(previous, refused_source, false);
        workerMessagesEnqueueTestSetFailure(pipe_failures[failure_index]);
        require(! pipeTo(child, refused_source, 1), "pipe Init queue refusal was reported as admitted");
        require(lineCanStartWork(refused_source, pipe_tunnel) && lineCanStartWork(refused_source, child) &&
                    atomicLoadU32Relaxed(&refused_source->allocation_refs) == 2 &&
                    atomicLoadRelaxed(&g_pipe_creator_count) == 0,
                "pipe Init refusal changed the borrowed transport or registered the companion");
        requirePipeLineStateZero(pipe_tunnel, refused_source, "pipe Init refusal retained borrowed line state");
        require(tunnelConsumerPaused(pipe_tunnel, refused_source, false),
                "pipe Init refusal dropped the original transport's pressure");
        tunnelReleaseInput(previous, refused_source, false);
        require(! tunnelConsumerPaused(pipe_tunnel, refused_source, false),
                "borrowed transport did not accept Resume after pipe Init refusal");
        require(atomicLoadExplicit(&g_pipe_init_count, memory_order_acquire) == 0,
                "pipe Init refusal ran a late callback");
        require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 1,
                "pipe Init refusal retained its staged owned line or pair reference");
        tunnelCloseFrom(previous, refused_source);
        pipeReleaseObserved(refused_source);
        require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0,
                "pipe Init refusal retained the borrowed source allocation");
    }
    require(atomicLoadRelaxed(&g_pipe_shutdown_requests) == ARRAY_SIZE(pipe_failures),
            "pipe queue refusals did not each request one terminal reconciliation");
#endif

    source = pipeTestCreateSourceLine(chain);
    testPipeToRejectsBadWorkers(child, source);
    require(pipeTo(child, source, 1), "publication-winning pipeTo rejected a valid pair");
    require(! pipeIsCompanion(child, source) && ! pipeCanReply(child, source),
            "published source was confused with its companion or an unpaired local line");
    for (uint32_t attempt = 0; attempt < 5000 && atomicLoadExplicit(&g_pipe_init_count, memory_order_acquire) != 1;
         ++attempt)
    {
        wwSleepMS(1);
    }
    require(atomicLoadExplicit(&g_pipe_init_count, memory_order_acquire) == 1,
            "publication-winning pipe Init did not reach worker 1");

    pipe_payload_lifetime_t up_lifetime;
    tunnelNextUpstreamPayload(previous, source, pipeTestPayload(&up_lifetime));
    for (uint32_t attempt = 0;
         attempt < 5000 && atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) != 1;
         ++attempt)
    {
        wwSleepMS(1);
    }
    require(atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 1,
            "pipe upstream Payload did not reach the owned line exactly once");
    require(atomicLoadRelaxed(&up_lifetime.releases) == 1, "pipe upstream Payload was not released exactly once");

    pipe_payload_lifetime_t down_lifetime;
    pipe_down_call_t        down_call = {
               .wrapper = pipe_tunnel,
               .line    = atomicLoadPtrExplicit(&g_pipe_owned_line, memory_order_acquire),
               .payload = pipeTestPayload(&down_lifetime),
               .finish  = false,
    };
    require(sendWorkerMessageForceQueueWithCleanup(1, pipeDownCallOnWorker, NULL, &down_call, NULL, NULL),
            "failed to admit the pipe downstream Payload fixture");
    for (uint32_t attempt = 0; attempt < 5000 && atomicLoadRelaxed(&g_pipe_borrowed_payload_count) != 1; ++attempt)
    {
        discard wloopProcessEvents(getWorkerLoop(0), 0);
        wwSleepMS(1);
    }
    require(atomicLoadRelaxed(&g_pipe_borrowed_payload_count) == 1,
            "pipe downstream Payload did not reach the borrowed line exactly once");
    require(atomicLoadRelaxed(&down_lifetime.releases) == 1, "pipe downstream Payload was not released exactly once");

    line_t *upstream_finished_source = pipeTestCreateSourceLine(chain);
    require(pipeTo(child, upstream_finished_source, 1), "failed to create the upstream-Finish pipe pair");
    for (uint32_t attempt = 0; attempt < 5000 && atomicLoadExplicit(&g_pipe_init_count, memory_order_acquire) != 2;
         ++attempt)
    {
        wwSleepMS(1);
    }
    require(atomicLoadExplicit(&g_pipe_init_count, memory_order_acquire) == 2,
            "upstream-Finish pair Init did not reach worker 1");
    tunnelCloseFrom(previous, upstream_finished_source);
    for (uint32_t attempt = 0; attempt < 5000 && atomicLoadRelaxed(&g_pipe_owned_finish_count) != 1; ++attempt)
    {
        wwSleepMS(1);
    }
    require(atomicLoadRelaxed(&g_pipe_owned_finish_count) == 1,
            "upstream Finish did not close the owned role exactly once");
    require(atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 0,
            "upstream Finish reflected back toward its already-finished sender");
    requirePipeLineStateZero(
        pipe_tunnel, upstream_finished_source, "upstream Finish retained the borrowed line-state attachment");
    pipeReleaseObserved(upstream_finished_source);

    line_t *downstream_finished_source = pipeTestCreateSourceLine(chain);
    require(pipeTo(child, downstream_finished_source, 1), "failed to create the downstream-Finish pipe pair");
    for (uint32_t attempt = 0; attempt < 5000 && atomicLoadExplicit(&g_pipe_init_count, memory_order_acquire) != 3;
         ++attempt)
    {
        wwSleepMS(1);
    }
    require(atomicLoadExplicit(&g_pipe_init_count, memory_order_acquire) == 3,
            "downstream-Finish pair Init did not reach worker 1");
    pipe_down_call_t finish_call = {
        .wrapper = pipe_tunnel,
        .line    = atomicLoadPtrExplicit(&g_pipe_owned_line, memory_order_acquire),
        .finish  = true,
    };
    require(sendWorkerMessageForceQueueWithCleanup(1, pipeDownCallOnWorker, NULL, &finish_call, NULL, NULL),
            "failed to admit the pipe downstream Finish fixture");
    for (uint32_t attempt = 0; attempt < 5000 && atomicLoadRelaxed(&g_pipe_borrowed_finish_count) != 1; ++attempt)
    {
        discard wloopProcessEvents(getWorkerLoop(0), 0);
        wwSleepMS(1);
    }
    require(atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1,
            "downstream Finish did not close the borrowed role exactly once");
    require(atomicLoadRelaxed(&g_pipe_owned_finish_count) == 1,
            "downstream Finish reflected back toward its already-finished sender");
    requirePipeLineStateZero(
        pipe_tunnel, downstream_finished_source, "downstream Finish retained the borrowed line-state attachment");
    pipeReleaseObserved(downstream_finished_source);

    line_t *worker_stop_source = pipeTestCreateSourceLine(chain);
    require(pipeTo(child, worker_stop_source, 1), "failed to create the worker-stop pipe pair");
    for (uint32_t attempt = 0; attempt < 5000 && atomicLoadExplicit(&g_pipe_init_count, memory_order_acquire) != 4;
         ++attempt)
    {
        wwSleepMS(1);
    }
    require(atomicLoadExplicit(&g_pipe_init_count, memory_order_acquire) == 4,
            "worker-stop pair Init did not reach worker 1");
    pipe_tunnel->onWorkerStop(pipe_tunnel, 0, testShutdownContext());
    /* Unlike production worker drain, this stop runs inside a normal
     * message batch. Abort cleanup publishes the final registry removal
     * only after the whole batch returns. Observe a successor batch. */
    pipeOnWorker(1, pipeWorkerStopCall, pipe_tunnel, NULL);
    require(atomicLoadRelaxed(&g_pipe_owned_finish_count) == 3 && atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 3,
            "worker-stop did not finish both roles of every live pipe pair exactly once");
    requirePipeLineStateZero(pipe_tunnel, worker_stop_source, "worker-stop retained borrowed line state");
    pipeReleaseObserved(worker_stop_source);

    pipe_tunnel->onStop(pipe_tunnel, testShutdownContext());
    requirePipeLineStateZero(pipe_tunnel, source, "pipe stop retained the borrowed line-state attachment");
    require(atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 3,
            "pipe stop did not finish the borrowed role exactly once");
    require(atomicLoadRelaxed(&g_pipe_owned_finish_count) == 3,
            "pipe stop did not finish the initialized owned role exactly once");
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 1,
            "pipe stop did not reclaim its owned line and pair references");

    pipeReleaseObserved(source);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0,
            "pipe publication fixture retained a line after final borrowed release");
    twfChainDestroy(chain);
    pipetunnelDestroy(pipe_tunnel, testShutdownContext());
    tunnelDestroy(previous);
}

typedef struct pipe_message_case_fixture_s
{
    tunnel_t       *previous;
    tunnel_t       *child;
    tunnel_t       *wrapper;
    tunnel_chain_t *chain;
    line_t         *borrowed;
    line_t         *owned;
} pipe_message_case_fixture_t;

static void pipeMessageCaseCreateWithInit(pipe_message_case_fixture_t *fixture, TunnelFlowRoutineInit init)
{
    memoryZero(fixture, sizeof(*fixture));
    atomicStoreRelaxed(&g_pipe_init_count, 0);
    atomicStoreRelaxed(&g_pipe_owned_finish_count, 0);
    atomicStoreRelaxed(&g_pipe_borrowed_finish_count, 0);
    atomicStoreRelaxed(&g_pipe_owned_payload_count, 0);
    atomicStoreRelaxed(&g_pipe_borrowed_payload_count, 0);
    atomicStorePtrExplicit(&g_pipe_owned_line, NULL, memory_order_release);

    fixture->previous = tunnelCreate(NULL, 0, 0);
    fixture->child    = tunnelCreate(NULL, 0, 1);
    require(fixture->previous != NULL && fixture->child != NULL, "failed to create pipe message endpoints");
    fixture->child->onLineCleanup    = pipeTestClearChild;
    fixture->previous->onLineCleanup = pipeTestClearPrevious;
    fixture->child->fnInitU          = init;
    fixture->child->fnPayloadU    = pipeTestOwnedPayload;
    fixture->child->fnFinishU     = pipeTestOwnedFinish;
    fixture->previous->fnPayloadD = pipeTestBorrowedPayload;
    fixture->previous->fnFinishD  = pipeTestBorrowedFinish;

    fixture->wrapper = pipetunnelCreate(fixture->child);
    require(fixture->wrapper != NULL, "failed to create pipe message wrapper");
    tunnelBind(fixture->previous, fixture->wrapper);
    tunnelBind(fixture->wrapper, fixture->child);
    tunnel_t *nodes[] = {fixture->previous, fixture->wrapper, fixture->child};
    fixture->chain    = twfChainCreateForWorkers(nodes, ARRAY_SIZE(nodes), false, getWorkersCount());
    fixture->wrapper->onStart(fixture->wrapper);

    fixture->borrowed = pipeTestCreateSourceLine(fixture->chain);
}

static void pipeMessageCaseCreate(pipe_message_case_fixture_t *fixture)
{
    pipeMessageCaseCreateWithInit(fixture, pipeTestOwnedInit);
}

static void pipeMessageCasePublish(pipe_message_case_fixture_t *fixture)
{
    require(pipeTo(fixture->child, fixture->borrowed, 1), "failed to publish the pipe message pair");
    for (uint32_t attempt = 0; attempt < 5000 && atomicLoadExplicit(&g_pipe_init_count, memory_order_acquire) != 1;
         ++attempt)
    {
        wwSleepMS(1);
    }
    require(atomicLoadExplicit(&g_pipe_init_count, memory_order_acquire) == 1,
            "pipe message pair Init did not reach worker 1");
    fixture->owned = atomicLoadPtrExplicit(&g_pipe_owned_line, memory_order_acquire);
    require(fixture->owned != NULL, "pipe message pair did not publish its owned line");
}

static void pipeMessageCaseSetup(pipe_message_case_fixture_t *fixture)
{
    pipeMessageCaseCreate(fixture);
    pipeMessageCasePublish(fixture);
}

static void pipeMessageCaseDrainAndDestroy(pipe_message_case_fixture_t *fixture)
{
    fixture->wrapper->onQuiesceRequest(fixture->wrapper, testShutdownContext());
    fixture->wrapper->onWorkerStop(fixture->wrapper, 0, testShutdownContext());

    pipeOnWorker(1, pipeWorkerStopCall, fixture->wrapper, NULL);

    // The canceled-Init case created this transport on worker 1. Its owner
    // and pair must both have published their releases before inspection.
    require(atomicLoadU32Explicit(&fixture->borrowed->allocation_refs, memory_order_acquire) == 1,
            "pipe worker drain retained a transport reference");
    requirePipeLineStateZero(fixture->wrapper, fixture->borrowed, "pipe message case retained borrowed line state");
    pipeReleaseObserved(fixture->borrowed);
    require(masterpoolGetCheckedOut(fixture->chain->masterpool_line_pool) == 0,
            "pipe message case retained an owned line or pair reference");

    /* Repeated stop is intentionally harmless after both authoritative worker
     * inventories have been drained. */
    fixture->wrapper->onWorkerStop(fixture->wrapper, 0, testShutdownContext());
    twfChainDestroy(fixture->chain);
    pipetunnelDestroy(fixture->wrapper, testShutdownContext());
    tunnelDestroy(fixture->previous);
}

typedef struct pipe_blocking_barrier_s
{
    atomic_bool entered;
    atomic_bool release;
    atomic_bool done;
} pipe_blocking_barrier_t;

static void pipeBlockingBarrier(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard                  worker;
    discard                  arg2;
    discard                  arg3;
    pipe_blocking_barrier_t *barrier = arg1;
    atomicStoreExplicit(&barrier->entered, true, memory_order_release);
    while (! atomicLoadExplicit(&barrier->release, memory_order_acquire))
    {
        YIELD_THREAD();
    }
    atomicStoreExplicit(&barrier->done, true, memory_order_release);
}

static void pipeRunRefusalCase(bool upstream, bool finish, worker_message_enqueue_test_failure_e failure)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseSetup(&fixture);
    atomicStoreRelaxed(&g_pipe_shutdown_requests, 0);

    pipe_payload_lifetime_t lifetime;
    sbuf_t                 *payload = finish ? NULL : pipeTestPayload(&lifetime);
    if (upstream)
    {
        // The companion publishes its Init count inside the worker callback.
        pipeWaitForWorkerOneDrain();
        workerMessagesEnqueueTestSetFailure(failure);
        if (finish)
        {
            tunnelCloseFrom(fixture.previous, fixture.borrowed);
        }
        else
        {
            tunnelNextUpstreamPayload(fixture.previous, fixture.borrowed, payload);
        }
    }
    else
    {
        atomic_bool done;
        atomic_init(&done, false);
        pipe_down_call_t call = {
            .wrapper = fixture.wrapper,
            .line    = fixture.owned,
            .payload = payload,
            .done    = &done,
            .failure = failure,
            .finish  = finish,
        };
        require(sendWorkerMessageForceQueueWithCleanup(1, pipeDownCallOnWorker, NULL, &call, NULL, NULL),
                "failed to admit the pipe refusal driver");
        waitForAtomicBool(&done, "pipe refusal driver did not complete");
    }

    require(atomicLoadRelaxed(&g_pipe_shutdown_requests) == 1,
            "pipe Payload/Finish refusal did not request one terminal reconciliation");
    if (! finish)
    {
        require(atomicLoadRelaxed(&lifetime.releases) == 1, "refused pipe Payload was not recycled exactly once");
        require(atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 0 &&
                    atomicLoadRelaxed(&g_pipe_borrowed_payload_count) == 0,
                "refused pipe Payload reached a user callback");
    }
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static void pipeRunAdmittedLateCase(bool upstream, bool finish)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseSetup(&fixture);

    pipe_payload_lifetime_t lifetime;
    sbuf_t                 *payload = finish ? NULL : pipeTestPayload(&lifetime);
    pipe_blocking_barrier_t barrier;
    memoryZero(&barrier, sizeof(barrier));
    atomic_init(&barrier.entered, false);
    atomic_init(&barrier.release, false);
    atomic_init(&barrier.done, false);

    if (upstream)
    {
        require(sendWorkerMessageForceQueueWithCleanup(1, pipeBlockingBarrier, NULL, &barrier, NULL, NULL),
                "failed to admit the pipe late-dispatch barrier");
        waitForAtomicBool(&barrier.entered, "pipe late-dispatch barrier did not stop worker 1");
        if (finish)
        {
            tunnelCloseFrom(fixture.previous, fixture.borrowed);
        }
        else
        {
            tunnelNextUpstreamPayload(fixture.previous, fixture.borrowed, payload);
        }
        fixture.wrapper->onQuiesceRequest(fixture.wrapper, testShutdownContext());
        atomicStoreExplicit(&barrier.release, true, memory_order_release);
        waitForAtomicBool(&barrier.done, "pipe late-dispatch barrier did not release worker 1");
        if (! finish)
        {
            for (uint32_t attempt = 0; attempt < 5000 && atomicLoadRelaxed(&lifetime.releases) == 0; ++attempt)
            {
                wwSleepMS(1);
            }
        }
        else
        {
            for (uint32_t attempt = 0; attempt < 5000 && atomicLoadRelaxed(&g_pipe_owned_finish_count) == 0; ++attempt)
            {
                wwSleepMS(1);
            }
        }
    }
    else
    {
        atomic_bool done;
        atomic_init(&done, false);
        pipe_down_call_t call = {
            .wrapper = fixture.wrapper,
            .line    = fixture.owned,
            .payload = payload,
            .done    = &done,
            .failure = kWorkerMessageEnqueueFailNone,
            .finish  = finish,
        };
        require(sendWorkerMessageForceQueueWithCleanup(1, pipeDownCallOnWorker, NULL, &call, NULL, NULL),
                "failed to admit the downstream late-dispatch driver");
        waitForAtomicBool(&done, "downstream late-dispatch driver did not admit its pipe message");
        fixture.wrapper->onQuiesceRequest(fixture.wrapper, testShutdownContext());
        for (uint32_t attempt = 0; attempt < 5000 && (! finish ? atomicLoadRelaxed(&lifetime.releases) == 0
                                                               : atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 0);
             ++attempt)
        {
            discard wloopProcessEvents(getWorkerLoop(0), 0);
            wwSleepMS(1);
        }
    }

    if (! finish)
    {
        require(atomicLoadRelaxed(&lifetime.releases) == 1, "late pipe Payload was not recycled exactly once");
        require(atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 0 &&
                    atomicLoadRelaxed(&g_pipe_borrowed_payload_count) == 0,
                "late pipe Payload crossed a terminal pair");
    }
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static void pipeRequirePayloadBeforeOwnedFinish(tunnel_t *t, line_t *line)
{
    if (line->creator == t->prev)
        require(atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 1,
                "upstream Finish reached the destination before its 32 queued bytes");
    pipeTestOwnedFinish(t, line);
}

static void pipeRequirePayloadBeforeBorrowedFinish(tunnel_t *t, line_t *line)
{
    require(atomicLoadRelaxed(&g_pipe_borrowed_payload_count) == 1,
            "downstream Finish reached the destination before its 32 queued bytes");
    pipeTestBorrowedFinish(t, line);
}

/* Change the receiving endpoint on its own worker. */
static void pipeSetReceiverPaused(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard                      arg3;
    pipe_message_case_fixture_t *fixture = arg1;
    const bool                   paused  = arg2 != NULL;
    const bool                   up      = ((worker_t *) worker)->wid != 0;
    (paused ? tunnelHoldPressure
            : tunnelReleaseInput)(up ? fixture->child : fixture->previous, up ? fixture->owned : fixture->borrowed, up);
}

static void pipeFinishDownstreamSource(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard                      worker;
    discard                      arg3;
    pipe_message_case_fixture_t *fixture = arg1;
    tunnelPrevDownstreamPayload(fixture->child, fixture->owned, arg2);
    lineRef(fixture->owned);
    tunnelCloseFrom(fixture->child, fixture->owned);
    /* Earlier reverse pressure can still precede Finish in this wake.
     * The child must retire immediately, the owner by the next root. */
    require(! lineCanStartWork(fixture->owned, fixture->child), "child remained active after local close");
}

static void pipeWaitNextBatch(void *worker, void *done, void *arg2, void *arg3)
{
    discard arg2;
    discard arg3;
    /* A message appended before dispatch can share the wake it observes.
     * Post from the captured batch so the observer runs after its return. */
    require(sendWorkerMessageForceQueueWithCleanup(
                ((worker_t *) worker)->wid, pipeQueueBarrier, NULL, done, NULL, NULL) == kWorkerMessageSubmitAccepted,
            "pipe next-batch barrier refused");
}

static void pipeWaitForQueue(wid_t wid)
{
    atomic_bool done;
    atomic_init(&done, false);
    require(sendWorkerMessageForceQueueWithCleanup(wid, pipeWaitNextBatch, NULL, &done, NULL, NULL),
            "source-close completion refused");
    if (wid == 0)
    {
        for (unsigned attempt = 0; attempt < 64 && ! atomicLoadExplicit(&done, memory_order_acquire); ++attempt)
            discard wloopProcessEvents(getWorkerLoop(0), 0);
    }
    waitForAtomicBool(&done, "source-close completion missing");
}

static void pipeOnWorker(wid_t wid, WorkerMessageCallback callback, void *arg1, void *arg2)
{
    if (wid == 0)
        callback(getWorker(0), arg1, arg2, NULL);
    else
    {
        require(sendWorkerMessageForceQueueWithCleanup(wid, callback, NULL, arg1, arg2, NULL),
                "pipe test worker callback refused");
        pipeWaitForQueue(wid);
    }
}

typedef struct pipe_replay_barrier_s
{
    wloop_deferred_t wake;
    atomic_bool      done;
} pipe_replay_barrier_t;

static void pipeReplayBarrier(void *userdata)
{
    pipe_replay_barrier_t *barrier = userdata;
    atomicStoreExplicit(&barrier->done, true, memory_order_release);
}

static void pipeResumeAndObserve(void *worker, void *arg1, void *arg2, void *arg3)
{
    pipe_replay_barrier_t *barrier = arg2;
    pipeSetReceiverPaused(worker, arg1, NULL, arg3);
    require(wloopDefer(((worker_t *) worker)->loop, &barrier->wake, pipeReplayBarrier, barrier),
            "receiver replay turn could not be observed");
}

/* Release schedules replay on the receiver loop so the first renewed hold
 * is observable before the next write. A worker-message barrier alone does
 * not order that loop's captured deferrals. */
static void pipeResumeReceiver(wid_t wid, pipe_message_case_fixture_t *fixture)
{
    pipe_replay_barrier_t barrier = {0};
    pipeOnWorker(wid, pipeResumeAndObserve, fixture, &barrier);
    if (wid == 0)
        discard wloopProcessEvents(getWorkerLoop(0), 0);
    waitForAtomicBool(&barrier.done, "receiver replay turn missing");
}

static void pipeSetReceiverBlocked(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard                      arg3;
    pipe_message_case_fixture_t *fixture = arg1;
    const bool                   up      = ((worker_t *) worker)->wid != 0;
    (arg2 ? tunnelHoldInput
          : tunnelReleaseInput)(up ? fixture->child : fixture->previous, up ? fixture->owned : fixture->borrowed, up);
}

static void pipeObserveTurn(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard                arg2;
    discard                arg3;
    pipe_replay_barrier_t *barrier = arg1;
    require(wloopDefer(((worker_t *) worker)->loop, &barrier->wake, pipeReplayBarrier, barrier),
            "pipe replay observer refused");
}

static void pipeWaitForTurn(wid_t wid)
{
    pipe_replay_barrier_t barrier = {0};
    pipeOnWorker(wid, pipeObserveTurn, &barrier, NULL);
    if (wid == 0)
        discard wloopProcessEvents(getWorkerLoop(0), 0);
    waitForAtomicBool(&barrier.done, "pipe replay observer did not run");
}

static void pipeRunCanceledFinish(void)
{
    pipe_message_case_fixture_t fixture;
    pipe_payload_lifetime_t     lifetime;
    pipeMessageCaseSetup(&fixture);

    /* pipeOnWorker waits through the next worker-1 batch after closing the
     * companion. Worker 0 has yet to dispatch its payload and Finish, so the
     * pair and observer retain the now idle, retired companion. */
    pipeOnWorker(1, pipeFinishDownstreamSource, &fixture, pipeTestPayload(&lifetime));
    pipeReleaseObserved(fixture.owned);
    fixture.wrapper->onQuiesceRequest(fixture.wrapper, testShutdownContext());
    fixture.wrapper->onWorkerQuiesce(fixture.wrapper, 0, testShutdownContext());
    workerMessagesCleanupPending(getWorker(0));
    require(atomicLoadRelaxed(&lifetime.releases) == 1, "cancellation did not release the queued payload");
    require(atomicLoadRelaxed(&g_pipe_borrowed_payload_count) == 0 &&
                atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 0,
            "PipeTunnel dispatched a normal callback from message cancellation");

    pipeMessageCaseDrainAndDestroy(&fixture);
    require(atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1 && atomicLoadRelaxed(&g_pipe_owned_finish_count) == 0,
            "worker stop did not notify only the surviving transport exactly once");
}

static void pipeRunQueuedSourceClose(bool upstream)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseSetup(&fixture);
    pipe_payload_lifetime_t lifetime;
    sbuf_t                 *payload = pipeTestPayload(&lifetime);
    pipe_blocking_barrier_t barrier = {0};

    if (upstream)
    {
        fixture.child->fnFinishU    = pipeRequirePayloadBeforeOwnedFinish;
        require(sendWorkerMessageForceQueueWithCleanup(1, pipeSetReceiverPaused, NULL, &fixture, &fixture, NULL),
                "downstream Pause driver refused");
    }
    else
    {
        fixture.previous->fnFinishD = pipeRequirePayloadBeforeBorrowedFinish;
    }
    require(sendWorkerMessageForceQueueWithCleanup(1, pipeBlockingBarrier, NULL, &barrier, NULL, NULL),
            "source-close barrier refused");
    waitForAtomicBool(&barrier.entered, "source-close barrier not entered");

    if (upstream)
    {
        tunnelNextUpstreamPayload(fixture.previous, fixture.borrowed, payload);
        tunnelCloseFrom(fixture.previous, fixture.borrowed);
        pipeWaitForQueue(0); // Dispatch the reverse Pause after source detach, while worker 1 is blocked.
        atomicStoreExplicit(&barrier.release, true, memory_order_release);
        pipeWaitForQueue(1);
        require(atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 0 &&
                    atomicLoadRelaxed(&g_pipe_owned_finish_count) == 0,
                "source Finish bypassed the paused upstream receiver");
        pipeResumeReceiver(1, &fixture);
        pipeWaitForQueue(0);

        require(atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 1 &&
                    atomicLoadRelaxed(&g_pipe_owned_finish_count) == 1 &&
                    atomicLoadRelaxed(&g_pipe_borrowed_payload_count) == 0 &&
                    atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 0,
                "upstream source close lost or duplicated callbacks");
        require(atomicLoadU32Relaxed(&fixture.borrowed->allocation_refs) == 1,
                "upstream source retained a pipe reference");
        pipeReleaseObserved(fixture.borrowed);
    }
    else
    {
        require(sendWorkerMessageForceQueueWithCleanup(1, pipeFinishDownstreamSource, NULL, &fixture, payload, NULL),
                "downstream source-close driver refused");
        tunnelHoldPressure(fixture.previous, fixture.borrowed, false);
        atomicStoreExplicit(&barrier.release, true, memory_order_release);
        pipeWaitForQueue(1); // Source Finish has now settled, before worker 0 dispatches its payload.
        require(! lineIsAlive(fixture.owned), "PipeTunnel did not retire the source on the original wake");
        pipeWaitForQueue(0);
        require(atomicLoadRelaxed(&g_pipe_borrowed_payload_count) == 0 &&
                    atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 0,
                "source Finish bypassed the paused downstream receiver");
        pipeResumeReceiver(0, &fixture);
        pipeWaitForQueue(1);

        require(atomicLoadRelaxed(&g_pipe_borrowed_payload_count) == 1 &&
                    atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1 &&
                    atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 0 &&
                    atomicLoadRelaxed(&g_pipe_owned_finish_count) == 0,
                "downstream source close lost or duplicated callbacks");
        require(atomicLoadU32Relaxed(&fixture.owned->allocation_refs) == 1,
                "downstream source retained a pipe reference");
        lineUnref(fixture.owned);
        pipeReleaseObserved(fixture.borrowed);
    }
    require(atomicLoadRelaxed(&lifetime.releases) == 1, "source-close payload was not released once");
    require(masterpoolGetCheckedOut(fixture.chain->masterpool_line_pool) == 0, "queued source close leaked lines");
    twfChainDestroy(fixture.chain);
    pipetunnelDestroy(fixture.wrapper, testShutdownContext());
    tunnelDestroy(fixture.previous);
}

static atomic_uint g_pipe_pressure_resumes;
static atomic_uint g_pipe_pressure_received;

/* Ask for exactly one producer retry while the receiver has work parked. */
static void pipeCheckSourceHold(void *worker, void *arg1, void *expected, void *unused)
{
    discard                      unused;
    pipe_message_case_fixture_t *fixture = arg1;
    const bool                   up      = ((worker_t *) worker)->wid == 0;
    tunnel_t                    *source  = up ? fixture->previous : fixture->child;
    line_t                      *line    = up ? fixture->borrowed : fixture->owned;
    require(lineIsOnCurrentWorker(line) && tunnelConsumerPaused(source, line, up) == (expected != NULL),
            "pipe source observed the wrong hold");
    if (expected)
        require(tunnelProduce(source, line, up) == kTunnelFlowWaiting, "pipe source could not wait for replay");
}

static void pipePressureResume(tunnel_t *t, line_t *line)
{
    if (tunnelProduce(t, line, lineGetWID(line) == 0) != kTunnelFlowProceed)
        return;
    require(currentThreadOwnsWorker(lineGetWID(line)), "pipe Resume reached the wrong worker");
    require(atomicLoadRelaxed(&g_pipe_pressure_received) == 4,
            "producer resumed before its receiver replayed the FIFO");
    atomicAddExplicit(&g_pipe_pressure_resumes, 1, memory_order_relaxed);
}

static void pipeReleaseFinalInput(tunnel_t *t, line_t *line)
{
    require(t == line->creator, "receiver release reached the wrong slot");
    require(tunnelInputHeld(line->creator, line, false), "final replay lost the receiver hold");
    tunnelReleaseDownstreamInput(line->creator, line);
}

/* Pause during the first delivery, then re-pause during the first replay. */
static input_result_t pipePressureReceive(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    require(currentThreadOwnsWorker(lineGetWID(line)), "pipe Payload reached the wrong worker");
    const unsigned sequence = atomicAddExplicit(&g_pipe_pressure_received, 1, memory_order_relaxed) + 1;
    require(sbufGetLength(buf) == 1 && sbufGetRawPtr(buf)[0] == sequence, "pipe replay changed FIFO order");
    sbufDestroy(buf);
    if (sequence <= 2)
    {
        if (lineGetWID(line) == 0)
            tunnelHoldPressure(t, line, false);
        else
            tunnelHoldPressure(t, line, true);
    }
    else if (sequence == 4 && lineGetWID(line) == 0)
    {
        // On the last downstream handoff, queue the release before the hold
        // wakes the pipe. No more payloads will arrive to trigger a recheck.
        t->onProtocolProgress = pipeReleaseFinalInput;
        require(t == line->creator && tunnelRequestTurn(t, line, false, false),
                "could not schedule the final receiver release");
        tunnelHoldDownstreamInput(t, line);
    }
    return kInputReady;
}

static void pipeSendNumberedBuffers(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard                      arg3;
    pipe_message_case_fixture_t *fixture = arg1;
    const unsigned              *range   = arg2;
    for (unsigned i = range[0]; i <= range[1]; ++i)
    {
        sbuf_t *buf = sbufCreate(1);
        sbufSetLength(buf, 1);
        sbufGetMutablePtr(buf)[0] = (uint8_t) i;
        if (((worker_t *) worker)->wid == 0)
            tunnelNextUpstreamPayload(fixture->previous, fixture->borrowed, buf);
        else
            tunnelPrevDownstreamPayload(fixture->child, fixture->owned, buf);
    }
}

/* A receiver which needs another fragment is ready for more input.
 * The published hold must clear even while WW retains its first byte. */
static input_result_t pipeReadPrefix(tunnel_t *t, line_t *line, input_t *input)
{
    discard         t;
    discard         line;
    stream_input_t *stream = inputStream(input);
    unsigned        count  = atomicAddExplicit(&g_pipe_pressure_received, 1, memory_order_relaxed) + 1;
    require(stream && ! inputIsRetry(input) && count <= 2 && streamAvailable(stream) == count,
            "pipe reader lost a retained prefix or replayed a fresh arrival");
    if (count == 2)
    {
        const uint8_t *bytes = streamPeek(stream, 2);
        require(bytes && bytes[0] == 1 && bytes[1] == 2, "pipe changed the byte sequence between arrivals");
        streamConsume(stream, 2);
    }
    return kInputReady;
}

static void pipeCheckPrefixCost(void *worker, void *arg1, void *arg2, void *unused)
{
    discard                      unused;
    pipe_message_case_fixture_t *fixture = arg1;
    const bool                   up      = ((worker_t *) worker)->wid == 1;
    line_t                      *line    = up ? fixture->owned : fixture->borrowed;
    const buffer_budget_cost_t   cost    = lineInputCost(line, up);
    require(! lineQueuedPayloadCount(line, up) && cost.bytes == (arg2 != NULL) && (cost.charge != 0) == (arg2 != NULL),
            "pipe treated retained input as a parked handoff or lost its line budget");
}

static void pipeRunRetainedPrefix(bool upstream)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, pipeTestStreamInit);
    fixture.child->fnPayloadU = fixture.previous->fnPayloadD = pipeReadPrefix;
    pipeMessageCasePublish(&fixture);
    const wid_t sender   = upstream ? 0 : 1;
    const wid_t receiver = upstream ? 1 : 0;
    atomicStoreRelaxed(&g_pipe_pressure_received, 0);
    pipeOnWorker(receiver, pipeSetReceiverPaused, &fixture, &fixture);
    pipeWaitForQueue(sender);
    unsigned first[] = {1, 1}, second[] = {2, 2};
    pipeOnWorker(sender, pipeSendNumberedBuffers, &fixture, first);
    pipeWaitForQueue(receiver);
    require(! atomicLoadRelaxed(&g_pipe_pressure_received), "paused pipe delivered its first fragment");
    pipeResumeReceiver(receiver, &fixture);
    pipeWaitForQueue(sender);
    pipeOnWorker(receiver, pipeCheckPrefixCost, &fixture, &fixture);
    pipeOnWorker(sender, pipeCheckSourceHold, &fixture, NULL);
    pipeOnWorker(sender, pipeSendNumberedBuffers, &fixture, second);
    pipeWaitForQueue(receiver);
    pipeOnWorker(receiver, pipeCheckPrefixCost, &fixture, NULL);
    require(atomicLoadRelaxed(&g_pipe_pressure_received) == 2, "limiting a pipe stranded its incomplete header");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static void pipeRunReceiverReplay(bool upstream)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseSetup(&fixture);
    atomicStoreRelaxed(&g_pipe_pressure_resumes, 0);
    atomicStoreRelaxed(&g_pipe_pressure_received, 0);
    if (upstream)
    {
        fixture.child->fnPayloadU   = pipePressureReceive;
        fixture.previous->onRetryUpstream = pipePressureResume;
    }
    else
    {
        fixture.previous->fnPayloadD = pipePressureReceive;
        fixture.child->onRetryDownstream = pipePressureResume;
    }

    const wid_t sender   = upstream ? 0 : 1;
    const wid_t receiver = upstream ? 1 : 0;
    /* Queue every initial buffer before the receiver has a chance to report pressure. Worker 0 only
     * dispatches when the test drives its loop; worker 1 needs an explicit gate. */
    pipe_blocking_barrier_t barrier = {0};
    if (upstream)
    {
        require(sendWorkerMessageForceQueueWithCleanup(1, pipeBlockingBarrier, NULL, &barrier, NULL, NULL),
                "pipe replay barrier refused");
        waitForAtomicBool(&barrier.entered, "pipe replay barrier not entered");
    }
    unsigned initial[] = {1, 3};
    pipeOnWorker(sender, pipeSendNumberedBuffers, &fixture, initial);
    if (upstream)
        atomicStoreExplicit(&barrier.release, true, memory_order_release);
    pipeWaitForQueue(receiver);
    require(atomicLoadRelaxed(&g_pipe_pressure_received) == 1,
            "messages already in flight bypassed the receiver Pause");

    if (upstream)
        require(! tunnelConsumerPaused(fixture.previous, fixture.borrowed, true),
                "sender unexpectedly dispatched its queued recheck");
    unsigned last[] = {4, 4};
    pipeOnWorker(sender, pipeSendNumberedBuffers, &fixture, last);
    pipeOnWorker(sender, pipeCheckSourceHold, &fixture, &fixture);
    pipeWaitForQueue(receiver);
    pipeWaitForQueue(sender);
    require(atomicLoadRelaxed(&g_pipe_pressure_received) == 1, "a later message bypassed the parked FIFO");

    pipeResumeReceiver(receiver, &fixture);
    pipeWaitForQueue(sender);
    require(atomicLoadRelaxed(&g_pipe_pressure_received) == 2 && atomicLoadRelaxed(&g_pipe_pressure_resumes) == 0,
            "a Pause from the replay callback failed to stop replay or released the producer");

    pipeResumeReceiver(receiver, &fixture);
    if (upstream)
    {
        /* The previous Resume is queued on worker 0. Worker 1 reports fresh pressure before worker 0
         * gets to act on it. No resume-and-immediately-pause may reach the producer. */
        pipeOnWorker(receiver, pipeSetReceiverPaused, &fixture, &fixture);
        pipeWaitForQueue(sender);
        require(atomicLoadRelaxed(&g_pipe_pressure_resumes) == 0,
                "stale Resume released the producer during a newer Pause");
        pipeResumeReceiver(receiver, &fixture);
    }
    else
        require(! tunnelConsumerPaused(fixture.wrapper, fixture.borrowed, false),
                "final replay did not release its temporary receiver hold");
    pipeWaitForQueue(sender);
    require(atomicLoadRelaxed(&g_pipe_pressure_received) == 4, "the receiver did not replay every buffer");
    require(atomicLoadRelaxed(&g_pipe_pressure_resumes) == 1,
            "releasing the last replayed input did not wake its producer exactly once");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static input_result_t pipeReceiveStreamPiece(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t        *buf    = inputTake(input);
    const unsigned index  = atomicAddExplicit(&g_pipe_pressure_received, 1, memory_order_relaxed);
    const size_t   length = index < 2 ? kTunnelPayloadHandoffBytes : 1;
    require(index < 3 && sbufGetLength(buf) == length && sbufGetRawPtr(buf)[0] == index &&
                sbufGetRawPtr(buf)[length - 1] == index,
            "parked pipe stream lost order or handoff bounds");
    lineReuseBuffer(line, buf);
    if (! index)
        tunnelHoldPressure(t, line, lineGetWID(line) != 0);
    return kInputReady;
}

typedef struct pipe_burst_s
{
    unsigned entries;
    uint32_t length;
} pipe_burst_t;

static void pipeSendBurst(void *worker, void *arg1, void *arg2, void *unused)
{
    discard                      unused;
    pipe_message_case_fixture_t *fixture = arg1;
    const pipe_burst_t          *burst   = arg2;
    require(((worker_t *) worker)->wid == 1, "wrong pipe burst worker");
    for (unsigned i = 0; i < burst->entries; ++i)
    {
        // Even the first small body on a large allocation must travel
        // compacted, independent of the receiving dispatch backlog.
        sbuf_t *buf = sbufCreate(i ? burst->length : 3U << 20);
        sbufSetLength(buf, burst->length);
        memorySet(sbufGetMutablePtr(buf), (uint8_t) i, burst->length);
        tunnelPrevDownstreamPayload(fixture->child, fixture->owned, buf);
    }
}

static pipe_message_case_fixture_t *burst_fixture;
static bool                         burst_full;

static input_result_t pipeReceiveBurst(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    discard        t;
    const unsigned i = atomicAddExplicit(&g_pipe_pressure_received, 1, memory_order_relaxed);
    if (i == 0)
    {
        require(sbufGetQueueCharge(buf) <= 2U * kTunnelPayloadHandoffBytes, "pipe posted oversized backing");
        pipeOnWorker(1, pipeCheckSourceHold, burst_fixture, burst_full ? burst_fixture : NULL);
    }
    require(lineGetWID(line) == 0 && sbufGetLength(buf) && sbufGetRawPtr(buf)[0] == i,
            "pipe burst lost order or reached the wrong destination");
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void pipeBurstResume(tunnel_t *t, line_t *line)
{
    if (tunnelProduce(t, line, lineGetWID(line) == 0) != kTunnelFlowProceed)
        return;
    const unsigned delivered = atomicLoadRelaxed(&g_pipe_pressure_received);
    require(lineIsOnCurrentWorker(line) && (delivered == 64 || delivered == 2),
            "pipe burst released its source before the final handoff");
    atomicAddExplicit(&g_pipe_pressure_resumes, 1, memory_order_relaxed);
}

/* Queue a second Est from the first one's active slot. Subsequent posts
 * in this worker batch now wait behind real WW work without pressure. */
static bool burst_control;

static void pipeBurstEst(tunnel_t *t, line_t *line)
{
    if (! burst_control)
    {
        burst_control = true;
        tunnelDownstreamEst(t, line);
    }
}

static void pipeQueueBurstControl(void *worker, void *arg1, void *arg2, void *unused)
{
    discard                      worker;
    discard                      arg2;
    discard                      unused;
    pipe_message_case_fixture_t *fixture = arg1;
    tunnelDownstreamEst(fixture->previous, fixture->borrowed);
    require(tunnelDispatchHasRunnableEntries(fixture->borrowed), "pipe burst missing queued Est");
}

static void pipeRunReplayLimit(bool entries, bool full)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, pipeTestStreamInit);
    fixture.previous->fnPayloadD     = pipeReceiveBurst;
    fixture.previous->fnEstD         = pipeBurstEst;
    burst_control                    = false;
    fixture.child->onRetryDownstream = pipeBurstResume;
    burst_fixture                    = &fixture;
    burst_full                       = full;
    atomicStoreRelaxed(&g_pipe_pressure_resumes, 0);
    atomicStoreRelaxed(&g_pipe_pressure_received, 0);
    pipeMessageCasePublish(&fixture);
    // Hold off worker zero until all posts can enter one inbox snapshot.
    pipe_burst_t burst = {.entries = entries ? 64U - ! full : 2U,
                          .length  = entries ? 1U : kTunnelPayloadHandoffBytes / 2U - ! full};
    require(sendWorkerMessageForceQueueWithCleanup(0, pipeQueueBurstControl, NULL, &fixture, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "pipe burst control refused");
    pipeOnWorker(1, pipeSendBurst, &fixture, &burst);
    pipeWaitForQueue(0);
    pipeWaitForTurn(0);
    pipeWaitForQueue(1);
    require(atomicLoadRelaxed(&g_pipe_pressure_received) == burst.entries &&
                atomicLoadRelaxed(&g_pipe_pressure_resumes) == (unsigned) full,
            entries ? "pipe replay missed the 64-entry pressure boundary"
                    : "pipe replay missed the 1 MiB pressure boundary");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static void pipeStreamResumed(tunnel_t *t, line_t *line)
{
    if (tunnelProduce(t, line, lineGetWID(line) == 0) != kTunnelFlowProceed)
        return;
    require(lineIsOnCurrentWorker(line) && atomicLoadRelaxed(&g_pipe_pressure_received) == 3,
            "pipe resumed a stream producer before its final handoff");
    atomicAddExplicit(&g_pipe_pressure_resumes, 1, memory_order_relaxed);
}

static void pipeSendStream(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard                      arg3;
    pipe_message_case_fixture_t *fixture  = arg1;
    const bool                   upstream = ((worker_t *) worker)->wid == 0;
    line_t                      *line     = upstream ? fixture->borrowed : fixture->owned;
    // A single large inline input also has to cross the worker boundary
    // and be split before the first blocked delivery.
    sbuf_t *large = arg2 == NULL ? NULL : sbufCreate(2 * kTunnelPayloadHandoffBytes + 1);
    for (unsigned i = 0; i < 3; ++i)
    {
        const uint32_t length = i < 2 ? kTunnelPayloadHandoffBytes : 1;
        // One producer must compact its first piece before posting.
        sbuf_t *buf = large != NULL ? large : sbufCreate(! upstream && i == 0 ? 8U << 20 : length);
        memorySet(sbufGetMutablePtr(buf) + sbufGetLength(buf), i, length);
        sbufSetLength(buf, sbufGetLength(buf) + length);
        if (large && i < 2)
            continue;
        if (upstream)
            tunnelNextUpstreamPayload(fixture->previous, line, buf);
        else
            tunnelPrevDownstreamPayload(fixture->child, line, buf);
    }
}

static void pipeCheckBlockedCost(void *worker, void *arg1, void *arg2, void *unused)
{
    discard                      arg2;
    discard                      unused;
    pipe_message_case_fixture_t *fixture = arg1;
    const bool                   up      = ((worker_t *) worker)->wid != 0;
    line_t                      *line    = up ? fixture->owned : fixture->borrowed;
    const buffer_budget_cost_t   cost    = lineInputCost(line, up);
    require(cost.bytes == 2U * kTunnelPayloadHandoffBytes + 1U && cost.charge < 3U * kTunnelPayloadHandoffBytes &&
                cost.charge == lineQueuedCost(line, up).charge && lineQueuedPayloadCount(line, up) == 3 &&
                tunnelReceiverPayloadCount(fixture->wrapper, line, up) == 3 &&
                tunnelInputHeld(fixture->wrapper, line, up),
            "pipe burst escaped WW accounting or kept oversized backing");
}

/* Release the input hold, then apply advisory pressure during the first
 * handoff. A fairness wake must not release the second piece early. */
static void pipeRunBlockedReceiver(bool upstream, bool large)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, pipeTestStreamInit);
    pipeMessageCasePublish(&fixture);
    const wid_t sender        = upstream ? 0 : 1;
    const wid_t receiver      = upstream ? 1 : 0;
    fixture.child->fnPayloadU = fixture.previous->fnPayloadD = pipeReceiveStreamPiece;
    fixture.child->onRetryDownstream = fixture.previous->onRetryUpstream = pipeStreamResumed;
    atomicStoreRelaxed(&g_pipe_pressure_resumes, 0);
    atomicStoreRelaxed(&g_pipe_pressure_received, 0);

    pipeOnWorker(receiver, pipeSetReceiverBlocked, &fixture, &fixture);
    pipeOnWorker(sender, pipeSendStream, &fixture, large ? &fixture : NULL);
    pipeWaitForQueue(receiver);
    pipeWaitForTurn(receiver);
    pipeOnWorker(receiver, pipeCheckBlockedCost, &fixture, NULL);
    pipeWaitForQueue(sender);
    pipeOnWorker(sender, pipeCheckSourceHold, &fixture, &fixture);
    require(atomicLoadRelaxed(&g_pipe_pressure_received) == 0 && ! atomicLoadRelaxed(&g_pipe_pressure_resumes) &&
                ! atomicLoadRelaxed(&g_pipe_owned_finish_count) && ! atomicLoadRelaxed(&g_pipe_borrowed_finish_count),
            "blocked pipe receiver overflowed, delivered or failed to ask its source to stop");
    pipeOnWorker(receiver, pipeSetReceiverBlocked, &fixture, NULL);
    pipeWaitForTurn(receiver);
    pipeWaitForQueue(sender);
    pipeOnWorker(sender, pipeCheckSourceHold, &fixture, &fixture);
    require(atomicLoadRelaxed(&g_pipe_pressure_received) == 1 && ! atomicLoadRelaxed(&g_pipe_pressure_resumes),
            "consumer pressure did not combine with the pipe's own hold");
    pipeResumeReceiver(receiver, &fixture);
    pipeWaitForTurn(receiver);
    pipeWaitForQueue(sender);
    require(atomicLoadRelaxed(&g_pipe_pressure_received) == 3 && atomicLoadRelaxed(&g_pipe_pressure_resumes) == 1,
            "pipe replay lost its suffix, fairness wake or final Resume");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

enum
{
    kPipeTestWindow = 4U << 20,
    kPipeTestLow    = 2U << 20,
    kPipeTestHeader = 32,
    kPipeTestStream = 5 * kTunnelPayloadHandoffBytes + 17
};

typedef struct
{
    bool         upstream;
    uint32_t     initial;
    uintptr_t    framed;
    atomic_u32_t charged;
    atomic_u32_t refunded;
    atomic_u32_t received;
    atomic_bool  finished;
} pipe_window_trace_t;

static atomic_ptr_t g_pipe_window;

/* Either worker may settle a reservation. Count deltas independently:
 * concurrent callbacks need not arrive in the order of the atomic updates. */
void pipeTunnelWindowChangedTestSeam(bool upstream, size_t before, size_t after);
void pipeTunnelWindowChangedTestSeam(bool upstream, size_t before, size_t after)
{
    pipe_window_trace_t *trace = atomicLoadPtrExplicit(&g_pipe_window, memory_order_acquire);
    if (! trace)
        return;
    require(upstream == trace->upstream && before <= kPipeTestWindow && after <= kPipeTestWindow,
            "pipe exceeded its directional window or charged the opposite flow");
    if (after > before)
        atomicAddU32Explicit(&trace->charged, (uint32_t) (after - before), memory_order_relaxed);
    else
        atomicAddU32Explicit(&trace->refunded, (uint32_t) (before - after), memory_order_relaxed);
}

static uint8_t pipeWindowByte(size_t offset)
{
    return (uint8_t) (offset + offset / kTunnelPayloadHandoffBytes);
}

static void pipeSendWindowStream(void *worker, void *arg1, void *finish, void *unused)
{
    discard                      unused;
    pipe_message_case_fixture_t *fixture = arg1;
    const bool                   up      = ((worker_t *) worker)->wid == 0;
    tunnel_t                    *source  = up ? fixture->previous : fixture->child;
    line_t                      *line    = up ? fixture->borrowed : fixture->owned;
    sbuf_t                      *buf     = sbufCreate(kPipeTestStream);
    sbufSetLength(buf, kPipeTestStream);
    uint8_t *bytes = sbufGetMutablePtr(buf);
    for (size_t i = 0; i < kPipeTestStream; ++i)
        bytes[i] = pipeWindowByte(i);
    (up ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload)(source, line, buf);
    require(! line->aborting && tunnelConsumerPaused(source, line, up),
            "an unpolled pipe receiver did not stop the producer at the window limit");
    if (finish)
        tunnelCloseFrom(source, line);
}

static input_result_t pipeReceiveWindowStream(tunnel_t *t, line_t *line, input_t *input)
{
    discard              t;
    pipe_window_trace_t *trace  = atomicLoadPtrExplicit(&g_pipe_window, memory_order_acquire);
    sbuf_t              *buf    = inputTake(input);
    const size_t         length = sbufGetLength(buf);
    const size_t         offset = atomicLoadU32Relaxed(&trace->received);
    require(lineIsOnCurrentWorker(line) && length && length <= kTunnelPayloadHandoffBytes &&
                length <= kPipeTestStream - offset && ! atomicLoadRelaxed(&trace->finished),
            "pipe stream exceeded a handoff or delivered after Finish");
    const uint8_t *bytes = sbufGetRawPtr(buf);
    for (size_t i = 0; i < length; ++i)
        require(bytes[i] == pipeWindowByte(offset + i), "pipe changed byte order across a window refill");
    atomicStoreU32Relaxed(&trace->received, (uint32_t) (offset + length));
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void pipeFinishWindowStream(tunnel_t *t, line_t *line)
{
    if (line->creator != t && line->creator != t->prev)
        return; // Local pre-migration child.
    pipe_window_trace_t *trace = atomicLoadPtrExplicit(&g_pipe_window, memory_order_acquire);
    require(lineIsOnCurrentWorker(line) && atomicLoadU32Relaxed(&trace->received) == kPipeTestStream &&
                ! atomicExchangeExplicit(&trace->finished, true, memory_order_release),
            "pipe Finish overtook the unsent suffix or arrived twice");
}

static void pipeRunWindowStream(bool upstream, bool stop)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, pipeTestStreamInit);
    fixture.child->fnPayloadU = fixture.previous->fnPayloadD = pipeReceiveWindowStream;
    fixture.child->fnFinishU = fixture.previous->fnFinishD = pipeFinishWindowStream;
    pipeMessageCasePublish(&fixture);
    const wid_t         sender   = upstream ? 0 : 1;
    const wid_t         receiver = upstream ? 1 : 0;
    pipe_window_trace_t trace    = {.upstream = upstream};
    atomicStorePtrExplicit(&g_pipe_window, &trace, memory_order_release);

    // Worker 0 polls only when this fixture drives it. Stop worker 1 inside
    // an earlier batch so no pressure signal can explain a source hold.
    pipe_blocking_barrier_t barrier = {0};
    if (upstream)
    {
        require(sendWorkerMessageForceQueueWithCleanup(1, pipeBlockingBarrier, NULL, &barrier, NULL, NULL) ==
                    kWorkerMessageSubmitAccepted,
                "pipe window barrier refused");
        waitForAtomicBool(&barrier.entered, "pipe window barrier not entered");
    }
    require(sendWorkerMessageForceQueueWithCleanup(receiver, pipeSetReceiverBlocked, NULL, &fixture, &fixture, NULL) ==
                kWorkerMessageSubmitAccepted,
            "pipe receiver gate refused");
    pipeOnWorker(sender, pipeSendWindowStream, &fixture, stop ? NULL : &fixture);
    const uint32_t first = atomicLoadU32Relaxed(&trace.charged);
    require(first > kPipeTestLow && first <= kPipeTestWindow && ! atomicLoadU32Relaxed(&trace.refunded),
            "stalled worker did not retain a bounded first batch");
    if (upstream)
        atomicStoreExplicit(&barrier.release, true, memory_order_release);
    pipeWaitForQueue(receiver);
    pipeWaitForQueue(sender);
    require(! atomicLoadU32Relaxed(&trace.received) && ! atomicLoadU32Relaxed(&trace.refunded) &&
                atomicLoadU32Relaxed(&trace.charged) == first && ! atomicLoadRelaxed(&trace.finished),
            "parking a batch at the receiver returned credit or let the source send more");
    if (! stop)
    {
        pipeOnWorker(receiver, pipeSetReceiverBlocked, &fixture, NULL);
        for (unsigned i = 0; i < 16 && ! atomicLoadExplicit(&trace.finished, memory_order_acquire); ++i)
        {
            pipeWaitForQueue(sender);
            pipeWaitForQueue(receiver);
        }
        require(atomicLoadExplicit(&trace.finished, memory_order_acquire) &&
                    atomicLoadU32Relaxed(&trace.charged) >= kPipeTestStream,
                "pipe failed to resume its unsent suffix and Finish without another input");
    }
    pipeWaitForQueue(sender);
    pipeWaitForQueue(receiver);
    pipeMessageCaseDrainAndDestroy(&fixture);
    require(atomicLoadU32Relaxed(&trace.refunded) == atomicLoadU32Relaxed(&trace.charged) &&
                (! stop || (! atomicLoadU32Relaxed(&trace.received) && ! atomicLoadRelaxed(&trace.finished))),
            "pipe drain lost window credit or delivered canceled input");
    atomicStorePtrExplicit(&g_pipe_window, NULL, memory_order_release);
}

/* Three short pieces fill more than half the window without reaching
 * the receiving line's pressure thresholds. A full body with a prepended
 * header waits for credit alone. The cancellation case uses an exact fit. */
static void pipeSendWindowRecords(void *worker, void *arg1, void *exact, void *unused)
{
    discard                      unused;
    pipe_message_case_fixture_t *fixture = arg1;
    pipe_window_trace_t         *trace   = atomicLoadPtrExplicit(&g_pipe_window, memory_order_acquire);
    const uint16_t               padding = bufferpoolGetLargeBufferPadding(lineGetBufferPool(fixture->owned));
    require(((worker_t *) worker)->wid == 1, "wrong window producer");
    size_t unit = 0;
    for (unsigned i = 0; i < 3; ++i)
    {
        sbuf_t *buf = sbufCreateWithPadding(kTunnelPayloadHandoffBytes, padding);
        unit        = sbufGetQueueCharge(buf) + tunnelQueuedEventSize();
        sbufSetLength(buf, 1);
        sbufGetMutablePtr(buf)[0] = (uint8_t) i;
        tunnelPrevDownstreamPayload(fixture->child, fixture->owned, buf);
    }

    sbuf_t *last;
    if (exact)
    {
        const size_t capacity = kTunnelPayloadHandoffBytes - 4 * (unit - kTunnelPayloadHandoffBytes);
        // Put the sub-cache-line remainder in aligned padding.
        const uint16_t extra = (uint16_t) (capacity % kCpuLineCacheSize);
        last                 = sbufCreateWithPadding(capacity - extra, (uint16_t) (padding + extra));
        sbufSetLength(last, 1);
        sbufGetMutablePtr(last)[0] = 3;
        require(3 * unit + sbufGetQueueCharge(last) + tunnelQueuedEventSize() == kPipeTestWindow,
                "pipe exact-fit fixture geometry changed");
    }
    else
    {
        last = sbufCreateWithPadding(kTunnelPayloadHandoffBytes, (uint16_t) (padding + kPipeTestHeader));
        memorySet(sbufAppendSpaceInPlace(last, kTunnelPayloadHandoffBytes), 3, kTunnelPayloadHandoffBytes);
        memorySet(sbufShiftLeft(last, kPipeTestHeader), 'H', kPipeTestHeader);
        trace->framed = (uintptr_t) last;
    }
    tunnelPrevDownstreamPayload(fixture->child, fixture->owned, last);
    trace->initial = (uint32_t) (exact ? kPipeTestWindow : 3 * unit);
    require(atomicLoadU32Relaxed(&trace->charged) == trace->initial && ! atomicLoadU32Relaxed(&trace->refunded),
            "pipe failed to count backing storage and entry metadata or refused an exact fit");
}

static input_result_t pipeReceiveWindowRecord(tunnel_t *t, line_t *line, input_t *input)
{
    discard              t;
    pipe_window_trace_t *trace = atomicLoadPtrExplicit(&g_pipe_window, memory_order_acquire);
    const unsigned       i     = atomicIncU32Relaxed(&trace->received);
    sbuf_t              *buf   = inputTake(input);
    require(currentThreadOwnsWorker(0) && i < 4, "unexpected window delivery");
    if (i == 3)
    {
        require((uintptr_t) buf == trace->framed && sbufGetLength(buf) == kTunnelPayloadHandoffBytes + kPipeTestHeader,
                "pipe split or copied a full body with a prepended header");
        const uint8_t *bytes = sbufGetRawPtr(buf);
        require(bytes[0] == 'H' && bytes[kPipeTestHeader - 1] == 'H' && bytes[kPipeTestHeader] == i &&
                    bytes[sbufGetLength(buf) - 1] == i,
                "window refill changed the header or body");
        const size_t charge = sbufGetQueueCharge(buf) + tunnelQueuedEventSize();
        require(atomicLoadU32Relaxed(&trace->charged) == trace->initial + charge,
                "wrong window charge for a framed body");
    }
    else
        require(sbufGetLength(buf) == 1 && sbufGetRawPtr(buf)[0] == i, "window refill changed FIFO order");
    lineReuseBuffer(line, buf);
    if (i == 2)
    {
        // Worker 0 has already forwarded the first two pieces. Observe
        // the sender before returning the third or polling for more work.
        pipeWaitForQueue(1);
        require(atomicLoadU32Relaxed(&trace->charged) > trace->initial,
                "low-water crossing without a pressure change did not wake the sender");
    }
    return kInputReady;
}

static void pipeRunWindowRecords(bool cancel)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, pipeTestStreamInit);
    fixture.previous->fnPayloadD = pipeReceiveWindowRecord;
    pipeMessageCasePublish(&fixture);
    pipe_window_trace_t trace = {0};
    atomicStorePtrExplicit(&g_pipe_window, &trace, memory_order_release);
    pipeOnWorker(1, pipeSendWindowRecords, &fixture, cancel ? &fixture : NULL);
    if (cancel)
    {
        fixture.wrapper->onQuiesceRequest(fixture.wrapper, testShutdownContext());
        fixture.wrapper->onWorkerQuiesce(fixture.wrapper, 0, testShutdownContext());
        workerMessagesCleanupPending(getWorker(0));
    }
    else
    {
        pipeWaitForQueue(0);
        pipeWaitForQueue(1);
        pipeWaitForQueue(0);
    }
    require(atomicLoadU32Relaxed(&trace.received) == (cancel ? 0U : 4U) &&
                atomicLoadU32Relaxed(&trace.charged) == atomicLoadU32Relaxed(&trace.refunded),
            "pipe left credit outstanding or delivered a canceled record");
    pipeMessageCaseDrainAndDestroy(&fixture);
    atomicStorePtrExplicit(&g_pipe_window, NULL, memory_order_release);
}

static void pipeRefuseSetup(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard                      worker;
    discard                      arg2;
    discard                      arg3;
    pipe_message_case_fixture_t *fixture = arg1;
    require(! tunnelTryRejectOpen(fixture->child, fixture->owned, kLineFailureSetup, 0),
            "an opening response was authorized across a pipe");
    tunnelCloseFrom(fixture->child, fixture->owned);
}

static void pipeRunSetupFailure(void)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, pipeTestStreamInit);
    pipeMessageCasePublish(&fixture);
    pipeOnWorker(1, pipeRefuseSetup, &fixture, NULL);
    pipeWaitForQueue(0);
    require(! lineIsAlive(fixture.borrowed) && ! fixture.borrowed->aborting &&
                fixture.borrowed->failure.cause == kLineFailureSetup &&
                atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1,
            "an orderly refusal lost its cause or forced an Abort on the other worker");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static void pipeAbortAfterReply(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard                      worker;
    discard                      arg3;
    pipe_message_case_fixture_t *fixture = arg1;
    tunnelPrevDownstreamPayload(fixture->child, fixture->owned, arg2);
    tunnelFailLineWithCause(fixture->child, fixture->owned, kLineFailureProtocol, 0);
}

static void pipeRunQueuedAbort(bool close_first)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseSetup(&fixture);
    pipe_payload_lifetime_t lifetime;
    // Worker 0 has not polled. Its inbox now holds a reply followed by
    // the Abort wake. The terminal publication must suppress the reply.
    pipeOnWorker(1, pipeAbortAfterReply, &fixture, pipeTestPayload(&lifetime));
    require(atomicLoadRelaxed(&g_pipe_owned_finish_count) == 1, "companion did not abort before receiver poll");
    if (close_first)
        tunnelCloseFrom(fixture.previous, fixture.borrowed);
    pipeWaitForQueue(0);
    require(! lineIsAlive(fixture.borrowed) && fixture.borrowed->aborting == ! close_first &&
                fixture.borrowed->failure.cause == (close_first ? kLineFailureNone : kLineFailureProtocol) &&
                ! atomicLoadRelaxed(&g_pipe_borrowed_payload_count) && atomicLoadRelaxed(&lifetime.releases) == 1 &&
                atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == (unsigned) ! close_first,
            "late Abort delivered a reply, duplicated cleanup or reopened a detached side");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static void pipeRunBlockedBudgetRefusal(void)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, pipeTestStreamInit);
    pipeMessageCasePublish(&fixture);
    line_t *line = fixture.borrowed;
    require(lineTryRebindBudget(fixture.wrapper, line, false, NULL, 0), "pipe zero ceiling refused");
    pipeOnWorker(0, pipeSetReceiverPaused, &fixture, &fixture);
    pipe_payload_lifetime_t lifetime;
    pipe_down_call_t call = {.wrapper = fixture.wrapper, .line = fixture.owned, .payload = pipeTestPayload(&lifetime)};
    pipeOnWorker(1, pipeDownCallOnWorker, &call, NULL);
    pipeWaitForQueue(0);
    pipeWaitForQueue(1);
    require(line->aborting && ! lineIsAlive(line) && ! lineInputCost(line, false).charge &&
                ! atomicLoadRelaxed(&g_pipe_borrowed_payload_count) && atomicLoadRelaxed(&lifetime.releases) == 1 &&
                atomicLoadRelaxed(&g_pipe_owned_finish_count) == 1 &&
                atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1,
            "pipe retention refusal lost or duplicated peer cleanup");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static void pipeReplayBeyondSourceBudget(void *userdata)
{
    pipe_message_case_fixture_t *fixture = userdata;
    for (unsigned i = 0; i < 4; ++i)
    {
        sbuf_t *buf = sbufCreate(kTunnelPayloadHandoffBytes);
        sbufSetLength(buf, kTunnelPayloadHandoffBytes);
        memorySet(sbufGetMutablePtr(buf), i, kTunnelPayloadHandoffBytes);
        require(pipeReplayUpstreamPayload(fixture->child, fixture->borrowed, buf) == (i < 3),
                "replay did not stop at the source's retention limit");
        if (i == 2)
            pipeWaitForQueue(1); // No outstanding post can notice Abort for the parked receiver.
    }
}

static void pipeRunSourceBudgetRefusal(void)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, pipeTestStreamInit);
    pipeMessageCasePublish(&fixture);
    pipeOnWorker(1, pipeSetReceiverBlocked, &fixture, &fixture);
    pipeWaitForQueue(0);
    require(lineTryRebindBudget(fixture.wrapper, fixture.borrowed, true, NULL, 0), "source ceiling refused");
    pipe_window_trace_t trace = {.upstream = true};
    atomicStorePtrExplicit(&g_pipe_window, &trace, memory_order_release);
    require(tunnelRunRoot(fixture.child, fixture.borrowed, pipeReplayBeyondSourceBudget, &fixture),
            "replay root refused");
    pipeWaitForQueue(1);
    require(! lineIsAlive(fixture.borrowed) && fixture.borrowed->failure.cause == kLineFailureCapacity &&
                atomicLoadRelaxed(&g_pipe_owned_finish_count) == 1 &&
                ! atomicLoadRelaxed(&g_pipe_owned_payload_count) &&
                atomicLoadU32Relaxed(&trace.charged) == atomicLoadU32Relaxed(&trace.refunded),
            "source retention refusal stranded a parked companion or its credit");
    pipeMessageCaseDrainAndDestroy(&fixture);
    atomicStorePtrExplicit(&g_pipe_window, NULL, memory_order_release);
}

#ifdef WW_WORKER_MESSAGE_LINK_WRAP
static void pipeSetReceiverClock(void *worker, void *arg, void *unused, void *unused2)
{
    discard unused;
    discard unused2;
    require(((worker_t *) worker)->wid == 0, "wrong receiving worker");
    const line_t *line = arg;
    twfSetTimeMS(line ? twfCloseDeadlineMS(line) : 0);
}

static void pipeRunExpiredReceiver(void)
{
    pipe_message_case_fixture_t fixture;
    pipe_payload_lifetime_t     second;
    pipeMessageCaseSetup(&fixture);
    line_t *line            = fixture.borrowed;
    pipeOnWorker(0, pipeSetReceiverBlocked, &fixture, &fixture);
    // Model an already submitted write at the endpoint before EOF.
    tunnelPrevDownstreamPayload(fixture.wrapper, line, pipeTestPayload(NULL));
    tunnelCloseAfterInput(fixture.previous, line, false);
    require(lineHasCloseDeadline(line) && tunnelReceiverPayloadPending(fixture.previous, line, false) &&
                lineCanStartWork(line, fixture.wrapper),
            "expected the endpoint's EOF to wait for its first write");

    // Both clock messages and the in-flight reply join one batch on worker 0.
    // The timer sweep cannot observe the deadline on behalf of the receiver.
    require(sendWorkerMessageForceQueueWithCleanup(0, pipeSetReceiverClock, NULL, line, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "failed to advance receiver clock");
    pipe_down_call_t call = {.wrapper = fixture.wrapper, .line = fixture.owned, .payload = pipeTestPayload(&second)};
    pipeOnWorker(1, pipeDownCallOnWorker, &call, NULL);
    require(sendWorkerMessageForceQueueWithCleanup(0, pipeSetReceiverClock, NULL, NULL, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "failed to restore receiver clock");
    pipeWaitForQueue(0);
    pipeWaitForQueue(1);
    require(line->aborting && ! lineIsAlive(line) && ! atomicLoadRelaxed(&g_pipe_borrowed_payload_count) &&
                atomicLoadRelaxed(&second.releases) == 1 && atomicLoadRelaxed(&g_pipe_owned_finish_count) == 1,
            "a late reply entered a stalled pipe or missed peer cleanup");
    pipeMessageCaseDrainAndDestroy(&fixture);
}
#endif

static void pipeRunBlockedFinish(bool expire)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, pipeTestDatagramInit);
    pipeMessageCasePublish(&fixture);
    pipeOnWorker(1, pipeSetReceiverBlocked, &fixture, &fixture);
    pipe_payload_lifetime_t lifetime;
    tunnelNextUpstreamPayload(fixture.previous, fixture.borrowed, pipeTestPayload(&lifetime));
    pipeWaitForQueue(1);
    pipeWaitForQueue(0);
    atomicStoreExplicit(&g_pipe_expire_drain, expire, memory_order_release);
    tunnelCloseFrom(fixture.previous, fixture.borrowed);
    pipeWaitForQueue(1);
    if (! expire)
    {
        require(! atomicLoadRelaxed(&lifetime.releases) && ! atomicLoadRelaxed(&g_pipe_owned_finish_count),
                "pipe source Finish canceled a parked handoff on the surviving line");
        pipeOnWorker(1, pipeSetReceiverBlocked, &fixture, NULL);
    }
    for (unsigned i = 0; i < 5000 && atomicLoadRelaxed(&g_pipe_owned_finish_count) == 0; ++i)
        wwSleepMS(1);
    pipeWaitForQueue(1);
    require(! atomicLoadRelaxed(&g_pipe_expire_drain) && atomicLoadRelaxed(&lifetime.releases) == 1 &&
                atomicLoadRelaxed(&g_pipe_owned_finish_count) == 1 &&
                atomicLoadRelaxed(&g_pipe_owned_payload_count) == (expire ? 0 : 1),
            "surviving pipe handoff missed its deadline, payload or Finish");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static void pipePostBeforeFinish(void *worker, void *arg1, void *finish, void *unused)
{
    pipe_message_case_fixture_t *fixture  = arg1;
    const bool                   borrowed = ((worker_t *) worker)->wid == 0;
    tunnel_t                    *sender   = borrowed ? fixture->previous : fixture->child;
    line_t                      *line     = borrowed ? fixture->borrowed : fixture->owned;
    const bool                   full     = finish && *(const bool *) finish;
    if (full)
        pipeSendWindowStream(worker, fixture, NULL, unused);
    (borrowed ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload)(sender, line, pipeTestPayload(NULL));
    if (full)
        require(tunnelInputHasItem(fixture->wrapper, line, borrowed) &&
                    tunnelReceiverPayloadPending(fixture->wrapper, line, borrowed),
                "expected an unsent stream suffix and a later queued write before Finish");
    if (finish)
        tunnelCloseFrom(sender, line);
}

static input_result_t pipeReceiveFinalUpload(tunnel_t *t, line_t *line, input_t *input)
{
    const unsigned offset = atomicLoadRelaxed(&g_pipe_pressure_received);
    if (offset == kPipeTestStream)
        return (lineGetWID(line) ? pipeTestOwnedPayload : pipeTestBorrowedPayload)(t, line, input);
    require(atomicLoadRelaxed(&g_pipe_pressure_resumes) == 1 && inputLength(input) <= kPipeTestStream - offset,
            "final upload passed the ACK hold or lost its queued tail");
    atomicStoreRelaxed(&g_pipe_pressure_received, offset + (unsigned) inputLength(input));
    inputDrop(input);
    return kInputReady;
}

static void pipeResumeForAck(tunnel_t *t, line_t *line)
{
    if (tunnelProduce(t, line, lineGetWID(line) == 0) != kTunnelFlowProceed)
        return;
    require(lineIsOnCurrentWorker(line), "pipe Resume reached the wrong worker");
    atomicIncRelaxed(&g_pipe_pressure_resumes);
    // Resuming reads admits an in-flight reply and the ACK that releases
    // the final write. The late reply must not recreate the old Pause.
    const bool borrowed = lineGetWID(line) == 0;
    (borrowed ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload)(t, line, pipeTestPayload(NULL));
    tunnelReleaseInput(t, line, ! borrowed);
}

static void pipeResumeForAckWithPressure(tunnel_t *t, line_t *line)
{
    pipeResumeForAck(t, line);
    // Keep an independent read hold through the release of the final write.
    tunnelHoldPressure(t, line, lineGetWID(line) != 0);
}

static void pipeRunDepartedReader(bool upstream, bool consumer_paused, bool full)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, full ? pipeTestStreamInit : pipeTestOwnedInit);
    if (full)
    {
        atomicStoreRelaxed(&g_pipe_pressure_received, 0);
        if (upstream)
            fixture.child->fnPayloadU = pipeReceiveFinalUpload;
        else
            fixture.previous->fnPayloadD = pipeReceiveFinalUpload;
    }
    fixture.child->fnFinishU         = pipeRequirePayloadBeforeOwnedFinish;
    fixture.previous->fnFinishD      = pipeRequirePayloadBeforeBorrowedFinish;
    fixture.child->onRetryDownstream = fixture.previous->onRetryUpstream =
        consumer_paused ? pipeResumeForAckWithPressure : pipeResumeForAck;
    atomicStoreRelaxed(&g_pipe_pressure_resumes, 0);
    pipeMessageCasePublish(&fixture);

    const wid_t sender = upstream ? 0 : 1, receiver = upstream ? 1 : 0;
    pipeOnWorker(sender, pipeSetReceiverBlocked, &fixture, &fixture);
    pipeOnWorker(receiver, pipeSetReceiverBlocked, &fixture, &fixture);
    pipeOnWorker(receiver, pipePostBeforeFinish, &fixture, NULL);
    pipeWaitForQueue(sender);
    pipeWaitForTurn(sender);
    pipeWaitForQueue(receiver);
    pipeOnWorker(receiver, pipeCheckSourceHold, &fixture, &fixture);
    require(! atomicLoadRelaxed(&g_pipe_pressure_resumes), "a parked reply did not hold the surviving producer");

    // At a full window the queued tail blocks Finish. The sealed reply
    // edge must wake the ACK reader before that Finish can be delivered.
    pipeOnWorker(sender, pipePostBeforeFinish, &fixture, &full);
    if (full)
        pipeWaitForTurn(sender);
    pipeWaitForQueue(receiver);
    pipeWaitForTurn(receiver);
    require(atomicLoadRelaxed(&g_pipe_pressure_resumes) == 1,
            "the departed pipe reader kept its hold or paused the producer again");
    if (consumer_paused)
    {
        require(! atomicLoadRelaxed(&g_pipe_owned_payload_count) && ! atomicLoadRelaxed(&g_pipe_borrowed_payload_count),
                "releasing the departed reader cleared independent consumer pressure");
        pipeResumeReceiver(receiver, &fixture);
        pipeWaitForTurn(receiver);
    }
    pipeWaitForQueue(sender);
    if (full)
    {
        // The ACK releases the first batch. Its credit sends the suffix,
        // the queued tail and finally Finish back across the pipe.
        pipeWaitForQueue(receiver);
        pipeWaitForTurn(receiver);
        pipeWaitForQueue(sender);
        require(atomicLoadRelaxed(&g_pipe_pressure_received) == kPipeTestStream,
                "reader departure stranded the full-window upload");
    }
    require(atomicLoadRelaxed(&g_pipe_owned_payload_count) == upstream &&
                atomicLoadRelaxed(&g_pipe_borrowed_payload_count) == ! upstream &&
                atomicLoadRelaxed(&g_pipe_owned_finish_count) == upstream &&
                atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == ! upstream,
            "pipe lost the final upload or Finish, or reflected a reply to the departed reader");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static void pipeRunCrossedFinish(void)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, pipeTestStreamInit);
    pipeMessageCasePublish(&fixture);
    pipeOnWorker(0, pipeSetReceiverBlocked, &fixture, &fixture);
    pipeOnWorker(1, pipeSetReceiverBlocked, &fixture, &fixture);
    pipeOnWorker(0, pipeSendWindowStream, &fixture, NULL);
    pipeOnWorker(1, pipeSendWindowStream, &fixture, &fixture);
    // Both readers leave before worker zero polls the reverse direction.
    tunnelCloseFrom(fixture.previous, fixture.borrowed);
    pipeWaitForQueue(0);
    pipeWaitForQueue(1);
    pipeWaitForQueue(0);
    require(! lineIsAlive(fixture.borrowed) && ! fixture.borrowed->aborting &&
                atomicLoadU32Relaxed(&fixture.borrowed->allocation_refs) == 1 &&
                ! atomicLoadRelaxed(&g_pipe_owned_finish_count) && ! atomicLoadRelaxed(&g_pipe_borrowed_finish_count),
            "crossed Finish retained a blocked sender or aborted a departed reader");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static input_result_t pipeCloseDuringReplay(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    require(currentThreadOwnsWorker(lineGetWID(line)), "pipe replay close ran on the wrong worker");
    sbufDestroy(buf);
    atomicAddExplicit(&g_pipe_owned_payload_count, 1, memory_order_release);
    tunnelCloseFrom(t, line);
    return kInputReady;
}

/* A retained splice body is released on receiver Finish during replay or worker stop. */
static void pipeRunParkedReceiverClose(bool close_during_replay)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseSetup(&fixture);
    fixture.child->fnPayloadU = pipeCloseDuringReplay;
    pipeOnWorker(1, pipeSetReceiverPaused, &fixture, &fixture);
    pipeWaitForQueue(0);
    pipe_payload_lifetime_t lifetime;
    sbuf_t                 *first = sbufCreate(1);
    sbufSetLength(first, 1);
    tunnelNextUpstreamPayload(fixture.previous, fixture.borrowed, first);
    tunnelNextUpstreamPayload(fixture.previous, fixture.borrowed, pipeTestPayload(&lifetime));
    pipeWaitForQueue(1);
    require(atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 0 &&
                atomicLoadRelaxed(&lifetime.releases) == 0,
            "paused receiver dispatched or released its parked payload");
    if (close_during_replay)
    {
        pipeResumeReceiver(1, &fixture);
        pipeWaitForQueue(0);
        require(atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 1 &&
                    atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1,
                "receiver Finish during replay did not stop delivery and close its peer");
    }
    pipeMessageCaseDrainAndDestroy(&fixture);
    require(atomicLoadRelaxed(&lifetime.releases) == 1,
            "retired receiver did not release its parked tail exactly once");
}

static atomic_bool g_pipe_initial_hold;

static void pipeObserveInit(tunnel_t *t, line_t *line)
{
    atomicStoreRelaxed(&g_pipe_initial_hold, tunnelConsumerPaused(t, line, false));
    pipeTestOwnedInit(t, line);
}

static void pipeReplyFromInit(tunnel_t *t, line_t *line)
{
    pipeObserveInit(t, line);
    tunnelPrevDownstreamPayload(t, line, pipeTestPayload(NULL));
}

static void pipePublishWithInitialPressure(pipe_message_case_fixture_t *fixture, bool resumed_before_pipe,
                                           TunnelFlowRoutineInit init)
{
    pipeMessageCaseCreate(fixture);
    tunnelHoldPressure(fixture->previous, fixture->borrowed, false);
    if (resumed_before_pipe)
        tunnelReleaseInput(fixture->previous, fixture->borrowed, false);
    atomicStoreRelaxed(&g_pipe_initial_hold, false);
    fixture->child->fnInitU = init;
    pipeMessageCasePublish(fixture);
    pipeWaitForQueue(1);
}

static void pipeRunInitialTransportPressure(bool resumed_before_pipe, bool reply_from_init)
{
    pipe_message_case_fixture_t fixture;
    pipePublishWithInitialPressure(
        &fixture, resumed_before_pipe, reply_from_init ? pipeReplyFromInit : pipeObserveInit);
    require(atomicLoadRelaxed(&g_pipe_initial_hold) == ! resumed_before_pipe,
            "companion did not inherit the latest source pressure");

    pipe_payload_lifetime_t request;
    require(pipeReplayUpstreamPayload(fixture.child, fixture.borrowed, pipeTestPayload(&request)),
            "live initial replay lost its pipe attachment");
    pipeWaitForQueue(1);
    require(atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 1 &&
                atomicLoadRelaxed(&request.releases) == 1,
            "pre-migration transport pressure blocked input to the companion");

    pipe_payload_lifetime_t reply;
    if (! reply_from_init)
    {
        pipe_down_call_t call = {.wrapper = fixture.wrapper, .line = fixture.owned, .payload = pipeTestPayload(&reply)};
        pipeOnWorker(1, pipeDownCallOnWorker, &call, NULL);
    }
    pipeWaitForQueue(0);
    const unsigned delivered = resumed_before_pipe ? 1 : 0;
    require(atomicLoadRelaxed(&g_pipe_borrowed_payload_count) == delivered &&
                (reply_from_init || atomicLoadRelaxed(&reply.releases) == delivered),
            "return delivery ignored the transport's final pre-migration pressure");
    if (! resumed_before_pipe)
    {
        pipeResumeReceiver(0, &fixture);
        pipeWaitForQueue(1);
    }
    require(atomicLoadRelaxed(&g_pipe_borrowed_payload_count) == 1 &&
                (reply_from_init || atomicLoadRelaxed(&reply.releases) == 1),
            "initial transport pressure lost a reply or duplicated Pause");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static void pipeDeclineInInit(tunnel_t *t, line_t *line)
{
    pipeTestOwnedInit(t, line);
    tunnelCloseFrom(t, line);
}

static void pipeRunDeclinedInitialCompanion(void)
{
    pipe_message_case_fixture_t fixture;
    pipePublishWithInitialPressure(&fixture, false, pipeDeclineInInit);
    pipeWaitForQueue(0);
    require(atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1 && atomicLoadRelaxed(&g_pipe_owned_finish_count) == 0,
            "declined Init did not finish only the borrowed side");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static void pipeFinishSourceOnPause(tunnel_t *t, line_t *line)
{
    require(tunnelConsumerPaused(t, line, true), "source missed initial replay pressure");
    tunnelCloseFrom(t, line);
}

static void pipeRunSourceFinishDuringInitialReplay(void)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseSetup(&fixture);
    pipeOnWorker(1, pipeSetReceiverPaused, &fixture, &fixture);

    /* The remote hold is published but worker zero has not run its recheck. */
    fixture.previous->onProtocolProgress = pipeFinishSourceOnPause;
    require(tunnelNotifyPressure(fixture.previous, fixture.borrowed, true, false),
            "could not observe initial replay pressure");
    pipe_payload_lifetime_t replay;
    require(! pipeReplayUpstreamPayload(fixture.child, fixture.borrowed, pipeTestPayload(&replay)),
            "source Finish during replay permitted a second write on the retired pipe");
    pipeWaitForQueue(1);
    pipeResumeReceiver(1, &fixture);
    pipeWaitForQueue(0);
    require(atomicLoadRelaxed(&replay.releases) == 1 &&
                atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 1 &&
                atomicLoadRelaxed(&g_pipe_owned_finish_count) == 1 &&
                atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 0,
            "source Finish lost the admitted payload or sent Finish back to its source");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static void pipeRunQuiescedInitialReplay(void)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseSetup(&fixture);
    fixture.wrapper->onQuiesceRequest(fixture.wrapper, testShutdownContext());

    pipe_payload_lifetime_t replay;
    require(! pipeReplayUpstreamPayload(fixture.child, fixture.borrowed, pipeTestPayload(&replay)),
            "terminal pipe remained eligible for initial replay");
    require(atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1, "initial replay did not finish its source once");
    require(atomicLoadRelaxed(&replay.releases) == 1, "retired pipe did not release its initial payload");
    pipeMessageCaseDrainAndDestroy(&fixture);
    require(atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 0,
            "retired pipe forwarded its initial payload");
    require(atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1 && atomicLoadRelaxed(&g_pipe_owned_finish_count) == 1,
            "retired pipe did not settle both sides exactly once");
}

static input_result_t pipeQuiesceBeforeReplay(tunnel_t *child, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    require(pipeTo(child, line, 1), "quiescence fixture could not publish the pipe");
    /* A termination request can arrive between publication and replay.
     * The child still owns this frame, including on refusal. */
    child->prev->onQuiesceRequest(child->prev, testShutdownContext());
    require(! pipeReplayUpstreamPayload(child, line, buf), "terminal pipe admitted an active child's replay");
    require(lineCanStartWork(line, child), "wrapper closed its child inside replay");
    return kInputReady;
}

static void pipeRunQuiescedMigration(void)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreate(&fixture);
    fixture.child->fnPayloadU = pipeQuiesceBeforeReplay;
    pipe_payload_lifetime_t input;
    tunnelNextUpstreamPayload(fixture.previous, fixture.borrowed, pipeTestPayload(&input));
    require(wloopProcessEvents(getWorkerLoop(0), 0) >= 0, "source-side replay settlement failed");
    require(atomicLoadRelaxed(&input.releases) == 1 && atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1,
            "refused child replay failed to settle the input and source once");
    pipeMessageCaseDrainAndDestroy(&fixture);
    require(atomicLoadRelaxed(&g_pipe_owned_finish_count) == atomicLoadRelaxed(&g_pipe_init_count),
            "termination raced the child's actual Init");
}

static line_t *pipe_migration_source;

enum
{
    kMigrationTail   = 3,
    kMigrationPrefix = kPipeTestStream - kMigrationTail
};

/* A carrier can submit two reads on a service line before that line runs.
 * The first read identifies a session on another worker. */
static void pipeSubmitMigrationReads(tunnel_t *owner, line_t *carrier, unsigned prefix)
{
    const unsigned lengths[] = {prefix, kMigrationTail};
    for (unsigned i = 0; i < ARRAY_SIZE(lengths); ++i)
    {
        sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(carrier), lengths[i], 0);
        memorySet(sbufGetMutablePtr(buf), 'A' + i, lengths[i]);
        sbufSetLength(buf, lengths[i]);
        tunnelNextUpstreamPayload(owner, pipe_migration_source, buf);
    }
}

static void pipeSubmitMigrationBatch(tunnel_t *owner, line_t *carrier)
{
    pipeSubmitMigrationReads(owner, carrier, 44);
}

static void pipeSubmitWindowMigration(tunnel_t *owner, line_t *carrier)
{
    pipeSubmitMigrationReads(owner, carrier, kMigrationPrefix);
}

static input_result_t pipeMigrateDuringBatch(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (! pipeIsCompanion(t, line))
    {
        require(sbufGetLength(buf) == 44 && pipeTo(t, line, 1), "failed to migrate the first delivery");
        require(pipeReplayUpstreamPayload(t, line, buf), "failed to admit the migration prefix");
        return kInputReady;
    }
    const unsigned index = atomicLoadRelaxed(&g_pipe_owned_payload_count);
    require(index < 2 && sbufGetLength(buf) == (index == 0 ? 44 : kMigrationTail),
            "a queued carrier delivery overtook the migration prefix");
    for (unsigned i = 0; i < sbufGetLength(buf); ++i)
        require(sbufGetRawPtr(buf)[i] == 'A' + index, "migration changed carrier bytes");
    lineReuseBuffer(line, buf);
    atomicAddExplicit(&g_pipe_owned_payload_count, 1, memory_order_release);
    return kInputReady;
}

static void pipeRunMigrationBatch(void)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreate(&fixture);
    fixture.previous->fnEstD  = pipeSubmitMigrationBatch;
    fixture.child->fnPayloadU = pipeMigrateDuringBatch;
    pipe_migration_source     = fixture.borrowed;
    line_t *carrier           = pipeTestCreateSourceLine(fixture.chain);
    tunnelPrevDownstreamEst(fixture.wrapper, carrier);
    pipeWaitForQueue(1);
    require(atomicLoadExplicit(&g_pipe_owned_payload_count, memory_order_acquire) == 2,
            "migration lost an admitted delivery");
    tunnelCloseFrom(fixture.previous, carrier);
    pipeReleaseObserved(carrier);
    pipe_migration_source = NULL;
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static input_result_t pipeMigrateWindowStream(tunnel_t *t, line_t *line, input_t *input)
{
    if (! pipeIsCompanion(t, line))
    {
        stream_input_t *stream = inputStream(input);
        require(stream && streamAvailable(stream) == kMigrationPrefix && pipeTo(t, line, 1),
                "failed to migrate the large TCP prefix");
        require(pipeReplayUpstreamInput(t, line, stream), "failed to admit the complete migration prefix");
        return kInputReady;
    }

    pipe_window_trace_t *trace  = atomicLoadPtrExplicit(&g_pipe_window, memory_order_acquire);
    sbuf_t              *buf    = inputTake(input);
    const size_t         offset = atomicLoadU32Relaxed(&trace->received);
    const size_t         length = sbufGetLength(buf);
    require(length && length <= kTunnelPayloadHandoffBytes && length <= kPipeTestStream - offset &&
                ! atomicLoadRelaxed(&trace->finished),
            "migration exceeded a stream handoff or delivered after Finish");
    const uint8_t *bytes = sbufGetRawPtr(buf);
    for (size_t i = 0; i < length; ++i)
        require(bytes[i] == (offset + i < kMigrationPrefix ? 'A' : 'B'),
                "later carrier input overtook a migration prefix waiting for credit");
    atomicStoreU32Relaxed(&trace->received, (uint32_t) (offset + length));
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void pipeRunWindowMigration(void)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, pipeTestStreamInit);
    fixture.previous->fnEstD    = pipeSubmitWindowMigration;
    fixture.child->fnPayloadU   = pipeMigrateWindowStream;
    fixture.child->fnFinishU    = pipeFinishWindowStream;
    pipe_migration_source       = fixture.borrowed;
    line_t             *carrier = pipeTestCreateSourceLine(fixture.chain);
    pipe_window_trace_t trace   = {.upstream = true};
    atomicStorePtrExplicit(&g_pipe_window, &trace, memory_order_release);

    /* The companion cannot return any credit before the later read and
     * Finish are both waiting behind the unsent part of the first read. */
    pipe_blocking_barrier_t barrier = {0};
    require(sendWorkerMessageForceQueueWithCleanup(1, pipeBlockingBarrier, NULL, &barrier, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "migration barrier refused");
    waitForAtomicBool(&barrier.entered, "migration barrier not entered");
    tunnelPrevDownstreamEst(fixture.wrapper, carrier);
    const uint32_t first = atomicLoadU32Relaxed(&trace.charged);
    require(first > kPipeTestLow && first <= kPipeTestWindow && ! atomicLoadU32Relaxed(&trace.refunded) &&
                tunnelReceiverPayloadPending(fixture.wrapper, fixture.borrowed, true) &&
                tunnelConsumerPaused(fixture.previous, fixture.borrowed, true),
            "a stalled migration did not hold later input behind its bounded prefix");
    tunnelCloseFrom(fixture.previous, fixture.borrowed);
    atomicStoreExplicit(&barrier.release, true, memory_order_release);
    for (unsigned i = 0; i < 16 && ! atomicLoadExplicit(&trace.finished, memory_order_acquire); ++i)
    {
        pipeWaitForQueue(1);
        pipeWaitForQueue(0);
    }
    pipeWaitForQueue(1);
    pipeWaitForQueue(0);
    require(atomicLoadExplicit(&trace.finished, memory_order_acquire) && ! lineIsAlive(fixture.borrowed) &&
                ! fixture.borrowed->aborting && ! atomicLoadRelaxed(&g_pipe_borrowed_finish_count),
            "migration failed to resume its prefix, later read and ordered Finish");
    tunnelCloseFrom(fixture.previous, carrier);
    pipeReleaseObserved(carrier);
    pipe_migration_source = NULL;
    pipeMessageCaseDrainAndDestroy(&fixture);
    require(atomicLoadU32Relaxed(&trace.charged) >= kPipeTestStream &&
                atomicLoadU32Relaxed(&trace.charged) == atomicLoadU32Relaxed(&trace.refunded),
            "migration skipped or leaked sender credit");
    atomicStorePtrExplicit(&g_pipe_window, NULL, memory_order_release);
}

static void pipeRunUnpaired(void)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreate(&fixture);
    line_t *line = fixture.borrowed;
    tunnelNextUpstreamPayload(fixture.previous, line, pipeTestPayload(NULL));
    tunnelPrevDownstreamPayload(fixture.child, line, pipeTestPayload(NULL));
    require(atomicLoadRelaxed(&g_pipe_owned_payload_count) == 1 &&
                atomicLoadRelaxed(&g_pipe_borrowed_payload_count) == 1,
            "unpaired wrapper lost ordinary forwarding");
    tunnelCloseFrom(fixture.child, line);
    require(atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1, "local close did not cross the unpaired wrapper");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

static unsigned pipe_unclaimed_returns;

static void pipeReturnReservation(tunnel_t *child, wid_t wid)
{
    discard child;
    require(wid == 0 && currentThreadOwnsWorker(wid), "reservation returned on the wrong worker");
    ++pipe_unclaimed_returns;
}

static void pipePublishReverse(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard                      worker;
    discard                      arg2;
    discard                      arg3;
    pipe_message_case_fixture_t *fixture = arg1;
    fixture->borrowed                    = pipeTestCreateSourceLine(fixture->chain);
    require(pipeToWithReservation(fixture->child, fixture->borrowed, 0, pipeReturnReservation),
            "worker 0 refused the initial post");
}

static void pipeRunCanceledInit(void)
{
    /* Worker 0 does not run until explicitly stepped, so the accepted
     * companion is in its inventory but has yet to register a creator. */
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreate(&fixture);
    tunnelCloseFrom(fixture.previous, fixture.borrowed);
    pipeReleaseObserved(fixture.borrowed);
    atomicStoreRelaxed(&g_pipe_creator_count, 0);
    pipe_unclaimed_returns = 0;
    pipeOnWorker(1, pipePublishReverse, &fixture, NULL);
    fixture.wrapper->onQuiesceRequest(fixture.wrapper, testShutdownContext());
    fixture.wrapper->onWorkerQuiesce(fixture.wrapper, 0, testShutdownContext());
    workerMessagesCleanupPending(getWorker(0));
    require(atomicLoadRelaxed(&g_pipe_creator_count) == 0 && atomicLoadRelaxed(&g_pipe_init_count) == 0 &&
                atomicLoadRelaxed(&g_pipe_owned_finish_count) == 0 &&
                masterpoolGetCheckedOut(fixture.chain->masterpool_line_pool) == 2,
            "first-post cancellation ran child callbacks or bypassed owner settlement");
    pipeMessageCaseDrainAndDestroy(&fixture);
    require(atomicLoadRelaxed(&g_pipe_creator_count) == 1, "Stop did not register the canceled companion once");
    require(pipe_unclaimed_returns == 1, "canceled migration did not return its reservation exactly once");
    require(atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1 && atomicLoadRelaxed(&g_pipe_owned_finish_count) == 0,
            "canceled first post notified an uninitialized neighbor");
}

static void pipeRunStalledDrain(void)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseSetup(&fixture);
    pipeOnWorker(1, pipeSetReceiverPaused, &fixture, &fixture);
    pipeWaitForQueue(0);
    pipe_payload_lifetime_t lifetime;
    tunnelNextUpstreamPayload(fixture.previous, fixture.borrowed, pipeTestPayload(&lifetime));
    atomicStoreExplicit(&g_pipe_expire_drain, true, memory_order_release);
    tunnelCloseFrom(fixture.previous, fixture.borrowed);
    for (unsigned i = 0; i < 5000 && atomicLoadRelaxed(&g_pipe_owned_finish_count) == 0; ++i)
        wwSleepMS(1);
    pipeWaitForQueue(1);
    require(! atomicLoadRelaxed(&g_pipe_expire_drain) && atomicLoadRelaxed(&lifetime.releases) == 1 &&
                atomicLoadRelaxed(&g_pipe_owned_finish_count) == 1 &&
                atomicLoadRelaxed(&g_pipe_owned_payload_count) == 0,
            "an expired parked FIFO survived, dispatched or lost its release");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

enum
{
    kPipeParkedInputs = 18
};
static atomic_uint g_pipe_parked_deliveries;

static size_t pipeDatagramLength(unsigned n)
{
    // The prefix never reaches low water. The final whole record fits
    // on its own and has to wait for the prefix to drain.
    if (n == kPipeParkedInputs - 2)
        return kTunnelPayloadHandoffBytes / 2;
    if (n == kPipeParkedInputs - 1)
        return kPipeTestWindow - kTunnelPayloadHandoffBytes / 4;
    return n == 0 ? 0 : 1;
}

static input_result_t pipeCheckParkedPayload(tunnel_t *t, line_t *line, input_t *input)
{
    /* pipeTestFlexibleInit resolves only the companion. Its sender still
     * owes whole records to the original, undecided transport. */
    const routing_context_t *route     = lineGetRoutingContext(line);
    const uint8_t            offer     = addresscontextGetTransportOffer(&route->dest_ctx);
    const bool               udp       = offer == kAddressContextTransportUdp;
    const bool               companion = line->creator != t;
    require((inputStream(input) != NULL) == (companion && ! udp),
            "the companion's TCP selection changed the original line or a UDP record");
    sbuf_t        *payload = inputTake(input);
    const unsigned n       = atomicAddExplicit(&g_pipe_parked_deliveries, 1, memory_order_relaxed);
    const size_t   length  = pipeDatagramLength(n);
    require(n < kPipeParkedInputs && sbufGetLength(payload) == length &&
                (! length || (sbufGetRawPtr(payload)[0] == n && sbufGetRawPtr(payload)[length - 1] == n)),
            "pipe split a whole record or lost datagram order");
    require(route->local_listener_port == 443 && route->peer_source_port == 53000,
            "parked datagram lost the ingress context");
    if (udp)
        require(route->dest_ctx.domain && stringCompare(route->dest_ctx.domain, "peer.test") == 0 &&
                    route->dest_ctx.port == 5555,
                "parked datagram lost the logical endpoint");
    else
        require(offer == (companion ? kAddressContextTransportTcp : kAddressContextTransportBoth),
                "pipe migration resolved the wrong transport offer");
    lineReuseBuffer(line, payload);
    return kInputReady;
}

static void pipeSendDatagrams(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard                      arg2;
    discard                      arg3;
    pipe_message_case_fixture_t *fixture  = arg1;
    const bool                   upstream = ((worker_t *) worker)->wid == 0;
    line_t                      *line     = upstream ? fixture->borrowed : fixture->owned;
    for (unsigned n = 0; n < kPipeParkedInputs; ++n)
    {
        const size_t length  = pipeDatagramLength(n);
        sbuf_t      *payload = sbufCreate(length ? length : 1);
        sbufSetLength(payload, length);
        if (length)
            memorySet(sbufGetMutablePtr(payload), (uint8_t) n, length);
        if (upstream)
            tunnelNextUpstreamPayload(fixture->previous, line, payload);
        else
            tunnelPrevDownstreamPayload(fixture->child, line, payload);
    }
}

static void pipeRunParkedDatagrams(bool upstream, bool flexible)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, flexible ? pipeTestFlexibleInit : pipeTestDatagramInit);
    fixture.child->fnPayloadU    = pipeCheckParkedPayload;
    fixture.previous->fnPayloadD = pipeCheckParkedPayload;
    pipeMessageCasePublish(&fixture);
    const wid_t         sender   = upstream ? 0 : 1;
    const wid_t         receiver = upstream ? 1 : 0;
    pipe_window_trace_t trace    = {.upstream = upstream};
    atomicStorePtrExplicit(&g_pipe_window, &trace, memory_order_release);
    atomicStoreRelaxed(&g_pipe_parked_deliveries, 0);
    pipeOnWorker(receiver, pipeSetReceiverBlocked, &fixture, &fixture);
    pipeWaitForQueue(sender);
    pipeOnWorker(sender, pipeSendDatagrams, &fixture, NULL);
    pipeWaitForQueue(receiver);
    const uint32_t first = atomicLoadU32Relaxed(&trace.charged);
    require(atomicLoadRelaxed(&g_pipe_parked_deliveries) == 0 && first > 0 && first < kPipeTestLow &&
                ! atomicLoadU32Relaxed(&trace.refunded),
            "pipe split a waiting datagram or released its parked prefix");
    pipeOnWorker(receiver, pipeSetReceiverPaused, &fixture, &fixture);
    pipeWaitForTurn(receiver);
    require(atomicLoadRelaxed(&g_pipe_parked_deliveries) == 0, "advisory pressure released the empty datagram");
    pipeResumeReceiver(receiver, &fixture);
    pipeWaitForTurn(receiver);
    pipeWaitForQueue(sender);
    pipeWaitForQueue(receiver);
    pipeWaitForQueue(sender);
    require(atomicLoadRelaxed(&g_pipe_parked_deliveries) == kPipeParkedInputs &&
                atomicLoadU32Relaxed(&trace.charged) > kPipeTestWindow &&
                atomicLoadU32Relaxed(&trace.refunded) == atomicLoadU32Relaxed(&trace.charged),
            "releasing the consumer stranded a whole datagram or its credit");

    if (! upstream)
    {
        // Worker 0 has not polled. This time no receiver hold changes.
        // Only the refund to zero can wake worker 1 for the large record.
        atomicStoreRelaxed(&g_pipe_parked_deliveries, 0);
        pipeOnWorker(1, pipeSendDatagrams, &fixture, NULL);
        pipeWaitForQueue(0);
        pipeWaitForQueue(1);
        pipeWaitForQueue(0);
        pipeWaitForQueue(1);
        require(atomicLoadRelaxed(&g_pipe_parked_deliveries) == kPipeParkedInputs,
                "a whole datagram needed another arrival to wake an empty window");
    }

    /* Leave another batch parked for owner-worker cleanup. */
    pipeOnWorker(receiver, pipeSetReceiverPaused, &fixture, &fixture);
    pipeWaitForQueue(sender);
    pipeOnWorker(sender, pipeSendDatagrams, &fixture, NULL);
    pipeWaitForQueue(receiver);
    pipeMessageCaseDrainAndDestroy(&fixture);
    require(atomicLoadRelaxed(&g_pipe_parked_deliveries) == kPipeParkedInputs &&
                atomicLoadU32Relaxed(&trace.charged) == atomicLoadU32Relaxed(&trace.refunded),
            "Stop delivered a parked datagram or retained its credit");
    atomicStorePtrExplicit(&g_pipe_window, NULL, memory_order_release);
}

static void pipeCheckDatagramAbort(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    require(reason == kLineCleanupAbort && line->failure.cause == kLineFailureCapacity,
            "oversized datagram did not propagate a capacity Abort");
    pipeTestClearChild(t, line, reason);
}

static void pipeRunOversizedDatagram(bool flexible)
{
    pipe_message_case_fixture_t fixture;
    pipeMessageCaseCreateWithInit(&fixture, flexible ? pipeTestFlexibleInit : pipeTestDatagramInit);
    fixture.child->onLineCleanup = pipeCheckDatagramAbort;
    pipeMessageCasePublish(&fixture);
    // A one-byte record can still own storage larger than the whole window.
    sbuf_t *buf = sbufCreate(kPipeTestWindow + 1U);
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = 1;
    atomic_uint releases      = 0;
    watchBufferDisposal(buf, &releases);
    tunnelNextUpstreamPayload(fixture.previous, fixture.borrowed, buf);
    pipeWaitForQueue(1);
    require(! lineIsAlive(fixture.borrowed) && fixture.borrowed->failure.cause == kLineFailureCapacity &&
                atomicLoadRelaxed(&releases) == 1 && ! atomicLoadRelaxed(&g_pipe_owned_payload_count) &&
                atomicLoadRelaxed(&g_pipe_owned_finish_count) == 1 &&
                atomicLoadRelaxed(&g_pipe_borrowed_finish_count) == 1,
            "oversized datagram was delivered, leaked or left a peer waiting");
    pipeMessageCaseDrainAndDestroy(&fixture);
}

void testPipePausedReceiverReplay(void)
{
    pipeRunUnpaired();
    pipeRunMigrationBatch();
    pipeRunWindowMigration();
    pipeRunQuiescedMigration();
    pipeRunCanceledInit();
    pipeRunStalledDrain();
    pipeRunReplayLimit(true, false);
    pipeRunReplayLimit(true, true);
    pipeRunReplayLimit(false, false);
    pipeRunReplayLimit(false, true);
    pipeRunBlockedReceiver(true, false);
    pipeRunBlockedReceiver(false, false);
    pipeRunBlockedReceiver(true, true);
    pipeRunBlockedReceiver(false, true);
    pipeRunWindowStream(true, false);
    pipeRunWindowStream(false, false);
    pipeRunWindowStream(true, true);
    pipeRunWindowStream(false, true);
    pipeRunWindowRecords(false);
    pipeRunWindowRecords(true);
    pipeRunBlockedBudgetRefusal();
    pipeRunSourceBudgetRefusal();
    pipeRunRetainedPrefix(true);
    pipeRunRetainedPrefix(false);
#ifdef WW_WORKER_MESSAGE_LINK_WRAP
    pipeRunExpiredReceiver();
#endif
    pipeRunBlockedFinish(false);
    pipeRunBlockedFinish(true);
    pipeRunDepartedReader(true, false, false);
    pipeRunDepartedReader(false, false, false);
    pipeRunDepartedReader(true, true, false);
    pipeRunDepartedReader(false, true, false);
    pipeRunDepartedReader(true, false, true);
    pipeRunDepartedReader(false, false, true);
    pipeRunCrossedFinish();
    pipeRunParkedDatagrams(true, false);
    pipeRunParkedDatagrams(false, false);
    pipeRunParkedDatagrams(true, true);
    pipeRunParkedDatagrams(false, true);
    pipeRunOversizedDatagram(false);
    pipeRunOversizedDatagram(true);
    pipeRunReceiverReplay(true);
    pipeRunReceiverReplay(false);
    pipeRunParkedReceiverClose(true);
    pipeRunParkedReceiverClose(false);
    pipeRunInitialTransportPressure(false, false);
    pipeRunInitialTransportPressure(false, true);
    pipeRunInitialTransportPressure(true, true);
    pipeRunDeclinedInitialCompanion();
    pipeRunSourceFinishDuringInitialReplay();
    pipeRunQuiescedInitialReplay();
}

void testPipePayloadFinishLateAndRefused(void)
{
    pipeRunSetupFailure();
    pipeRunQueuedAbort(false);
    pipeRunQueuedAbort(true);
    pipeRunQueuedSourceClose(true);
    pipeRunQueuedSourceClose(false);
    pipeRunCanceledFinish();
#ifdef WW_WORKER_MESSAGE_LINK_WRAP
    const worker_message_enqueue_test_failure_e failures[] = {
        kWorkerMessageEnqueueFailWakeupPost,
    };
    for (uint32_t failure_index = 0; failure_index < ARRAY_SIZE(failures); ++failure_index)
    {
        for (uint32_t upstream = 0; upstream < 2; ++upstream)
        {
            pipeRunRefusalCase(upstream != 0, false, failures[failure_index]);
            pipeRunRefusalCase(upstream != 0, true, failures[failure_index]);
        }
    }
#endif

    pipeRunAdmittedLateCase(true, false);
    pipeRunAdmittedLateCase(true, true);
    pipeRunAdmittedLateCase(false, false);
    pipeRunAdmittedLateCase(false, true);
}
