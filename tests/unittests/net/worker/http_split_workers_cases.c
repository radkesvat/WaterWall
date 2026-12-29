/* CTest: waterwall.worker_context_helpers_unit with HttpServer.
 * Real split requests enter on different workers in either order. The
 * application stays on the first arrival's worker. A saved download hold
 * crosses the pipe before a coalesced upload, including its active suffix. */
#include "HttpServer/interface.h"
#include "HttpServer/structure.h"
#include "fixtures/managed_lines.h"
#include "net/tunnel_flow_advanced.h"
#include "worker_fixture.h"

enum
{
    kBodyLength = 17001
};

typedef struct http_worker_case_s
{
    tunnel_t   *owner, *wrapper, *http, *service;
    line_t     *halves[2], *main;
    wid_t       target, download;
    atomic_uint pauses, resumes, ready, bytes, finished, service_finished;
    char        response[512];
    size_t      response_length;
} http_worker_case_t;

static http_worker_case_t hw;

static sbuf_t *makePayload(line_t *line, const char *prefix, unsigned body)
{
    size_t         length = strlen(prefix);
    buffer_pool_t *pool   = lineGetBufferPool(line);
    sbuf_t        *buf    = bufferpoolGetBestFit(pool, length + body, bufferpoolGetLargeBufferPadding(pool));
    sbufAppendBytesInPlace(buf, prefix, length);
    memorySet(sbufGetMutablePtr(buf) + length, 'X', body);
    sbufSetLength(buf, length + body);
    return buf;
}

static void serviceInit(tunnel_t *t, line_t *line)
{
    require(currentThreadOwnsWorker(hw.target) && lineGetWID(line) == hw.target && hw.main == NULL,
            "split did not choose exactly one first-arrival worker");
    const httpserver_lstate_t *ls = lineGetState(line, hw.http);
    require(ls->split_role == kHttpServerSplitRoleMain && ls->split_upload_line && ls->split_download_line &&
                pipeIsCompanion(hw.http, ls->split_upload_line) == (hw.download == hw.target) &&
                pipeIsCompanion(hw.http, ls->split_download_line) == (hw.download != hw.target),
            "HTTP matched the wrong companion");
    const address_context_t *source = lineGetSourceAddressContext(line);
    require(line->routing_context.local_listener_port == 8001 && source->domain &&
                strcmp(source->domain, "upload.test") == 0 && ! source->domain_resolved &&
                lineHasAuthenticatedUsername(line, "uploader") && lineGetMark(line) &&
                lineGetMark(line)->bytes[0] == 13,
            "split service lost upload context during handoff");
    hw.main = line;
    lineRef(line);
    tunnelPrevDownstreamEst(t, line);
}

static void serviceResume(tunnel_t *t, line_t *line)
{
    require(t == hw.service && line == hw.main && lineIsOnCurrentWorker(line), "wrong split Resume path");
    if (tunnelProduceDownstream(t, line) == kTunnelFlowProceed)
        atomicAddExplicit(&hw.resumes, 1, memory_order_release);
}
static input_result_t serviceBody(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (atomicLoadRelaxed(&hw.bytes) == 0)
    {
        require(tunnelConsumerPaused(t, line, false) && tunnelProduceDownstream(t, line) == kTunnelFlowWaiting,
                "saved download pressure arrived after upload bytes");
        atomicAddExplicit(&hw.pauses, 1, memory_order_release);
    }
    require(t == hw.service && line == hw.main && lineIsOnCurrentWorker(line) && atomicLoadRelaxed(&hw.pauses) == 1,
            "split upload bypassed pressure or service Init");
    const size_t length = sbufGetLength(buf);
    for (size_t i = 0; i < length; ++i)
        require(sbufGetRawPtr(buf)[i] == 'X', "HTTP worker transfer changed a body byte");
    lineReuseBuffer(line, buf);
    atomicAddExplicit(&hw.bytes, (unsigned) length, memory_order_release);
    return kInputReady;
}
static void serviceFinish(tunnel_t *t, line_t *line)
{
    require(t == hw.service && line == hw.main && lineIsOnCurrentWorker(line) &&
                atomicLoadRelaxed(&hw.bytes) == kBodyLength + 1,
            "split service finished before the final byte");
    atomicAddExplicit(&hw.service_finished, 1, memory_order_release);
}

static void ownerEst(tunnel_t *t, line_t *line)
{
    require(t == hw.owner && line == hw.halves[hw.download] && currentThreadOwnsWorker(hw.download),
            "split Est did not reach the download owner");
    atomicAddExplicit(&hw.ready, 1, memory_order_release);
}
static input_result_t ownerPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t      *buf    = inputTake(input);
    const size_t length = sbufGetLength(buf);
    require(t == hw.owner && currentThreadOwnsWorker(hw.download) && line == hw.halves[hw.download] &&
                length < sizeof(hw.response) - hw.response_length,
            "split response used wrong owner or exceeded capture");
    memoryCopy(hw.response + hw.response_length, sbufGetRawPtr(buf), length);
    hw.response_length += length;
    lineReuseBuffer(line, buf);
    return kInputReady;
}
static void ownerFinish(tunnel_t *t, line_t *line)
{
    require(t == hw.owner && lineIsOnCurrentWorker(line) && line == hw.halves[lineGetWID(line)] &&
                ! lineCanStartWork(line, t),
            "HTTP terminal delivery reached the wrong owner");
    atomicAddExplicit(&hw.finished, 1, memory_order_release);
}

typedef enum
{
    kOpen,
    kResume,
    kReply,
    kLast,
    kRelease
} http_action_t;
static void perform(worker_t *worker, void *signal, void *argument, void *unused)
{
    discard unused;
    wid_t   wid = worker->wid;
    switch ((http_action_t) (uintptr_t) argument)
    {
    case kOpen: {
        line_t *line   = twfObservedLine(hw.owner);
        hw.halves[wid] = line;
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
        if (wid != hw.download)
        {
            address_context_t *source = lineGetSourceAddressContext(line);
            require(addresscontextSetIpAddressPortProtocol(source, "127.0.0.2", 6100, IP_PROTO_TCP) &&
                        addresscontextSetObservedDomain(source, (const uint8_t *) "upload.test", 11),
                    "split ingress rejected");
            source->domain_resolved                   = false;
            line->routing_context.local_listener_port = 8001;
            lineAddAuthenticatedCredentials(line, "uploader", NULL);
            const line_mark_t mark = {{13}};
            lineSetMark(line, &mark);
        }
        tunnelNextUpstreamInit(hw.owner, line);
        if (wid == hw.download)
        {
            tunnelHoldPressure(hw.owner, line, false);
            tunnelNextUpstreamPayload(
                hw.owner,
                line,
                makePayload(line, "GET /?wwid=worker&wwdir=download HTTP/1.1\r\nHost: unit.test\r\n\r\n", 0));
        }
        else
            tunnelNextUpstreamPayload(
                hw.owner,
                line,
                makePayload(
                    line,
                    "POST /?wwid=worker&wwdir=upload HTTP/1.1\r\nHost: unit.test\r\nContent-Length: 17002\r\n\r\n",
                    kBodyLength));
        break;
    }
    case kResume:
        tunnelReleaseInput(hw.owner, hw.halves[wid], false);
        break;
    case kReply:
        tunnelPrevDownstreamPayload(hw.service, hw.main, makePayload(hw.main, "reply", 0));
        break;
    case kLast:
        tunnelNextUpstreamPayload(hw.owner, hw.halves[wid], makePayload(hw.halves[wid], "X", 0));
        break;
    case kRelease: {
        httpserver_tstate_t       *ts = tunnelGetState(hw.http);
        httpserver_split_worker_t *ws = &ts->split_workers[wid];
        require(list_empty(&ws->main_lines) && list_empty(&ws->pending_close) && list_empty(&ws->transports),
                "HTTP retained an owner registration after split close");
        hw.http->onWorkerStop(hw.http, wid, testShutdownContext());
        hw.wrapper->onWorkerStop(hw.wrapper, wid, testShutdownContext());
        twfReleaseObservedLine(hw.halves[wid]);
        if (wid == hw.target)
            twfReleaseObservedLine(hw.main);
        break;
    }
    }
    atomicStoreExplicit((atomic_bool *) signal, true, memory_order_release);
}

static void onWorker(wid_t wid, http_action_t action)
{
    atomic_bool done;
    atomic_init(&done, false);
    if (wid == 0)
        perform(getWorker(0), &done, (void *) (uintptr_t) action, NULL);
    else
        require(sendWorkerMessageForceQueueWithCleanup(
                    wid, (WorkerMessageCallback) perform, NULL, &done, (void *) (uintptr_t) action, NULL),
                "HTTP owner callback refused");
    waitForAtomicBool(&done, "HTTP owner callback did not run");
}

static void awaitCount(atomic_uint *counter, unsigned expected, const char *message)
{
    for (unsigned i = 0; i < 5000 && atomicLoadExplicit(counter, memory_order_acquire) < expected; ++i)
    {
        discard wloopProcessEvents(getWorkerLoop(0), 0);
        wwSleepMS(1);
    }
    require(atomicLoadExplicit(counter, memory_order_acquire) == expected, message);
}

void testHttpSplitWorkers(void)
{
    for (wid_t first = 0; first < 2; ++first)
        for (wid_t download = 0; download < 2; ++download)
        {
            memoryZero(&hw, sizeof(hw));
            hw.target   = first;
            hw.download = download;
            atomic_init(&hw.pauses, 0);
            atomic_init(&hw.resumes, 0);
            atomic_init(&hw.ready, 0);
            atomic_init(&hw.bytes, 0);
            atomic_init(&hw.finished, 0);
            atomic_init(&hw.service_finished, 0);
            node_t descriptor             = nodeHttpServerGet();
            descriptor.next               = (char *) "service";
            descriptor.node_settings_json = cJSON_Parse("{\"http-version\":1,\"http1-mode\":\"split\"}");
            require(descriptor.node_settings_json, "HTTP fixture settings failed");
            hw.wrapper = httpserverTunnelCreate(&descriptor);
            require(hw.wrapper, "split server creation failed");
            hw.http    = *(tunnel_t **) tunnelGetState(hw.wrapper);
            hw.owner   = tunnelCreate(NULL, 0, 0);
            hw.service = tunnelCreate(NULL, 0, 0);
            require(hw.owner && hw.service, "HTTP worker endpoints failed");
            tunnelBind(hw.owner, hw.wrapper);
            tunnelBind(hw.wrapper, hw.http);
            tunnelBind(hw.http, hw.service);
            hw.owner->fnEstD       = ownerEst;
            hw.owner->fnPayloadD   = ownerPayload;
            hw.owner->fnFinishD    = ownerFinish;
            hw.service->fnInitU    = serviceInit;
            hw.service->fnPayloadU = serviceBody;
            hw.service->fnFinishU  = serviceFinish;
            hw.service->onRetryDownstream = serviceResume;
            tunnel_t       *path[] = {hw.owner, hw.wrapper, hw.http, hw.service};
            tunnel_chain_t *chain  = twfChainCreateForWorkers(path, ARRAY_SIZE(path), false, getWorkersCount());
            hw.wrapper->onStart(hw.wrapper);
            onWorker(first, kOpen);
            onWorker(1 - first, kOpen);
            awaitCount(&hw.bytes, kBodyLength, "HTTP worker lost the coalesced upload");
            awaitCount(&hw.pauses, 1, "HTTP worker lost the download hold");
            awaitCount(&hw.ready, 1, "HTTP worker lost service Est");
            onWorker(download, kResume);
            awaitCount(&hw.resumes, 1, "HTTP worker lost download Resume");
            onWorker(first, kReply);
            onWorker(1 - download, kLast);
            awaitCount(&hw.service_finished, 1, "HTTP in-band upload did not finish its service");
            awaitCount(&hw.finished, 2, "HTTP worker did not retire both transports");
            onWorker(1, kRelease);
            onWorker(0, kRelease);
            require(strstr(hw.response, "\r\n\r\n5\r\nreply\r\n0\r\n\r\n") != NULL,
                    "split response lost chunk ordering");
            twfChainDestroy(chain);
            pipetunnelDestroy(hw.wrapper, testShutdownContext());
            tunnelDestroy(hw.owner);
            tunnelDestroy(hw.service);
            cJSON_Delete(descriptor.node_settings_json);
            memoryFree(descriptor.type);
        }
}
