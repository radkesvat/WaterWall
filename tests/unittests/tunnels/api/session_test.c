/* APIServer borrowed-line composition with real queues, pools, framing and timer
 * roots. A private echo/large operation replaces only global target discovery;
 * the core resolver has a separate real NodeManager fixture. Deterministic time
 * and refusal seams cover FIFO, request/output windows, late jobs and reentry.
 * CTest: waterwall.apiserver_session_unit. No sockets or public network. */
#include "APIServer/structure.h"
#include "fixtures/dispatch_timers.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "fixtures/worker_shutdown.h"
#include "instance/worker_messages.h"
#include "net/tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "wloop_internal.h"

#include "test_assert.h"
#include <unistd.h>

#define require(c, m) TEST_REQUIRE(TEST_FAILURE_EXIT, c, m)

static uint64_t now_us = UINT64_C(6000000000000);
static bool     refuse_timer, refuse_message, refuse_reply;
static unsigned timer_adds, timer_resets;
static bool     hold_reply, hold_message;
static struct
{
    WorkerMessageCallback        callback;
    WorkerMessageCleanupCallback cleanup;
    void                        *args[3];
} held;
static tunnel_t       *api, *source;
static tunnel_t        target;
static node_t          node;
static tunnel_chain_t *chain;
static line_t         *line;
static unsigned        calls, finishes, establishments, writes;
static bool            close_est, close_output, pause_output;
static uint8_t         captured[4 * 1024 * 1024];
static size_t          captured_size;
static size_t          timer_baseline;
static unsigned        nested_fragments;
static uint64_t        response_serialized_at_ms;

static void sendBytes(const void *bytes, size_t size);

/* Observe bytes at their real release boundary, never after freeing storage. */
static struct
{
    void  *pointer;
    size_t offset;
    size_t size;
} erased_spans[4];
static unsigned erased_count;

static void observeErasure(void *pointer)
{
    for (size_t i = 0; i < ARRAY_SIZE(erased_spans); ++i)
        if (pointer != NULL && pointer == erased_spans[i].pointer)
        {
            for (size_t j = 0; j < erased_spans[i].size; ++j)
                require(((const uint8_t *) pointer)[erased_spans[i].offset + j] == 0,
                        "API secret bytes remained at release");
            erased_spans[i].pointer = NULL;
            ++erased_count;
        }
}

void __real_memoryFree(void *pointer);
void __wrap_memoryFree(void *pointer);
void __wrap_memoryFree(void *pointer)
{
    observeErasure(pointer);
    __real_memoryFree(pointer);
}

void __real_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buffer);
void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buffer);
void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buffer)
{
    observeErasure(buffer);
    __real_bufferpoolReuseBuffer(pool, buffer);
}

static void watchErasure(void *pointer, size_t offset, size_t size)
{
    require(pointer != NULL && size != 0, "empty secret release observation");
    for (size_t i = 0; i < ARRAY_SIZE(erased_spans); ++i)
        if (erased_spans[i].pointer == NULL)
        {
            erased_spans[i].pointer = pointer;
            erased_spans[i].offset  = offset;
            erased_spans[i].size    = size;
            return;
        }
    require(false, "secret release observation capacity");
}

void __real_apiserverResponseWrite(char *, const char *, const char *, const node_api_operation_t *, enum api_result_e,
                                   const uint8_t *, size_t);
void __wrap_apiserverResponseWrite(char *, const char *, const char *, const node_api_operation_t *, enum api_result_e,
                                   const uint8_t *, size_t);
void __wrap_apiserverResponseWrite(char *dest, const char *id, const char *error, const node_api_operation_t *operation,
                                   enum api_result_e code, const uint8_t *body, size_t length)
{
    __real_apiserverResponseWrite(dest, id, error, operation, code, body, length);
    if (response_serialized_at_ms != 0)
    {
        apiserver_lstate_t *ls = lineGetState(line, api);
        require(error == NULL && code == kApiResultOk && (uint8_t *) dest == ls->output + 4,
                "serialization clock seam missed the successful response");
        watchErasure(ls->output, 0, ls->output_size);
        now_us                    = response_serialized_at_ms * 1000;
        response_serialized_at_ms = 0;
    }
}

uint64_t __wrap_getHRTimeUs(void);
uint64_t __wrap_getHRTimeUs(void)
{
    return now_us;
}
wtimer_t *__real_wtimerAdd(wloop_t *, wtimer_cb, uint32_t, uint32_t);
wtimer_t *__wrap_wtimerAdd(wloop_t *, wtimer_cb, uint32_t, uint32_t);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb callback, uint32_t timeout, uint32_t repeat)
{
    ++timer_adds;
    return refuse_timer ? NULL : __real_wtimerAdd(loop, callback, timeout, repeat);
}
bool __real_wtimerReset(wtimer_t *, uint32_t);
bool __wrap_wtimerReset(wtimer_t *, uint32_t);
bool __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout)
{
    ++timer_resets;
    return ! refuse_timer && __real_wtimerReset(timer, timeout);
}
worker_message_submit_result_e __real_sendWorkerMessageForceQueueWithCleanup(wid_t, WorkerMessageCallback,
                                                                             WorkerMessageCleanupCallback, void *,
                                                                             void *, void *);
worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t, WorkerMessageCallback,
                                                                             WorkerMessageCleanupCallback, void *,
                                                                             void *, void *);
worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *a, void *b, void *c)
{
    if (refuse_message)
    {
        refuse_message = false;
        cleanup(a, b, c, kWorkerMessageCancelEnqueueFailure);
        return kWorkerMessageSubmitRejectedCleanupRan;
    }
    if (hold_message)
    {
        require(held.callback == NULL, "completion seam already occupied");
        hold_message  = false;
        held.callback = callback;
        held.cleanup  = cleanup;
        held.args[0]  = a;
        held.args[1]  = b;
        held.args[2]  = c;
        return kWorkerMessageSubmitAccepted;
    }
    return __real_sendWorkerMessageForceQueueWithCleanup(wid, callback, cleanup, a, b, c);
}

node_api_target_status_t __wrap_nodemanagerResolveApiTarget(const char *, const char *, tunnel_t **, const char **);
node_api_target_status_t __wrap_nodemanagerResolveApiTarget(const char *config, const char *name, tunnel_t **result,
                                                            const char **resolved)
{
    if (strcmp(name, "duplicate") == 0 && ! config)
        return kNodeApiTargetAmbiguous;
    if ((config && strcmp(config, "one") != 0) || (strcmp(name, "echo") != 0 && strcmp(name, "duplicate") != 0))
        return kNodeApiTargetNotFound;
    *result = &target;
    if (resolved)
        *resolved = "one";
    return kNodeApiTargetFound;
}

static api_result_t handler(tunnel_t *t, sbuf_t *request, const node_api_call_context_t *ctx)
{
    require(t == &target && currentThreadOwnsWorker(0), "handler target affinity");
    ++calls;
    if (refuse_reply)
    {
        refuse_reply   = false;
        refuse_message = true;
    }
    if (hold_reply)
    {
        hold_reply   = false;
        hold_message = true;
    }
    if (strcmp(ctx->operation, "large") == 0 || strcmp(ctx->operation, "oversize") == 0)
    {
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), request);
        size_t size = strcmp(ctx->operation, "large") == 0 ? 70001 : ctx->max_response_body_size + 1;
        request     = bufferpoolGetBestFit(getCurrentWorkerBufferPool(), (uint32_t) size, 0);
        memset(sbufGetMutablePtr(request), 'x', size);
        sbufSetLength(request, (uint32_t) size);
    }
    return (api_result_t) {.result_code = kApiResultOk, .buffer = request};
}

static const node_api_operation_t operations[] = {{.name                  = "echo",
                                                   .handler               = handler,
                                                   .read_only             = true,
                                                   .request_content_type  = "application/json",
                                                   .response_content_type = "application/json",
                                                   .response_encoding     = kNodeApiEncodingUtf8,
                                                   .execution             = kNodeApiSpecifiedWorker,
                                                   .wid                   = 0},
                                                  {.name                  = "binary",
                                                   .handler               = handler,
                                                   .read_only             = true,
                                                   .request_content_type  = "application/json",
                                                   .response_content_type = "application/octet-stream",
                                                   .response_encoding     = kNodeApiEncodingBase64,
                                                   .execution             = kNodeApiSpecifiedWorker,
                                                   .wid                   = 0},
                                                  {.name                  = "large",
                                                   .handler               = handler,
                                                   .read_only             = true,
                                                   .request_content_type  = "application/json",
                                                   .response_content_type = "text/plain",
                                                   .response_encoding     = kNodeApiEncodingUtf8,
                                                   .execution             = kNodeApiSpecifiedWorker,
                                                   .wid                   = 0},
                                                  {.name                  = "oversize",
                                                   .handler               = handler,
                                                   .read_only             = true,
                                                   .request_content_type  = "application/json",
                                                   .response_content_type = "text/plain",
                                                   .response_encoding     = kNodeApiEncodingUtf8,
                                                   .execution             = kNodeApiSpecifiedWorker,
                                                   .wid                   = 0}};

static const char settings[] = "{\"clients\":[{\"name\":\"operator\",\"token\":\""
                               "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                               "\",\"allow\":[{\"config\":\"one\",\"node\":\"echo\",\"operations\":[\"echo\","
                               "\"binary\",\"large\",\"oversize\"]}]}]}";
static const char request[] =
    "{\"id\":\"a\",\"auth\":{\"client\":\"operator\",\"token\":\""
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    "\"},\"selector\":{\"config\":\"one\",\"node\":\"echo\"},\"operation\":\"echo\","
    "\"content_type\":\"application/json\",\"body_encoding\":\"utf8\",\"body\":\" exact \\\"body\\\" \\n\"}";

static apiserver_lstate_t *state(void)
{
    return lineGetState(line, api);
}
static void sourceCloseLine(line_t *l)
{
    tunnelCloseFrom(source, l);
}
static void sourceClose(void)
{
    sourceCloseLine(line);
}
static void onFinish(tunnel_t *t, line_t *l)
{
    discard t;
    ++finishes;
    require(((apiserver_lstate_t *) lineGetState(l, api))->tunnel == NULL, "local Finish preceded state destruction");
}
static void onEst(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++establishments;
    if (close_est)
        sourceCloseLine(l);
}
static bool producerPaused(void)
{
    return lineIsAlive(line) && tunnelConsumerPaused(source, line, true);
}

static void closeOnRetry(tunnel_t *t, line_t *l)
{
    require(tunnelProduceUpstream(t, l) == kTunnelFlowProceed, "retry before pressure cleared");
    sourceCloseLine(l);
}
static input_result_t onOutput(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buffer = inputTake(input);
    discard t;
    size_t  n = sbufGetLength(buffer);
    require(n <= sizeof(captured) - captured_size, "output capture limit");
    memcpy(captured + captured_size, sbufGetRawPtr(buffer), n);
    captured_size += n;
    ++writes;
    lineReuseBuffer(l, buffer);
    if (pause_output)
        tunnelHoldPressure(source, l, false);
    if (close_output)
        sourceCloseLine(l);
    if (nested_fragments)
    {
        unsigned fragments = nested_fragments;
        nested_fragments   = 0;
        const uint8_t byte = 0;
        for (unsigned i = 0; i < fragments && lineIsAlive(l); ++i)
            sendBytes(&byte, 1);
    }
    return kInputReady;
}

static void pump(void)
{
    now_us += 2000;
    require(wloopProcessEvents(getWorkerLoop(0), 0) >= 0, "event progress");
}

static void secondLine(void)
{
    line = twfObservedLine(source);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportBoth);
    tunnelNextUpstreamInit(source, line);
}

static void releaseLine(line_t *l)
{
    if (lineIsAlive(l))
        sourceCloseLine(l);
    for (size_t i = 0; i < api->lstate_size; ++i)
        require(((uint8_t *) lineGetState(l, api))[i] == 0, "borrowed state retained bytes");
    twfReleaseObservedLine(l);
}

static void openSettings(const char *text)
{
    static char gateway_name[] = "api-fixture";
    nodeApiRegistryInitialize();
    require(nodeApiRegister(&target, operations, ARRAY_SIZE(operations)), "private test operation registration");
    calls = finishes = establishments = writes = 0;
    timer_adds = timer_resets = 0;
    captured_size             = 0;
    node                      = nodeAPIServerGet();
    node.name                 = gateway_name;
    node.node_settings_json   = cJSON_Parse(text);
    require(node.node_settings_json != NULL, "fixture settings");
    api = apiserverTunnelCreate(&node);
    require(api != NULL, "valid API settings rejected");
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    api->onPrepare(api);
    require(wwStartupSucceeded(wwStartupContextEnd(&startup)), "valid allowlist rejected");
    nodeApiFreeze();
    source             = tunnelCreate(NULL, 0, 0);
    require(source != NULL, "fixture source creation");
    source->fnFinishD  = onFinish;
    source->fnEstD     = onEst;
    source->onRetryUpstream = closeOnRetry;
    source->fnPayloadD = onOutput;
    tunnelBind(source, api);
    chain = twfChainCreate((tunnel_t *[]) {source, api}, 2, false);
    secondLine();
}

static void openLine(void)
{
    openSettings(settings);
}

static void openWithLimit(const char *key, unsigned value)
{
    cJSON *json = cJSON_Parse(settings);
    require(json != NULL && cJSON_AddNumberToObject(json, key, value) != NULL, "fixture limit setting");
    char *text = cJSON_PrintUnformatted(json);
    require(text != NULL, "fixture limit serialization");
    openSettings(text);
    memoryFree(text);
    cJSON_Delete(json);
}

static void destroyFixture(void)
{
    apiserver_tstate_t *ts = tunnelGetState(api);
    size_t              bytes, jobs;
    nodeApiDomainGetUsage(ts->domain, &bytes, &jobs);
    require(bytes == 0 && jobs == 0 && atomicLoad(&ts->session_count) == 0, "API reservation/session leak");
    nodeApiDomainGetUsage(ts->unauthenticated_domain, &bytes, &jobs);
    require(bytes == 0 && jobs == 0, "API unauthenticated reservation leak");
    twfChainDestroy(chain);
    api->onDestroy(api, wwLifecycleStartupRollback());
    nodeApiUnregister(&target);
    nodeApiRegistryDestroy();
    tunnelDestroy(source);
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);
    require(held.callback == NULL && ! hold_message && ! hold_reply, "held detached completion leaked");
    close_est = close_output = pause_output = refuse_timer = refuse_message = refuse_reply = false;
    nested_fragments                                                                       = 0;
}

static void closeLine(void)
{
    releaseLine(line);
    for (unsigned i = 0; i < 8; ++i)
        pump();
    require(twfComponentTimers(getWorkerLoop(0)) == timer_baseline, "API timer leak");
    destroyFixture();
}

static void sendBytes(const void *bytes, size_t size)
{
    require(lineIsAlive(line), "sending on dead line");
    sbuf_t *buffer = bufferpoolGetBestFit(lineGetBufferPool(line), (uint32_t) size, 0);
    if (size)
        memcpy(sbufGetMutablePtr(buffer), bytes, size);
    sbufSetLength(buffer, (uint32_t) size);
    tunnelUpstreamPayload(api, line, buffer);
}

static uint8_t *frame(const char *json, size_t *size)
{
    size_t   n     = strlen(json);
    uint8_t *bytes = memoryAllocate(n + 4);
    bytes[0]       = (uint8_t) (n >> 24);
    bytes[1]       = (uint8_t) (n >> 16);
    bytes[2]       = (uint8_t) (n >> 8);
    bytes[3]       = (uint8_t) n;
    memcpy(bytes + 4, json, n);
    *size = n + 4;
    return bytes;
}

static void sendRequest(const char *json)
{
    size_t   n;
    uint8_t *bytes = frame(json, &n);
    sendBytes(bytes, n);
    memoryFree(bytes);
}

static void settle(unsigned expected)
{
    for (unsigned i = 0; i < 100 && lineIsAlive(line) && (state()->requests || state()->input_fragments); ++i)
        pump();
    require(calls == expected, "dispatch count");
}

static cJSON *reply(size_t *offset)
{
    require(*offset + 4 <= captured_size, "missing response prefix");
    uint8_t *p = captured + *offset;
    size_t   n = ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
    require(n && n <= captured_size - *offset - 4, "interleaved/truncated response");
    cJSON *json = cJSON_ParseWithLength((char *) p + 4, n);
    require(json != NULL, "invalid response JSON");
    *offset += n + 4;
    return json;
}

static void expectError(const char *code)
{
    size_t       offset = 0;
    cJSON       *json   = reply(&offset);
    const cJSON *error  = cJSON_GetObjectItemCaseSensitive(json, "error");
    const cJSON *actual = cJSON_GetObjectItemCaseSensitive(error, "code");
    require(cJSON_IsString(actual) && strcmp(actual->valuestring, code) == 0, "gateway code");
    require(offset == captured_size, "unexpected extra error frame");
    cJSON_Delete(json);
}

static char *changedRequest(const char *key, const char *value)
{
    cJSON *json = cJSON_Parse(request);
    require(json != NULL, "request fixture syntax");
    if (strcmp(key, "node") == 0)
        cJSON_ReplaceItemInObjectCaseSensitive(
            cJSON_GetObjectItemCaseSensitive(json, "selector"), key, cJSON_CreateString(value));
    else if (strcmp(key, "token") == 0 || strcmp(key, "client") == 0)
        cJSON_ReplaceItemInObjectCaseSensitive(
            cJSON_GetObjectItemCaseSensitive(json, "auth"), key, cJSON_CreateString(value));
    else
        cJSON_ReplaceItemInObjectCaseSensitive(json, key, cJSON_CreateString(value));
    char *text = cJSON_PrintUnformatted(json);
    cJSON_Delete(json);
    return text;
}

static void framing(void)
{
    size_t   n;
    uint8_t *bytes = frame(request, &n);
    for (size_t split = 0; split <= 4; ++split)
    {
        openLine();
        sendBytes(bytes, split);
        require(calls == 0 && captured_size == 0, "partial header dispatched");
        for (size_t i = split; i < n; ++i)
            sendBytes(bytes + i, 1);
        require(calls == 0, "same-worker handler executed inline");
        settle(1);
        size_t offset = 0;
        cJSON *json   = reply(&offset);
        cJSON *result = cJSON_GetObjectItemCaseSensitive(json, "result");
        require(strcmp(cJSON_GetObjectItemCaseSensitive(result, "body")->valuestring, " exact \"body\" \n") == 0,
                "opaque request body changed");
        cJSON_Delete(json);
        require(offset == captured_size && finishes == 0, "valid frame closed or overconsumed");
        closeLine();
    }
    openLine();
    uint8_t *coalesced = memoryAllocate(n * 3);
    for (size_t i = 0; i < 3; ++i)
        memcpy(coalesced + i * n, bytes, n);
    sendBytes(coalesced, n * 3);
    settle(3);
    size_t offset = 0;
    for (unsigned i = 0; i < 3; ++i)
        cJSON_Delete(reply(&offset));
    require(offset == captured_size, "coalesced frame boundaries");
    memoryFree(coalesced);
    closeLine();
    const uint8_t bad[][4] = {{0, 0, 0, 0}, {255, 255, 255, 255}};
    for (size_t i = 0; i < ARRAY_SIZE(bad); ++i)
    {
        openLine();
        sendBytes(bad[i], 4);
        require(! lineIsAlive(line) && calls == 0, "bad length remained admitted");
        expectError("invalid_request");
        closeLine();
    }
    openLine();
    sendBytes(bytes, n / 2);
    sourceClose();
    require(captured_size == 0 && finishes == 0, "truncated source Finish was reflected");
    closeLine();
    memoryFree(bytes);
}

static void receivedAllocation(void)
{
    openLine();
    line_t       *lines[80];
    const uint8_t maximum_header[] = {0, 16, 0, 0};
    for (size_t i = 0; i < ARRAY_SIZE(lines); ++i)
    {
        if (i)
            secondLine();
        lines[i] = line;
        sendBytes(maximum_header, sizeof(maximum_header));
        require(lineIsAlive(line) && state()->frame_size == 1024 * 1024 && ! state()->frame_used &&
                    ! tunnelInputHasItem(api, line, true) && ! state()->input_charge,
                "declared frame size allocated unread bytes");
    }
    size_t              bytes, jobs;
    apiserver_tstate_t *ts = tunnelGetState(api);
    nodeApiDomainGetUsage(ts->domain, &bytes, &jobs);
    require(bytes == ARRAY_SIZE(lines) * sizeof(apiserver_lstate_t) && jobs == 0,
            "header-only sessions amplified aggregate allocation");
    secondLine();
    sendRequest(request);
    settle(1);
    require(lineIsAlive(line) && captured_size != 0, "header-only peers prevented legitimate small request");
    releaseLine(line);
    for (size_t i = 1; i < ARRAY_SIZE(lines); ++i)
        releaseLine(lines[i]);
    line = lines[0];
    closeLine();
}

static uint8_t *largeInput(size_t envelope_size, size_t *wire_size)
{
    char  *empty = changedRequest("body", "");
    cJSON *json  = cJSON_Parse(empty);
    memoryFree(empty);
    cJSON_ReplaceItemInObjectCaseSensitive(json, "operation", cJSON_CreateString("large"));
    empty                  = cJSON_PrintUnformatted(json);
    const size_t body_size = envelope_size - strlen(empty);
    memoryFree(empty);
    char *body = memoryAllocate(body_size + 1);
    memset(body, 'a', body_size);
    body[body_size] = '\0';
    cJSON_ReplaceItemInObjectCaseSensitive(json, "body", cJSON_CreateString(body));
    memoryFree(body);
    char *text = cJSON_PrintUnformatted(json);
    cJSON_Delete(json);
    require(strlen(text) == envelope_size, "large input fixture size");
    uint8_t *bytes = frame(text, wire_size);
    memoryFree(text);
    return bytes;
}

static void sendAsProducer(const uint8_t *bytes, size_t size)
{
    while (size)
    {
        unsigned waits = 0;
        while (producerPaused() && lineIsAlive(line) && waits++ < 100)
            pump();
        require(lineIsAlive(line) && ! producerPaused(), "producer stalled behind incomplete-frame pressure");
        size_t n = min(size, (size_t) 16384);
        sendBytes(bytes, n);
        bytes += n;
        size -= n;
    }
}

static void incompletePressure(void)
{
    size_t   size;
    uint8_t *bytes = largeInput(1600000, &size);
    for (unsigned exact = 0; exact < 2; ++exact)
    {
        cJSON *json = cJSON_Parse(settings);
        cJSON_AddNumberToObject(json, "max_request_envelope", 1600000);
        cJSON_AddNumberToObject(json, "max_input_bytes", exact ? size : 2097152);
        char *text = cJSON_PrintUnformatted(json);
        openSettings(text);
        memoryFree(text);
        cJSON_Delete(json);
        sendAsProducer(bytes, size);
        settle(1);
        require(lineIsAlive(line) && state()->input_bytes == 0 && ! state()->input_charge &&
                    ! lineInputCost(line, true).charge,
                "permitted maximum request failed through flow control");
        closeLine();
    }
    cJSON *json = cJSON_Parse(settings);
    cJSON_AddNumberToObject(json, "max_request_envelope", 1600000);
    char *text = cJSON_PrintUnformatted(json);
    openSettings(text);
    memoryFree(text);
    cJSON_Delete(json);
    tunnelHoldPressure(source, line, false);
    for (unsigned i = 0; i < 9; ++i)
        sendRequest(request);
    sendBytes(bytes, 1000000);
    require(producerPaused(), "older complete requests did not exert pressure");
    tunnelReleaseInput(source, line, false);
    for (unsigned i = 0; i < 100 && lineIsAlive(line) && (producerPaused() || state()->input_fragments); ++i)
        pump();
    require(lineIsAlive(line) && ! producerPaused() && state()->frame_used == 1000000 - 4,
            "draining older requests did not autonomously resume incomplete input");
    sendAsProducer(bytes + 1000000, size - 1000000);
    settle(10);
    require(lineIsAlive(line) && state()->input_bytes == 0, "partial successor failed to complete");
    closeLine();
    json = cJSON_Parse(settings);
    cJSON_AddNumberToObject(json, "max_request_envelope", 1600000);
    cJSON_AddNumberToObject(json, "max_input_bytes", size);
    text = cJSON_PrintUnformatted(json);
    openSettings(text);
    memoryFree(text);
    cJSON_Delete(json);
    sendBytes(bytes, size);
    require(producerPaused(), "missing pressure on a partially grown frame");
    sourceClose();
    require(! lineIsAlive(line) && finishes == 0 && calls == 0, "pressure closure touched a partially grown frame");
    closeLine();
    memoryFree(bytes);
}

/* Padding keeps wire retention large while the dispatched body stays tiny. */
static uint8_t *paddedInput(size_t envelope_size, size_t *wire_size)
{
    require(envelope_size >= strlen(request), "padding fixture geometry");
    char *text = memoryAllocate(envelope_size + 1);
    memcpy(text, request, strlen(request));
    memset(text + strlen(request), ' ', envelope_size - strlen(request));
    text[envelope_size] = 0;
    uint8_t *bytes      = frame(text, wire_size);
    memoryFree(text);
    return bytes;
}

static void predictivePressure(void)
{
    size_t   first_size, next_size;
    uint8_t *first = paddedInput(1900, &first_size);
    uint8_t *next  = paddedInput(4096, &next_size);
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        cJSON *json = cJSON_Parse(settings);
        cJSON_AddNumberToObject(json, "max_request_envelope", 4096);
        cJSON_AddNumberToObject(json, "max_input_bytes", mode == 1 ? next_size : 5000);
        char *text = cJSON_PrintUnformatted(json);
        openSettings(text);
        memoryFree(text);
        cJSON_Delete(json);
        tunnelHoldPressure(source, line, false);
        sendAsProducer(first, first_size);
        require(producerPaused() && state()->input_bytes == first_size,
                "retained request did not predict maximum successor pressure");
        for (unsigned i = 0; i < 4; ++i)
            pump();
        require(calls == 1 && captured_size == 0, "held output dispatched more than once");
        if (mode == 2)
        {
            /* An advisory hold does not admit excess late/coalesced bytes. */
            sendBytes(next, next_size);
            require(! lineIsAlive(line) && calls == 1, "late input exceeded the hard input cap");
        }
        else
        {
            sendBytes(next, 1);
            require(producerPaused() && state()->header_size == 1, "fragmented unknown header lost hold");
            sendBytes(next + 1, 3);
            require(producerPaused() && state()->frame_size == 4096, "known maximum frame lost hold");
            if (mode == 3)
                require(tunnelProduceUpstream(source, line) == kTunnelFlowWaiting, "producer retry did not park");
            tunnelReleaseInput(source, line, false);
            if (mode == 3)
                require(! lineIsAlive(line), "closing the source from its retry failed");
            else
            {
                require(lineIsAlive(line) && ! producerPaused() && state()->input_bytes == 4,
                        "output completion failed to resume without new input");
                sendAsProducer(next + 4, next_size - 4);
                settle(2);
                require(lineIsAlive(line) && state()->input_bytes == 0 && ! producerPaused(),
                        "incomplete-only successor failed to make progress");
                size_t offset = 0;
                for (unsigned i = 0; i < 2; ++i)
                {
                    cJSON *response = reply(&offset);
                    require(strcmp(cJSON_GetObjectItemCaseSensitive(
                                       cJSON_GetObjectItemCaseSensitive(response, "result"), "body")
                                       ->valuestring,
                                   " exact \"body\" \n") == 0,
                            "padded requests lost FIFO body data");
                    cJSON_Delete(response);
                }
                require(offset == captured_size, "predictive pressure duplicated output");
            }
        }
        closeLine();
    }
    memoryFree(first);
    memoryFree(next);
}

static void predictiveKnownFrame(void)
{
    size_t   first_size, next_size;
    uint8_t *first = paddedInput(1900, &first_size);
    cJSON   *json  = cJSON_Parse(request);
    cJSON_ReplaceItemInObjectCaseSensitive(json, "id", cJSON_CreateString("second"));
    cJSON_ReplaceItemInObjectCaseSensitive(json, "body", cJSON_CreateString("second body"));
    char    *text = cJSON_PrintUnformatted(json);
    uint8_t *next = frame(text, &next_size);
    memoryFree(text);
    cJSON_Delete(json);
    json = cJSON_Parse(settings);
    cJSON_AddNumberToObject(json, "max_request_envelope", 4096);
    cJSON_AddNumberToObject(json, "max_input_bytes", 5000);
    text = cJSON_PrintUnformatted(json);
    openSettings(text);
    memoryFree(text);
    cJSON_Delete(json);
    tunnelHoldPressure(source, line, false);
    sendAsProducer(first, first_size);
    for (unsigned i = 0; i < 4; ++i)
        pump();
    require(producerPaused() && calls == 1 && captured_size == 0,
            "unknown successor did not pause behind retained output");
    sendBytes(next, 1);
    sendBytes(next + 1, 2);
    require(producerPaused() && state()->header_size == 3,
            "partial successor header released predictive pressure early");
    sendBytes(next + 3, 1);
    require(lineIsAlive(line) && ! producerPaused() && state()->header_size == 4 &&
                state()->frame_size == next_size - 4 && state()->input_bytes == first_size + 4 &&
                state()->request_count == 1 && calls == 1 && captured_size == 0,
            "known smaller successor did not resume while older output remained retained");
    sendAsProducer(next + 4, next_size - 4);
    require(state()->request_count == 2 && calls == 1 && captured_size == 0,
            "small successor bypassed the held older response");
    tunnelReleaseInput(source, line, false);
    settle(2);
    size_t offset      = 0;
    cJSON *first_reply = reply(&offset), *next_reply = reply(&offset);
    require(strcmp(cJSON_GetObjectItemCaseSensitive(first_reply, "id")->valuestring, "a") == 0 &&
                strcmp(cJSON_GetObjectItemCaseSensitive(next_reply, "id")->valuestring, "second") == 0 &&
                strcmp(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(next_reply, "result"), "body")
                           ->valuestring,
                       "second body") == 0 &&
                offset == captured_size && lineIsAlive(line) && ! producerPaused() && state()->input_bytes == 0,
            "known smaller successor lost FIFO/exact dispatch or pressure settlement");
    cJSON_Delete(first_reply);
    cJSON_Delete(next_reply);
    closeLine();
    memoryFree(first);
    memoryFree(next);
}

static void predictiveGateChange(void)
{
    size_t   size;
    uint8_t *bytes = paddedInput(1900, &size);
    cJSON   *json  = cJSON_Parse(settings);
    cJSON_AddNumberToObject(json, "max_request_envelope", 4096);
    cJSON_AddNumberToObject(json, "max_input_bytes", 5000);
    cJSON_AddNumberToObject(json, "max_queued_requests", 1);
    char *text = cJSON_PrintUnformatted(json);
    openSettings(text);
    memoryFree(text);
    cJSON_Delete(json);

    tunnelHoldPressure(source, line, false);
    sendBytes(bytes, size);
    sendBytes(bytes, size);
    const apiserver_tstate_t *ts             = tunnelGetState(api);
    const uint64_t            frame_deadline = now_us / 1000 + ts->limits.frame_timeout_ms;
    sendBytes(bytes, 3);
    for (unsigned i = 0; i < 4; ++i)
        pump();
    require(calls == 1 && producerPaused() && tunnelInputHeld(api, line, true) &&
                lineQueuedPayloadCount(line, true) == 1,
            "full request queue failed to gate a late successor prefix");

    // Releasing one reply leaves pressure for an unknown successor. Open
    // the gate for its header without releasing the producer between holds.
    pause_output = true;
    tunnelReleaseInput(source, line, false);
    require(writes == 1 && producerPaused() && ! tunnelInputGated(api, line, true) &&
                ! lineQueuedPayloadCount(line, true) && state()->header_size == 3,
            "predictive pressure stranded a fragmented length behind the old gate");
    sendBytes(NULL, 0);
    require(state()->frame_deadline == frame_deadline && state()->header_size == 3 && ! state()->input_charge &&
                ! lineInputCost(line, true).charge && ! tunnelInputGated(api, line, true) && producerPaused(),
            "replay or an empty arrival changed the header deadline, charge or pressure");
    sendBytes(bytes + 3, 1);
    require(state()->frame_size == size - 4 && tunnelInputHeld(api, line, true) && producerPaused(),
            "known frame lost request-count hysteresis or duplicated pressure");
    pause_output = false;
    tunnelReleaseInput(source, line, false);
    settle(2);
    require(writes == 2 && ! producerPaused() && ! tunnelInputGated(api, line, true),
            "final reply did not release a renewed gate exactly once");
    sendAsProducer(bytes + 4, size - 4);
    settle(3);
    require(writes == 3 && ! state()->input_bytes, "reopened successor did not finish in order");
    closeLine();
    memoryFree(bytes);
}

static void growthRefusalAndTimeout(void)
{
    openLine();
    size_t   size;
    uint8_t *bytes = largeInput(10000, &size);
    // A deliberately small delivery forces WW to grow the sensitive prefix.
    sbuf_t *prefix = sbufCreateWithPadding(5, 0);
    sbufAppendBytesInPlace(prefix, bytes, 5);
    tunnelUpstreamPayload(api, line, prefix);
    require(state()->frame_used == 1 && tunnelInputBytes(api, line, true) == 1 &&
                state()->input_charge == lineInputCost(line, true).charge && state()->input_charge < 2048,
            "first received byte did not use small bounded capacity");
    apiserver_tstate_t *ts = tunnelGetState(api);
    size_t              used, jobs;
    nodeApiDomainGetUsage(ts->domain, &used, &jobs);
    buffer_pool_fit_t fit;
    require(bufferpoolQueryBestFit(lineGetBufferPool(line), 2048, 0, &fit), "growth carrier geometry");
    size_t retained = ts->limits.max_memory - used - fit.allocation_charge - tunnelInputSegmentSize();
    require(nodeApiDomainTryReserve(ts->domain, retained), "growth refusal fixture reservation");
    sendBytes(bytes + 5, 2048);
    require(! lineIsAlive(line), "growth exceeded aggregate allowance");
    nodeApiDomainGetUsage(ts->domain, &used, &jobs);
    require(used == retained && jobs == 0, "refused frame growth leaked old or new reservation");
    nodeApiDomainRelease(ts->domain, retained);
    closeLine();
    openLine();
    sendBytes(bytes, 1029);
    require(tunnelInputBytes(api, line, true) == 1025 && state()->input_charge == lineInputCost(line, true).charge,
            "growth boundary lost bytes or charged the allocation twice");
    now_us += UINT64_C(16000000);
    pump();
    require(! lineIsAlive(line), "partially grown frame outlived first-byte deadline");
    closeLine();
    memoryFree(bytes);
}

static void policyAndResults(void)
{
    static const char *const fields[] = {"token", "client", "operation", "node", "content_type"};
    static const char *const values[] = {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                                         "unknown",
                                         "unlisted",
                                         "missing",
                                         "text/plain"};
    static const char *const errors[] = {
        "unauthorized", "unauthorized", "forbidden", "target_not_found", "unsupported_content_type"};
    for (size_t i = 0; i < ARRAY_SIZE(fields); ++i)
    {
        openLine();
        char *text = changedRequest(fields[i], values[i]);
        sendRequest(text);
        memoryFree(text);
        settle(0);
        expectError(errors[i]);
        require(lineIsAlive(line) == (i >= 2), "authentication close policy");
        closeLine();
    }
    for (unsigned invalid = 0; invalid < 2; ++invalid)
    {
        openWithLimit("max_response_envelope", 1024);
        cJSON *bad = cJSON_Parse(request);
        cJSON_ReplaceItemInObjectCaseSensitive(bad, "body_encoding", cJSON_CreateString("base64"));
        cJSON_ReplaceItemInObjectCaseSensitive(bad, "body", cJSON_CreateString(invalid ? "AP8=" : "/w=="));
        char *text = cJSON_PrintUnformatted(bad);
        sendRequest(text);
        memoryFree(text);
        cJSON_Delete(bad);
        settle(1);
        expectError("invalid_response");
        size_t offset = 0;
        cJSON *error  = reply(&offset);
        require(strcmp(cJSON_GetObjectItemCaseSensitive(error, "id")->valuestring, "a") == 0 &&
                    cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(error, "result")),
                "invalid handler response lost correlation or exposed a result");
        cJSON_Delete(error);
        closeLine();
    }
    openWithLimit("max_response_envelope", 1024);
    cJSON *binary = cJSON_Parse(request);
    cJSON_ReplaceItemInObjectCaseSensitive(binary, "body_encoding", cJSON_CreateString("base64"));
    cJSON_ReplaceItemInObjectCaseSensitive(binary, "body", cJSON_CreateString("AP8="));
    cJSON_ReplaceItemInObjectCaseSensitive(binary, "operation", cJSON_CreateString("binary"));
    char *binary_text = cJSON_PrintUnformatted(binary);
    sendRequest(binary_text);
    memoryFree(binary_text);
    cJSON_Delete(binary);
    settle(1);
    size_t binary_offset = 0;
    cJSON *binary_reply  = reply(&binary_offset);
    cJSON *binary_result = cJSON_GetObjectItemCaseSensitive(binary_reply, "result");
    require(cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(binary_reply, "error")) &&
                strcmp(cJSON_GetObjectItemCaseSensitive(binary_result, "body_encoding")->valuestring, "base64") == 0 &&
                strcmp(cJSON_GetObjectItemCaseSensitive(binary_result, "body")->valuestring, "AP8=") == 0,
            "base64 handler result rejected arbitrary bytes");
    cJSON_Delete(binary_reply);
    closeLine();
    for (unsigned encoding = 0; encoding < 2; ++encoding)
    {
        openWithLimit("max_response_envelope", 1024);
        char body[1001];
        memset(body, encoding ? 'x' : 1, sizeof(body) - 1);
        body[sizeof(body) - 1] = '\0';
        cJSON *oversized       = cJSON_Parse(request);
        cJSON_ReplaceItemInObjectCaseSensitive(oversized, "body", cJSON_CreateString(body));
        if (encoding)
            cJSON_ReplaceItemInObjectCaseSensitive(oversized, "operation", cJSON_CreateString("binary"));
        char *text = cJSON_PrintUnformatted(oversized);
        sendRequest(text);
        memoryFree(text);
        cJSON_Delete(oversized);
        settle(1);
        expectError("response_too_large");
        closeLine();
    }
    openLine();
    char *large = changedRequest("operation", "large");
    sendRequest(large);
    settle(1);
    size_t offset = 0;
    cJSON *json   = reply(&offset);
    cJSON *result = cJSON_GetObjectItemCaseSensitive(json, "result");
    require(strlen(cJSON_GetObjectItemCaseSensitive(result, "body")->valuestring) == 70001 && writes > 1,
            "large response was truncated or not chunked");
    cJSON_Delete(json);
    closeLine();
    memoryFree(large);
    openLine();
    char *oversize = changedRequest("operation", "oversize");
    sendRequest(oversize);
    settle(1);
    expectError("response_too_large");
    require(writes == 1, "oversized result published a prefix");
    memoryFree(oversize);
    closeLine();
}

static void quietRuntimeRequests(void)
{
    static const char *const malformed[] = {"{\"id\":\"a\",\"id\":\"b\"}", "{\"id\":\"\xff\"}", "{} trailing"};
    FILE                    *capture     = tmpfile();
    require(capture != NULL, "runtime stderr capture");
    int original = dup(STDERR_FILENO);
    require(original >= 0 && dup2(fileno(capture), STDERR_FILENO) >= 0, "runtime stderr descriptor");
    for (size_t i = 0; i < ARRAY_SIZE(malformed); ++i)
    {
        openLine();
        sendRequest(malformed[i]);
        require(! lineIsAlive(line) && calls == 0, "malformed runtime envelope reached dispatch");
        expectError("invalid_request");
        closeLine();
    }
    fflush(stderr);
    long diagnostic_size = ftell(capture);
    require(dup2(original, STDERR_FILENO) >= 0, "runtime stderr restoration");
    close(original);
    fclose(capture);
    require(diagnostic_size == 0, "malformed API requests emitted configuration diagnostics");
}

static void pressureAndReentry(void)
{
    openLine();
    tunnelHoldPressure(source, line, false);
    tunnelHoldPressure(source, line, false);
    for (unsigned i = 0; i < 9; ++i)
        sendRequest(request);
    for (unsigned i = 0; i < 6; ++i)
        pump();
    require(calls == 1 && captured_size == 0 && producerPaused(), "paused FIFO admission");
    tunnelReleaseInput(source, line, false);
    tunnelReleaseInput(source, line, false);
    settle(9);
    require(! producerPaused() && state()->requests == NULL, "FIFO drain did not autonomously resume input");
    closeLine();
    close_est = true;
    openLine();
    require(! lineIsAlive(line) && establishments == 1 && finishes == 0, "reentrant Est closure");
    closeLine();
    openLine();
    close_output = true;
    sendRequest(request);
    settle(1);
    require(! lineIsAlive(line) && finishes == 0, "reentrant response closure");
    closeLine();
    openLine();
    sendRequest(request);
    sourceClose();
    for (unsigned i = 0; i < 6; ++i)
        pump();
    require(calls == 0 && captured_size == 0, "closed session queued handler executed");
    closeLine();
}

static void sendNumberedOperation(unsigned index, const char *operation)
{
    char id[32];
    snprintf(id, sizeof(id), "request-%u", index);
    cJSON *json = cJSON_Parse(request);
    require(json != NULL && cJSON_ReplaceItemInObjectCaseSensitive(json, "id", cJSON_CreateString(id)) &&
                cJSON_ReplaceItemInObjectCaseSensitive(json, "operation", cJSON_CreateString(operation)),
            "numbered request fixture");
    char *text = cJSON_PrintUnformatted(json);
    require(text != NULL, "numbered request serialization");
    sendRequest(text);
    memoryFree(text);
    cJSON_Delete(json);
}

static void expectQueuedResponsesDrained(unsigned count, bool large_first)
{
    for (unsigned i = 0; i < count && lineIsAlive(line) && state()->requests; ++i)
        require(wloopProcessEvents(getWorkerLoop(0), 0) >= 0, "queued responses did not advance at fixed time");
    require(calls == (large_first ? 1U : 0U), "queued response dispatch count");
    require(lineIsAlive(line) && finishes == 0, "queued responses unexpectedly closed the connection");
    require(state()->requests == NULL && state()->requests_tail == NULL && state()->request_count == 0 &&
                state()->job == NULL && state()->output == NULL && ! tunnelInputHasItem(api, line, true) &&
                state()->input_fragments == 0 && state()->input_bytes == 0,
            "complete queued requests stalled without another input event");
    require(! producerPaused(), "queued-response continuation did not release input pressure");
    size_t offset = 0;
    for (unsigned i = 0; i < count; ++i)
    {
        char id[32];
        snprintf(id, sizeof(id), "request-%u", i);
        cJSON       *json   = reply(&offset);
        const cJSON *actual = cJSON_GetObjectItemCaseSensitive(json, "id");
        const cJSON *error  = cJSON_GetObjectItemCaseSensitive(json, "error");
        const cJSON *result = cJSON_GetObjectItemCaseSensitive(json, "result");
        require(cJSON_IsString(actual) && strcmp(actual->valuestring, id) == 0,
                "queued responses lost FIFO request identity");
        if (large_first && i == 0)
        {
            const cJSON *body = cJSON_GetObjectItemCaseSensitive(result, "body");
            require(cJSON_IsNull(error) && cJSON_IsString(body) && strlen(body->valuestring) == 70001,
                    "queued asynchronous response was truncated or replaced");
        }
        else
        {
            const cJSON *code = cJSON_GetObjectItemCaseSensitive(error, "code");
            require(cJSON_IsString(code) && strcmp(code->valuestring, "forbidden") == 0 && cJSON_IsNull(result),
                    "queued forbidden operation did not preserve its gateway error");
        }
        cJSON_Delete(json);
    }
    require(offset == captured_size, "queued requests produced extra responses");
    size_t bytes, jobs;
    nodeApiDomainGetUsage(((apiserver_tstate_t *) tunnelGetState(api))->domain, &bytes, &jobs);
    require(jobs == 0 && bytes == sizeof(apiserver_lstate_t) &&
                bufferbudgetGetUsage(&state()->budget).charge == sizeof(apiserver_lstate_t),
            "queued-response continuation retained request or job reservations");
}

static void resumeQueuedErrors(wevent_t *event)
{
    bool *ran = weventGetUserdata(event);
    *ran      = true;
    tunnelReleaseInput(source, line, false);
}

static void pauseFromFirstQueuedReply(void)
{
    openLine();
    tunnelHoldPressure(source, line, false);
    for (unsigned i = 0; i < 9; ++i)
        sendNumberedOperation(i, "unlisted");
    pause_output = true;
    tunnelReleaseInput(source, line, false);
    require(writes == 1 && tunnelConsumerPaused(api, line, false) && state()->request_count == 8,
            "a queued write overtook feedback from the first resumed reply");
    pump();
    require(writes == 1 && ! tunnelWakePending(&state()->continuation), "paused replies continued polling or writing");
    pause_output = false;
    tunnelReleaseInput(source, line, false);
    expectQueuedResponsesDrained(9, false);
    closeLine();
}

static void parkedReplyBeforeOperation(void)
{
    openLine();
    twf_payload_gate_t gate = {0};
    /* The reversed reply queues until the current operation returns. */
    wloopEnterOperation();
    sendNumberedOperation(0, "unlisted");
    twfParkPayload(&gate, source, line, false);
    wloopLeaveOperation(getWorkerLoop(0));
    sendRequest(request);
    pump();
    require(! calls && ! writes && ! state()->job && lineQueuedPayloadCount(line, false) == 1 &&
                tunnelNotifyPending(api, line, false, kNotifyDelivery) && ! tunnelWakePending(&state()->continuation),
            "a later operation overtook a submitted reply or polled for its delivery");
    twfReleasePayload(&gate);
    settle(1);
    require(writes == 2 && ! state()->requests && ! state()->job, "reply delivery lost the next operation");
    closeLine();
}

static void blockedReply(void)
{
    for (unsigned pause = 0; pause < 2; ++pause)
    {
        openLine();
        tunnelHoldDownstreamInput(source, line);
        for (unsigned i = 0; i < 10; ++i)
            sendNumberedOperation(i, "unlisted");
        pump();
        require(writes == 0 && ! lineQueuedPayloadCount(line, false) && state()->request_count == 9 &&
                    producerPaused() && tunnelRetryPending(api, line, false) &&
                    ! tunnelWakePending(&state()->continuation),
                "blocked handoff polled or let the next operation overtake the first reply");
        if (pause)
        {
            tunnelHoldPressure(source, line, false); // Keep the hold while admitting input.
            pump();
            require(! writes && tunnelRetryPending(api, line, false) && ! tunnelWakePending(&state()->continuation),
                    "active pressure canceled or duplicated the pending writer");
        }
        tunnelReleaseDownstreamInput(source, line);
        expectQueuedResponsesDrained(10, false);
        closeLine();
    }
}

static void queuedErrorsContinueAfterResume(void)
{
    for (unsigned extra_resume = 0; extra_resume < 2; ++extra_resume)
    {
        openLine();
        tunnelHoldPressure(source, line, false);
        for (unsigned i = 0; i < 9; ++i)
            sendNumberedOperation(i, "unlisted");
        require(calls == 0 && captured_size == 0 && state()->request_count == 9 && ! state()->input_fragments &&
                    producerPaused(),
                "paused immediate-error queue fixture did not reach input pressure");
        tunnelReleaseInput(source, line, false);
        require(writes == kApiTurnFrames && tunnelWakePending(&state()->continuation) &&
                    tunnelWakePending(&state()->deadline) && state()->deadline.timer->next_timeout > now_us + 1000,
                "ready replies did not yield with their real request deadline intact");
        if (extra_resume)
        {
            /* The event runs after the deferral snapshot is captured and before
             * it is drained. A redundant release must not create another turn. */
            bool     ran   = false;
            wevent_t event = {.cb = resumeQueuedErrors, .userdata = &ran};
            require(wloopPostEvent(getWorkerLoop(0), &event), "could not post a redundant release");
            require(wloopProcessEvents(getWorkerLoop(0), 0) >= 0 && ran && writes == 2 * kApiTurnFrames &&
                        state()->request_count == 9 - 2 * kApiTurnFrames && tunnelWakePending(&state()->continuation),
                    "redundant release and continuation spent two output quanta in the same turn");
        }
        expectQueuedResponsesDrained(9, false);
        closeLine();
    }
}

static uint8_t *requestBatch(const char *text, unsigned count, size_t *frame_size)
{
    size_t   size;
    uint8_t *one   = frame(text, &size);
    uint8_t *batch = memoryAllocate(count * size);
    for (unsigned i = 0; i < count; ++i)
        memcpy(batch + i * size, one, size);
    memoryFree(one);
    *frame_size = size;
    return batch;
}

static void rawBacklogContinuation(void)
{
    const unsigned count = 2 * kApiTurnFrames + 1;
    char          *text  = changedRequest("operation", "unlisted");
    size_t         size;
    uint8_t       *batch = requestBatch(text, count, &size);
    memoryFree(text);

    openLine();
    sendBytes(batch, count * size);
    require(writes == 1 && state()->input_fragments && state()->request_count == kApiTurnFrames - 1 &&
                tunnelWakePending(&state()->deadline) && state()->deadline.timer->next_timeout > now_us + 1000 &&
                tunnelWakePending(&state()->continuation),
            "raw input suffix lost its wake or pending request deadline");
    require(wloopProcessEvents(getWorkerLoop(0), 0) >= 0 && writes == 1 + kApiTurnFrames &&
                tunnelWakePending(&state()->continuation),
            "raw input suffix exceeded or missed its next-turn budget");
    require(wloopProcessEvents(getWorkerLoop(0), 0) >= 0 && writes == count &&
                ! tunnelWakePending(&state()->continuation) && tunnelWakePending(&state()->deadline) &&
                ! state()->input_fragments,
            "fixed-clock parser did not restore its idle deadline after the final frame");
    closeLine();
    // Disconnect before the next parser turn. No later operation may
    // execute, but Finish must identify a truncated final request.
    for (unsigned truncate = 0; truncate < 2; ++truncate)
    {
        openLine();
        sendBytes(batch, count * size - truncate);
        require(state()->input_fragments &&
                    lineInputCost(line, true).bytes == (count - kApiTurnFrames) * size - truncate,
                "parser did not retain the coalesced suffix in WW");
        sourceClose();
        require(! lineIsAlive(line) && line->aborting == (truncate != 0) && ! calls && writes == 1 &&
                    ! lineInputCost(line, true).charge,
                "EOF missed a truncated request or executed a late operation");
        require(list_empty(&getWorkerLoop(0)->deferred) && wloopProcessEvents(getWorkerLoop(0), 0) >= 0 && writes == 1,
                "a cancelled parser continuation delivered output");
        closeLine();
    }
    memoryFree(batch);
}

static void queuedErrorsContinueAfterAsyncReply(void)
{
    openLine();
    hold_reply = true;
    sendNumberedOperation(0, "large");
    for (unsigned i = 1; i < 9; ++i)
        sendNumberedOperation(i, "unlisted");
    for (unsigned i = 0; i < 8 && held.callback == NULL; ++i)
        pump();
    require(held.callback != NULL && calls == 1 && captured_size == 0 && state()->request_count == 9 &&
                ! state()->input_fragments && producerPaused(),
            "asynchronous reply fixture did not retain its complete request queue");
    require(__real_sendWorkerMessageForceQueueWithCleanup(
                0, held.callback, held.cleanup, held.args[0], held.args[1], held.args[2]) ==
                kWorkerMessageSubmitAccepted,
            "queued-response completion requeue");
    memoryZero(&held, sizeof(held));
    expectQueuedResponsesDrained(9, true);
    closeLine();
}

static void disconnectDuringBackpressure(void)
{
    openLine();
    hold_reply = true;
    for (unsigned i = 0; i < 10; ++i)
        sendNumberedOperation(i, "echo");
    for (unsigned i = 0; i < 8 && held.callback == NULL; ++i)
        pump();
    require(held.callback && calls == 1 && state()->request_count == 9 && tunnelInputHeld(api, line, true) &&
                lineQueuedPayloadCount(line, true) == 1,
            "expected one request held outside the busy gateway");
    sourceClose();
    require(lineIsAlive(line) && lineHasCloseDeadline(line), "source close passed the queued request");
    require(__real_sendWorkerMessageForceQueueWithCleanup(
                0, held.callback, held.cleanup, held.args[0], held.args[1], held.args[2]) ==
                kWorkerMessageSubmitAccepted,
            "completion after disconnect was not posted");
    memoryZero(&held, sizeof(held));
    for (unsigned i = 0; i < 8 && lineIsAlive(line); ++i)
        pump();
    require(! lineIsAlive(line) && ! line->aborting && ! lineHasCloseDeadline(line) && calls == 1 && ! writes,
            "disconnected gateway retained pressure, executed another request or reflected output");
    closeLine();
}

static void preparedDescriptor(void)
{
    openLine();
    apiserver_tstate_t *ts            = tunnelGetState(api);
    api_request_t       request_state = {0};
    apiserverRequestParse(&request_state, request, sizeof(request) - 1);
    tunnel_t                   *resolved   = NULL;
    const node_api_operation_t *operation  = NULL;
    api_permission_t           *permission = ts->clients->permissions;
    while (permission && strcmp(permission->operation, "echo") != 0)
        permission = permission->next;
    require(permission != NULL, "prepared echo permission missing");
    bool authenticated = false;
    require(request_state.error == NULL &&
                apiserverAuthorize(ts, &request_state, &resolved, &operation, &authenticated) == NULL &&
                authenticated && resolved == &target && operation == permission->descriptor,
            "authorization did not reuse its prepared immutable descriptor");
    for (size_t i = 0; i < sizeof(request_state.token); ++i)
        require(request_state.token[i] == 0, "authorization retained decoded token");
    memcpy(request_state.token, ts->clients->token, sizeof(request_state.token));
    strcpy(request_state.operation, "unlisted");
    require(strcmp(apiserverAuthorize(ts, &request_state, &resolved, &operation, &authenticated), "forbidden") == 0 &&
                authenticated,
            "absent exact permission used an unsupported-operation fallback");
    memcpy(request_state.token, ts->clients->token, sizeof(request_state.token));
    request_state.config[0] = '\0';
    strcpy(request_state.node, "duplicate");
    require(strcmp(apiserverAuthorize(ts, &request_state, &resolved, &operation, &authenticated), "ambiguous_target") ==
                0,
            "allowlist filtering suppressed global selector ambiguity");
    memoryFree(request_state.body);
    closeLine();
}

static void timerReuse(void)
{
    size_t   size;
    uint8_t *bytes = frame(request, &size);
    openLine();
    wtimer_t      *timer    = state()->deadline.timer;
    const uint64_t idle_due = timer->next_timeout;
    now_us += 500000;
    sendBytes(bytes, 1);
    uint64_t frame_deadline = state()->frame_deadline;
    require(state()->deadline.timer == timer && timer_adds == 1 && timer_resets == 1 &&
                timer->next_timeout < idle_due && timer->next_timeout <= frame_deadline * 1000 &&
                timer->next_timeout + 100000 >= frame_deadline * 1000,
            "first fragment did not reuse the timer with a fresh cached time and earlier deadline");
    for (size_t i = 1; i < 4; ++i)
    {
        now_us += 500000;
        sendBytes(bytes + i, 1);
        require(state()->deadline.timer == timer && state()->frame_deadline == frame_deadline && timer_adds == 1,
                "header fragments recreated a timer or slid the arrival deadline");
    }
    unsigned resets = timer_resets;
    wtimerTestMakePendingOneShot(timer);
    require(timer->pending && timer->destroy, "due-pending timer fixture");
    require(apiserverArmTimer(state()) && state()->deadline.timer == timer && timer->pending && timer->pending_reset &&
                ! timer->destroy && timer_resets == resets + 1 && timer_adds == 1,
            "ordinary reset failed to revive a published due-pending timer");
    pump();
    require(lineIsAlive(line) && state()->deadline.timer == timer && ! timer->pending && ! timer->pending_reset &&
                ! timer->destroy && timer_adds == 1,
            "obsolete pending timer dispatched after reset");
    closeLine();

    openLine();
    timer = state()->deadline.timer;
    require(__real_wtimerReset(timer, 1), "early wake fixture");
    pump();
    require(lineIsAlive(line) && tunnelWakePending(&state()->deadline) && timer_adds == 2,
            "timer callback did not clear publication before adding its replacement");
    closeLine();

    for (unsigned pending = 0; pending < 2; ++pending)
    {
        openLine();
        if (pending)
            wtimerTestMakePendingOneShot(state()->deadline.timer);
        refuse_timer = true;
        sendBytes(bytes, 1);
        require(! lineIsAlive(line) && timer_adds == 1 && timer_resets == 1,
                "reset refusal retried scheduling or retained the borrowed session");
        closeLine();
    }
    memoryFree(bytes);
}

static void deadlinesAndRefusal(void)
{
    openLine();
    refuse_message = true;
    sendRequest(request);
    expectError("busy");
    require(lineIsAlive(line) && calls == 0, "synchronous submission refusal");
    closeLine();
    openLine();
    refuse_reply = true;
    sendRequest(request);
    for (unsigned i = 0; i < 4; ++i)
        pump();
    require(calls == 1 && captured_size == 0, "reply refusal unexpectedly delivered");
    now_us += UINT64_C(11000000);
    pump();
    expectError("timeout");
    require(! lineIsAlive(line), "request timeout failed to close");
    closeLine();
    openLine();
    tunnelHoldPressure(source, line, false);
    sendRequest(request);
    for (unsigned i = 0; i < 4; ++i)
        pump();
    require(state()->output && state()->requests->deadline_ms == 0, "request window not handed to output");
    now_us += UINT64_C(11000000);
    pump();
    require(lineIsAlive(line) && captured_size == 0, "request deadline shortened output window");
    now_us += UINT64_C(5000000);
    pump();
    require(! lineIsAlive(line) && captured_size == 0, "paused output deadline failed");
    closeLine();
    openLine();
    tunnelHoldPressure(source, line, false);
    sendRequest(request);
    sendRequest(request);
    for (unsigned i = 0; i < 4; ++i)
        pump();
    now_us += UINT64_C(11000000);
    pump();
    require(! lineIsAlive(line) && captured_size == 0, "queued timeout emitted out of FIFO order");
    closeLine();
    openLine();
    size_t   n;
    uint8_t *bytes = frame(request, &n);
    sendBytes(bytes, 1);
    now_us += UINT64_C(14000000);
    sendBytes(bytes + 1, 1);
    now_us += UINT64_C(2000000);
    pump();
    require(! lineIsAlive(line), "trickle reset absolute frame timeout");
    expectError("timeout");
    memoryFree(bytes);
    closeLine();
    openLine();
    refuse_timer = true;
    sendRequest(request);
    require(! lineIsAlive(line), "refused continuation left immortal request");
    closeLine();
    openLine();
    now_us += UINT64_C(61000000);
    pump();
    require(! lineIsAlive(line), "idle deadline");
    closeLine();
}

static void responsePublicationDeadline(void)
{
    /* Cross the boundary only after the real encoder has finished. The handler
     * and dispatcher completion checks therefore both ran within the window. */
    for (unsigned late = 0; late < 2; ++late)
    {
        openLine();
        sendRequest(request);
        response_serialized_at_ms = state()->requests->deadline_ms + late;
        const unsigned before     = erased_count;
        settle(1);
        require(response_serialized_at_ms == 0, "serialization clock seam did not run");
        expectError("timeout");
        require(! lineIsAlive(line) && finishes == 1 && writes == 1,
                "late publication did not emit one timeout and close");
        require(erased_count == before + 1, "late unpublished response missed secure release");
        closeLine();
    }

    openLine();
    tunnelHoldPressure(source, line, false);
    sendRequest(request);
    const uint64_t deadline   = state()->requests->deadline_ms;
    response_serialized_at_ms = deadline - 1;
    unsigned before           = erased_count;
    for (unsigned i = 0; i < 4; ++i)
        pump();
    require(response_serialized_at_ms == 0 && state()->output && state()->requests->deadline_ms == 0 &&
                state()->output_deadline ==
                    deadline - 1 + ((apiserver_tstate_t *) tunnelGetState(api))->limits.output_timeout_ms,
            "timely serialization did not start the independent output window");
    require(lineIsAlive(line) && captured_size == 0, "paused timely response outlived its request window incorrectly");
    tunnelReleaseInput(source, line, false);
    settle(1);
    size_t offset = 0;
    cJSON *json   = reply(&offset);
    require(cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(json, "error")) && offset == captured_size &&
                lineIsAlive(line),
            "timely paused result became a timeout or closed the line");
    cJSON_Delete(json);
    require(erased_count == before + 1, "timely encoded response missed secure release");
    closeLine();

    openLine();
    sendRequest(request);
    sendRequest(request);
    response_serialized_at_ms = state()->requests->deadline_ms + 1;
    before                    = erased_count;
    settle(1);
    require(! lineIsAlive(line) && captured_size == 0 && line->aborting && finishes == 0,
            "queued expiry emitted an out-of-order frame or dispatched another request");
    require(erased_count == before + 1, "queued expiry retained the unpublished successful response");
    closeLine();
}

static void hardLimits(void)
{
    openWithLimit("max_sessions", 1);
    line_t *first = line;
    secondLine();
    apiserver_tstate_t *ts = tunnelGetState(api);
    require(! lineIsAlive(line) && lineIsAlive(first) && atomicLoad(&ts->session_count) == 1 && establishments == 1 &&
                finishes == 1,
            "session cap did not reject only the new line");
    releaseLine(line);
    line = first;
    closeLine();

    openWithLimit("max_input_fragments", 2);
    nested_fragments = 3;
    sendRequest(request);
    settle(1);
    /* Each queued reversal enters after the completion returned. The parser
     * consumes each byte before the next arrives, leaving just the prefix. */
    require(lineIsAlive(line) && finishes == 0 && writes == 1 && state()->input_fragments == 0 &&
                state()->header_size == 3 && state()->input_bytes == 3,
            "consumed header fragments counted as retained entries");
    closeLine();

    // At the request limit the gateway gates new input. The three
    // fragments remain charged to WW until the parser can accept them.
    openWithLimit("max_input_fragments", 2);
    ts = tunnelGetState(api);
    for (size_t i = 0; i <= ts->limits.max_queued_requests; ++i)
        sendRequest(request);
    const uint8_t fragment = 0;
    sendBytes(&fragment, 1);
    sendBytes(&fragment, 1);
    sendBytes(&fragment, 1);
    require(state()->input_fragments == 0 && producerPaused() && ! writes && ! calls &&
                tunnelInputHeld(api, line, true) && lineQueuedPayloadCount(line, true) == 3,
            "late fragments passed a blocked parser or escaped queue accounting");
    settle((unsigned) ts->limits.max_queued_requests + 1);
    require(lineIsAlive(line) && ! state()->input_fragments && state()->header_size == 3 &&
                ! tunnelInputHeld(api, line, true) && ! lineQueuedPayloadCount(line, true) && ! producerPaused(),
            "held fragments were lost or counted twice on replay");
    closeLine();

    // Each coalesced body is limited to one parser turn per submission.
    // Two fragments can be retained before the gate protects the cap.
    openWithLimit("max_input_fragments", 2);
    size_t   wire_size;
    uint8_t *wire = largeInput(6 * kApiTurnBytes, &wire_size);
    sendBytes(wire, 3 * kApiTurnBytes);
    sendBytes(wire + 3 * kApiTurnBytes, 2 * kApiTurnBytes);
    require(state()->input_fragments == 2 && producerPaused(), "missing pressure at the exact fragment limit");
    sendBytes(wire + 5 * kApiTurnBytes, wire_size - 5 * kApiTurnBytes);
    require(state()->input_fragments == 2 && lineQueuedPayloadCount(line, true) == 1 && ! calls,
            "a third raw fragment entered a full queue");
    memoryFree(wire);
    settle(1);
    closeLine();

    openLine();
    ts                       = tunnelGetState(api);
    sbuf_t *oversized_charge = bufferpoolGetBestFit(lineGetBufferPool(line), (uint32_t) ts->limits.max_line_memory, 0);
    require(sbufGetAllocationCharge(oversized_charge) >
                ts->limits.max_line_memory - bufferbudgetGetUsage(&state()->budget).charge,
            "line-budget fixture did not exceed retained allocation allowance");
    sbufSetLength(oversized_charge, 1);
    tunnelUpstreamPayload(api, line, oversized_charge);
    require(! lineIsAlive(line) && calls == 0 && captured_size == 0,
            "small logical payload bypassed retained allocation limit");
    closeLine();

    openLine();
    ts = tunnelGetState(api);
    size_t bytes, jobs;
    nodeApiDomainGetUsage(ts->domain, &bytes, &jobs);
    size_t reserved = ts->limits.max_memory - bytes;
    require(nodeApiDomainTryReserve(ts->domain, reserved) && ! nodeApiDomainTryReserve(ts->domain, 1),
            "aggregate exact budget boundary");
    const uint8_t byte = 0;
    sendBytes(&byte, 1);
    require(! lineIsAlive(line) && calls == 0 && captured_size == 0,
            "full aggregate budget did not settle the affected session");
    nodeApiDomainGetUsage(ts->domain, &bytes, &jobs);
    require(bytes == reserved && jobs == 0, "aggregate refusal leaked session reservation");
    nodeApiDomainRelease(ts->domain, reserved);
    closeLine();

    openWithLimit("max_jobs", 1);
    sendRequest(request);
    first = line;
    ts    = tunnelGetState(api);
    nodeApiDomainGetUsage(ts->domain, &bytes, &jobs);
    require(jobs == 1 && calls == 0, "first job was not retained while queued");
    secondLine();
    sendRequest(request);
    expectError("busy");
    nodeApiDomainGetUsage(ts->domain, &bytes, &jobs);
    require(lineIsAlive(line) && jobs == 1 && calls == 0, "job cap admitted or released an unfinished job");
    releaseLine(line);
    line          = first;
    captured_size = 0;
    settle(1);
    size_t offset = 0;
    cJSON_Delete(reply(&offset));
    require(offset == captured_size, "admitted job reply count");
    closeLine();
}

static void lateCompletionAndReuse(void)
{
    openLine();
    hold_reply = true;
    sendRequest(request);
    for (unsigned i = 0; i < 8 && held.callback == NULL; ++i)
        pump();
    require(held.callback != NULL && calls == 1 && captured_size == 0, "completion was not held after execution");
    uint64_t old_session = state()->session_token;
    line_t  *old_storage = line;
    releaseLine(line);
    apiserver_tstate_t *ts = tunnelGetState(api);
    size_t              bytes, jobs;
    nodeApiDomainGetUsage(ts->domain, &bytes, &jobs);
    require(bytes > 0 && jobs == 1 && atomicLoad(&ts->session_count) == 0,
            "disconnect released an unsettled detached job");
    secondLine();
    require(line == old_storage && state()->session_token != old_session,
            "fixture did not reuse line storage with a fresh session token");
    char *replacement = changedRequest("id", "replacement");
    sendRequest(replacement);
    memoryFree(replacement);
    require(__real_sendWorkerMessageForceQueueWithCleanup(
                0, held.callback, held.cleanup, held.args[0], held.args[1], held.args[2]) ==
                kWorkerMessageSubmitAccepted,
            "held completion requeue");
    memoryZero(&held, sizeof(held));
    settle(2);
    size_t offset = 0;
    cJSON *json   = reply(&offset);
    require(strcmp(cJSON_GetObjectItemCaseSensitive(json, "id")->valuestring, "replacement") == 0 &&
                offset == captured_size && lineIsAlive(line),
            "late reply reached reused connection state");
    cJSON_Delete(json);
    nodeApiDomainGetUsage(ts->domain, &bytes, &jobs);
    require(jobs == 0 && bytes == sizeof(apiserver_lstate_t), "late job reservation was not settled exactly once");
    closeLine();
}

static void unauthenticatedBudget(void)
{
    openLine();
    apiserver_tstate_t *ts = tunnelGetState(api);
    sendRequest(request);
    require(state()->authenticated && state()->job != NULL, "valid credentials did not promote session");
    size_t bytes, jobs;
    nodeApiDomainGetUsage(ts->unauthenticated_domain, &bytes, &jobs);
    require(bytes == 0 && jobs == 0, "authenticated session remained charged as anonymous");
    for (size_t i = 0; i < sizeof(state()->requests->token); ++i)
        require(state()->requests->token[i] == 0, "queued job retained decoded token");
    line_t *authenticated = line;
    secondLine();
    require(! state()->authenticated, "new line inherited authentication");
    nodeApiDomainGetUsage(ts->unauthenticated_domain, &bytes, &jobs);
    const size_t reserved = ts->limits.max_unauthenticated_memory - bytes;
    require(nodeApiDomainTryReserve(ts->unauthenticated_domain, reserved), "anonymous budget fixture");
    const uint8_t partial = 0;
    sendBytes(&partial, 1);
    require(! lineIsAlive(line) && lineIsAlive(authenticated), "anonymous refusal closed an authenticated line");
    nodeApiDomainGetUsage(ts->unauthenticated_domain, &bytes, &jobs);
    require(bytes == reserved && jobs == 0, "anonymous refusal leaked reservations");
    releaseLine(line);
    line = authenticated;
    sendRequest(request);
    settle(2);
    require(lineIsAlive(line), "anonymous pressure prevented authenticated jobs");
    nodeApiDomainRelease(ts->unauthenticated_domain, reserved);
    closeLine();
}

static void partialOutputExpiry(void)
{
    char *large = changedRequest("operation", "large");
    for (unsigned queued = 0; queued < 2; ++queued)
    {
        openLine();
        pause_output = true;
        sendRequest(large);
        if (queued)
            sendRequest(request);
        for (unsigned i = 0; i < 8 && captured_size == 0; ++i)
            pump();
        require(writes == 1 && state()->output_offset > 4 && state()->output_offset < state()->output_size &&
                    tunnelConsumerPaused(api, line, false) && state()->requests->deadline_ms == 0,
                "fixture did not pause a partially emitted response");
        size_t before = captured_size;
        now_us += queued ? UINT64_C(11000000) : UINT64_C(16000000);
        pump();
        require(! lineIsAlive(line) && captured_size == before && calls == 1 && line->aborting && finishes == 0,
                "expiry inserted a frame into partial output or dispatched an expired successor");
        closeLine();
    }
    memoryFree(large);
}

static void shutdownCase(void)
{
    openLine();
    size_t         size;
    const unsigned count = kApiTurnFrames + 1;
    uint8_t       *batch = requestBatch(request, count, &size);
    sendBytes(batch, count * size);
    memoryFree(batch);
    require(state()->job && state()->input_fragments && tunnelWakePending(&state()->continuation) &&
                tunnelWakePending(&state()->deadline),
            "expected a pending job, parser continuation and deadline");

    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    nodeApiCloseAdmission();
    api->onQuiesceRequest(api, context);
    require(workerInstallApplicationQuiesceRequest(getWorker(0), context) != kWorkerQuiesceRequestUnavailable,
            "quiesce");
    twfBeginWorkerQuiesce(getWorker(0));
    require(! tunnelWakePending(&state()->continuation) && ! tunnelWakePending(&state()->deadline) &&
                list_empty(&getWorkerLoop(0)->deferred) && twfComponentTimers(getWorkerLoop(0)) == timer_baseline,
            "dispatcher retained session wakes before worker quiesce");
    api->onWorkerQuiesce(api, 0, context);
    require(! state()->job && lineIsAlive(line) && state()->input_fragments,
            "quiescence kept the job or released borrowed input before owner cleanup");
    workerPerformQuiesce(getWorker(0), context);
    require(workerRequestDrain(getWorker(0)), "drain request");
    workerPerformDrain(getWorker(0), context);
    releaseLine(line);
    require(calls == 0 && captured_size == 0, "quiesced API work delivered");
    destroyFixture();
}

static void secretRelease(void)
{
    openLine();
    sendRequest(request);
    require(state()->requests != NULL && state()->job != NULL, "queued secret request fixture");
    watchErasure(state()->requests->body, 0, state()->requests->body_capacity);
    watchErasure(state()->requests, offsetof(api_request_t, token), sizeof(state()->requests->token));
    apiserver_tstate_t *ts = tunnelGetState(api);
    watchErasure(ts->clients, offsetof(api_client_t, token), sizeof(ts->clients->token));
    unsigned before = erased_count;
    closeLine();
    require(erased_count == before + 3, "queued request or configured token missed secure release");

    openLine();
    size_t   size;
    uint8_t *bytes = frame(request, &size);
    sbuf_t  *secret = sbufCreateWithPadding(size, 0);
    sbufAppendBytesInPlace(secret, bytes, size - 1);
    watchErasure(secret, offsetof(sbuf_t, head), size - 1);
    tunnelUpstreamPayload(api, line, secret);
    require(tunnelInputBytes(api, line, true) == size - 5 && state()->frame_used == size - 5,
            "partial secret frame fixture");
    before = erased_count;
    closeLine();
    require(erased_count == before + 1, "incomplete frame missed secure release");
    memoryFree(bytes);

    char *large = changedRequest("operation", "large");
    openLine();
    pause_output = true;
    sendRequest(large);
    for (unsigned i = 0; i < 8 && captured_size == 0; ++i)
        pump();
    require(state()->output != NULL && tunnelConsumerPaused(api, line, false), "retained output fixture");
    watchErasure(state()->output, 0, state()->output_size);
    before = erased_count;
    closeLine();
    require(erased_count == before + 1, "abandoned response missed secure release");
    memoryFree(large);
}

int main(void)
{
    static char            off[]        = "OFF";
    ww_construction_data_t init         = {.workers_count = 1, .ram_profile = 1, .mtu_size = 1500};
    init.internal_logger_data.log_level = off;
    init.core_logger_data.log_level     = off;
    init.network_logger_data.log_level  = off;
    init.dns_logger_data.log_level      = off;
    require(wwStartupSucceeded(createGlobalState(init)), "runtime init");
    /* pump() drives worker 0 directly instead of entering wloopRun(). */
    atomicStoreExplicit(&getWorkerLoop(0)->status, WLOOP_STATUS_RUNNING, memory_order_release);
    timer_baseline = twfComponentTimers(getWorkerLoop(0));
    TEST_RUN_CASE(framing);
    TEST_RUN_CASE(receivedAllocation);
    TEST_RUN_CASE(incompletePressure);
    TEST_RUN_CASE(predictivePressure);
    TEST_RUN_CASE(predictiveKnownFrame);
    TEST_RUN_CASE(predictiveGateChange);
    TEST_RUN_CASE(growthRefusalAndTimeout);
    TEST_RUN_CASE(policyAndResults);
    TEST_RUN_CASE(quietRuntimeRequests);
    TEST_RUN_CASE(pressureAndReentry);
    TEST_RUN_CASE(pauseFromFirstQueuedReply);
    TEST_RUN_CASE(parkedReplyBeforeOperation);
    TEST_RUN_CASE(blockedReply);
    TEST_RUN_CASE(queuedErrorsContinueAfterResume);
    TEST_RUN_CASE(rawBacklogContinuation);
    TEST_RUN_CASE(queuedErrorsContinueAfterAsyncReply);
    TEST_RUN_CASE(disconnectDuringBackpressure);
    TEST_RUN_CASE(preparedDescriptor);
    TEST_RUN_CASE(timerReuse);
    TEST_RUN_CASE(deadlinesAndRefusal);
    TEST_RUN_CASE(responsePublicationDeadline);
    TEST_RUN_CASE(hardLimits);
    TEST_RUN_CASE(unauthenticatedBudget);
    TEST_RUN_CASE(lateCompletionAndReuse);
    TEST_RUN_CASE(partialOutputExpiry);
    TEST_RUN_CASE(secretRelease);
    TEST_RUN_CASE(shutdownCase);
    require(workerRequestTeardown(getWorker(0)), "teardown request");
    workerPerformTeardown(getWorker(0));
    destroyGlobalState();
    return 0;
}
