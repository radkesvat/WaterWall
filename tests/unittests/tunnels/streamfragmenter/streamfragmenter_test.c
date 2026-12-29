/*
 * Covers: streamfragmenter.
 * Cases: configuration, boundaries, pauseAndReentry, limitsAndCleanup, delayedEst, tlsHelloFraming,
 * tlsHelloFallbackAndBounds, tlsHelloDeadlineAndLifecycle; remaining scenario calls are explicit in main
 * CTest: waterwall.streamfragmenter_no_splice_unit; waterwall.streamfragmenter_normal_unit
 * Organization: Fragment scheduling, TLS-record handling and reentrant Pause/close use the same
 * controlled clock, timer callbacks and output byte/timestamp oracle. Their transitions remain explicit
 * in main rather than hiding the timing fixture behind another API.
 */
#include "StreamFragmenter/structure.h"
#ifdef WW_FRAGMENTER_TEST_SPEED_LIMIT
#include "SpeedLimit/interface.h"
#endif
#include "fixtures/dispatch_timers.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "fixtures/protocols/flow_probe.h"
#include "fixtures/splice_inventory.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_flow_advanced.h"
#include "wevent.h"
#include "wloop_internal.h"

#if WW_HAVE_SPLICE
#include <unistd.h>
#endif

static uint64_t        now_us = UINT64_C(1000123456);
static bool            refuse_timer, refuse_pipe;
static bool            defer_est;
static unsigned        representation;
static tunnel_t       *fragmenter, *previous, *next;
static node_t          node;
static node_t source_node = {.type = (char *) "Source", .flags = kNodeFlagSupportsSplice, .required_padding_left = 32};
static node_t sink_node   = {.type = (char *) "Sink", .flags = kNodeFlagSupportsSplice, .required_padding_left = 64};
static bool   close_on_upstream_pause;
static bool            block_replayed_write;
static tunnel_chain_t *chain;
static line_t         *line;
static wloop_t        *loop;
static unsigned        writes, downstream_writes, pauses, resumes, establishments;
static unsigned        upstream_pauses, upstream_resumes;
static uint32_t        lengths[2048];
static uint64_t        times[2048];
static bool            spliced[2048], source_paused;
static uintptr_t       last_buffer;
static char            output[2 * kTunnelPayloadHandoffBytes + 32], finishes[8];
static size_t          output_size, finish_count;
static void (*on_payload)(void), (*on_pause)(void), (*on_resume)(void), (*on_est)(void);
static const uint32_t *random_draws;
static size_t          random_count, random_index;

uint64_t __wrap_getHRTimeUs(void);
uint64_t __wrap_getHRTimeUs(void)
{
    return now_us;
}
wtimer_t *__real_wtimerAdd(wloop_t *, wtimer_cb, uint32_t, uint32_t);
wtimer_t *__wrap_wtimerAdd(wloop_t *owner, wtimer_cb cb, uint32_t timeout, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *owner, wtimer_cb cb, uint32_t timeout, uint32_t repeat)
{
    return refuse_timer ? NULL : __real_wtimerAdd(owner, cb, timeout, repeat);
}
sbuf_t *__real_bufferpoolGetSpliceBuffer(buffer_pool_t *);
sbuf_t *__wrap_bufferpoolGetSpliceBuffer(buffer_pool_t *pool);
sbuf_t *__wrap_bufferpoolGetSpliceBuffer(buffer_pool_t *pool)
{
    return refuse_pipe ? NULL : __real_bufferpoolGetSpliceBuffer(pool);
}
#include "test_assert.h"

#define require(condition, message) requireFragmenterAt((condition), (message), #condition, __FILE__, __LINE__)
static void requireFragmenterAt(bool condition, const char *message, const char *expression, const char *file,
                                int source_line)
{
    if (! condition)
    {
        fprintf(stderr,
                "StreamFragmenter: %s (representation=%u, writes=%u, bytes=%zu)\n",
                message,
                representation,
                writes,
                output_size);
        testRequireFailedAt(TEST_FAILURE_EXIT, expression, message, file, source_line);
    }
}
static void fireHook(void (**hook)(void))
{
    void (*callback)(void) = *hook;
    *hook                  = NULL;
    if (callback != NULL)
        callback();
}
uint32_t __wrap_fastRand(void);
uint32_t __wrap_fastRand(void)
{
    require(random_index < random_count, "unexpected probability evaluation");
    return random_draws[random_index++];
}
static streamfragmenter_lstate_t *state(void)
{
    return lineGetState(line, fragmenter);
}

static bool timerPending(void)
{
    return tunnelWakeIsTimer(&state()->wake);
}

static bool continuationPending(void)
{
    return tunnelWakePending(&state()->wake) && ! timerPending();
}

static bool assemblyTimerPending(void)
{
    return state()->protocol == kStreamFragmenterCollecting && timerPending();
}

static bool delayTimerPending(void)
{
    return state()->delay_started && timerPending();
}

static void requireTransparent(void)
{
    require(tunnelIsTransparentForLine(fragmenter, line), "completed shaping did not become transparent");
    require(tunnelIsEnabledForLine(previous, line) && tunnelIsEnabledForLine(next, line), "bypass affected a neighbor");
    const uint8_t *bytes = (const uint8_t *) state();
    for (uint32_t i = 0; i < fragmenter->lstate_size; ++i)
        require(bytes[i] == 0, "bypass retained line state");
}
static void advance(uint64_t microseconds)
{
    now_us += microseconds;
    require(wloopProcessEvents(loop, 0) >= 0, "event-loop dispatch");
}
static sbuf_t *input(const char *data, uint32_t length)
{
#if WW_HAVE_SPLICE
    if (representation)
    {
        const uint32_t prefix = representation == 2 ? min(length, 3U) : 0;
        const uint32_t body   = length - prefix;
        buffer_pool_t *pool   = lineGetBufferPool(line);
        sbuf_t        *buf =
            body == 0 ? sbufCreateSplice(bufferpoolGetSpliceBufferPadding(pool)) : bufferpoolGetSpliceBuffer(pool);
        require(buf != NULL, "source pipe allocation");
        if (body)
            require(write(sbufSpliceMetadata(buf).pipefd[1], data + prefix, body) == body, "source pipe contents");
        buf->capacity = buf->initial_headroom + body;
        buf->len      = body;
        if (prefix)
        {
            sbufShiftLeft(buf, prefix);
            memoryCopy(sbufGetMutablePtr(buf), data, prefix);
        }
        return buf;
    }
#endif
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(line), length, 64);
    memoryCopy(sbufGetMutablePtr(buf), data, length);
    sbufSetLength(buf, length);
    return buf;
}
static void sendText(const char *text)
{
    tunnelUpstreamPayload(fragmenter, line, input(text, (uint32_t) stringLength(text)));
}
static void submitFirstWrite(void *unused)
{
    discard unused;
    sendText("A");
}
static void sendBytes(const uint8_t *bytes, uint32_t length)
{
    tunnelUpstreamPayload(fragmenter, line, input((const char *) bytes, length));
}
static void sourceClose(void)
{
    tunnelCloseFrom(previous, line);
}
static void consumerClose(void)
{
    tunnelCloseFrom(next, line);
}
static void consumerPause(void)
{
    tunnelHoldPressure(next, line, true);
}
static void signalSourceClose(void)
{
    on_pause = sourceClose;
    consumerPause();
}
static void signalSourceCloseOnEst(void)
{
    /* A delayed fragment already holds its producer. Use a reverse Est
     * so the source retires its own slot after the handoff. */
    consumerPause();
    on_est = sourceClose;
    tunnelPrevDownstreamEst(next, line);
}
static void signalConsumerClose(void)
{
    close_on_upstream_pause = true;
    tunnelHoldPressure(previous, line, false);
}
static void inject(void)
{
    sendText("NEW");
}
static void resumeThenInject(void)
{
    consumerPause();
    tunnelReleaseInput(next, line, true);
    inject();
}
static void previousFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    finishes[finish_count++] = 'D';
}
static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    finishes[finish_count++] = 'U';
}
static void previousPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++pauses;
    source_paused = true;
    fireHook(&on_pause);
}
static void previousResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++resumes;
    source_paused = false;
    fireHook(&on_resume);
}
static void nextPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++upstream_pauses;
    if (close_on_upstream_pause)
    {
        close_on_upstream_pause = false;
        consumerClose();
    }
}
static void nextResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++upstream_resumes;
}
static void previousEst(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++establishments;
    fireHook(&on_est);
}
static void nextInit(tunnel_t *t, line_t *l)
{
    discard t;
    if (! defer_est)
        tunnelDownstreamEst(fragmenter, l);
}
static input_result_t capture(tunnel_t *t, line_t *l, input_t *input)
{
    if (block_replayed_write)
    {
        block_replayed_write = false;
        return kInputBlocked;
    }
    sbuf_t *buf = inputTake(input);
    discard t;
    require(l == line && lineIsAlive(l), "payload exact live line");
    require(writes < ARRAY_SIZE(lengths), "capture count");
    uint32_t length = sbufGetLength(buf);
    require(length < sizeof(output) - output_size, "capture bytes");
    require(sbufGetHeadroom(buf) >= 64, "onward padding lost");
    lengths[writes]   = length;
    times[writes]     = now_us;
    spliced[writes++] = sbufIsSplice(buf);
    last_buffer       = (uintptr_t) buf;
    sbufReadRangeToMemory(buf, output + output_size, length);
    output_size += length;
    output[output_size] = 0;
    lineReuseBuffer(l, buf);
    fireHook(&on_payload);
    return kInputReady;
}
static input_result_t captureDownstream(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    last_buffer = (uintptr_t) buf;
    ++downstream_writes;
    lineReuseBuffer(l, buf);
    return kInputReady;
}
static void openChain(const char *settings, tunnel_t *limiter)
{
    writes = downstream_writes = pauses = resumes = establishments = 0;
    upstream_pauses = upstream_resumes = 0;
    output_size = finish_count = 0;
    output[0] = finishes[0] = 0;
    source_paused           = false;
    node                    = nodeStreamFragmenterGet();
    node.node_settings_json = cJSON_Parse(settings);
    require(node.node_settings_json != NULL, "fixture JSON");
    fragmenter = streamfragmenterTunnelCreate(&node);
    require(fragmenter != NULL, "valid settings rejected");
    previous = tunnelCreate(&source_node, 0, 0);
    next     = tunnelCreate(&sink_node, 0, 0);
    require(previous != NULL && next != NULL, "fixture endpoints");
    if (limiter)
    {
        tunnelBind(previous, limiter);
        tunnelBind(limiter, fragmenter);
    }
    else
        tunnelBind(previous, fragmenter);
    tunnelBind(fragmenter, next);
    previous->fnFinishD  = previousFinish;
    previous->fnPayloadD = captureDownstream;
    previous->fnEstD     = previousEst;
    next->fnInitU        = nextInit;
    next->fnPayloadU     = capture;
    next->fnFinishU      = nextFinish;
    tunnel_t *path[]     = {previous, fragmenter, next, limiter};
    chain                = twfChainCreate(path, limiter ? 4 : 3, false);
    require(chain->supports_splice == (WW_HAVE_SPLICE != 0), "splice capability registration");
    line = twfObservedLine(previous);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line),
                                    limiter ? kAddressContextTransportTcp : kAddressContextTransportBoth);
    tunnelNextUpstreamInit(previous, line);
    static twf_flow_probe_t source_probe;
    twfProbeFlow(&source_probe, previous, line, true, previousPause, previousResume);
    static twf_flow_probe_t sink_probe;
    twfProbeFlow(&sink_probe, next, line, false, nextPause, nextResume);
    require(establishments == (defer_est ? 0U : 1U), "Est was held by fragmenter");
}
static void openLine(const char *settings)
{
    openChain(settings, NULL);
}

static void closeLine(void)
{
    if (lineIsAlive(line))
        sourceClose();
    const uint8_t *bytes = (const uint8_t *) state();
    for (uint32_t i = 0; i < fragmenter->lstate_size; ++i)
        require(bytes[i] == 0, "line state not cleared");
    twfReleaseObservedLine(line);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "line reference leak");
    require(twfComponentTimers(loop) == 0, "timer leak");
    twfChainDestroy(chain);
    tunnelDestroy(fragmenter);
    tunnelDestroy(previous);
    tunnelDestroy(next);
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);
    on_payload = on_pause = on_resume = on_est = NULL;
    defer_est                                  = false;
}
#ifdef WW_FRAGMENTER_TEST_SPEED_LIMIT
static void sendEmpty(void *unused)
{
    discard unused;
    tunnelNextUpstreamPayload(previous, line, input("", 0));
}

static void limitedEmptyArrival(void)
{
    node_t limit             = nodeSpeedLimitGet();
    limit.node_settings_json = cJSON_Parse("{\"limit-mode\":\"per-line\",\"work-mode\":\"pause\",\"bytes-per-sec\":4}");
    tunnel_t *limiter        = limit.createHandle(&limit);
    require(limiter != NULL, "SpeedLimit constructor");
    openChain("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,0,100]]}", limiter);
    twf_payload_gate_t gate = {0};
    twfSubmitWhileBusy(&gate, fragmenter, line, true, sendEmpty, NULL);
    tunnelNextUpstreamPayload(previous, line, input("abcd", 4));
    require(! writes && tunnelReceiverPayloadPending(fragmenter, line, true) &&
                ! tunnelInputHasItem(limiter, line, true) && tunnelReceiverPayloadPending(limiter, line, true),
            "empty handoff did not wait for delivery before the next write");
    twfReleasePayload(&gate);
    advance(0);
    require(writes == 2 && lengths[0] == 0 && lengths[1] == 4 && ! strcmp(output, "abcd") &&
                ! lineInputCost(line, true).charge,
            "an empty retry spent credit or selected the following arrival");
    requireTransparent();
    closeLine();
    tunnelDestroy(limiter);
    cJSON_Delete(limit.node_settings_json);
    memoryFree(limit.type);
}

static void limitedTimedArrivals(void)
{
    node_t limit = nodeSpeedLimitGet();
    limit.node_settings_json =
        cJSON_Parse("{\"limit-mode\":\"per-line\",\"work-mode\":\"pause\",\"bytes-per-sec\":12}");
    tunnel_t *limiter = limit.createHandle(&limit);
    require(limiter != NULL, "SpeedLimit constructor");
    openChain("{\"mode\":\"timed\",\"duration-ms\":10,\"cuts\":[[2,20,100]]}", limiter);

    // Both arrive inside the window. Only the first reaches the fragmenter before its delay expires.
    tunnelNextUpstreamPayload(previous, line, input("abcd", 4));
    tunnelNextUpstreamPayload(previous, line, input("EFGH", 4));
    require(! writes && tunnelReceiverPayloadPending(limiter, line, true) &&
                ! tunnelReceiverPayloadPending(fragmenter, line, true),
            "second arrival did not wait at the limiter");
    advance(20000);
    require(writes == 2 && lengths[0] == 2 && lengths[1] == 2 && ! strcmp(output, "abcd"),
            "timed eligibility ended with an earlier arrival still at the limiter");
    advance(20000);
    require(writes == 4 && lengths[2] == 2 && lengths[3] == 2 && ! strcmp(output, "abcdEFGH"),
            "the delayed arrival lost its cuts or its place");
    tunnelNextUpstreamPayload(previous, line, input("IJKL", 4));
    require(writes == 5 && lengths[4] == 4 && ! strcmp(output, "abcdEFGHIJKL"),
            "an out-of-window arrival was fragmented");
    requireTransparent();
    closeLine();
    tunnelDestroy(limiter);
    cJSON_Delete(limit.node_settings_json);
    memoryFree(limit.type);
}
#endif

static void configuration(void)
{
    const char *invalid[] = {
        "null",
        "[]",
        "{}",
        "{\"mode\":\"other\",\"count\":1,\"cuts\":[]}",
        "{\"mode\":\"counter\",\"cuts\":[]}",
        "{\"mode\":\"counter\",\"count\":1}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[],\"duration-ms\":1}",
        "{\"mode\":\"timed\",\"duration-ms\":1,\"count\":1,\"cuts\":[]}",
        "{\"mode\":\"timed\",\"duration\":\"100ms\",\"cuts\":[]}",
        "{\"mode\":\"timed\",\"duration-ms\":\"100\",\"cuts\":[]}",
        "{\"mode\":\"counter\",\"count\":1.5,\"cuts\":[]}",
        "{\"mode\":\"counter\",\"count\":-1,\"cuts\":[]}",
        "{\"mode\":\"counter\",\"count\":4294967296,\"cuts\":[]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[],\"bypass_chance\":101}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[],\"bypass_chance\":0.5}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[],\"extra\":0}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[],\"wait-for-est\":null}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[],\"wait-for-est\":1}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[],\"wait-for-est\":\"true\"}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[],\"wait-for-est\":true,\"wait-for-est\":false}",
        "{\"mode\":\"counter\",\"count\":1,\"count\":2,\"cuts\":[]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[1,0]]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[1,0,100,0]]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[0,0,100]]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[1.5,0,100]]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[1,-1,100]]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[1,0.5,100]]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[1,4294967296,100]]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[1,0,101]]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,0,100],[1,0,100]]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[1,0,100],[1,0,100]]}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        node_t n = {.node_settings_json = cJSON_Parse(invalid[i])};
        require(streamfragmenterTunnelCreate(&n) == NULL, invalid[i]);
        cJSON_Delete(n.node_settings_json);
    }
    openLine("{\"mode\":\"timed\",\"duration-ms\":4294967295,\"cuts\":[[4294967295,4294967295,100]]}");
    sendText("a");
    require(writes == 1, "maximum integers");
    closeLine();
    char   settings[2048] = "{\"mode\":\"counter\",\"count\":1,\"cuts\":[";
    size_t size           = stringLength(settings);
    for (unsigned i = 1; i <= 64; ++i)
        size += (size_t) snprintf(settings + size, sizeof(settings) - size, "%s[%u,0,100]", i == 1 ? "" : ",", i);
    memcpy(settings + size, "]}", 3);
    openLine(settings);
    char data[66];
    memset(data, 'x', 65);
    data[65] = 0;
    sendText(data);
    require(writes == 64 && continuationPending(), "cut burst did not schedule its final remainder");
    advance(0);
    require(writes == 65 && output_size == 65, "64th cut mask bit");
    closeLine();
    memcpy(settings + size, ",[65,0,100]]}", sizeof(",[65,0,100]]}"));
    node_t n = {.node_settings_json = cJSON_Parse(settings)};
    require(streamfragmenterTunnelCreate(&n) == NULL, "65 cuts accepted");
    cJSON_Delete(n.node_settings_json);
}
static void boundaries(void)
{
    openLine("{\"mode\":\"counter\",\"count\":3,\"cuts\":[[2,0,100]]}");
    sendText("a");
    sendText("bcde");
    sendText("fg");
    sendText("hijk");
    require(writes == 5 && lengths[0] == 1 && lengths[1] == 2 && lengths[2] == 2 && lengths[3] == 2 && lengths[4] == 4,
            "counter counts arrivals including ignored/equal cuts");
    require(! strcmp(output, "abcdefghijk"), "counter bytes");
    requireTransparent();
    /* A second line in the same instance starts with its own full scope. */
    line_t *first = line;
    line          = twfObservedLine(previous);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(previous, line);
    sendText("lmno");
    require(writes == 7, "per-line independent counter");
    sourceClose();
    twfReleaseObservedLine(line);
    line = first;
    closeLine();

    openLine("{\"mode\":\"counter\",\"count\":2,\"bypass_chance\":0,\"cuts\":[[1,0,0],[2,0,100],[3,0,0],[4,0,100],[6,0,"
             "100],[8,0,100]]}");
    sendText("abcdef");
    require(writes == 3 && lengths[0] == 2 && lengths[1] == 2 && lengths[2] == 2, "independent applicable cuts");
    sbuf_t   *down     = input("down", 4);
    uintptr_t original = (uintptr_t) down;
    tunnelDownstreamPayload(fragmenter, line, down);
    require(downstream_writes == 1 && last_buffer == original, "downstream passthrough");
    closeLine();

    const char *disabled[] = {
        "{\"mode\":\"counter\",\"count\":0,\"cuts\":[[1,4,100]]}",
        "{\"mode\":\"timed\",\"duration-ms\":0,\"cuts\":[[1,4,100]]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[]}",
        "{\"mode\":\"counter\",\"count\":1,\"bypass_chance\":100,\"cuts\":[[1,4,100]]}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[1,4,0]]}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(disabled); ++i)
    {
        openLine(disabled[i]);
        sbuf_t *buf = input("unchanged", 9);
        original    = (uintptr_t) buf;
        tunnelUpstreamPayload(fragmenter, line, buf);
        require(writes == 1 && last_buffer == original, "direct bypass path");
        requireTransparent();
        tunnelDownstreamEst(fragmenter, line);
        require(establishments == 2, "Est stopped after bypass");
        closeLine();
    }
}
static void timersAndFifo(void)
{
    static const uint32_t draws[] = {99, 0, 0, 99, 99};
    random_draws                  = draws;
    random_count                  = ARRAY_SIZE(draws);
    random_index                  = 0;
    openLine("{\"mode\":\"counter\",\"count\":3,\"bypass_chance\":50,\"cuts\":[[2,5,50]]}");
    sendText("abcd"); /* First bypass fails, cut succeeds. */
    sendText("EFGH"); /* Bypass succeeds, but cannot overtake the first job. */
    sendText("IJKL"); /* Neither bypass nor the cut succeeds. */
    sendText("MNOP"); /* Scope exhausted; no more RNG draws. */
    require(! writes && random_index == 2 && tunnelReceiverPayloadCount(fragmenter, line, true) == 3,
            "undelivered arrivals consumed selection draws");
    advance(5000);
    require(random_index == random_count && writes == 5 && lengths[0] == 2 && lengths[1] == 2 && lengths[2] == 4 &&
                lengths[3] == 4 && lengths[4] == 4 && ! strcmp(output, "abcdEFGHIJKLMNOP"),
            "bypassed FIFO jobs");
    closeLine();

    openLine("{\"mode\":\"counter\",\"count\":2,\"cuts\":[[2,2,100],[4,5,100]]}");
    uint64_t start = now_us;
    sendText("abcdef");
    sendText("ghijkl");
    sendText("MNOP");
    require(! writes && state()->remaining == 1 && tunnelReceiverPayloadCount(fragmenter, line, true) == 2,
            "queued input consumed scope before its first entry");
    advance(1999);
    require(! writes, "first delay fired early");
    advance(1);
    require(writes == 1 && lengths[0] == 2 && times[0] == start + 2000, "first cut timing");
    advance(4999);
    require(writes == 1, "second delay fired early");
    advance(1);
    require(writes == 3 && times[1] == start + 7000 && times[2] == times[1], "tail immediately follows last cut");
    advance(1999);
    require(writes == 3, "next job spent its delay behind prior job");
    advance(1);
    require(writes == 4, "next job delay");
    advance(5000);
    require(writes == 7 && ! strcmp(output, "abcdefghijklMNOP"), "draining FIFO byte order");
    sbuf_t   *buf      = input("PASS", 4);
    uintptr_t original = (uintptr_t) buf;
    tunnelUpstreamPayload(fragmenter, line, buf);
    require(writes == 8 && last_buffer == original, "retired direct path");
    requireTransparent();
    closeLine();

    openLine("{\"mode\":\"timed\",\"duration-ms\":10,\"cuts\":[[2,20,100]]}");
    advance(9999);
    sendText("abcd");
    advance(1);
    sendText("EFGH");
    advance(19999);
    require(writes == 3 && lengths[2] == 4 && ! strcmp(output, "abcdEFGH"), "arrival-time deadline and FIFO");
    closeLine();

    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,2,100],[4,5,100]]}");
    sendText("abcdef");
    advance(20000);
    require(writes == 1, "late timer incorrectly caught up subsequent cuts");
    advance(5000);
    require(writes == 3, "late timer sequential delay");
    closeLine();

    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,1000,100]]}");
    start = now_us;
    sendText("abcd");
    /* wtimerAdd rounds some long deadlines down to 100 ms boundaries. */
    advance(999999);
    require(! writes, "coarse timer rounding shortened requested delay");
    advance(1000);
    require(writes == 2 && times[0] >= start + 1000000, "coarse timer rearm");
    closeLine();

    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,4294967295,100]]}");
    sendText("abcd");
    advance(UINT64_C(4294967295) * 1000 - 1);
    require(! writes, "maximum delay overflowed");
    advance(1000);
    require(writes == 2, "maximum delay failed to expire");
    closeLine();
}
static void settleJobs(void)
{
    for (unsigned i = 0; i < 48 && lineIsAlive(line) && (lineRunnableEventCount(line) || continuationPending()); ++i)
        advance(0);
}

static void blockReceiver(void)
{
    tunnelHoldUpstreamInput(next, line);
}

static void blockOnReplay(void)
{
    // Let both initial pieces through, then retain R in the receiver.
    if (writes == 2)
        block_replayed_write = true;
    else
        on_payload = blockOnReplay;
}

static void replayReblocks(void)
{
    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,1,100]]}");
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(line), 7U * 1024 * 1024, 96);
    sbufWrite(buf, "abcd", 4);
    sbufSetLength(buf, 4);
    tunnelNextUpstreamPayload(previous, line, buf);
    sendText("R");
    require(pauses == 1 && ! writes && tunnelReceiverPayloadPending(fragmenter, line, true),
            "expected one delayed job and one in-flight input");
    on_payload = blockOnReplay;
    advance(1000);
    require(writes == 2 && ! strcmp(output, "abcd") && source_paused && ! resumes &&
                tunnelInputHasItem(next, line, true) && tunnelConsumerPaused(fragmenter, line, true) &&
                tunnelRetryPending(fragmenter, line, true) && ! tunnelInputHasItem(fragmenter, line, true) &&
                ! timerPending(),
            "reblocking on replay lost the source hold before transparency");
    tunnelResumeInput(next, line, true);
    requireTransparent();
    require(writes == 3 && ! strcmp(output, "abcdR") && pauses == 1 && resumes == 1 && ! source_paused,
            "replay repeated work or lost its release");
    closeLine();
}

static void blockedOutput(void)
{
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,1,100]]}");
        sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(line), 7U * 1024 * 1024, 96);
        sbufWrite(buf, "abcd", 4);
        sbufSetLength(buf, 4);
        tunnelNextUpstreamPayload(previous, line, buf);
        on_payload = blockReceiver;
        advance(1000);
        advance(0);
        require(writes == 1 && source_paused && ! resumes && tunnelInputHasItem(fragmenter, line, true) &&
                    ! tunnelWakePending(&state()->wake) && tunnelRetryPending(fragmenter, line, true) &&
                    ! tunnelPayloadPending(line, true),
                "fragmenter polled, transferred its suffix or released its producer during a receiver block");
        if (mode)
        {
            sourceClose();
            require(tunnelFinishIsDeferred(fragmenter, line) && tunnelInputHasItem(fragmenter, line, true) &&
                        ! finish_count && ! lineRunnableEventCount(line),
                    "source EOF lost the blocked suffix");
        }
        if (mode != 2)
        {
            tunnelReleaseUpstreamInput(next, line);
            advance(0);
            settleJobs();
            require(writes == 2 && ! strcmp(output, "abcd") && resumes == ! mode,
                    "receiver unblock lost a scheduled suffix or resumed a departed source");
            if (! mode)
                requireTransparent();
        }
        else
            consumerClose();
        closeLine();
        require(writes == (mode == 2 ? 1u : 2u) && finish_count == (mode != 2),
                "blocked Finish lost or repeated a fragment");
    }
}

static void releaseClosingSink(void *userdata)
{
    twfReleasePayload(userdata);
}

static void yieldOnReplies(void)
{
    tunnelHoldDownstreamInput(previous, line);
    for (unsigned i = 0; i <= kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamPayload(next, line, input("x", 1));
    tunnelReleaseDownstreamInput(previous, line);
    require(wloopDeferPending(&getCurrentWorker()->dispatch.wake), "expected a worker yield");
}

static void competingClose(void)
{
    for (unsigned yield = 0; yield < 2; ++yield)
    {
        openLine("{\"mode\":\"counter\",\"count\":2,\"cuts\":[[2,1,100]]}");
        tunnel_drain_t write = {0};
        require(tunnelRetainDrain(next, line, &write), "could not arm the sink's write wake");
        twf_payload_gate_t gate = {0};
        twfSubmitWhileBusy(&gate, next, line, true, submitFirstWrite, NULL);
        sendText("bcde");
        advance(1000);
        require(! writes && tunnelReceiverPayloadPending(next, line, true) &&
                    tunnelReceiverPayloadPending(fragmenter, line, true),
                "expected A at the sink and an undelivered successor at the fragmenter");

        /* A yield retires the canceled writable decision before the
         * pending source Finish gets a chance to enter. */
        if (yield)
            yieldOnReplies();
        wloopEnterOperation();
        tunnelCloseAfterInput(next, line, true);
        sourceClose();
        wloopLeaveOperation(loop);
        advance(0);
        require(tunnelRunDrain(&write, releaseClosingSink, &gate), "fragmenter canceled the sink's write wake");
        require(! lineIsAlive(line) && ! line->aborting && writes == 1 && ! strcmp(output, "A") && finish_count == 1 &&
                    finishes[0] == 'U',
                "competing closes lost the accepted byte or sent the private suffix");
        closeLine();
    }

    /* A queued prefix can also reach the parser after both closes. */
    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,\"cuts\":[[2,1,100]]}");
    yieldOnReplies();
    sendText("\x16\x03\x03");
    sourceClose();
    consumerClose();
    advance(0);
    require(! lineIsAlive(line) && ! line->aborting && ! writes && ! finish_count,
            "a late prefix armed an assembly timer after both closes");
    closeLine();
}

static void largeScheduledJob(bool finish)
{
    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[1048579,2,100]]}");
    const size_t length = 2 * kTunnelPayloadHandoffBytes + 7;
    sbuf_t      *buf    = bufferpoolGetBestFit(lineGetBufferPool(line), length, 96);
    sbufSetLength(buf, length);
    for (size_t i = 0; i < length; ++i)
        sbufGetMutablePtr(buf)[i] = (uint8_t) i;
    tunnelNextUpstreamPayload(previous, line, buf);
    advance(2000);
    require(writes == 1 && lengths[0] == kTunnelPayloadHandoffBytes && tunnelInputHasItem(fragmenter, line, true) &&
                continuationPending(),
            "large retained fragment ignored the handoff or turn bound");
    if (finish)
        sourceClose();
    settleJobs();
    require(writes == 4 && lengths[1] == 3 && lengths[2] == kTunnelPayloadHandoffBytes && lengths[3] == 4 &&
                output_size == length && lineIsAlive(line) != finish,
            "a large cut changed the selected boundary, repeated its delay or stranded a ready suffix");
    for (size_t i = 0; i < length; ++i)
        require((uint8_t) output[i] == (uint8_t) i, "fragmentation reordered stream data");
    closeLine();
}

static void pauseAndReentry(void)
{
    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,5,100]]}");
    sendText("abcd");
    advance(2000);
    consumerPause();
    consumerPause();
    advance(1000);
    tunnelReleaseInput(next, line, true);
    tunnelReleaseInput(next, line, true);
    tunnelHoldPressure(previous, line, false);
    tunnelHoldPressure(previous, line, false);
    tunnelReleaseInput(previous, line, false);
    tunnelReleaseInput(previous, line, false);
    require(pauses == 1 && resumes == 0 && upstream_pauses == 1 && upstream_resumes == 1,
            "releasing inherited pressure withdrew a delayed input's hold");
    advance(1999);
    require(! writes, "Resume shortened unexpired delay");
    advance(1);
    require(writes == 2, "Resume restarted unexpired delay");
    requireTransparent();
    closeLine();

    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,2,100],[4,5,100]]}");
    sendText("abcdef");
    consumerPause();
    advance(20000);
    require(! writes && ! timerPending() && source_paused, "due fragment escaped a consumer Pause");
    on_resume = inject;
    tunnelReleaseInput(next, line, true);
    settleJobs();
    require(writes == 1 && source_paused, "a second delay lost the source hold");
    advance(4999);
    require(writes == 1, "next delay did not start at actual handoff");
    advance(1);
    require(writes == 4 && ! strcmp(output, "abcdefNEW"), "Resume reentry FIFO");
    requireTransparent();
    closeLine();

    void (*actions[])(void) = {inject, resumeThenInject, signalSourceClose, consumerClose, consumerPause};
    for (size_t i = 0; i < ARRAY_SIZE(actions); ++i)
    {
        openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,0,100],[4,0,100]]}");
        on_payload = actions[i];
        sendText("abcdef");
        advance(0);
        if (i < 2)
            require(writes == 4 && ! strcmp(output, "abcdefNEW"), "Payload reentry overtook old suffix");
        else if (i == 2)
        {
            require(tunnelFinishIsDeferred(fragmenter, line) && writes == 1 && ! finish_count,
                    "Pause lost the final suffix");
            tunnelReleaseInput(next, line, true);
            settleJobs();
            require(! lineIsAlive(line) && ! strcmp(output, "abcdef") && finish_count == 1 && ! resumes,
                    "deferred source close lost data or resumed the source");
        }
        else if (i == 3)
            require(! lineIsAlive(line) && writes == 1 && finish_count == 1,
                    "reentrant consumer loss continued or reflected");
        else
        {
            require(writes == 1 && source_paused, "synchronous Pause leaked the ready suffix");
            tunnelReleaseInput(next, line, true);
            settleJobs();
            require(resumes == 1 && ! source_paused && writes == 3, "Resume lost a ready suffix");
            requireTransparent();
        }
        closeLine();
    }
    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,2,100],[4,5,100]]}");
    on_payload = signalSourceCloseOnEst;
    sendText("abcdef");
    advance(2000);
    require(tunnelFinishIsDeferred(fragmenter, line) && writes == 1, "timer reentrant close lost its suffix");
    tunnelReleaseInput(next, line, true);
    settleJobs();
    advance(5000);
    require(! lineIsAlive(line) && ! strcmp(output, "abcdef") && finish_count == 1,
            "reentrant close lost a scheduled fragment");
    closeLine();
    on_est = sourceClose;
    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,2,100]]}");
    require(! lineIsAlive(line), "Init/Est reentrant close");
    closeLine();
}
static void queueFeedback(void)
{
    for (unsigned i = 0; i < kTunnelDispatchQuantum + 1U; ++i)
        tunnelPrevDownstreamEst(next, line);
    tunnelHoldPressure(next, line, true);
}

static void armLastFeedback(void)
{
    on_payload = queueFeedback;
}

static void reachFinalWrite(void)
{
    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,1,100]]}");
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(line), 7U * 1024 * 1024, 96);
    sbufWrite(buf, "abcd", 4);
    sbufSetLength(buf, 4);
    tunnelNextUpstreamPayload(previous, line, buf);
    require(! writes && source_paused && pauses == 1, "allocation pressure before timer");
    on_payload = armLastFeedback;
    advance(1000);
    require(writes == 2 && ! strcmp(output, "abcd") && ! tunnelInputHasItem(fragmenter, line, true) &&
                tunnelConsumerPaused(previous, line, true) && lineRunnableEventCount(line) != 0,
            "last write did not retain a feedback wake");
    require(source_paused && ! resumes, "resumed before queued feedback");
}

static void lastWriteFeedback(void)
{
    for (unsigned early = 0; early < 2; ++early)
    {
        reachFinalWrite();
        if (early)
            tunnelReleaseInput(next, line, true);
        for (unsigned i = 0; i < 5 && (lineRunnableEventCount(line) || continuationPending()); ++i)
            advance(0);
        require(pauses == 1 && resumes == early && source_paused == ! early,
                "feedback and local pressure released out of order");
        if (! early)
            tunnelReleaseInput(next, line, true);
        require(! source_paused && resumes == 1, "missing final Resume");
        requireTransparent();
        closeLine();
    }
    reachFinalWrite();
    sourceClose();
    for (unsigned i = 0; i < 5 && lineIsAlive(line); ++i)
        advance(0);
    require(! lineIsAlive(line) && writes == 2 && ! resumes && finish_count == 1, "Finish did not cancel feedback");
    closeLine();
}

/* The first piece leaves the remainder in WW ahead of every self-submission.
 * Counts above the old fixture size remain valid when the shared budget fits. */
enum
{
    kBurst = 1025
};

static void fillActiveBacklog(void)
{
    require(tunnelInputBytes(fragmenter, line, true) == 2 && ! lineQueuedPayloadCount(line, true),
            "first slice did not publish its remaining position");
    for (unsigned i = 0; i < kBurst; ++i)
        sendText(i + 1 == kBurst ? "X" : "");
    require(lineCanStartWork(line, fragmenter) && ! finish_count && writes == 1 &&
                tunnelInputBytes(fragmenter, line, true) == 2 && lineQueuedPayloadCount(line, true) == kBurst,
            "undelivered input entered the active fragmenter's view");
}

static void activeLimits(void)
{
    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,0,100]]}");
    on_payload = fillActiveBacklog;
    sendText("abcd");
    settleJobs();
    require(lineIsAlive(line) && writes == kBurst + 2 && ! strcmp(output, "abcdX") &&
                ! lineInputCost(line, true).charge,
            "a large replay lost the active suffix or leaked storage");
    requireTransparent();
    closeLine();

    /* Hold one item, then charge a second queued delivery and its WW record.
     * An exact fit is usable. A one-byte shortage fails before publication. */
    for (unsigned over = 0; over <= 1; ++over)
    {
        openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,1,100]]}");
        sendText("abcd");
        sbuf_t      *later = input("X", 1);
        const size_t limit =
            lineInputCost(line, true).charge + sbufGetQueueCharge(later) + tunnelQueuedEventSize() - over;
        buffer_budget_t shared;
        bufferbudgetInit(&shared, (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = limit});
        require(lineTryRebindBudget(previous, line, true, &shared, limit), "bind delayed fragment");
        tunnelNextUpstreamPayload(previous, line, later);
        if (over)
            require(line->aborting && ! lineIsAlive(line) && ! writes && ! finish_count,
                    "over-limit replay was not aborted");
        else
        {
            require(shared.used.charge == limit && tunnelInputBytes(fragmenter, line, true) == 4 &&
                        lineQueuedPayloadCount(line, true) == 1,
                    "exact-fit queue charge or cursor changed");
            require(lineTryRebindBudget(previous, line, true, NULL, SIZE_MAX), "restore before slice extraction");
            advance(1000);
            require(writes == 3 && ! strcmp(output, "abcdX"), "rebind lost delayed order");
        }
        closeLine();
        bufferbudgetAssertEmpty(&shared);
    }
}

static void limitsAndCleanup(void)
{
    const char *settings = "{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,60000,100]]}";
    const uint32_t previous_timeout = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms    = 25;
    openLine(settings);
    sendText("abcd");
    sourceClose();
    require(tunnelFinishIsDeferred(fragmenter, line) && timerPending() && ! writes,
            "pending delay lost its retained operation");
    advance(60000000);
    require(line->aborting && ! lineIsAlive(line) && ! finish_count && ! writes, "delay outlived the closing deadline");
    closeLine();
    GSTATE.line_close_timeout_ms = previous_timeout;

    for (unsigned consumer_first = 0; consumer_first < 2; ++consumer_first)
    {
        openLine(settings);
        sendText("abcd");
        for (unsigned i = 1; i < kBurst; ++i)
            sendText("");
        require(source_paused && pauses == 1 && lineQueuedPayloadCount(line, true) == kBurst - 1,
                "the delayed cursor did not hold later arrivals");
        consumerPause();
        consumerPause();
        require(pauses == 1, "overlapping consumer pressure duplicated the local hold");
        if (consumer_first)
        {
            tunnelReleaseInput(next, line, true);
            tunnelReleaseInput(next, line, true);
            require(source_paused && ! resumes, "consumer Resume released the local backlog hold");
            on_resume = inject;
        }
        advance(UINT64_C(60000000));
        if (consumer_first)
            require(writes && writes <= kTunnelDispatchQuantum + 2 && source_paused && ! resumes &&
                        wloopDeferPending(&getCurrentWorker()->dispatch.wake),
                    "a long drain did not yield with source pressure intact");
        else
        {
            require(! writes && ! timerPending() && source_paused && ! resumes,
                    "due output advanced during consumer Pause");
            on_resume = inject;
            tunnelReleaseInput(next, line, true);
            tunnelReleaseInput(next, line, true);
        }
        settleJobs();
        require(! source_paused && resumes == 1 && ! strcmp(output, "abcdNEW"),
                "Resume feedback overtook older jobs or lost the local release");
        requireTransparent();
        closeLine();
    }

    openLine(settings);
    sendText("abcd");
    for (unsigned i = 1; i < kBurst; ++i)
        sendText("");
    require(tunnelInputBytes(fragmenter, line, true) == 4 && lineQueuedPayloadCount(line, true) == kBurst - 1,
            "automatic pressure failed to separate delivered and queued input");
    consumerClose();
    closeLine();

    openLine(settings);
    sbuf_t *large = bufferpoolGetBestFit(lineGetBufferPool(line), 7 * 1024 * 1024, 64);
    sbufWrite(large, "abcd", 4);
    sbufSetLength(large, 4);
    tunnelUpstreamPayload(fragmenter, line, large);
    require(source_paused && pauses == 1, "allocation capacity must count, not just four payload bytes");
    large = bufferpoolGetBestFit(lineGetBufferPool(line), 2 * 1024 * 1024, 64);
    tunnelUpstreamPayload(fragmenter, line, large);
    require(lineIsAlive(line) && tunnelInputHasItem(fragmenter, line, true) &&
                tunnelReceiverPayloadPending(fragmenter, line, true),
            "late input bypassed the high watermark");
    consumerClose();
    closeLine();

    openLine(settings);
    sbuf_t *buf  = input("abcd", 4);
    refuse_timer = true;
    tunnelUpstreamPayload(fragmenter, line, buf);
    refuse_timer = false;
    require(! lineIsAlive(line) && ! writes && ! finish_count && line->aborting, "timer admission refusal");
    closeLine();
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        openLine(settings);
        sendText("abcd");
        sendText("later");
        wtimerTestMakePendingOneShot(state()->wake.timer);
        if (direction == 0)
            sourceClose();
        else
            consumerClose();
        advance(UINT64_C(60000000));
        require(finish_count == 1 && (direction ? ! writes : ! strcmp(output, "abcdlater")),
                "pending timer lost final data or sent it to a departed peer");
        closeLine();
    }
    openLine(settings);
    on_pause = sourceClose;
    sendText("abcd");
    consumerPause();
    require(tunnelFinishIsDeferred(fragmenter, line) && ! writes, "Pause reentrant close");
    tunnelReleaseInput(next, line, true);
    advance(60000000);
    require(! lineIsAlive(line) && ! strcmp(output, "abcd"), "reentrant close lost output after Resume");
    closeLine();
    openLine(settings);
    sendText("abcd");
    consumerPause();
    on_resume = sourceClose;
    tunnelReleaseInput(next, line, true);
    require(tunnelInputAwaitingResume(fragmenter, line, true) && ! writes && ! resumes,
            "Resume withdrew the local hold");
    advance(60000000);
    require(! lineIsAlive(line) && ! strcmp(output, "abcd"), "reentrant Resume lost delayed data");
    closeLine();
}
static void injectDuringEst(void)
{
    inject();
    tunnelReleaseInput(next, line, true);
    require(! writes && ! timerPending(), "nested input/Resume escaped Est forwarding");
}

static void injectAndRepeatEst(void)
{
    injectDuringEst();
    tunnelDownstreamEst(fragmenter, line);
    require(! writes && ! timerPending(), "nested input/Resume/Est escaped outer Est forwarding");
}

static void injectAfterEstWindow(void)
{
    now_us += 10000;
    inject();
    require(! writes && ! timerPending() && tunnelInputBytes(fragmenter, line, true) == 4,
            "reverse input interrupted Est forwarding");
}

static void delayedEst(void)
{
    /* Explicit false retains Init-relative eligibility and pre-Est delivery. */
    defer_est = true;
    openLine("{\"mode\":\"timed\",\"duration-ms\":10,\"cuts\":[[2,5,100]],\"wait-for-est\":false}");
    advance(10000);
    sendText("abcd");
    require(writes == 1 && ! establishments && ! timerPending(), "explicit false did not preserve pre-Est delivery");
    closeLine();

    /* After Est submits NEW, the ready writer can finish both pieces at
     * the same worker boundary without a separate release. */
    on_est = injectDuringEst;
    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,0,100]],\"wait-for-est\":true}");
    require(writes == 2 && ! strcmp(output, "NEW") && ! tunnelConsumerPaused(previous, line, true) &&
                ! continuationPending(),
            "Est feedback lost a slice or retained an unnecessary wake");
    advance(0);
    require(writes == 2 && ! strcmp(output, "NEW") && ! timerPending(), "Init/Est input escaped or remained stuck");
    closeLine();

    defer_est = true;
    openLine("{\"mode\":\"timed\",\"duration-ms\":10,\"cuts\":[[2,5,100]],\"wait-for-est\":true}");
    sendText("abcd");
    on_est = injectAfterEstWindow;
    tunnelDownstreamEst(fragmenter, line);
    require(tunnelReceiverPayloadCount(fragmenter, line, true) == 1 && timerPending(),
            "timed window started after Est forwarding");
    advance(0);
    advance(4999);
    require(! writes, "Est callback time consumed the first fragment delay");
    advance(1);
    require(writes == 3 && ! strcmp(output, "abcdNEW"), "timed Est reentry lost selection or FIFO");
    closeLine();

    defer_est = true;
    openLine("{\"mode\":\"counter\",\"count\":2,\"cuts\":[[2,5,100]]}");
    sendText("abcd");
    sendText("EFGH");
    sendText("IJKL");
    require(state()->remaining == 1 && ! writes && ! timerPending() && ! state()->delay_started,
            "pre-Est counter or scheduling");
    advance(1000000);
    consumerPause();
    tunnelReleaseInput(next, line, true);
    require(pauses == 1 && ! resumes && source_paused && ! writes && ! timerPending(),
            "pre-Est pressure forwarding or Resume opened the gate");
    on_est = injectAndRepeatEst;
    tunnelDownstreamEst(fragmenter, line);
    require(establishments == 2 && ! writes && timerPending(), "Est feedback did not arm a delay");
    advance(0);
    require(! writes && timerPending(), "Est not forwarded before scheduling");
    advance(4999);
    require(! writes, "connection wait consumed first delay");
    advance(1);
    require(writes == 2 && ! strcmp(output, "abcd"), "first delayed payload");
    advance(5000);
    require(writes == 6 && ! strcmp(output, "abcdEFGHIJKLNEW"), "Est reentry or exhausted input broke FIFO");
    sbuf_t         *buf      = input("PASS", 4);
    const uintptr_t identity = (uintptr_t) buf;
    tunnelUpstreamPayload(fragmenter, line, buf);
    require(last_buffer == identity, "gate did not retire to direct output");
    requireTransparent();
    closeLine();

    defer_est = true;
    openLine("{\"mode\":\"timed\",\"duration-ms\":10,\"cuts\":[[2,20,100]]}");
    sendText("abcd");
    advance(50000);
    tunnelDownstreamEst(fragmenter, line);
    advance(9999);
    sendText("EFGH");
    advance(1);
    const uint64_t deadline = state()->deadline_us;
    tunnelDownstreamEst(fragmenter, line);
    sendText("IJKL");
    require(state()->deadline_us == deadline && tunnelReceiverPayloadCount(fragmenter, line, true) == 2,
            "timed scope must start once at Est and exclude its deadline");
    advance(10000);
    require(writes == 2 && ! strcmp(output, "abcd"), "pre-Est timed input was not selected");
    advance(20000);
    require(writes == 5 && ! strcmp(output, "abcdEFGHIJKL"), "timed selections changed while queued");
    closeLine();

    defer_est = true;
    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,5,100]],\"wait-for-est\":true}");
    sendText("abcd");
    consumerPause();
    tunnelDownstreamEst(fragmenter, line);
    require(establishments == 1 && source_paused && timerPending() && ! writes,
            "Pause held Est or lost fragment delay");
    advance(20000);
    require(! writes && source_paused && ! timerPending(), "post-Est output ignored a consumer Pause");
    tunnelReleaseInput(next, line, true);
    settleJobs();
    require(writes == 2 && ! strcmp(output, "abcd") && ! source_paused, "post-Est due work stalled on Resume");
    requireTransparent();
    closeLine();

    defer_est = true;
    openLine("{\"mode\":\"counter\",\"count\":0,\"cuts\":[],\"wait-for-est\":false}");
    requireTransparent();
    sendText("PASS");
    require(writes == 1 && ! establishments && ! strcmp(output, "PASS"), "disabled shaping retained startup state");
    consumerClose();
    require(! lineIsAlive(line) && finish_count == 1, "Finish did not cross bypassed node");
    closeLine();

    /* Empty and bypassed input still consumes counter scope before Est. */
    defer_est = true;
    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,5,100]],\"wait-for-est\":true}");
    sendText("");
    sendText("abcd");
    tunnelDownstreamEst(fragmenter, line);
    advance(0);
    require(writes == 2 && lengths[0] == 0 && lengths[1] == 4 && ! timerPending(), "empty arrival lost counter scope");
    closeLine();

    const char *disabled[] = {
        "{\"mode\":\"counter\",\"count\":0,\"cuts\":[[2,5,100]],\"wait-for-est\":true}",
        "{\"mode\":\"timed\",\"duration-ms\":0,\"cuts\":[[2,5,100]],\"wait-for-est\":true}",
        "{\"mode\":\"counter\",\"count\":1,\"cuts\":[],\"wait-for-est\":true}",
        "{\"mode\":\"counter\",\"count\":1,\"bypass_chance\":100,\"cuts\":[[2,5,100]],\"wait-for-est\":true}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(disabled); ++i)
    {
        defer_est = true;
        openLine(disabled[i]);
        sendText("abcd");
        require(! writes && ! timerPending(), "disabled shaping bypassed startup wait");
        tunnelDownstreamEst(fragmenter, line);
        require(writes == 1 && lengths[0] == 4, "disabled shaping gained cuts");
        requireTransparent();
        closeLine();
    }

    for (unsigned during_est = 0; during_est < 2; ++during_est)
        for (unsigned direction = 0; direction < 2; ++direction)
        {
            defer_est = true;
            openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,5,100]],\"wait-for-est\":true}");
            sendText("abcd");
            sendText("later");
            void (*finish)(void) = direction ? consumerClose : sourceClose;
            if (during_est)
            {
                on_est = direction ? signalConsumerClose : sourceClose;
                tunnelDownstreamEst(fragmenter, line);
            }
            else
                finish();
            if (! direction && ! during_est)
            {
                require(tunnelReceiverPayloadPending(fragmenter, line, true) && ! writes && ! finish_count,
                        "source Finish skipped input held for Est");
                tunnelPrevDownstreamEst(next, line);
                require(! establishments, "late Est reached the closed source");
            }
            advance(20000);
            require(! lineIsAlive(line) && finish_count == 1 && (direction ? ! writes : ! strcmp(output, "abcdlater")),
                    "pre-Est/Est Finish lost output or sent it to a retired receiver");
            closeLine();
        }

    defer_est = true;
    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,5,100]],\"wait-for-est\":true}");
    sendText("abcd");
    for (unsigned i = 1; i < kBurst; ++i)
        sendText("");
    require(lineIsAlive(line) && source_paused && ! timerPending(), "pre-Est budget equality/pressure");
    sendText("");
    require(lineIsAlive(line) && ! writes && tunnelInputBytes(fragmenter, line, true) == 4 &&
                lineQueuedPayloadCount(line, true) == kBurst,
            "pre-Est input escaped its receiver gate");
    tunnelFailLine(previous, line);
    require(! lineIsAlive(line) && ! writes && ! finish_count, "pre-Est Abort leaked input");
    closeLine();

    defer_est = true;
    openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,5,100]],\"wait-for-est\":true}");
    sendText("abcd");
    refuse_timer = true;
    tunnelDownstreamEst(fragmenter, line);
    refuse_timer = false;
    require(establishments == 1 && ! lineIsAlive(line) && ! writes && ! finish_count && line->aborting,
            "timer refusal after Est");
    closeLine();
}

static uint8_t  hello_wire[kStreamFragmenterMaxWire + 16];
static uint8_t  hello_message[kStreamFragmenterMaxHello];
static uint32_t makeHello(uint32_t handshake_length, uint16_t record_size, bool mixed_versions);

static void shutdownCleanup(void)
{
    const uint32_t length = makeHello(100, 100, false);
    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"cuts\":[[25,2,100]]}");
    sendBytes(hello_wire, 8);
    require(length > 8 && assemblyTimerPending(), "assembly timer missing before quiescence");
    line_t *assembling = line;
    line               = twfObservedLine(previous);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(previous, line);
    sendBytes(hello_wire, length);
    on_payload = queueFeedback;
    advance(2000);
    require(writes == 1 && tunnelInputHasItem(fragmenter, line, true) && tunnelRetryPending(fragmenter, line, true),
            "pending suffix before Stop");
    atomicStoreExplicit(&loop->stop_requested, true, memory_order_relaxed);
    wloopQuiesceNormalWork(loop);
    tunnelDispatchQuiesce(&GSTATE.workers[0]);
    tunnelDispatchDrain(&GSTATE.workers[0]);
    require(! lineIsAlive(line) && ! tunnelInputHasItem(fragmenter, line, true) && writes == 1,
            "quiescence dispatched waiting suffix");
    sourceClose();
    twfReleaseObservedLine(line);
    line = assembling;
    require(! lineIsAlive(line) && ! timerPending() && ! tunnelInputHasItem(fragmenter, line, true) && writes == 1,
            "quiescence failed to cancel assembly input and timer");
    closeLine();
}

static uint32_t makeHello(uint32_t handshake_length, uint16_t record_size, bool mixed_versions)
{
    require(handshake_length >= 45 && handshake_length <= kStreamFragmenterMaxHello && record_size > 0 &&
                record_size <= 16384,
            "hello fixture geometry");
    hello_message[0]    = 1;
    const uint32_t body = handshake_length - 4;
    hello_message[1]    = (uint8_t) (body >> 16);
    hello_message[2]    = (uint8_t) (body >> 8);
    hello_message[3]    = (uint8_t) body;
    for (uint32_t i = 4; i < handshake_length; ++i)
        hello_message[i] = (uint8_t) (i * 37);
    uint32_t wire_length = 0, copied = 0, record = 0;
    while (copied < handshake_length)
    {
        const uint32_t length     = min((uint32_t) record_size, handshake_length - copied);
        hello_wire[wire_length++] = 22;
        hello_wire[wire_length++] = 3;
        hello_wire[wire_length++] = mixed_versions && record == 0 ? 1 : 3;
        hello_wire[wire_length++] = (uint8_t) (length >> 8);
        hello_wire[wire_length++] = (uint8_t) length;
        memoryCopy(hello_wire + wire_length, hello_message + copied, length);
        wire_length += length;
        copied += length;
        ++record;
    }
    return wire_length;
}

static uint32_t checkOutputHello(uint32_t handshake_length)
{
    uint8_t  recovered[kStreamFragmenterMaxHello];
    uint32_t position = 0, copied = 0;
    while (copied < handshake_length)
    {
        require(output_size - position >= 6, "truncated rewritten record");
        const uint8_t *header = (const uint8_t *) output + position;
        const uint32_t length = ((uint32_t) header[3] << 8) | header[4];
        require(header[0] == 22 && header[1] == 3 && header[2] >= 1 && header[2] <= 3 && length >= 1 &&
                    length <= 16384 && length <= output_size - position - 5 && length <= handshake_length - copied,
                "invalid rewritten record");
        memoryCopy(recovered + copied, header + 5, length);
        position += length + 5;
        copied += length;
    }
    require(memoryCompare(recovered, hello_message, handshake_length) == 0, "ClientHello bytes changed");
    return position;
}

static void tlsHelloFraming(void)
{
    const char *settings = "{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
                           "\"cuts\":[[2,2,100],[250,5,100],[300,0,100]]}";
    uint32_t    length   = makeHello(1000, 1000, false);
    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":false,"
             "\"cuts\":[[2,0,100],[4,0,100]]}");
    sendBytes(hello_wire, length);
    require(writes == 3 && lengths[0] == 2 && lengths[1] == 2 && output_size == length &&
                memoryCompare(output, hello_wire, length) == 0,
            "explicit false changed generic stream cuts");
    closeLine();

    openLine(settings);
    const uint64_t start = now_us;
    sendBytes(hello_wire, length);
    require(! writes && state()->protocol == kStreamFragmenterOpaque && delayTimerPending(),
            "complete hello must release assembly timer");
    advance(1999);
    require(! writes, "first TLS delay started early");
    advance(1);
    require(writes == 1 && lengths[0] == 7 && times[0] == start + 2000, "header cut scheduling");
    advance(5000);
    require(writes == 4 && lengths[1] == 253 && lengths[2] == 55 && lengths[3] == 705 && checkOutputHello(1000) == 1020,
            "TLS record headers or wire cut mapping");
    closeLine();

    /* The four-byte handshake header crosses two original records. A selected
     * cut at their boundary adds no header but retains its own scheduling point. */
    length = makeHello(1000, 2, true);
    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"cuts\":[[2,0,100],[300,0,100]]}");
    sendBytes(hello_wire, length);
    require(writes == 3 && lengths[0] == 7 && lengths[1] == 1043 && checkOutputHello(1000) == length,
            "cuts across many original record boundaries");
    require((uint8_t) output[2] == 1 && (uint8_t) output[9] == 3, "original TLS record versions changed");
    closeLine();

    length = makeHello(500, 500, false);
    for (uint32_t split = 1; split < 9; ++split)
    {
        openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
                 "\"cuts\":[[3,0,100],[100,0,100]]}");
        sendBytes(hello_wire, split);
        require(state()->protocol == kStreamFragmenterCollecting && state()->exhausted && ! writes &&
                    tunnelIsEnabledForLine(fragmenter, line),
                "exhausted scope retired an incomplete TLS candidate");
        sendBytes(hello_wire + split, length - split);
        require(writes == 3 && checkOutputHello(500) == length + 10, "split record or handshake header");
        requireTransparent();
        closeLine();
    }
    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"cuts\":[[3,0,100],[100,0,100]]}");
    for (uint32_t i = 0; i < length; ++i)
        sendBytes(hello_wire + i, 1);
    require(writes == 3 && checkOutputHello(500) == length + 10 && ! source_paused,
            "byte-at-a-time hello stalled or exhausted selection");
    closeLine();

    length = makeHello(1000, 1000, false);
    static uint8_t combined[120000];
    memoryCopy(combined, hello_wire, length);
    for (uint32_t i = length; i < sizeof(combined); ++i)
        combined[i] = (uint8_t) i;
    const uint8_t tls_tail[] = {20, 3, 3, 0, 1, 1, 23, 3, 3};
    memoryCopy(combined + length, tls_tail, sizeof(tls_tail));
    openLine("{\"mode\":\"counter\",\"count\":5,\"tls-hello-fragment\":true,"
             "\"cuts\":[[250,0,100]]}");
    sendBytes(combined, sizeof(combined));
    require(writes == 3 && checkOutputHello(1000) == length + 5 && output_size == sizeof(combined) + 5 &&
                memoryCompare(output + length + 5, combined + length, sizeof(combined) - length) == 0,
            "large coalesced suffix changed or reordered");
    sendBytes(hello_wire, length);
    require(output_size == sizeof(combined) + 5 + length &&
                memoryCompare(output + sizeof(combined) + 5, hello_wire, length) == 0,
            "later ClientHello was detected again");
    closeLine();
}

static void tlsHelloFallbackAndBounds(void)
{
    uint32_t length = makeHello(65536, 16384, false);
    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"cuts\":[[1,0,100],[65535,0,100]]}");
    sendBytes(hello_wire, length);
    require(fragmenter->required_input_upstream == kStreamFragmenterMaxWire, "full hello gather declaration");
    require(writes == 3 && checkOutputHello(65536) == length + 10, "64 KiB hello boundary");
    closeLine();

    /* One handshake byte per original record reaches the derived wire bound. */
    length = makeHello(65536, 1, false);
    require(length == kStreamFragmenterMaxWire, "derived wire fixture");
    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"cuts\":[[2,0,100]]}");
    sendBytes(hello_wire, length);
    require(writes == 2 && checkOutputHello(65536) == length && ! source_paused,
            "maximum-record candidate or original boundary");
    closeLine();

    /* The size is rejected from the handshake header, before its remaining body. */
    length        = makeHello(65536, 16384, false);
    hello_wire[6] = 1;
    hello_wire[7] = 0;
    hello_wire[8] = 1;
    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"cuts\":[[250,0,100]]}");
    sendBytes(hello_wire, length);
    require(output_size == length && memoryCompare(output, hello_wire, length) == 0,
            "oversized hello changed original records");
    requireTransparent();
    closeLine();

    const uint8_t invalid[][9] = {
        {23},
        {22, 3, 4},
        {22, 3, 3, 0, 0},
        {22, 3, 3, 0, 1, 2},
        {22, 3, 3, 0x40, 1},
        {22, 3, 3, 0, 4, 1, 0, 0, 40},
    };
    const uint32_t sizes[] = {1, 3, 5, 6, 5, 9};
    for (size_t i = 0; i < ARRAY_SIZE(sizes); ++i)
    {
        openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
                 "\"cuts\":[[2,0,100]]}");
        sendBytes(invalid[i], sizes[i]);
        require(output_size == sizes[i] && memoryCompare(output, invalid[i], sizes[i]) == 0,
                "invalid TLS prefix changed");
        requireTransparent();
        closeLine();
    }

    length        = makeHello(50, 4, false);
    hello_wire[9] = 23; /* Later non-handshake record after valid first record. */
    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"cuts\":[[2,0,100]]}");
    sendBytes(hello_wire, length);
    require(output_size == length && memoryCompare(output, hello_wire, length) == 0,
            "late record mismatch changed transcript");
    closeLine();

    length               = makeHello(50, 50, false);
    hello_wire[3]        = 0;
    hello_wire[4]        = 52;
    hello_wire[length++] = 23;
    hello_wire[length++] = 1;
    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"cuts\":[[25,0,100]]}");
    sendBytes(hello_wire, length);
    require(output_size == length && memoryCompare(output, hello_wire, length) == 0,
            "hello ending inside original record was rewritten");
    closeLine();

    length = makeHello(100, 100, false);
    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"cuts\":[[100,0,100],[101,0,100]]}");
    sendBytes(hello_wire, 9);
    require(output_size == 9, "inapplicable cuts waited for full hello");
    requireTransparent();
    sendBytes(hello_wire + 9, length - 9);
    require(output_size == length && memoryCompare(output, hello_wire, length) == 0,
            "no-cut replay changed original wire");
    closeLine();

    const struct
    {
        const char *settings;
        size_t      required;
    } disabled[] = {
        {"{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,\"cuts\":[[25,0,0]]}", 24},
        {"{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,\"cuts\":[[65536,0,100]]}", 24},
        {"{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,\"bypass_chance\":100,"
         "\"cuts\":[[25,0,100]]}",
         0},
        {"{\"mode\":\"counter\",\"count\":0,\"tls-hello-fragment\":true,\"cuts\":[[25,0,100]]}", 0},
        {"{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,\"cuts\":[]}", 0},
    };
    for (size_t i = 0; i < ARRAY_SIZE(disabled); ++i)
    {
        openLine(disabled[i].settings);
        require(fragmenter->required_input_upstream == disabled[i].required, "disabled TLS gather declaration");
        sendBytes(hello_wire, 9);
        require(output_size == 9, "disabled TLS probing retained prefix");
        requireTransparent();
        sendBytes(hello_wire + 9, length - 9);
        require(output_size == length && memoryCompare(output, hello_wire, length) == 0,
                "disabled TLS shaping changed original wire");
        closeLine();
    }

    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"cuts\":[[2,0,100]]}");
    sendText("");
    sendBytes(hello_wire, length);
    require(output_size == length && memoryCompare(output, hello_wire, length) == 0 && writes == 2,
            "leading empty did not exhaust callback scope");
    closeLine();

    openLine("{\"mode\":\"counter\",\"count\":2,\"tls-hello-fragment\":true,"
             "\"cuts\":[[2,0,100]]}");
    sendText("non TLS");
    sendBytes(hello_wire, length);
    require(output_size == length + 7 && memoryCompare(output + 7, hello_wire, length) == 0,
            "detection retried after initial mismatch");
    closeLine();
}

static void tlsHelloDeadlineAndLifecycle(void)
{
    const char    *settings = "{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
                              "\"tls-hello-timeout-ms\":10,\"cuts\":[[25,2,100]]}";
    const uint32_t length   = makeHello(100, 100, false);
    defer_est               = true;
    openLine(settings);
    sendBytes(hello_wire, 8);
    require(assemblyTimerPending() && ! writes, "pre-Est assembly timer missing");
    advance(9999);
    require(! writes && state()->protocol == kStreamFragmenterCollecting, "assembly deadline fired early");
    advance(1);
    require(! writes && state()->protocol == kStreamFragmenterOpaque && ! timerPending(),
            "pre-Est timeout crossed startup gate");
    sendBytes(hello_wire + 8, length - 8);
    tunnelDownstreamEst(fragmenter, line);
    require(writes == 2 && ! continuationPending(), "pre-Est suffix failed to follow the prefix");
    advance(0);
    require(output_size == length && memoryCompare(output, hello_wire, length) == 0, "pre-Est timeout replay");
    closeLine();

    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"tls-hello-timeout-ms\":10,\"wait-for-est\":false,\"cuts\":[[25,0,100]]}");
    sendBytes(hello_wire, 8);
    advance(10000);
    require(writes == 1 && output_size == 8 && memoryCompare(output, hello_wire, 8) == 0,
            "timeout with startup gate disabled");
    sendBytes(hello_wire + 8, length - 8);
    require(output_size == length && memoryCompare(output, hello_wire, length) == 0,
            "timeout suffix with gate disabled");
    closeLine();

    openLine(settings);
    sendBytes(hello_wire, 8);
    consumerPause();
    advance(10000);
    require(! writes && source_paused && ! timerPending() && state()->protocol == kStreamFragmenterOpaque,
            "Pause stopped assembly expiry or released fallback output");
    tunnelReleaseInput(next, line, true);
    settleJobs();
    require(output_size == 8 && ! source_paused, "Resume stranded assembly fallback");
    requireTransparent();
    closeLine();

    openLine(settings);
    sendBytes(hello_wire, 8);
    consumerPause();
    now_us += 10000; /* Resume runs before the due timer dispatch. */
    tunnelReleaseInput(next, line, true);
    require(! writes && assemblyTimerPending(), "transparent Resume unexpectedly drove assembly");
    advance(0);
    require(output_size == 8 && ! source_paused, "due assembly timer did not release fallback");
    requireTransparent();
    closeLine();

    openLine(settings);
    sendBytes(hello_wire, 8);
    now_us += 10000; /* Timer dispatch is delayed behind another callback. */
    sendBytes(hello_wire + 8, length - 8);
    require(output_size == length && memoryCompare(output, hello_wire, length) == 0 && ! timerPending(),
            "late timer dispatched after completed input");
    closeLine();

    defer_est = true;
    openLine(settings);
    sendBytes(hello_wire, length);
    require(state()->protocol == kStreamFragmenterOpaque && ! timerPending() && ! writes,
            "completed hello stayed on assembly timer");
    advance(1000000);
    tunnelDownstreamEst(fragmenter, line);
    require(delayTimerPending() && ! writes, "Est wait consumed first fragment delay");
    advance(2000);
    require(writes == 2 && checkOutputHello(100) == length + 5, "completed hello was abandoned after Est wait");
    closeLine();

    for (unsigned direction = 0; direction < 2; ++direction)
    {
        openLine(settings);
        sendBytes(hello_wire, 8);
        require(assemblyTimerPending(), "pending assembly timer missing");
        if (direction == 0)
            sourceClose();
        else
            consumerClose();
        advance(10000);
        require(
            finish_count == 1 &&
                (direction ? ! writes : (writes == 1 && output_size == 8 && ! memoryCompare(output, hello_wire, 8))),
            "incomplete hello was changed or reached a closed receiver");
        closeLine();
    }
    openLine(settings);
    refuse_timer = true;
    sendBytes(hello_wire, 8);
    refuse_timer = false;
    require(! lineIsAlive(line) && ! finish_count && line->aborting, "assembly timer refusal did not close");
    closeLine();
}

static void tlsHelloSelectionAndOwnership(void)
{
    const uint32_t length   = makeHello(100, 100, false);
    const char    *settings = "{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
                              "\"cuts\":[[25,0,100],[50,0,100]]}";
    openLine(settings);
    on_payload = inject;
    sendBytes(hello_wire, length);
    require(writes == 4 && ! tunnelInputHasItem(fragmenter, line, true) && ! continuationPending(),
            "new payload lost its position behind the active hello suffix");
    advance(0);
    require(writes == 4 && checkOutputHello(100) == length + 10 && output_size == length + 13 &&
                memoryCompare(output + length + 10, "NEW", 3) == 0,
            "nested Payload overtook hello remainder");
    closeLine();

    static const uint32_t draws[] = {99, 49};
    random_draws                  = draws;
    random_count                  = ARRAY_SIZE(draws);
    random_index                  = 0;
    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"bypass_chance\":50,\"cuts\":[[2,0,50],[3,0,0],[4,0,100]]}");
    sendBytes(hello_wire, 3);
    sendBytes(hello_wire + 3, 5);
    sendBytes(hello_wire + 8, length - 8);
    require(random_index == ARRAY_SIZE(draws) && writes == 3 && checkOutputHello(100) == length + 10,
            "TLS probability decisions were resampled");
    closeLine();

    openLine("{\"mode\":\"timed\",\"duration-ms\":1,\"wait-for-est\":false,"
             "\"tls-hello-fragment\":true,\"cuts\":[[25,0,100]]}");
    sendBytes(hello_wire, 8);
    advance(2000); /* Scope ends; the latched hello still completes. */
    sendBytes(hello_wire + 8, length - 8);
    require(writes == 2 && checkOutputHello(100) == length + 5, "timed eligibility expiry canceled selected candidate");
    closeLine();

    openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
             "\"cuts\":[[25,5,100],[50,3,100]]}");
    sendBytes(hello_wire, 8);
    advance(4000);
    sendBytes(hello_wire + 8, length - 8);
    advance(4999);
    require(! writes, "assembly time consumed first cut delay");
    advance(1);
    require(writes == 1, "first cut delay did not start at completion");
    consumerPause();
    advance(10000);
    require(writes == 1 && source_paused && ! timerPending(), "second TLS cut ignored a consumer Pause");
    tunnelReleaseInput(next, line, true);
    settleJobs();
    require(writes == 3 && checkOutputHello(100) == length + 10 && ! source_paused,
            "second TLS cut stalled after Resume");
    requireTransparent();
    closeLine();

    defer_est = true;
    openLine(settings);
    consumerPause();
    sendBytes(hello_wire, length);
    require(! writes && state()->rewriting, "pre-Est ready hello not retained");
    consumerClose();
    require(! lineIsAlive(line) && ! writes && finish_count == 1, "pre-Est ready hello escaped Finish");
    closeLine();

    for (unsigned event = 0; event < 3; ++event)
    {
        openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
                 "\"cuts\":[[25,0,100],[50,5,100]]}");
        if (event == 2)
            on_payload = signalSourceClose;
        sendBytes(hello_wire, length);
        require(writes == 1 && (event == 2 || delayTimerPending()),
                "partial rewritten hello did not retain its next cut");
        if (event == 0)
            sourceClose();
        else if (event == 1)
            consumerClose();
        else
            tunnelReleaseInput(next, line, true);
        advance(10000);
        require(! lineIsAlive(line) && finish_count == 1 &&
                    (event == 1 ? writes == 1 : writes == 3 && checkOutputHello(100) == length + 10),
                "Finish lost a required fragment or wrote after consumer retirement");
        closeLine();
    }

    openLine(settings);
    consumerPause();
    on_resume  = inject;
    on_payload = resumeThenInject;
    sendBytes(hello_wire, length);
    require(! writes && source_paused, "TLS work escaped Pause");
    tunnelReleaseInput(next, line, true);
    settleJobs();
    require(writes == 5 && checkOutputHello(100) == length + 10 && output_size == length + 16 &&
                memoryCompare(output + length + 10, "NEWNEW", 6) == 0,
            "Resume reentry overtook ready hello");
    requireTransparent();
    closeLine();

    /* Earlier empty arrivals keep their boundaries ahead of a completed candidate. */
    defer_est = true;
    openLine("{\"mode\":\"counter\",\"count\":1024,\"tls-hello-fragment\":true,"
             "\"cuts\":[[25,0,100]]}");
    for (unsigned i = 0; i < 767; ++i)
        sendText("");
    sendBytes(hello_wire, length);
    require(lineIsAlive(line) && ! writes && tunnelInputBytes(fragmenter, line, true) == length && state()->rewriting,
            "pre-Est empty arrivals corrupted the candidate");
    sendText("");
    require(tunnelReceiverPayloadPending(fragmenter, line, true) && ! writes, "completed replacement lost its gate");
    tunnelDownstreamEst(fragmenter, line);
    settleJobs();
    require(writes == 770 && lengths[0] == 0 && lengths[766] == 0 && lengths[769] == 0 &&
                checkOutputHello(100) == length + 5,
            "earlier empty deliveries were lost or replayed");
    closeLine();

    /* A complete hello can release the header while the blocked trailing
     * suffix still has to fit in the hard WW budget. */
    openLine(settings);
    buffer_budget_t tight;
    bufferbudgetInit(&tight, (buffer_budget_cost_t) {.bytes = 100, .charge = kLinePayloadLimit});
    require(lineTryRebindBudget(previous, line, true, &tight, kLinePayloadLimit), "bind suffix budget");
    consumerPause();
    sendBytes(hello_wire, length);
    require(! lineIsAlive(line) && ! writes && ! finish_count && line->aborting, "blocked hello exceeded budget");
    bufferbudgetAssertEmpty(&tight);
    closeLine();
}

#if WW_HAVE_SPLICE
static void tlsHelloSplice(void)
{
    const uint32_t length = makeHello(1000, 1000, false);
    for (unsigned first = 1; first <= 2; ++first)
    {
        representation = first;
        /* Even a prefixed pipe has enough onward padding when the TLS
         * probe is bypassed. The original delivery can pass intact. */
        openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
                 "\"bypass_chance\":100,\"cuts\":[[250,0,100]]}");
        sbuf_t         *bypass   = input((const char *) hello_wire, length);
        const uintptr_t original = (uintptr_t) bypass;
        tunnelUpstreamPayload(fragmenter, line, bypass);
        require(writes == 1 && last_buffer == original && spliced[0] && output_size == length &&
                    ! memoryCompare(output, hello_wire, length),
                "untouched TLS bypass replaced or split the pipe");
        requireTransparent();
        closeLine();

        openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
                 "\"cuts\":[[250,0,100]]}");
        sendBytes(hello_wire, 3);
        representation = first == 1 ? 2 : 1;
        sendBytes(hello_wire + 3, length - 3);
        require(writes == 2 && ! spliced[0] && ! spliced[1] && checkOutputHello(1000) == length + 5,
                "mixed private-pipe hello failed");
        sbuf_t         *later    = input((const char *) hello_wire, length);
        const uintptr_t identity = (uintptr_t) later;
        tunnelUpstreamPayload(fragmenter, line, later);
        require(last_buffer == identity && spliced[2] && output_size == 2 * length + 5,
                "opaque post-hello pipe lost direct path");
        closeLine();
    }
    /* The next record is invalid after 45 valid bytes. Peeking exactly
     * through its header can use the pipe's prepend space. Unmodified
     * replay must restore enough headroom for the next tunnel. */
    discard makeHello(50, 40, false);
    hello_wire[45] = 23;
    for (representation = 1; representation <= 2; ++representation)
    {
        openLine("{\"mode\":\"counter\",\"count\":1,\"tls-hello-fragment\":true,"
                 "\"cuts\":[[25,0,100]]}");
        sendBytes(hello_wire, 50);
        require(output_size == 50 && ! memoryCompare(output, hello_wire, 50), "inspected pipe replay changed bytes");
        closeLine();
    }
    representation = 0;
}
#endif
int main(void)
{
    testSpliceInventoryInitialize(96);
    testCaseSet("streamfragmenter_test");
    GSTATE.flag_initialized = true;
    GSTATE.workers_count    = 1;
    GSTATE.line_close_timeout_ms = 600000;
    GSTATE.splice_disabled  = WW_HAVE_SPLICE == 0;
    master_pool_t *large = masterpoolCreateWithCapacity(8), *medium = masterpoolCreateWithCapacity(8),
                  *small = masterpoolCreateWithCapacity(8), *splice = masterpoolCreateWithCapacity(8),
                  *ios  = masterpoolCreateWithCapacity(8);
    buffer_pool_t *pool = bufferpoolCreate(large, medium, small, 4, 4096, 1024, 128, 4096, 4096);
    bufferpoolUpdateAllocationPaddings(pool, 96, 96, 96, 96);
    threadsafe_generic_pool_t *io_pool =
        threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(ios, sizeof(wio_t), 8);
    buffer_pool_t *pool_slots[2] = {pool, pool};
    GSTATE.shortcut_buffer_pools = pool_slots;
    GSTATE.shortcut_wios_pools   = &io_pool;
    loop                         = wloopCreate(0, pool, 0);
    atomicStoreExplicit(&loop->status, WLOOP_STATUS_RUNNING, memory_order_release);
    GSTATE.shortcut_loops = &loop;
    worker_t worker       = {.wid = 0, .buffer_pool = pool, .wios_pool = io_pool, .loop = loop};
    GSTATE.workers        = &worker;
    testWorkerBindWID(0);
    configuration();
#ifdef WW_FRAGMENTER_TEST_SPEED_LIMIT
    limitedEmptyArrival();
    limitedTimedArrivals();
#endif
    boundaries();
    timersAndFifo();
    blockedOutput();
    replayReblocks();
    competingClose();
    largeScheduledJob(false);
    largeScheduledJob(true);
    pauseAndReentry();
    limitsAndCleanup();
    activeLimits();
    lastWriteFeedback();
    delayedEst();
    tlsHelloFraming();
    tlsHelloFallbackAndBounds();
    tlsHelloDeadlineAndLifecycle();
    tlsHelloSelectionAndOwnership();
#if WW_HAVE_SPLICE
    tlsHelloSplice();
    for (representation = 1; representation <= 2; ++representation)
    {
#ifdef WW_FRAGMENTER_TEST_SPEED_LIMIT
        limitedEmptyArrival();
        limitedTimedArrivals();
#endif
        boundaries();
        timersAndFifo();
        pauseAndReentry();
        limitsAndCleanup();
        delayedEst();
        openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,0,100],[4,0,100]]}");
        sendText("abcdef");
        require(spliced[0] == (representation == 1) && spliced[1] && spliced[2],
                "fragmentation unnecessarily materialized pipe bodies");
        closeLine();
        openLine("{\"mode\":\"counter\",\"count\":1,\"cuts\":[[2,0,100],[4,0,100]]}");
        sbuf_t *buf = input("abcdef", 6);
        refuse_pipe = true;
        tunnelUpstreamPayload(fragmenter, line, buf);
        refuse_pipe = false;
        require(writes == 3 && ! spliced[0] && ! spliced[1] && ! strcmp(output, "abcdef"), "pipe allocation fallback");
        closeLine();
    }
#endif
    representation = 0;
    shutdownCleanup();
    wloopDestroy(&loop);
    testWorkerUnbindWID();
    threadsafegenericpoolDestroy(io_pool);
    bufferpoolDestroy(pool);
    master_pool_t *pools[] = {large, medium, small, splice, ios};
    for (size_t i = 0; i < ARRAY_SIZE(pools); ++i)
    {
        require(masterpoolGetCheckedOut(pools[i]) == 0, "buffer/pool leak");
        masterpoolMakeEmpty(pools[i]);
        masterpoolDestroy(pools[i]);
    }
    puts("streamfragmenter: passed");
    return 0;
}
