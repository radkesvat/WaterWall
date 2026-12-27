/*
 * Covers: softiplimiter est ordering; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: testInitialOrder, testQueuedIdentity, testStartupPressure
 * CTest: waterwall.softiplimiter_est_ordering_unit
 */
#include "SoftIpLimiter/structure.h"
#include "fixtures/protocols/protocol_est_ordering_fixture.h"

sbuf_t *__real_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict first, sbuf_t *restrict second);
sbuf_t *__wrap_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict first, sbuf_t *restrict second);

sbuf_t *__wrap_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict first, sbuf_t *restrict second)
{
    sbuf_t *merged = __real_sbufAppendMerge(pool, first, second);
    /* BufferPool's internal recycle bypasses the external reuse wrapper. */
    twfLedgerForget(g_twf_buffers.live, &g_twf_buffers.live_count, second);
    if (! twfLedgerContains(g_twf_buffers.recycled, g_twf_buffers.recycled_count, second))
        twfLedgerRemember(g_twf_buffers.recycled, &g_twf_buffers.recycled_count, second, "too many merged buffers");
    if (merged != first)
    {
        twfLedgerForget(g_twf_buffers.live, &g_twf_buffers.live_count, first);
        if (! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, merged))
            twfTrackAcquired(merged);
    }
    return merged;
}

static void initEst(est_fixture_t *f, line_t *l)
{
    tunnelPrevDownstreamEst(f->next, l);
    tunnelPrevDownstreamEst(f->next, l);
    twfRequire(f->est_count == 0, "Est interrupted the upstream traversal");
}

static void nestedInput(est_fixture_t *f, line_t *l)
{
    f->on_est = NULL;
    twfRequire(f->up_len == 18 && f->up[17] == 'A', "Est did not arrive between the original and queued input");
    tunnelUpstreamPayload(f->node, l, estBytes(l, "B", 1));
    tunnelDownstreamPause(f->node, l);
}

static void nestedAfterFirst(est_fixture_t *f, line_t *l)
{
    f->on_up = NULL;
    tunnelUpstreamPayload(f->node, l, estBytes(l, "C", 1));
}

static void closeFromEst(est_fixture_t *f, line_t *l)
{
    tunnelCloseFrom(f->prev, l);
}

static void ownerLoss(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l);
}

static void setup(est_fixture_t *f)
{
    estFixtureSetup(f, sizeof(softiplimiter_tstate_t), sizeof(softiplimiter_lstate_t));
    f->node->fnInitU    = softiplimiterTunnelUpstreamInit;
    f->node->fnPayloadU = softiplimiterTunnelUpstreamPayload;
    f->node->fnPayloadD = softiplimiterTunnelDownstreamPayload;
    f->node->fnPauseU   = softiplimiterTunnelUpstreamPause;
    f->node->fnResumeU  = softiplimiterTunnelUpstreamResume;
    f->node->onLineCleanup = softiplimiterCleanup;
    f->prev->fnPauseU   = ownerLoss;
}

static void testInitialOrder(bool passthrough, bool close)
{
    est_fixture_t f;
    setup(&f);
    softiplimiter_tstate_t *ts = tunnelGetState(f.node);
    twfRequire(softiplimiterTunnelstateInitialize(ts), "SoftIpLimiter table initialization");
    ts->identifier_mode               = kSoftIpLimiterIdentifierVless;
    ts->identification_failure_action = kSoftIpLimiterIdentificationFailurePassthrough;
    ts->simultaneous_user_limit       = 1;
    ts->tolerance_ms                  = 60000;
    addresscontextSetIpAddress(lineGetSourceAddressContext(f.line), "192.0.2.1");
    f.on_init = initEst;
    f.on_est  = close ? closeFromEst : nestedInput;
    f.on_up   = nestedAfterFirst;
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(f.line), kAddressContextTransportBoth);
    tunnelNextUpstreamInit(f.prev, f.line);
    uint8_t input[18] = {0};
    memorySet(input + 1, 0x42, 16);
    input[0]  = passthrough ? 1 : 0;
    input[17] = 'A';
    tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, input, sizeof(input)));
    twfRequire(f.init_count == 1 && f.est_count == (close ? 1U : 2U), "incorrect repeated Est delivery");
    if (close)
        twfRequire(f.up_len == sizeof(input) + 1 && f.up[sizeof(input)] == 'C' && f.up_finish_count == 1,
                   "owner close lost already admitted input or misdirected Finish");
    else
    {
        twfRequire(f.up_len == sizeof(input) + 2 && memoryCompare(f.up, input, sizeof(input)) == 0 &&
                       memoryCompare(f.up + sizeof(input), "CB", 2) == 0,
                   "SoftIpLimiter nested Est input overtook original identity replay");
        tunnelCloseFrom(f.prev, f.line);
    }
    twfRequireLineStateZeroed(f.line, f.node, "SoftIpLimiter retained state after Finish");
    twfRequire(softiplimiter_identity_map_t_is_empty(&ts->table), "identity admission survived cleanup");
    softiplimiterTunnelstateDestroy(ts);
    estFixtureDestroy(&f);
}

static bool expect_admitted, expect_overflow;

static void queueDuringInit(est_fixture_t *f, line_t *l)
{
    sbuf_t *retained = twfTrackAcquired(sbufCreateWithPadding((expect_overflow ? 9U : 7U) << 20, 64));
    sbufSetLength(retained, 1);
    sbufWrite(retained, "B", 1);
    tunnelUpstreamPayload(f->node, l, retained);
    twfRequire(f->up_len == 0 && (expect_overflow ? ! lineCanStartWork(l, f->node) : lineRunnableEventCount(l) == 1),
               "queued input interrupted identity admission or missed its limit");
    softiplimiter_lstate_t *ls = lineGetState(l, f->node);
    softiplimiter_tstate_t *ts = tunnelGetState(f->node);
    twfRequire(ls->admitted == expect_admitted && softiplimiter_identity_map_t_is_empty(&ts->table) != expect_admitted,
               "queued input changed identity reservation");
}

static void testQueuedIdentity(bool passthrough, bool overflow)
{
    est_fixture_t f;
    setup(&f);
    softiplimiter_tstate_t *ts = tunnelGetState(f.node);
    twfRequire(softiplimiterTunnelstateInitialize(ts), "SoftIpLimiter table initialization");
    ts->identifier_mode               = kSoftIpLimiterIdentifierVless;
    ts->identification_failure_action = kSoftIpLimiterIdentificationFailurePassthrough;
    ts->simultaneous_user_limit       = 1;
    ts->tolerance_ms                  = 60000;
    addresscontextSetIpAddress(lineGetSourceAddressContext(f.line), "192.0.2.1");
    expect_admitted = ! passthrough;
    expect_overflow = overflow;
    f.on_init       = queueDuringInit;
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(f.line), kAddressContextTransportBoth);
    tunnelNextUpstreamInit(f.prev, f.line);
    uint8_t input[18] = {0};
    memorySet(input + 1, 0x42, 16);
    input[0]  = passthrough ? 1 : 0;
    input[17] = 'A';
    tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, input, sizeof(input)));
    if (overflow)
        twfRequire(! lineIsAlive(f.line) && f.up_len == 0, "identity tail escaped after dispatch overflow");
    else
    {
        twfRequire(f.up_len == sizeof(input) + 1 && memoryCompare(f.up, input, sizeof(input)) == 0 &&
                       f.up[sizeof(input)] == 'B',
                   "large queued input overtook the identity");
        tunnelCloseFrom(f.prev, f.line);
    }
    twfRequire(softiplimiter_identity_map_t_is_empty(&ts->table), "identity admission survived cleanup");
    softiplimiterTunnelstateDestroy(ts);
    twfRequireLineStateZeroed(f.line, f.node, "queued identity retained state");
    estFixtureDestroy(&f);
}

typedef enum startup_pressure_action_e
{
    kPressureRetained,
    kPressureCanceledBeforeInit,
    kPressureRenewedBeforeInit,
    kPressureResumeInInit,
    kPressurePauseInInit,
    kPressurePauseResumeInInit,
    kPressureResumePauseInInit,
    kPressureNestedPayload,
    kPressureCloseInPause,
    kPressureFinishInPause,
    kPressureCloseInInit,
    kPressureFinishInInit
} startup_pressure_action_t;

static startup_pressure_action_t pressure_action;
static char                      pressure_trace[32];
static size_t                    pressure_trace_length;

static void pressureTrace(char event)
{
    twfRequire(pressure_trace_length + 1 < sizeof(pressure_trace), "SoftIpLimiter pressure trace overflow");
    pressure_trace[pressure_trace_length++] = event;
    pressure_trace[pressure_trace_length]   = '\0';
}

static void pressureInit(est_fixture_t *f, line_t *l)
{
    pressureTrace('I');
    switch (pressure_action)
    {
    case kPressureResumeInInit:
        tunnelUpstreamResume(f->node, l);
        break;
    case kPressurePauseInInit:
        tunnelUpstreamPause(f->node, l);
        break;
    case kPressurePauseResumeInInit:
        tunnelUpstreamPause(f->node, l);
        tunnelUpstreamResume(f->node, l);
        break;
    case kPressureResumePauseInInit:
        tunnelUpstreamResume(f->node, l);
        tunnelUpstreamPause(f->node, l);
        break;
    case kPressureCloseInInit:
        tunnelCloseFrom(f->next, l);
        break;
    case kPressureFinishInInit:
        tunnelUpstreamPause(f->prev, l);
        break;
    default:
        break;
    }
}

static void pressurePause(tunnel_t *t, line_t *l)
{
    est_fixture_t *f = estContext(t);
    pressureTrace('U');
    if (pressure_action == kPressureNestedPayload || pressure_action == kPressureCloseInPause ||
        pressure_action == kPressureFinishInPause)
    {
        twfRequire(((softiplimiter_lstate_t *) lineGetState(l, f->node))->gate.opened,
                   "SoftIpLimiter sent Pause before opening");
        tunnelUpstreamPayload(f->node, l, estBytes(l, "B", 1));
    }
    if (pressure_action == kPressureCloseInPause)
        tunnelCloseFrom(f->next, l);
    else if (pressure_action == kPressureFinishInPause)
        tunnelUpstreamPause(f->prev, l);
}

static void pressureResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    pressureTrace('R');
}

static void pressurePayload(est_fixture_t *f, line_t *l)
{
    pressureTrace('P');
    if (pressure_action == kPressureNestedPayload && pressure_trace_length == 3)
        tunnelUpstreamPayload(f->node, l, estBytes(l, "C", 1));
}

static void testStartupPressure(bool passthrough, startup_pressure_action_t action, const char *expected)
{
    est_fixture_t f;
    setup(&f);
    softiplimiter_tstate_t *ts = tunnelGetState(f.node);
    twfRequire(softiplimiterTunnelstateInitialize(ts), "SoftIpLimiter pressure table initialization");
    ts->identifier_mode               = kSoftIpLimiterIdentifierTrojan;
    ts->identification_failure_action = kSoftIpLimiterIdentificationFailurePassthrough;
    ts->simultaneous_user_limit       = 1;
    ts->tolerance_ms                  = 60000;
    addresscontextSetIpAddress(lineGetSourceAddressContext(f.line), "192.0.2.1");
    f.next->fnPauseU      = pressurePause;
    f.next->fnResumeU     = pressureResume;
    f.on_init             = pressureInit;
    f.on_up               = pressurePayload;
    pressure_action       = action;
    pressure_trace_length = 0;
    pressure_trace[0]     = '\0';
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(f.line), kAddressContextTransportBoth);
    tunnelNextUpstreamInit(f.prev, f.line);

    char input[] = "0123456789abcdef0123456789abcdef0123456789abcdef01234567\r\nA";
    if (passthrough)
        input[8] = 'x';
    tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, input, 8));
    tunnelUpstreamPause(f.node, f.line);
    tunnelUpstreamPause(f.node, f.line);
    if (action == kPressureCanceledBeforeInit || action == kPressureRenewedBeforeInit)
        tunnelUpstreamResume(f.node, f.line);
    if (action == kPressureRenewedBeforeInit)
        tunnelUpstreamPause(f.node, f.line);
    twfRequire(f.init_count == 0 && pressure_trace_length == 0 && f.up_len == 0,
               "SoftIpLimiter notified an uninitialized next branch");
    tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, input + 8, sizeof(input) - 9));
    twfRequireEqualText(pressure_trace, expected, "SoftIpLimiter pressure trace");
    twfRequire(f.init_count == 1, "SoftIpLimiter admitted the wrong number of successors");

    const bool closed   = action == kPressureCloseInPause || action == kPressureCloseInInit;
    const bool finished = action == kPressureFinishInPause || action == kPressureFinishInInit;
    if (closed || finished)
    {
        const size_t admitted = closed ? 0 : sizeof(input) - 1 + (action == kPressureFinishInPause);
        twfRequire(! lineIsAlive(f.line) && f.up_len == admitted,
                   "SoftIpLimiter lost accepted bytes or forwarded to a retired receiver");
        twfRequire(f.up_finish_count == (unsigned) finished && f.down_finish_count == (unsigned) closed,
                   "SoftIpLimiter reflected startup Finish toward its sender");
    }
    else
    {
        const bool nested = action == kPressureNestedPayload;
        twfRequire(f.up_len == sizeof(input) - 1 + (nested ? 2 : 0) &&
                       memoryCompare(f.up, input, sizeof(input) - 1) == 0 &&
                       (! nested || memoryCompare(f.up + sizeof(input) - 1, "BC", 2) == 0),
                   "SoftIpLimiter pending Pause changed startup FIFO ordering");
        softiplimiter_lstate_t *ls = lineGetState(f.line, f.node);
        twfRequire(ls->admitted == ! passthrough && ls->gate.opened && ! ls->gate.pause_latched,
                   "SoftIpLimiter retained startup state after pressure replay");
        pressure_action       = kPressureRetained;
        pressure_trace_length = 0;
        tunnelUpstreamPause(f.node, f.line);
        tunnelUpstreamPause(f.node, f.line);
        tunnelUpstreamResume(f.node, f.line);
        tunnelUpstreamResume(f.node, f.line);
        twfRequire(stringCompare(pressure_trace, "UURR") == 0,
                   "SoftIpLimiter suppressed established repeated pressure notifications");
        tunnelCloseFrom(f.prev, f.line);
    }
    twfRequireLineStateZeroed(f.line, f.node, "SoftIpLimiter retained state after pressure Finish");
    twfRequire(softiplimiter_identity_map_t_is_empty(&ts->table), "identity admission survived cleanup");
    softiplimiterTunnelstateDestroy(ts);
    estFixtureDestroy(&f);
}

int main(void)
{
    twfSetCase("queued input during identity admission");
    testQueuedIdentity(false, false);
    testQueuedIdentity(true, false);
    testQueuedIdentity(false, true);
    twfSetCase("repeated Est and owner loss");
    testInitialOrder(false, false);
    testInitialOrder(true, false);
    testInitialOrder(false, true);
    testInitialOrder(true, true);
    twfSetCase("startup pressure");
    for (unsigned passthrough = 0; passthrough < 2; ++passthrough)
    {
        testStartupPressure(passthrough, kPressureRetained, "IUP");
        testStartupPressure(passthrough, kPressureCanceledBeforeInit, "IP");
        testStartupPressure(passthrough, kPressureRenewedBeforeInit, "IUP");
        testStartupPressure(passthrough, kPressureResumeInInit, "IUPR");
        testStartupPressure(passthrough, kPressurePauseInInit, "IUPU");
        testStartupPressure(passthrough, kPressurePauseResumeInInit, "IUPUR");
        testStartupPressure(passthrough, kPressureResumePauseInInit, "IUPRU");
        testStartupPressure(passthrough, kPressureNestedPayload, "IUPPP");
        testStartupPressure(passthrough, kPressureCloseInPause, "IU");
        testStartupPressure(passthrough, kPressureFinishInPause, "IUPRP");
        testStartupPressure(passthrough, kPressureCloseInInit, "I");
        // The source closes during Init. The saved Pause never crossed
        // this edge, so neither pressure nor withdrawal reaches next.
        testStartupPressure(passthrough, kPressureFinishInInit, "IP");
    }
    return 0;
}
