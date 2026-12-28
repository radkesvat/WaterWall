/*
 * Covers: connectionfisherserver est reentry; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: payload
 * CTest: waterwall.connectionfisherserver_est_reentry_unit
 */
#include "ConnectionFisherServer/structure.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "tunnel_flow_advanced.h"

typedef struct fixture_s
{
    twf_worker_env_t env;
    tunnel_chain_t  *chain;
    twf_trace_t      trace;
    tunnel_t        *server, *prev, *next;
    line_t          *line;
    unsigned         inits, ests, replies, bodies, finishes;
    bool             paused_at_init;
    bool             close_on_est, nested_reply, nested_est, close_on_init;
    bool             submit_at_init, resume_on_init, nested_pause, finish_on_pause;
    char             body[32];
    size_t           body_len;
} fixture_t;
static fixture_t f;

static sbuf_t *payload(const char *text)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(f.env.pool);
    sbufWrite(buf, text, (uint32_t) strlen(text));
    sbufSetLength(buf, (uint32_t) strlen(text));
    return buf;
}
static void ownerFinish(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(lineIsAlive(l), "retired owner received Finish");
    ++f.finishes;
}
static void onEst(tunnel_t *t, line_t *l)
{
    discard t;
    ++f.ests;
    twfRequire(tunnelIsTransparentForLine(f.server, l) && (f.finish_on_pause || f.body_len != 0),
               "Est overtook accepted replay");
    if (f.close_on_est)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    if (f.nested_est)
        tunnelUpstreamPayload(f.server, l, payload("C"));
}
static input_result_t onReply(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    twfRequire(sbufGetLength(buf) == 5 && memcmp(sbufGetRawPtr(buf), "FISH!", 5) == 0, "probe reply changed");
    ++f.replies;
    lineReuseBuffer(l, buf);
    if (f.nested_reply)
        tunnelUpstreamPayload(f.server, l, payload("B"));
    return kInputReady;
}
static void onInit(tunnel_t *t, line_t *l)
{
    discard t;
    ++f.inits;
    twfRequire(tunnelIsEnabledForLine(f.server, l), "server retired before Init completed");
    if (f.submit_at_init)
    {
        tunnelUpstreamPayload(f.server, l, payload("B"));
        tunnelUpstreamPayload(f.server, l, payload("X"));
        twfRequire(lineCanStartWork(l, f.server) && ! f.bodies, "input interrupted the original Init");
        return;
    }
    f.paused_at_init = tunnelConsumerPaused(t, l, false);
    if (f.resume_on_init)
        tunnelReleaseDownstreamInput(f.prev, l);
    if (f.paused_at_init && f.nested_pause)
        tunnelUpstreamPayload(f.server, l, payload("P"));
    if (f.paused_at_init && f.finish_on_pause)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    if (f.close_on_init)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    tunnelPrevDownstreamEst(t, l);
    tunnelPrevDownstreamEst(t, l);
    twfRequire(f.ests == 0, "Est interrupted Init");
}
static input_result_t onBody(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    size_t  n = sbufGetLength(buf);
    twfRequire(f.body_len + n < sizeof(f.body), "body fixture overflow");
    memoryCopy(f.body + f.body_len, sbufGetRawPtr(buf), n);
    f.body_len += n;
    ++f.bodies;
    lineReuseBuffer(l, buf);
    return kInputReady;
}
static void setup(void)
{
    memoryZero(&f, sizeof(f));
    twfWorkerEnvSetup(&f.env, 8192, 0);
    f.server = connectionfisherserverTunnelCreate(NULL);
    f.prev   = twfCreatePrevTunnel(&f.trace);
    f.next   = twfCreateNextTunnel(&f.trace);
    tunnelBind(f.prev, f.server);
    tunnelBind(f.server, f.next);
    f.prev->fnEstD        = onEst;
    f.prev->fnPayloadD    = onReply;
    f.prev->fnFinishD     = ownerFinish;
    f.next->fnInitU       = onInit;
    f.next->fnPayloadU                    = onBody;
    tunnel_t *path[]                      = {f.prev, f.server, f.next};
    f.chain                               = twfChainCreate(path, ARRAY_SIZE(path), false);
    f.line                                = twfObservedLine(f.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(f.prev, f.line);
}
static void teardown(void)
{
    if (lineIsAlive(f.line))
    {
        tunnelCloseFrom(f.prev, f.line);
    }
    twfRequireLineStateZeroed(f.line, f.server, "server state survived close");
    twfRequire(twfLineRefCount(f.line) == 1, "server line reference leaked");
    twfReleaseObservedLine(f.line);
    twfChainDestroy(f.chain);
    tunnelDestroy(f.next);
    tunnelDestroy(f.server);
    tunnelDestroy(f.prev);
    twfWorkerEnvTeardown(&f.env);
}
int main(void)
{
    twfSetCase("bare probe and empty input open no service on a losing candidate");
    setup();
    tunnelNextUpstreamPayload(f.prev, f.line, payload("FISH?"));
    tunnelNextUpstreamPayload(f.prev, f.line, payload(""));
    twfRequire(f.replies == 1 && ! f.inits && ! f.bodies, "losing probe opened a service or waited for Est");
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(! f.inits && ! f.finishes, "loser cleanup started or reflected a service");
    teardown();
    twfSetCase("Fisher server publishes continuing state and oldest body before reply/Init Est reentry");
    for (unsigned coalesced = 0; coalesced < 2; ++coalesced)
    {
        setup();
        f.nested_reply = coalesced != 0;
        f.nested_est   = true;
        tunnelUpstreamPayload(f.server, f.line, payload(coalesced ? "FISH?A" : "FISH?"));
        if (! coalesced)
            tunnelUpstreamPayload(f.server, f.line, payload("A"));
        twfRequire(f.inits == 1 && f.ests == 2 && f.replies == 1, "repeated Init Est did not forward");
        twfRequire(strcmp(f.body, coalesced ? "ABCC" : "ACC") == 0, "nested application input overtook older body");
        twfRequire(tunnelIsTransparentForLine(f.server, f.line), "completed server remained active");
        twfRequireLineStateZeroed(f.line, f.server, "transparent server retained state");
        tunnelDownstreamEst(f.server, f.line);
        twfRequire(f.ests == 3, "transparent server suppressed later Est");
        teardown();
    }
    twfSetCase("Fisher server Init/Est close releases retained body and stops callbacks");
    for (unsigned mode = 0; mode < 2; ++mode)
    {
        setup();
        f.close_on_est  = mode == 0;
        f.close_on_init = mode != 0;
        tunnelUpstreamPayload(f.server, f.line, payload("FISH?A"));
        twfRequire(! lineIsAlive(f.line) && f.bodies == (mode == 0) && f.ests == (mode == 0) &&
                       f.finishes == (mode != 0),
                   "Init/Est close lost admitted output or reflected Finish");
        teardown();
    }
    twfSetCase("Fisher server hands off queued input behind the first body");
    setup();
    f.submit_at_init = true;
    tunnelUpstreamPayload(f.server, f.line, payload("FISH?A"));
    twfRequire(tunnelIsTransparentForLine(f.server, f.line) && f.bodies == 3 && ! f.finishes &&
                   strcmp(f.body, "ABX") == 0,
               "queued input overtook the original body or was lost at handoff");
    teardown();
    twfSetCase("Fisher backend inherits the current reply hold at Init");
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        setup();
        tunnelHoldPressure(f.prev, f.line, false);
        tunnelHoldPressure(f.prev, f.line, false);
        twfRequire(tunnelConsumerPaused(f.server, f.line, false) && ! f.inits, "early hold opened the backend");
        f.nested_pause = mode == 0;
        if (mode == 1)
            tunnelReleaseDownstreamInput(f.prev, f.line);
        f.resume_on_init = mode == 2;
        tunnelUpstreamPayload(f.server, f.line, payload("FISH?A"));
        twfRequire(f.paused_at_init == (mode != 1) && tunnelConsumerPaused(f.next, f.line, false) == (mode == 0),
                   "wrong level at Init or after release");
        twfRequire(strcmp(f.body, mode == 0 ? "AP" : "A") == 0,
                   "input submitted during Init overtook the original body");
        twfRequire(tunnelIsTransparentForLine(f.server, f.line), "hold prevented transparent handoff");
        for (unsigned repeat = 0; repeat < 2; ++repeat)
        {
            tunnelHoldPressure(f.prev, f.line, false);
            tunnelHoldPressure(f.next, f.line, true);
        }
        twfRequire(tunnelConsumerPaused(f.next, f.line, false) && tunnelConsumerPaused(f.prev, f.line, true),
                   "handoff lost a directional hold");
        tunnelReleaseDownstreamInput(f.prev, f.line);
        twfRequire(! tunnelConsumerPaused(f.next, f.line, false) && tunnelConsumerPaused(f.prev, f.line, true),
                   "releasing reply pressure also released uploads");
        tunnelReleaseUpstreamInput(f.next, f.line);
        twfRequire(! tunnelConsumerPaused(f.prev, f.line, true), "repeated upload hold did not clear");
        teardown();
    }
    twfSetCase("Fisher server releases retained first body when a paused backend closes during Init");
    setup();
    f.finish_on_pause = true;
    tunnelHoldPressure(f.prev, f.line, false);
    tunnelUpstreamPayload(f.server, f.line, payload("FISH?A"));
    twfRequire(! lineIsAlive(f.line) && f.bodies == 0 && f.finishes == 1,
               "backend Finish during a held Init delivered body to a retired receiver");
    twfRequireLineStateZeroed(f.line, f.server, "borrowed Finish retained server state");
    teardown();
    puts("connectionfisherserver_est_reentry_test: all cases passed");
    return 0;
}
