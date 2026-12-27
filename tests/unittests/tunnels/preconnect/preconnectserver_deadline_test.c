/*
 * Covers: first-byte admission, empty deliveries, deadline freshness and
 * expiry, nested payload admission, transparency, owner-ordered shutdown, and exact-line
 * Finish before/during Init and after transparent handoff.
 * CTest: waterwall.preconnectserver_deadline_unit
 */
#include "PreConnectServer/structure.h"
#include "fixtures/managed_lines.h"
#include "fixtures/worker_lines.h"
#include "test_assert.h"
#include "tunnel_dispatch.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static unsigned long long fake_now_us;
unsigned long long        __real_getHRTimeUs(void);
unsigned long long        __wrap_getHRTimeUs(void);
unsigned long long        __wrap_getHRTimeUs(void)
{
    return fake_now_us != 0 ? fake_now_us : __real_getHRTimeUs();
}

typedef struct deadline_fixture_s
{
    twf_worker_env_t env;
    tunnel_t        *prev, *server, *next;
    tunnel_chain_t  *chain;
    line_t          *line;
    unsigned         next_init, next_pause, next_payload, next_finish, prev_finish;
    unsigned         close_during_init;
    bool             reenter_during_init, resume_in_init;
    unsigned         next_resume;
} deadline_fixture_t;

static deadline_fixture_t *fixture;

static void ownerAbort(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l);
}

static void nextInit(tunnel_t *t, line_t *l)
{
    require(l == fixture->line, "wrong backend line");
    ++fixture->next_init;
    if (fixture->resume_in_init)
        tunnelNextUpstreamResume(fixture->prev, l);
    if (fixture->close_during_init == 1)
    {
        tunnelUpstreamPause(fixture->prev, l);
        require(lineIsAlive(l) && ! lineCanStartWork(l, fixture->prev), "owner loss did not wait for Init");
    }
    else if (fixture->close_during_init == 2)
    {
        tunnelCloseFrom(t, l);
        require(lineIsAlive(l) && fixture->prev_finish == 0, "backend Finish interrupted Init");
    }
    else if (fixture->reenter_during_init)
    {
        sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
        sbufSetLength(buf, 1);
        sbufGetMutablePtr(buf)[0] = 'y';
        tunnelNextUpstreamPayload(fixture->prev, l, buf);
        require(fixture->next_payload == 0, "nested input escaped the opening FIFO during Init");
    }
}

static void nextPause(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == fixture->line && fixture->next_init == 1 && (fixture->next_pause != 0 || fixture->next_payload == 0),
            "pending Pause must follow Init and precede the first payload");
    ++fixture->next_pause;
}

static void nextResume(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == fixture->line && fixture->next_init == 1 && fixture->next_pause >= 1 && fixture->next_payload == 4,
            "Resume interrupted the first payload or canceled the latched Pause during Init");
    ++fixture->next_resume;
}

static void nextPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    require(fixture->next_init == 1 && l == fixture->line, "payload before backend Init");
    if (fixture->reenter_during_init)
    {
        const bool first = fixture->next_payload == 0;
        require(sbufGetLength(buf) == (first ? 4U : 1U) && sbufGetRawPtr(buf)[0] == (first ? 'x' : 'y'),
                "nested input overtook the first payload");
    }
    fixture->next_payload += sbufGetLength(buf);
    lineReuseBuffer(l, buf);
}

static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(fixture->next_init == 1 && l == fixture->line, "Finish before backend Init");
    ++fixture->next_finish;
}

static void prevFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == fixture->line && fixture->prev_finish == 0, "duplicate or wrong frontend Finish");
    ++fixture->prev_finish;
}

static preconnectserver_tstate_t *state(void)
{
    return tunnelGetState(fixture->server);
}

static preconnectserver_lstate_t *lineState(void)
{
    return lineGetState(fixture->line, fixture->server);
}

static void setupLine(deadline_fixture_t *f, bool initialize)
{
    memoryZero(f, sizeof(*f));
    twfWorkerEnvSetup(&f->env, 65536, 0);
    fixture   = f;
    f->prev   = tunnelCreate(NULL, 0, 0);
    f->server = tunnelCreate(
        NULL, sizeof(preconnectserver_tstate_t) + sizeof(local_idle_table_t *), sizeof(preconnectserver_lstate_t));
    f->next = tunnelCreate(NULL, 0, 0);
    require(f->prev != NULL && f->server != NULL && f->next != NULL, "failed to create test tunnels");
    f->prev->fnPauseU        = ownerAbort;
    f->prev->fnFinishD       = prevFinish;
    f->server->fnInitU       = preconnectserverTunnelUpstreamInit;
    f->server->onLineCleanup = preconnectserverCleanup;
    f->server->fnPayloadU    = preconnectserverTunnelUpstreamPayload;
    f->server->fnPauseU      = preconnectserverTunnelUpstreamPause;
    f->next->fnInitU         = nextInit;
    f->next->fnPauseU        = nextPause;
    f->server->fnResumeU     = preconnectserverTunnelUpstreamResume;
    f->next->fnResumeU       = nextResume;
    f->next->fnPayloadU      = nextPayload;
    f->next->fnFinishU       = nextFinish;
    tunnelBind(f->prev, f->server);
    tunnelBind(f->server, f->next);
    tunnel_t *path[]                 = {f->prev, f->server, f->next};
    f->chain                         = twfChainCreate(path, ARRAY_SIZE(path), false);
    state()->initial_idle_timeout_ms = 30000;
    f->line                          = twfObservedLine(f->prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f->line), IP_PROTO_TCP);
    if (! initialize)
        return;
    tunnelNextUpstreamInit(f->prev, f->line);
    require(lineIsAlive(f->line) && ! lineState()->gate.opened && lineState()->idle_handle != NULL && f->next_init == 0,
            "server did not install its first-payload deadline");
}

static void setup(deadline_fixture_t *f)
{
    setupLine(f, true);
}

static void sendFirst(void)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(fixture->line));
    sbufSetLength(buf, 4);
    memorySet(sbufGetMutablePtr(buf), 'x', 4);
    tunnelNextUpstreamPayload(fixture->prev, fixture->line, buf);
}

static void sendEmpty(void)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(fixture->line));
    sbufSetLength(buf, 0);
    tunnelNextUpstreamPayload(fixture->prev, fixture->line, buf);
}

static void ownerClose(void)
{
    tunnelCloseFrom(fixture->prev, fixture->line);
}

static void teardown(void)
{
    deadline_fixture_t           *f       = fixture;
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    discard                       wloopCloseNormalAdmission(f->env.loop);
    wloopBeginQuiesce(f->env.loop);
    tunnelDispatchQuiesce(&f->env.worker);
    preconnectserverTunnelOnWorkerQuiesce(f->server, 0, context);
    if (lineIsAlive(f->line))
        ownerClose();
    wloopQuiesceNormalWork(f->env.loop);
    tunnelDispatchDrain(&f->env.worker);
    preconnectserverTunnelOnWorkerStop(f->server, 0, context);
    require(state()->waiting_lines[0] == NULL && lineState()->l == NULL && ! lineIsAlive(f->line),
            "server retained its waiting deadline or borrowed state");
    twfReleaseObservedLine(f->line);
    preconnectserverTunnelOnStop(f->server, context);
    twfChainDestroy(f->chain);
    preconnectserverTunnelDestroy(f->server, context);
    tunnelDestroy(f->prev);
    tunnelDestroy(f->next);
    fixture = NULL;
    twfWorkerEnvTeardown(&f->env);
}

static void testFirstPayload(bool late)
{
    deadline_fixture_t f;
    setup(&f);
    const uint64_t deadline = lineState()->idle_handle->expire_at_ms;
    fake_now_us             = (deadline - (late ? 0U : 1U)) * 1000U;
    sendFirst();
    fake_now_us = 0;
    require(localidletableGetItemCount(state()->waiting_lines[0]) == 0, "first payload retained its deadline");
    if (late)
        require(! lineIsAlive(f.line) && f.prev_finish == 1 && f.next_init == 0 && f.next_payload == 0 &&
                    f.next_finish == 0,
                "late first payload opened the backend before the sweep");
    else
        require(lineIsAlive(f.line) && f.next_init == 1 && f.next_payload == 4 &&
                    tunnelIsTransparentForLine(f.server, f.line),
                "on-time first payload did not open and handoff");
    teardown();
}

static void testEmptyBeforeFirstByte(void)
{
    deadline_fixture_t f;
    setup(&f);
    const uint64_t deadline = lineState()->idle_handle->expire_at_ms;
    tunnelNextUpstreamPause(f.prev, f.line);
    fake_now_us = (deadline - 1U) * 1000U;
    sendEmpty();
    require(lineIsAlive(f.line) && f.next_init == 0 && f.next_pause == 0 && ! lineState()->gate.opened &&
                lineState()->idle_handle != NULL && lineState()->idle_handle->expire_at_ms == deadline,
            "empty input opened the backend or changed the first-byte deadline");
    sendFirst();
    fake_now_us = 0;
    require(f.next_init == 1 && f.next_pause == 1 && f.next_payload == 4 &&
                tunnelIsTransparentForLine(f.server, f.line),
            "first bytes failed to open the backend and replay the pending Pause");
    teardown();
}

static void testStartupPressure(bool in_init)
{
    deadline_fixture_t f;
    setup(&f);
    f.resume_in_init = in_init;
    tunnelNextUpstreamPause(f.prev, f.line);
    tunnelNextUpstreamPause(f.prev, f.line);
    if (! in_init)
        tunnelNextUpstreamResume(f.prev, f.line);
    sendFirst();
    require(f.next_pause == in_init && f.next_resume == in_init && f.next_payload == 4,
            "wrong early pressure after opening");
    if (in_init)
    {
        tunnelNextUpstreamPause(f.prev, f.line);
        tunnelNextUpstreamPause(f.prev, f.line);
        tunnelNextUpstreamResume(f.prev, f.line);
        tunnelNextUpstreamResume(f.prev, f.line);
        require(f.next_pause == 3 && f.next_resume == 3, "transparent forwarding suppressed repeated pressure");
    }
    teardown();
}

static void testEmptyAtDeadline(void)
{
    deadline_fixture_t f;
    setup(&f);
    fake_now_us = lineState()->idle_handle->expire_at_ms * 1000U;
    sendEmpty();
    fake_now_us = 0;
    require(! lineIsAlive(f.line) && f.prev_finish == 1 && f.next_init == 0 && f.next_finish == 0,
            "empty input at the deadline must close only the frontend");
    teardown();
}

static void testFreshDeadlineOnExistingTable(void)
{
    deadline_fixture_t f;
    setupLine(&f, false);
    state()->waiting_lines[0]        = localIdleTableCreate(f.env.loop);
    state()->initial_idle_timeout_ms = 25;
    /* A long callback left the owner loop's cached time older than the entire wait. */
    fake_now_us = wloopNowLoopRunTime(f.env.loop) + 35000U;
    tunnelNextUpstreamInit(f.prev, f.line);
    require(lineState()->idle_handle != NULL &&
                lineState()->idle_handle->expire_at_ms == fake_now_us / 1000U + state()->initial_idle_timeout_ms,
            "first-byte timeout started from a stale loop timestamp");
    sendFirst();
    fake_now_us = 0;
    require(f.next_init == 1 && f.next_payload == 4, "stale loop time rejected immediate first bytes");
    teardown();
}

static void testOpeningReentry(void)
{
    deadline_fixture_t f;
    setup(&f);
    f.reenter_during_init = true;
    sendFirst();
    require(lineIsAlive(f.line) && f.next_payload == 5 && tunnelIsTransparentForLine(f.server, f.line),
            "nested input failed to cross the transparent handoff");
    teardown();
}

static void testNaturalExpiry(void)
{
    deadline_fixture_t f;
    setup(&f);
    local_idle_table_t *table    = state()->waiting_lines[0];
    const uint64_t      deadline = lineState()->idle_handle->expire_at_ms;
    sendEmpty();
    localidletableTestSetNowMS(table, deadline);
    localidletableTestRunExpiry(table);
    require(! lineIsAlive(f.line) && f.prev_finish == 1 && f.next_init == 0 && localidletableGetItemCount(table) == 0,
            "natural expiry did not settle the waiting line");
    teardown();
}

static void testServerDrainsBeforeOwner(void)
{
    deadline_fixture_t f;
    setup(&f);
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    require(wloopCloseNormalAdmission(f.env.loop), "could not request server stop");
    wloopBeginQuiesce(f.env.loop);
    tunnelDispatchQuiesce(&f.env.worker);
    preconnectserverTunnelOnWorkerQuiesce(f.server, 0, context);
    wloopQuiesceNormalWork(f.env.loop);
    tunnelDispatchDrain(&f.env.worker);
    require(localidletableTestIsQuiesced(state()->waiting_lines[0]), "waiting timer survived quiescence");
    preconnectserverTunnelOnWorkerStop(f.server, 0, context);
    require(! lineIsAlive(f.line) && lineState()->idle_handle == NULL && state()->waiting_lines[0] == NULL &&
                f.prev_finish == 0 && f.next_init == 0,
            "server drain did not settle the waiting line through its owner");
    teardown();
}

static void testLateInit(bool have_table)
{
    deadline_fixture_t f;
    setupLine(&f, have_table);
    if (have_table)
    {
        ownerClose();
        twfReleaseObservedLine(f.line);
        f.line = twfObservedLine(f.prev);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.line), IP_PROTO_TCP);
    }
    require(wloopCloseNormalAdmission(f.env.loop), "could not request stop before Init");
    tunnelNextUpstreamInit(f.prev, f.line);
    require(lineIsAlive(f.line) && f.prev_finish == 0 && f.next_init == 0 && ! lineState()->gate.opened &&
                lineState()->idle_handle != NULL && ! wloopIsQuiescing(f.env.loop),
            "stop request revoked a waiting Init before the owner quiesced");
    teardown();
}

static void testLateFirstPayload(bool after_drain)
{
    deadline_fixture_t f;
    setup(&f);
    require(wloopCloseNormalAdmission(f.env.loop), "could not request stop before payload");
    if (after_drain)
    {
        const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
        wloopBeginQuiesce(f.env.loop);
        tunnelDispatchQuiesce(&f.env.worker);
        preconnectserverTunnelOnWorkerQuiesce(f.server, 0, context);
        wloopQuiesceNormalWork(f.env.loop);
        tunnelDispatchDrain(&f.env.worker);
        preconnectserverTunnelOnWorkerStop(f.server, 0, context);
        require(! lineIsAlive(f.line) && lineState()->idle_handle == NULL && f.prev_finish == 0 && f.next_init == 0,
                "worker drain did not finish its waiting line through the owner");
    }
    else
    {
        sendFirst();
        require(lineIsAlive(f.line) && f.prev_finish == 0 && f.next_init == 1 && f.next_payload == 4,
                "stop request revoked the final normal turn's first payload");
    }
    teardown();
}

static void testCloseBoundary(unsigned boundary, bool from_backend)
{
    deadline_fixture_t f;
    setup(&f);
    if (boundary == 0)
    {
        ownerClose();
        require(f.next_init == 0 && f.next_finish == 0 && f.prev_finish == 0,
                "waiting close notified an uninitialized backend or reflected Finish");
    }
    else if (boundary == 1)
    {
        f.close_during_init = from_backend ? 2U : 1U;
        sendFirst();
        require(f.next_init == 1 && f.next_payload == (from_backend ? 0U : 4U) &&
                    f.next_finish == (from_backend ? 0U : 1U) && f.prev_finish == (from_backend ? 1U : 0U),
                "Init close broke admitted replay or reflected/duplicated Finish");
    }
    else
    {
        sendFirst();
        require(tunnelIsTransparentForLine(f.server, f.line), "first payload did not handoff the retired server slot");
        if (from_backend)
            tunnelCloseFrom(f.next, f.line);
        else
            ownerClose();
        require(f.next_init == 1 && f.next_payload == 4 && f.next_finish == (from_backend ? 0U : 1U) &&
                    f.prev_finish == (from_backend ? 1U : 0U),
                "transparent close lost its initialized direction or reflected Finish");
    }
    require(! lineIsAlive(f.line) && lineState()->l == NULL &&
                localidletableGetItemCount(state()->waiting_lines[0]) == 0,
            "close returned with a live owner, retired state, or deadline");
    teardown();
}

static void testRejectedInit(bool quiescing)
{
    deadline_fixture_t f;
    setupLine(&f, false);
    if (quiescing)
    {
        require(wloopCloseNormalAdmission(f.env.loop), "could not close server admission");
        wloopBeginQuiesce(f.env.loop);
    }
    else
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.line), IP_PROTO_UDP);
    tunnelNextUpstreamInit(f.prev, f.line);
    if (quiescing)
    {
        tunnelDispatchQuiesce(&f.env.worker);
        tunnelDispatchDrain(&f.env.worker);
        ownerClose();
    }
    require(! lineIsAlive(f.line) && f.prev_finish == ! quiescing && f.next_init == 0 &&
                state()->waiting_lines[0] == NULL,
            "refused Init left an expiry item or opened a backend");
    teardown();
}

int main(void)
{
    testCaseSet("preconnectserver_deadline_test");

    testRejectedInit(false);
    testRejectedInit(true);
    testFirstPayload(false);
    testFirstPayload(true);
    testEmptyBeforeFirstByte();
    testStartupPressure(false);
    testStartupPressure(true);
    testEmptyAtDeadline();
    testFreshDeadlineOnExistingTable();
    testOpeningReentry();
    testNaturalExpiry();
    testServerDrainsBeforeOwner();
    testLateInit(false);
    testLateInit(true);
    testLateFirstPayload(false);
    testLateFirstPayload(true);
    testCloseBoundary(0, false);
    testCloseBoundary(1, false);
    testCloseBoundary(1, true);
    testCloseBoundary(2, false);
    testCloseBoundary(2, true);

    puts("PreConnectServer deadline tests passed");
    return 0;
}
