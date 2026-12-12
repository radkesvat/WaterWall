/*
 * Covers: first-byte admission, empty deliveries, deadline freshness and
 * expiry, nested payload admission, bypass, owner-ordered shutdown, and exact-line
 * synchronous Finish before/during Init and after permanent bypass.
 * CTest: waterwall.preconnectserver_deadline_unit
 */
#include "PreConnectServer/structure.h"
#include "fixtures/worker_lines.h"
#include "test_assert.h"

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
    bool             reenter_during_init;
} deadline_fixture_t;

static deadline_fixture_t *fixture;

static void nextInit(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == fixture->line, "wrong backend line");
    ++fixture->next_init;
    if (fixture->close_during_init == 1)
    {
        tunnelNextUpStreamFinish(fixture->prev, l);
        require(lineIsAlive(l), "server destroyed a borrowed line during Init");
        lineDestroy(l);
    }
    else if (fixture->close_during_init == 2)
    {
        tunnelPrevDownStreamFinish(fixture->next, l);
        require(! lineIsAlive(l), "backend Finish during Init did not reach the owner before return");
    }
    else if (fixture->reenter_during_init)
    {
        sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
        sbufSetLength(buf, 1);
        sbufGetMutablePtr(buf)[0] = 'y';
        tunnelNextUpStreamPayload(fixture->prev, l, buf);
        require(fixture->next_payload == 0, "nested input escaped the opening FIFO during Init");
    }
}

static void nextPause(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == fixture->line && fixture->next_init == 1 && fixture->next_payload == 0,
            "pending Pause must follow Init and precede the first payload");
    ++fixture->next_pause;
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
    lineDestroy(l);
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
    f->prev->fnFinD       = prevFinish;
    f->server->fnInitU    = preconnectserverTunnelUpStreamInit;
    f->server->fnFinU     = preconnectserverTunnelUpStreamFinish;
    f->server->fnFinD     = preconnectserverTunnelDownStreamFinish;
    f->server->fnPayloadU = preconnectserverTunnelUpStreamPayload;
    f->server->fnPauseU   = preconnectserverTunnelUpStreamPause;
    f->next->fnInitU      = nextInit;
    f->next->fnPauseU     = nextPause;
    f->next->fnPayloadU   = nextPayload;
    f->next->fnFinU       = nextFinish;
    tunnelBind(f->prev, f->server);
    tunnelBind(f->server, f->next);
    f->prev->chain_index          = 0;
    f->server->chain_index        = 1;
    f->next->chain_index          = 2;
    f->chain                      = tunnelchainCreate(1);
    f->chain->sum_line_state_size = f->server->lstate_size;
    f->prev->chain = f->server->chain = f->next->chain = f->chain;
    tunnelchainFinalize(f->chain);
    state()->initial_idle_timeout_ms = 30000;
    f->line                          = lineCreate(tunnelchainGetLinePools(f->chain), 0);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f->line), IP_PROTO_TCP);
    lineRef(f->line);
    if (! initialize)
        return;
    tunnelNextUpStreamInit(f->prev, f->line);
    require(lineIsAlive(f->line) && lineState()->phase == kPreConnectServerPhaseWaiting &&
                lineState()->idle_handle != NULL && f->next_init == 0,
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
    tunnelNextUpStreamPayload(fixture->prev, fixture->line, buf);
}

static void sendEmpty(void)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(fixture->line));
    sbufSetLength(buf, 0);
    tunnelNextUpStreamPayload(fixture->prev, fixture->line, buf);
}

static void ownerClose(void)
{
    tunnelNextUpStreamFinish(fixture->prev, fixture->line);
    lineDestroy(fixture->line);
}

static void teardown(void)
{
    deadline_fixture_t           *f       = fixture;
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    discard                       wloopCloseNormalAdmission(f->env.loop);
    wloopBeginQuiesce(f->env.loop);
    preconnectserverTunnelOnWorkerQuiesce(f->server, 0, context);
    if (lineIsAlive(f->line))
        ownerClose();
    wloopQuiesceNormalWork(f->env.loop);
    preconnectserverTunnelOnWorkerStop(f->server, 0, context);
    require(state()->waiting_lines[0] == NULL && lineState()->phase == kPreConnectServerPhaseNone &&
                ! lineIsAlive(f->line),
            "server retained its waiting deadline or borrowed state");
    lineUnref(f->line);
    require(masterpoolGetCheckedOut(f->chain->masterpool_line_pool) == 0, "server leaked a line reference");
    preconnectserverTunnelOnStop(f->server, context);
    tunnelchainDestroy(f->chain);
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
                    ! tunnelIsActiveForLine(f.server, f.line),
                "on-time first payload did not open and bypass");
    teardown();
}

static void testEmptyBeforeFirstByte(void)
{
    deadline_fixture_t f;
    setup(&f);
    const uint64_t deadline = lineState()->idle_handle->expire_at_ms;
    tunnelNextUpStreamPause(f.prev, f.line);
    fake_now_us = (deadline - 1U) * 1000U;
    sendEmpty();
    require(lineIsAlive(f.line) && f.next_init == 0 && f.next_pause == 0 &&
                lineState()->phase == kPreConnectServerPhaseWaiting && lineState()->idle_handle != NULL &&
                lineState()->idle_handle->expire_at_ms == deadline,
            "empty input opened the backend or changed the first-byte deadline");
    sendFirst();
    fake_now_us = 0;
    require(f.next_init == 1 && f.next_pause == 1 && f.next_payload == 4 && ! tunnelIsActiveForLine(f.server, f.line),
            "first bytes failed to open the backend and replay the pending Pause");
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
    tunnelNextUpStreamInit(f.prev, f.line);
    require(lineState()->idle_handle != NULL &&
                lineState()->idle_handle->expire_at_ms == fake_now_us / 1000U + state()->initial_idle_timeout_ms,
            "first-byte timeout started from a stale loop timestamp");
    sendFirst();
    fake_now_us = 0;
    require(f.next_init == 1 && f.next_payload == 4, "stale loop time rejected immediate first bytes");
    teardown();
}

static void testOpeningReentry(bool refuse)
{
    deadline_fixture_t f;
    setup(&f);
    f.reenter_during_init = true;
    if (refuse)
        lineState()->gate.limits.bytes = 0;
    sendFirst();
    if (refuse)
        require(! lineIsAlive(f.line) && f.next_finish == 1 && f.prev_finish == 1 && f.next_payload == 0,
                "refusing nested input did not close both initialized sides before replay");
    else
        require(lineIsAlive(f.line) && f.next_payload == 5 && ! tunnelIsActiveForLine(f.server, f.line),
                "nested input did not drain before bypass");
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
    preconnectserverTunnelOnWorkerQuiesce(f.server, 0, context);
    require(localidletableTestIsQuiesced(state()->waiting_lines[0]), "waiting timer survived quiescence");
    preconnectserverTunnelOnWorkerStop(f.server, 0, context);
    require(! lineIsAlive(f.line) && lineState()->idle_handle == NULL && state()->waiting_lines[0] == NULL &&
                f.prev_finish == 1 && f.next_init == 0,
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
        lineUnref(f.line);
        f.line = lineCreate(tunnelchainGetLinePools(f.chain), 0);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.line), IP_PROTO_TCP);
        lineRef(f.line);
    }
    require(wloopCloseNormalAdmission(f.env.loop), "could not request stop before Init");
    tunnelNextUpStreamInit(f.prev, f.line);
    require(lineIsAlive(f.line) && f.prev_finish == 0 && f.next_init == 0 &&
                lineState()->phase == kPreConnectServerPhaseWaiting && lineState()->idle_handle != NULL &&
                ! wloopIsQuiescing(f.env.loop),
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
        preconnectserverTunnelOnWorkerQuiesce(f.server, 0, context);
        preconnectserverTunnelOnWorkerStop(f.server, 0, context);
        require(! lineIsAlive(f.line) && lineState()->idle_handle == NULL && f.prev_finish == 1 && f.next_init == 0,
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
        require(f.next_init == 1 && f.next_payload == 0 && f.next_finish == (from_backend ? 0U : 1U) &&
                    f.prev_finish == (from_backend ? 1U : 0U),
                "Init close replayed bytes or reflected/duplicated Finish");
    }
    else
    {
        sendFirst();
        require(! tunnelIsActiveForLine(f.server, f.line), "first payload did not bypass the retired server slot");
        if (from_backend)
            tunnelPrevDownStreamFinish(f.next, f.line);
        else
            ownerClose();
        require(f.next_init == 1 && f.next_payload == 4 && f.next_finish == (from_backend ? 0U : 1U) &&
                    f.prev_finish == (from_backend ? 1U : 0U),
                "bypassed close lost its initialized direction or reflected Finish");
    }
    require(! lineIsAlive(f.line) && lineState()->phase == kPreConnectServerPhaseNone &&
                localidletableGetItemCount(state()->waiting_lines[0]) == 0,
            "close returned with a live owner, retired state, or deadline");
    teardown();
}

int main(void)
{
    testCaseSet("preconnectserver_deadline_test");

    testFirstPayload(false);
    testFirstPayload(true);
    testEmptyBeforeFirstByte();
    testEmptyAtDeadline();
    testFreshDeadlineOnExistingTable();
    testOpeningReentry(false);
    testOpeningReentry(true);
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
