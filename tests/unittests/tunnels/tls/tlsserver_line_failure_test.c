/*
 * Covers: tlsserver line failure.
 * Cases: caseHandshakeCancellation, caseHandshakeDeadlineTimerFails, caseTlsAllocationFails,
 * caseZeroTimeoutNeedsNoTimer CTest: waterwall.tlsserver_line_failure_unit
 */
/*
 * TlsServer TLS-object and handshake-deadline timer failure injection.
 *
 * A handshake deadline that cannot be armed is a per-line resource failure. TlsServer must destroy the TLS line
 * state it has already built and close only the previous side: neither the protected branch nor the fallback
 * branch has received Init at that point, so nothing may be sent upstream.
 */
#include "TlsServer/structure.h"
#include "fixtures/managed_lines.h"
#include "tunnel_flow_advanced.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "wloop_internal.h"

// ---------------------------------------------------------------------------
// wtimerAddDeadline injection
// ---------------------------------------------------------------------------

static bool     g_timer_fails = false;
static bool     g_tls_injection;
static bool     g_ssl_fails;
static unsigned g_bio_calls;
static unsigned g_bio_failure;
static BIO     *g_detached_bios[2];
static uint64_t now_us = UINT64_C(1000123000);

uint64_t __wrap_getHRTimeUs(void);
uint64_t __wrap_getHRTimeUs(void)
{
    return now_us;
}

BIO *__real_BIO_new(const BIO_METHOD *method);
BIO *__wrap_BIO_new(const BIO_METHOD *method);
int  __real_BIO_free(BIO *bio);
int  __wrap_BIO_free(BIO *bio);
SSL *__real_SSL_new(SSL_CTX *ctx);
SSL *__wrap_SSL_new(SSL_CTX *ctx);

BIO *__wrap_BIO_new(const BIO_METHOD *method)
{
    unsigned call = g_tls_injection ? ++g_bio_calls : 0;
    if (call != 0 && call == g_bio_failure)
        return NULL;
    BIO *bio = __real_BIO_new(method);
    if (call > 0 && call <= ARRAY_SIZE(g_detached_bios))
        g_detached_bios[call - 1] = bio;
    return bio;
}

int __wrap_BIO_free(BIO *bio)
{
    if (g_tls_injection)
    {
        for (size_t i = 0; i < ARRAY_SIZE(g_detached_bios); ++i)
            if (g_detached_bios[i] == bio)
                g_detached_bios[i] = NULL;
    }
    return __real_BIO_free(bio);
}

SSL *__wrap_SSL_new(SSL_CTX *ctx)
{
    return g_tls_injection && g_ssl_fails ? NULL : __real_SSL_new(ctx);
}

wtimer_t *__real_wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms);
wtimer_t *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms);

wtimer_t *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms)
{
    if (g_timer_fails)
    {
        return NULL;
    }
    return __real_wtimerAddDeadline(loop, cb, timeout_ms);
}

// ---------------------------------------------------------------------------
// fixture
// ---------------------------------------------------------------------------

enum
{
    kTestLargeBufferSize    = 8192,
    kTestHandshakeTimeoutMs = 5000
};

typedef struct tlsserver_fixture_s
{
    twf_worker_env_t env;
    tunnel_chain_t  *chain;
    twf_trace_t      trace;
    SSL_CTX         *ssl_ctx;
    SSL_CTX         *ssl_ctx_slot[1];
    tunnel_t        *prev;
    tunnel_t        *tls;
    tunnel_t        *next;
} tlsserver_fixture_t;

static void fixtureSetup(tlsserver_fixture_t *fixture)
{
    memoryZero(&fixture->trace, sizeof(fixture->trace));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);

    fixture->ssl_ctx = SSL_CTX_new(TLS_server_method());
    twfRequire(fixture->ssl_ctx != NULL, "failed to create the TlsServer test SSL_CTX");
    fixture->ssl_ctx_slot[0] = fixture->ssl_ctx;

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->tls  = tunnelCreate(NULL, sizeof(tlsserver_tstate_t), sizeof(tlsserver_lstate_t));
    twfRequire(fixture->tls != NULL, "failed to create the TlsServer tunnel");
    fixture->next = twfCreateNextTunnel(&fixture->trace);

    tunnelBind(fixture->prev, fixture->tls);
    tunnelBind(fixture->tls, fixture->next);

    fixture->tls->fnInitU   = &tlsserverTunnelUpstreamInit;
    fixture->tls->fnFinishU = &tlsserverTunnelUpstreamFinish;
    fixture->tls->onLineCleanup = tlsserverCleanup;
    fixture->tls->fnFinishD = &tlsserverTunnelDownstreamFinish;

    tunnel_t *path[]             = {fixture->prev, fixture->tls, fixture->next};
    fixture->chain               = twfChainCreate(path, ARRAY_SIZE(path), false);
    fixture->tls->fnPayloadU     = tlsserverTunnelUpstreamPayload;
    fixture->tls->fnPayloadD     = tlsserverTunnelDownstreamPayload;
    fixture->tls->payloadAdmissionD = &tlsserverPlaintextAdmission;
    fixture->tls->onRetryDownstream = tlsserverWireReady;
    tlsserver_tstate_t *ts       = tunnelGetState(fixture->tls);
    ts->threadlocal_ssl_contexts = fixture->ssl_ctx_slot;
    ts->handshake_timeout_ms     = kTestHandshakeTimeoutMs;
    ts->fallback_tunnel          = NULL;
    ts->verbose                  = false;
}

static void fixtureTeardown(tlsserver_fixture_t *fixture)
{
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    SSL_CTX_free(fixture->ssl_ctx);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->tls);
    tunnelDestroy(fixture->next);
    twfWorkerEnvTeardown(&fixture->env);
}

static void caseHandshakeDeadlineTimerFails(void)
{
    twfSetCase("handshake deadline timer allocation fails");

    tlsserver_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t        *l             = twfObservedLine(fixture.prev);
    const uint32_t refc_at_start = twfLineRefCount(l);

    g_timer_fails = true;
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture.prev, l);
    g_timer_fails = false;

    twfRequireEqualText(fixture.trace.seq, "f", "the failing line did not close exactly the previous side");
    twfRequireEqualU32(fixture.trace.next_init, 0, "the protected branch received Init after the timer failure");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "the protected branch received Finish it never opened");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "the previous side was not finished exactly once");
    twfRequireLineStateZeroed(l, fixture.tls, "the failing TlsServer line state was not zeroed");
    twfRequireEqualU32(twfLineRefCount(l), refc_at_start - 1U, "the failed line retained more than its observer");
    twfRequireNoLeakedBuffers();

    twfReleaseObservedLine(l);

    // A second line must still initialize normally once the allocator recovers.
    memoryZero(&fixture.trace, sizeof(fixture.trace));
    line_t *sibling = twfObservedLine(fixture.prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(sibling), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture.prev, sibling);

    twfRequireEqualU32(fixture.trace.prev_finish, 0, "the sibling line was closed even though its timer was armed");
    twfRequireEqualU32(fixture.trace.next_init, 0, "the sibling line opened a service before the handshake");

    tlsserver_lstate_t *sibling_ls = lineGetState(sibling, fixture.tls);
    twfRequire(sibling_ls->handshake_deadline_timer != NULL,
               "the sibling line published an armed deadline with no timer");

    tunnelCloseFrom(fixture.prev, sibling);
    twfRequireLineStateZeroed(sibling, fixture.tls, "the sibling line state was not zeroed");
    twfReleaseObservedLine(sibling);

    fixtureTeardown(&fixture);
}

static void caseTlsAllocationFails(unsigned bio_failure, bool ssl_failure)
{
    twfSetCase("detached BIOs are released after partial TLS initialization");
    tlsserver_fixture_t fixture;
    fixtureSetup(&fixture);
    line_t *line    = twfObservedLine(fixture.prev);
    g_bio_calls     = 0;
    g_bio_failure   = bio_failure;
    g_ssl_fails     = ssl_failure;
    g_tls_injection = true;
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture.prev, line);
    g_tls_injection = false;
    twfRequire(g_detached_bios[0] == NULL && g_detached_bios[1] == NULL,
               "a detached BIO leaked when SSL_new or another BIO allocation failed");
    twfRequire(fixture.trace.prev_finish == 1 && fixture.trace.next_init == 0,
               "allocation failure must close only the initialized side");
    twfRequireLineStateZeroed(line, fixture.tls, "partial TLS initialization retained state");
    twfReleaseObservedLine(line);
    fixtureTeardown(&fixture);
}

static void caseZeroTimeoutNeedsNoTimer(void)
{
    twfSetCase("a zero handshake timeout arms nothing and succeeds");

    tlsserver_fixture_t fixture;
    fixtureSetup(&fixture);

    tlsserver_tstate_t *ts   = tunnelGetState(fixture.tls);
    ts->handshake_timeout_ms = 0;

    line_t *l = twfObservedLine(fixture.prev);

    // Even with every timer allocation failing, a line that needs no deadline must open normally.
    g_timer_fails = true;
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture.prev, l);
    g_timer_fails = false;

    twfRequireEqualU32(fixture.trace.prev_finish, 0, "a line that needs no deadline was closed anyway");
    twfRequireEqualU32(fixture.trace.next_init, 0, "disabling the handshake timer opened the protected branch");

    tlsserver_lstate_t *ls = lineGetState(l, fixture.tls);
    twfRequire(ls->handshake_deadline_timer == NULL, "a zero timeout still created a timer");

    tunnelCloseFrom(fixture.prev, l);
    twfReleaseObservedLine(l);
    fixtureTeardown(&fixture);
}

typedef enum handshake_cancel_e
{
    kWireClose,
    kForcedAbort,
    kHandshakeTimeout,
    kWorkerStop
} handshake_cancel_t;

static void caseHandshakeCancellation(handshake_cancel_t cause)
{
    twfSetCase("TlsServer cancellation before acceptance leaves the service unopened");
    tlsserver_fixture_t fixture;
    fixtureSetup(&fixture);
    line_t        *l    = twfObservedLine(fixture.prev);
    const uint32_t refs = twfLineRefCount(l);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture.prev, l);
    tunnelHoldPressure(fixture.prev, l, false);
    sbuf_t *fragment = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(fragment, 1);
    sbufGetMutablePtr(fragment)[0] = 0x16;
    tunnelNextUpstreamPayload(fixture.prev, l, fragment);
    twfRequire(fixture.trace.next_init == 0 && ! lineTunnelIsAttached(l, fixture.next),
               "negotiating service received Init or saved pressure");
    if (cause == kHandshakeTimeout)
    {
        now_us += (kTestHandshakeTimeoutMs - 1) * 1000;
        twfRequire(wloopProcessEvents(fixture.env.loop, 0) >= 0 && lineCanStartWork(l, fixture.tls),
                   "handshake expired before its original deadline");
        now_us += 1000;
        twfRequire(wloopProcessEvents(fixture.env.loop, 0) >= 0 && ! lineIsAlive(l),
                   "a stalled handshake exceeded its deadline");
    }
    else if (cause == kWorkerStop)
    {
        wloopCloseNormalAdmission(fixture.env.loop);
        tunnelDispatchQuiesce(getCurrentWorker());
        wloopQuiesceNormalWork(fixture.env.loop);
        tunnelDispatchDrain(getCurrentWorker());
        /* This fixture's wire owns the idle normal line. */
        tunnelFailLine(fixture.prev, l);
    }
    else if (cause == kForcedAbort)
        tunnelFailLine(fixture.prev, l);
    else
        tunnelCloseFrom(fixture.prev, l);
    twfRequire(! lineIsAlive(l) && ! twfComponentTimers(fixture.env.loop), "cancellation retained the handshake");
    twfRequireEqualText(
        fixture.trace.seq, cause == kHandshakeTimeout ? "f" : "", "cancellation opened a backend or reflected Finish");
    twfRequireLineStateZeroed(l, fixture.tls, "TLS state survived cancellation");
    twfRequireEqualU32(twfLineRefCount(l), refs - 1U, "handshake retained a line reference");
    twfRequireNoLeakedBuffers();
    twfReleaseObservedLine(l);
    fixtureTeardown(&fixture);
}

int main(void)
{
    for (handshake_cancel_t cause = kWireClose; cause <= kWorkerStop; ++cause)
        caseHandshakeCancellation(cause);
    caseTlsAllocationFails(1, false);
    caseTlsAllocationFails(2, false);
    caseTlsAllocationFails(0, true);
    caseHandshakeDeadlineTimerFails();
    caseZeroTimeoutNeedsNoTimer();

    printf("tlsserver_line_failure_test: all cases passed\n");
    return 0;
}
