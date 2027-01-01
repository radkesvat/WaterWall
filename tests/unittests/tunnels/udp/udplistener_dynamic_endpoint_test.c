/*
 * Covers: udplistener dynamic endpoint; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: testDynamicEndpointOpenActivateClose, testDynamicEndpointNonzeroOwnerWorker,
 * testDynamicEndpointAdmissionShutdown, testDynamicEndpointFailedActivationReclaimsPreparedEndpoint,
 * testDynamicEndpointOpenRollbackFailures, testDynamicEndpointInitCanCloseItselfReentrantly,
 * testDynamicEndpointIngressPinningPauseAndFinish, testDynamicEndpointWorkerShutdownDrainsLiveLine; the
 * driver lists the remaining cases
 * CTest: waterwall.udplistener_dynamic_endpoint_unit
 * Organization: Endpoint preparation, activation, ingress and shutdown use one provider/owner fixture.
 * Failure and reentry cases check the same endpoint-to-line ownership transition.
 */
#include "UdpListener/interface.h"
#include "UdpListener/structure.h"
#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/payload_gate.h"
#include "fixtures/protocols/adapter_feedback.h"
#include "fixtures/protocols/udp_splice_fixture.h"
#include "fixtures/raw_line.h"
#include "fixtures/worker_shutdown.h"
#include "wloop_internal.h"

#if defined(OS_LINUX)
#include <dirent.h>
#endif
#if defined(OS_UNIX)
#include <sys/mman.h>
#include <unistd.h>
#endif

enum
{
    kTestLargeBuffer = 8192,
};

static udplistener_dynamic_endpoint_test_fault_t g_dynamic_endpoint_fault;

bool udplistenerDynamicEndpointTestShouldFail(udplistener_dynamic_endpoint_test_fault_t fault)
{
    if (g_dynamic_endpoint_fault != fault)
    {
        return false;
    }

    g_dynamic_endpoint_fault = kUdpListenerDynamicEndpointTestFaultNone;
    return true;
}

#if defined(OS_LINUX)
static bool           controlled_endpoints;
static wio_t         *activitySocket(wloop_t *loop, uint16_t port);
static bool     g_fail_wio_read;
static uint32_t g_wio_read_calls;
static udp_payload_t *filtered_input;

void __wrap_udppayloadDestroy(udp_payload_t *payload);
void __wrap_udppayloadDestroy(udp_payload_t *payload)
{
    twfRequire(payload == filtered_input && payload != NULL, "unexpected UDP dispatch object release");
    filtered_input = NULL;
}

int __real_wioRead(wio_t *io);
int __wrap_wioRead(wio_t *io);

int __wrap_wioRead(wio_t *io)
{
    ++g_wio_read_calls;
    if (g_fail_wio_read)
    {
        g_fail_wio_read = false;
        wioClose(io);
        return -1;
    }

    return __real_wioRead(io);
}
#endif

typedef struct udplistener_test_fixture_s
{
    twf_worker_env_t                      env;
    tunnel_t                             *listener;
    tunnel_t                             *next;
    tunnel_chain_t                       *chain;
    udplistener_dynamic_provider_t        provider;
    udplistener_dynamic_endpoint_handle_t reentrant_close_handle;
    uint32_t                              reentrant_init_calls;
    uint32_t                              accepted_init_calls;
    uint32_t                              accepted_payload_calls;
    uint32_t                              accepted_finish_calls;
    uint32_t                              abort_calls;
    wid_t                                 accepted_init_wid;
    wid_t                                 accepted_payload_wid;
    wid_t                                 accepted_finish_wid;
    line_t                               *accepted_line;
} udplistener_test_fixture_t;

static void closeEndpointDuringInit(tunnel_t *t, line_t *l)
{
    udplistener_test_fixture_t *fixture = *(udplistener_test_fixture_t **) tunnelGetState(t);
    ++fixture->reentrant_init_calls;
    fixture->accepted_line = l;
    lineRef(l);
    fixture->provider.close(fixture->provider.instance, fixture->reentrant_close_handle);
    twfRequire(lineTunnelIsAttached(l, t) && fixture->accepted_finish_calls == 0,
               "provider interrupted the active Init");
}

static void acceptEndpointFinish(tunnel_t *t, line_t *l)
{
    udplistener_test_fixture_t *fixture = *(udplistener_test_fixture_t **) tunnelGetState(t);
    ++fixture->accepted_finish_calls;
    fixture->accepted_finish_wid = getCurrentWorkerWID();
    if (fixture->accepted_line != NULL)
    {
        twfRequire(l == fixture->accepted_line, "UdpListener finished an unexpected dynamic endpoint line");
    }
}

static void recordEndpointAbort(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    udplistener_test_fixture_t *fixture = *(udplistener_test_fixture_t **) tunnelGetState(t);
    twfRequire(line == fixture->accepted_line && lineIsOnCurrentWorker(line) && reason == kLineCleanupAbort,
               "expected forced cleanup on the dynamic endpoint owner");
    ++fixture->abort_calls;
}

static void recordEndpointInit(tunnel_t *t, line_t *l)
{
    udplistener_test_fixture_t *fixture = *(udplistener_test_fixture_t **) tunnelGetState(t);
    ++fixture->accepted_init_calls;
    fixture->accepted_init_wid = getCurrentWorkerWID();
    fixture->accepted_line     = l;
}

static input_result_t recordEndpointPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                     *buf     = inputTake(input);
    udplistener_test_fixture_t *fixture = *(udplistener_test_fixture_t **) tunnelGetState(t);
    twfRequire(l == fixture->accepted_line, "UdpListener delivered payload on an unexpected dynamic endpoint line");
    ++fixture->accepted_payload_calls;
    fixture->accepted_payload_wid = getCurrentWorkerWID();
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void illegalEndpointFinishDestroysProviderLine(tunnel_t *t, line_t *l)
{
    (void) t;
    lineReleaseUnregistered(l);
}

static void setupFixture(udplistener_test_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBuffer, 0);

    fixture->listener = tunnelCreate(NULL, sizeof(udplistener_tstate_t), sizeof(udplistener_lstate_t));
    twfRequire(fixture->listener != NULL, "failed to create UdpListener tunnel");

    udplistener_tstate_t *lts   = tunnelGetState(fixture->listener);
    lts->workers_count          = 1;
    lts->fwmark                 = -1;
    atomic_init(&lts->dynamic_admission_open, true);
    lts->worker_registries      = memoryAllocateZero(sizeof(udplistener_worker_registry_t) * lts->workers_count);
    twfRequire(lts->worker_registries != NULL, "failed to allocate worker registries");
    for (wid_t wid = 0; wid < lts->workers_count; ++wid)
    {
        lts->worker_registries[wid].endpoints       = udplistener_endpoint_map_t_init();
        lts->worker_registries[wid].next_generation = 1;
    }

    fixture->provider = udplistenerGetDynamicProvider(fixture->listener);
    twfRequire(fixture->provider.instance != NULL, "provider instance is null");
    twfRequire(fixture->provider.open != NULL, "provider.open is null");
    twfRequire(fixture->provider.activate != NULL, "provider.activate is null");
    twfRequire(fixture->provider.close != NULL, "provider.close is null");
    twfRequire(fixture->provider.get_line_info != NULL, "provider.get_line_info is null");
    fixture->listener->onLineCleanup = udplistenerLinestateDestroy;
    fixture->listener->onProtocolProgress = udplistenerProgress;
    fixture->listener->fnEstD     = udplistenerTunnelDownstreamEst;
    fixture->listener->fnFinishD  = udplistenerTunnelDownstreamFinish;
    fixture->listener->fnPayloadD    = udplistenerTunnelDownstreamPayload;
    fixture->next = tunnelCreate(NULL, sizeof(udplistener_test_fixture_t *), 0);
    twfRequire(fixture->next != NULL, "failed to create dynamic endpoint recording tunnel");
    *(udplistener_test_fixture_t **) tunnelGetState(fixture->next) = fixture;
    fixture->next->fnInitU                                         = recordEndpointInit;
    fixture->next->fnPayloadU                                      = recordEndpointPayload;
    fixture->next->fnFinishU                                       = acceptEndpointFinish;
    tunnelBind(fixture->listener, fixture->next);

    tunnel_t *path[] = {fixture->listener, fixture->next};
    fixture->chain   = twfChainCreate(path, ARRAY_SIZE(path), false);
}

static void quiesceListenerWorker(tunnel_t *listener, worker_t *worker)
{
    twfBeginWorkerQuiesce(worker);
    wloopEnterOperation();
    udplistenerTunnelOnWorkerQuiesce(listener, worker->wid);
    wloopLeaveOperation(worker->loop);
}

static void stopListenerWorker(tunnel_t *listener, worker_t *worker)
{
    twfDrainWorkerDispatch(worker);
    wloopEnterOperation();
    udplistenerTunnelOnWorkerStop(listener, worker->wid);
    wloopLeaveOperation(worker->loop);
    udplistener_tstate_t          *state    = tunnelGetState(listener);
    udplistener_worker_registry_t *registry = &state->worker_registries[worker->wid];
    twfRequire(udplistener_endpoint_map_t_is_empty(&registry->endpoints) && registry->idle_table == NULL,
               "worker stop retained a dynamic endpoint or its idle table");
}

static void destroyStoppedFixture(udplistener_test_fixture_t *fixture)
{
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->next);
    udplistenerTunnelDestroy(fixture->listener, wwLifecycleProcessShutdown());
    twfWorkerEnvTeardown(&fixture->env);
}

static void teardownFixture(udplistener_test_fixture_t *fixture)
{
    udplistener_tstate_t *lts = tunnelGetState(fixture->listener);
    twfRequire(udplistener_endpoint_map_t_is_empty(&lts->worker_registries[0].endpoints),
               "dynamic endpoint survived close");
    udplistenerTunnelOnQuiesceRequest(fixture->listener);
    quiesceListenerWorker(fixture->listener, &fixture->env.worker);
    stopListenerWorker(fixture->listener, &fixture->env.worker);
    destroyStoppedFixture(fixture);
}

static unsigned endpoint_loss_calls;

static void observeEndpointLoss(tunnel_t *owner, udplistener_dynamic_endpoint_handle_t handle)
{
    udplistener_test_fixture_t *f = *(udplistener_test_fixture_t **) tunnelGetState(owner);
    twfRequire(owner == f->next && currentThreadOwnsWorker(handle.owner_wid) && ! endpoint_loss_calls++ &&
                   udplistenerDynamicEndpointHandleEquals(handle, f->reentrant_close_handle) &&
                   ! udplistenerFindDynamicEndpoint(f->listener, handle),
               "terminal provider loss reported a live, foreign or duplicate handle");
    f->provider.close(f->listener, handle);
}

static void closeProviderFromPeerCallback(void *userdata)
{
    udplistener_test_fixture_t *f = userdata;
    f->provider.close(f->listener, f->reentrant_close_handle);
    twfRequire(! udplistenerFindDynamicEndpoint(f->listener, f->reentrant_close_handle) &&
                   lineTunnelIsAttached(f->accepted_line, f->next) && ! f->accepted_finish_calls,
               "provider close interrupted its peer's active callback");
}

static void testProviderLoss(void)
{
    twfSetCase("dynamic listener reports only unexpected activated endpoint loss");
    udplistener_test_fixture_t f;
    setupFixture(&f);
    udplistener_dynamic_endpoint_open_request_t req = {.expected_peer_ip.type = IPADDR_TYPE_V4,
                                                       .expected_source_port  = 35001,
                                                       .owner                 = f.next,
                                                       .on_retire             = observeEndpointLoss};
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &req.expected_peer_ip.u_addr.ip4) != 0, "provider peer");
    for (unsigned mode = 0; mode < 6; ++mode)
    {
        udplistener_dynamic_endpoint_open_result_t result;
        endpoint_loss_calls     = 0;
        f.accepted_finish_calls = 0;
        twfRequire(f.provider.open(f.listener, 0, &req, &result), "provider endpoint open");
        f.reentrant_close_handle           = result.handle;
        udplistener_dynamic_endpoint_t *ep = udplistenerFindDynamicEndpoint(f.listener, result.handle);
        twfRequire(ep != NULL, "missing provider endpoint");
        if (mode == 0)
            wioClose(ep->wio); // Caller still owns activation rollback.
        else if (mode == 1)
        {
#ifdef OS_LINUX
            g_fail_wio_read = true;
            twfRequire(! f.provider.activate(f.listener, result.handle) && ! g_fail_wio_read,
                       "failed activation unexpectedly succeeded");
#else
            f.provider.close(f.listener, result.handle);
#endif
        }
        else
        {
            twfRequire(f.provider.activate(f.listener, result.handle), "provider activation");
            if (mode == 2)
                f.provider.close(f.listener, result.handle);
            else
            {
                if (mode >= 4)
                {
                    sockaddr_u peer;
                    twfRequire(sockaddrSetIpAddressPort(&peer, "127.0.0.1", 35001) == 0, "provider peer setup");
                    wioSetPeerAddr(ep->wio, &peer.sa, sockaddrLen(&peer));
                    udplistenerOnDynamicEndpointRead(ep->wio, bufferpoolGetSmallBuffer(f.env.pool));
                    twfRequire(ep->line && ep->line == f.accepted_line, "provider first datagram");
                    lineRef(f.accepted_line);
                }
                if (mode == 5)
                {
                    tunnel_drain_t wait = {0};
                    twfRequire(tunnelRetainDrain(f.next, f.accepted_line, &wait) &&
                                   tunnelRunDrain(&wait, closeProviderFromPeerCallback, &f),
                               "provider peer callback refused");
                }
                else
                    wioCloseWithError(ep->wio, EIO);
                if (mode >= 4)
                {
                    twfRequire(f.accepted_finish_calls == 1, "provider loss stranded its existing peer");
                    twfReleaseObservedLine(f.accepted_line);
                }
            }
        }
        twfRequire(endpoint_loss_calls == (unsigned) (mode == 3 || mode == 4) &&
                       ! udplistenerFindDynamicEndpoint(f.listener, result.handle),
                   "provider notification disagreed with activation or close ownership");
    }
    twfRequireNoLeakedBuffers();
    teardownFixture(&f);
}

static void testDynamicEndpointOpenActivateClose(void)
{
    twfSetCase("udplistener dynamic endpoint open, activate, line info query, and close");
    udplistener_test_fixture_t fixture;
    setupFixture(&fixture);

    ip_addr_t peer_ip = {.type = IPADDR_TYPE_V4};
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &peer_ip.u_addr.ip4) != 0, "failed to parse 127.0.0.1");

    udplistener_dynamic_endpoint_open_request_t req = {
        .expected_peer_ip     = peer_ip,
        .expected_source_port = 12345,
    };
    udplistener_dynamic_endpoint_open_result_t res = {0};

    bool ok = fixture.provider.open(fixture.provider.instance, 0, &req, &res);
    twfRequire(ok, "provider.open failed");
    twfRequireEqualU32(res.handle.owner_wid, 0, "owner_wid mismatch");
    twfRequire(res.handle.generation > 0, "generation must be > 0");
    twfRequire(res.bound_local_port > 0, "bound_local_port must be allocated");
    twfRequireEqualU32(
        sockaddrPort(&res.bound_local_addr), res.bound_local_port, "bound endpoint address and result port must agree");

    udplistener_dynamic_endpoint_open_result_t second_res = {0};
    twfRequire(fixture.provider.open(fixture.provider.instance, 0, &req, &second_res),
               "second simultaneous provider.open failed");
    twfRequire(second_res.bound_local_port > 0 && second_res.bound_local_port != res.bound_local_port,
               "simultaneous port-zero opens must return distinct live ports");

    ok = fixture.provider.activate(fixture.provider.instance, res.handle);
    twfRequire(ok, "provider.activate failed");

    line_t                         *normal_line = twfObservedLine(fixture.listener);
    udplistener_dynamic_line_info_t info        = {0};
    bool is_dyn = fixture.provider.get_line_info(fixture.provider.instance, normal_line, &info);
    twfRequire(! is_dyn, "normal line must not report as dynamic endpoint line");
    tunnelCloseFrom(fixture.listener, normal_line);
    twfReleaseObservedLine(normal_line);

    fixture.provider.close(fixture.provider.instance, res.handle);
    // Double close must be safe idempotent no-op
    fixture.provider.close(fixture.provider.instance, res.handle);
    fixture.provider.close(fixture.provider.instance, second_res.handle);

    teardownFixture(&fixture);
}

typedef struct udplistener_nonzero_worker_fixture_s
{
    tunnel_t                             *listener;
    tunnel_t                             *next;
    tunnel_chain_t                       *chain;
    udplistener_dynamic_endpoint_handle_t handle;
    uint16_t                              port;
    line_t                               *line;
    uint32_t                              init_calls;
    uint32_t                              payload_calls;
    uint32_t                              finish_calls;
    uint32_t                              abort_calls;
    wid_t                                 init_wid;
    wid_t                                 payload_wid;
} udplistener_nonzero_worker_fixture_t;

static void recordNonzeroWorkerEndpointInit(tunnel_t *t, line_t *l)
{
    udplistener_nonzero_worker_fixture_t *fixture = *(udplistener_nonzero_worker_fixture_t **) tunnelGetState(t);
    ++fixture->init_calls;
    fixture->init_wid = getCurrentWorkerWID();
    fixture->line     = l;

    udplistener_dynamic_line_info_t info = {0};
    twfRequire(udplistenerGetLineInfo(fixture->listener, l, &info),
               "nonzero-worker endpoint line did not expose dynamic provider metadata");
    twfRequire(udplistenerDynamicEndpointHandleEquals(info.handle, fixture->handle) && info.expected_wid == 1 &&
                   info.generation == fixture->handle.generation && info.bound_local_port == fixture->port,
               "nonzero-worker endpoint line metadata lost its exact handle, WID, generation, or port");
}

static input_result_t recordNonzeroWorkerEndpointPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                               *buf     = inputTake(input);
    udplistener_nonzero_worker_fixture_t *fixture = *(udplistener_nonzero_worker_fixture_t **) tunnelGetState(t);
    twfRequire(l == fixture->line, "nonzero-worker payload arrived on the wrong endpoint line");
    ++fixture->payload_calls;
    fixture->payload_wid = getCurrentWorkerWID();
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void recordNonzeroWorkerEndpointFinish(tunnel_t *t, line_t *l)
{
    udplistener_nonzero_worker_fixture_t *fixture = *(udplistener_nonzero_worker_fixture_t **) tunnelGetState(t);
    twfRequire(l == fixture->line, "nonzero-worker Finish arrived on the wrong endpoint line");
    ++fixture->finish_calls;
}

static void recordNonzeroWorkerEndpointAbort(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    udplistener_nonzero_worker_fixture_t *fixture = *(udplistener_nonzero_worker_fixture_t **) tunnelGetState(t);
    twfRequire(line == fixture->line && lineIsOnCurrentWorker(line) && reason == kLineCleanupAbort,
               "expected forced cleanup on the nonzero endpoint owner");
    ++fixture->abort_calls;
}

static void testDynamicEndpointNonzeroOwnerWorker(void)
{
    twfSetCase("udplistener dynamic endpoint creates and drains a live line on a nonzero owner worker");
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBuffer, kTwfDefaultSmallBufferSize);

    udplistener_nonzero_worker_fixture_t fixture = {0};
    fixture.listener = tunnelCreate(NULL, sizeof(udplistener_tstate_t), sizeof(udplistener_lstate_t));
    fixture.next     = tunnelCreate(NULL, sizeof(udplistener_nonzero_worker_fixture_t *), 0);
    twfRequire(fixture.listener != NULL && fixture.next != NULL, "failed to create nonzero-worker UdpListener chain");
    *(udplistener_nonzero_worker_fixture_t **) tunnelGetState(fixture.next) = &fixture;
    fixture.listener->onLineCleanup                                         = udplistenerLinestateDestroy;
    fixture.listener->onProtocolProgress                                    = udplistenerProgress;
    fixture.next->fnInitU                                                   = recordNonzeroWorkerEndpointInit;
    fixture.next->fnPayloadU                                                = recordNonzeroWorkerEndpointPayload;
    fixture.next->fnFinishU                                                 = recordNonzeroWorkerEndpointFinish;
    fixture.next->onLineCleanup                                             = recordNonzeroWorkerEndpointAbort;
    tunnelBind(fixture.listener, fixture.next);

    tunnel_t *path[] = {fixture.listener, fixture.next};
    fixture.chain    = twfChainCreateForWorkers(path, ARRAY_SIZE(path), false, 2);

    udplistener_tstate_t *lts = tunnelGetState(fixture.listener);
    lts->workers_count        = 2;
    lts->fwmark               = -1;
    atomic_init(&lts->dynamic_admission_open, true);
    lts->worker_registries = memoryAllocateZero(sizeof(udplistener_worker_registry_t) * lts->workers_count);
    twfRequire(lts->worker_registries != NULL, "failed to allocate nonzero-worker endpoint registries");
    for (wid_t wid = 0; wid < lts->workers_count; ++wid)
    {
        lts->worker_registries[wid].endpoints       = udplistener_endpoint_map_t_init();
        lts->worker_registries[wid].next_generation = 1;
    }

    ip_addr_t peer_ip = {.type = IPADDR_TYPE_V4};
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &peer_ip.u_addr.ip4) != 0, "failed to parse owner peer IP");
    const udplistener_dynamic_endpoint_open_request_t req = {
        .expected_peer_ip     = peer_ip,
        .expected_source_port = 33000,
    };

    testWorkerBindWID(1);
    udplistener_dynamic_endpoint_open_result_t res = {0};
    twfRequire(udplistenerDynamicEndpointOpen(fixture.listener, 1, &req, &res),
               "nonzero-worker dynamic endpoint open failed");
    fixture.handle = res.handle;
    fixture.port   = res.bound_local_port;
    twfRequireEqualU32(res.handle.owner_wid, 1, "nonzero-worker endpoint reported the wrong owner WID");
    twfRequire(udplistenerDynamicEndpointActivate(fixture.listener, res.handle),
               "nonzero-worker dynamic endpoint activation failed");

    udplistener_dynamic_endpoint_t *ep = udplistenerFindDynamicEndpoint(fixture.listener, res.handle);
    twfRequire(ep != NULL && ep->wio != NULL, "nonzero-worker endpoint was not published locally");

    sockaddr_u foreign_peer = {0};
    twfRequire(sockaddrSetIpAddressPort(&foreign_peer, "127.0.0.2", 33000) == 0,
               "failed to build nonzero-worker foreign peer");
    wioSetPeerAddr(ep->wio, &foreign_peer.sa, (int) sockaddrLen(&foreign_peer));
    sbuf_t *payload = bufferpoolGetSmallBuffer(env.pools[1]);
    sbufSetLength(payload, 1);
    udplistenerOnDynamicEndpointRead(ep->wio, payload);
    twfRequire(ep->line == NULL, "nonzero-worker foreign ingress created a client line");

    sockaddr_u peer = {0};
    twfRequire(sockaddrSetIpAddressPort(&peer, "127.0.0.1", 33000) == 0, "failed to build nonzero-worker valid peer");
    wioSetPeerAddr(ep->wio, &peer.sa, (int) sockaddrLen(&peer));
    payload = bufferpoolGetSmallBuffer(env.pools[1]);
    sbufSetLength(payload, 1);
    udplistenerOnDynamicEndpointRead(ep->wio, payload);
    twfRequire(ep->line != NULL && ep->line == fixture.line, "nonzero-worker valid ingress did not create one line");
    twfRequireEqualU32(lineGetWID(fixture.line), 1, "nonzero-worker endpoint line lost WID 1");
    twfRequireEqualU32(fixture.init_calls, 1, "nonzero-worker Init did not reach the next tunnel once");
    twfRequireEqualU32(fixture.payload_calls, 1, "nonzero-worker Payload did not reach the next tunnel once");
    twfRequireEqualU32(fixture.init_wid, 1, "nonzero-worker Init ran on the wrong worker");
    twfRequireEqualU32(fixture.payload_wid, 1, "nonzero-worker Payload ran on the wrong worker");

    lineRef(ep->line);
    wio_t    *endpoint_wio = ep->wio;
    const int fd           = wioGetFD(endpoint_wio);
    // Keep only the allocation so we can inspect callback detachment after quiescence.
    wioRef(endpoint_wio);
    testWorkerBindWID(0);
    udplistenerTunnelOnQuiesceRequest(fixture.listener);
    quiesceListenerWorker(fixture.listener, &env.workers[0]);
    testWorkerBindWID(1);
    quiesceListenerWorker(fixture.listener, &env.workers[1]);
    ep = udplistenerFindDynamicEndpoint(fixture.listener, res.handle);
    twfRequire(ep != NULL && ep->state == kDynamicEndpointClosing && ep->wio == NULL,
               "worker quiesce did not retain a detached closing endpoint for drain");
    twfRequire(ep->line == fixture.line && lineIsAlive(fixture.line),
               "worker quiesce destroyed the provider-owned line before worker stop");
    twfRequire(! wioExists(env.loops[1], fd) && wioGetFD(endpoint_wio) == -1 && wioGetEvents(endpoint_wio) == 0 &&
                   weventGetUserdata(endpoint_wio) == NULL && wioGetCallBackRead(endpoint_wio) == NULL,
               "worker quiesce left the dynamic endpoint WIO able to dispatch callbacks");
    wioUnref(endpoint_wio);
    twfRequireEqualU32(fixture.payload_calls, 1, "worker quiesce allowed a new endpoint payload callback");

    stopListenerWorker(fixture.listener, &env.workers[1]);
    twfRequire(udplistenerFindDynamicEndpoint(fixture.listener, res.handle) == NULL,
               "nonzero-worker stop left a registry entry behind");
    twfRequireEqualU32(fixture.finish_calls, 0, "nonzero-worker shutdown sent upstream Finish");
    twfRequireEqualU32(fixture.abort_calls, 1, "nonzero-worker shutdown did not abort the peer exactly once");
    twfReleaseObservedLine(fixture.line);
    twfRequireEqualU32(masterpoolGetCheckedOut(fixture.chain->masterpool_line_pool),
                       0,
                       "nonzero-worker stop retained a provider-owned line");

    testWorkerBindWID(0);
    stopListenerWorker(fixture.listener, &env.workers[0]);
    twfChainDestroy(fixture.chain);
    tunnelDestroy(fixture.next);
    udplistenerTunnelDestroy(fixture.listener, wwLifecycleProcessShutdown());
    tosWorkerEnvTeardown(&env);
}

static void testDynamicEndpointAdmissionShutdown(void)
{
    twfSetCase("udplistener dynamic endpoint admission close on quiesce request");
    udplistener_test_fixture_t fixture;
    setupFixture(&fixture);

    ip_addr_t peer_ip = {.type = IPADDR_TYPE_V4};
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &peer_ip.u_addr.ip4) != 0, "failed to parse 127.0.0.1");

    udplistener_dynamic_endpoint_open_request_t req = {
        .expected_peer_ip     = peer_ip,
        .expected_source_port = 12345,
    };
    udplistener_dynamic_endpoint_open_result_t res = {0};

    bool ok = fixture.provider.open(fixture.provider.instance, 0, &req, &res);
    twfRequire(ok, "provider.open failed");

    udplistenerTunnelOnQuiesceRequest(fixture.listener);

    udplistener_dynamic_endpoint_open_result_t res2 = {0};
    bool                                       ok2  = fixture.provider.open(fixture.provider.instance, 0, &req, &res2);
    twfRequire(! ok2, "provider.open must fail when dynamic admission is closed");
    twfRequire(! fixture.provider.activate(fixture.provider.instance, res.handle),
               "provider.activate must fail when dynamic admission is closed");

    quiesceListenerWorker(fixture.listener, &fixture.env.worker);
    stopListenerWorker(fixture.listener, &fixture.env.worker);
    destroyStoppedFixture(&fixture);
}

static void testDynamicEndpointFailedActivationReclaimsPreparedEndpoint(void)
{
    twfSetCase("udplistener failed activation removes a prepared endpoint from its registry");
    udplistener_test_fixture_t fixture;
    setupFixture(&fixture);

    ip_addr_t peer_ip = {.type = IPADDR_TYPE_V4};
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &peer_ip.u_addr.ip4) != 0, "failed to parse activation peer IP");
    const udplistener_dynamic_endpoint_open_request_t req = {
        .expected_peer_ip     = peer_ip,
        .expected_source_port = 12345,
    };
    udplistener_dynamic_endpoint_open_result_t res = {0};
    twfRequire(fixture.provider.open(fixture.provider.instance, 0, &req, &res),
               "provider.open failed before activation-failure test");

    udplistener_dynamic_endpoint_t *ep = udplistenerFindDynamicEndpoint(fixture.listener, res.handle);
    twfRequire(ep != NULL && ep->wio != NULL, "prepared endpoint was not published before activation failure");
    wioClose(ep->wio);
    twfRequire(! fixture.provider.activate(fixture.provider.instance, res.handle),
               "activation unexpectedly succeeded for a closed prepared WIO");
    twfRequire(udplistenerFindDynamicEndpoint(fixture.listener, res.handle) == NULL,
               "failed activation left a prepared endpoint registry entry behind");

    teardownFixture(&fixture);
}

#if defined(OS_LINUX)
static uint32_t countOpenFileDescriptors(void)
{
    DIR *dir = opendir("/proc/self/fd");
    twfRequire(dir != NULL, "failed to inspect /proc/self/fd during dynamic endpoint rollback test");

    uint32_t count = 0;
    for (struct dirent *entry = readdir(dir); entry != NULL; entry = readdir(dir))
    {
        if (entry->d_name[0] != '.')
        {
            ++count;
        }
    }
    closedir(dir);
    return count;
}

static void requireDynamicOpenFailureLeavesNoResources(udplistener_test_fixture_t           *fixture,
                                                       udplistener_dynamic_endpoint_handle_t expected_handle,
                                                       const udplistener_dynamic_endpoint_open_result_t *result,
                                                       uint32_t fd_count_before)
{
    udplistener_tstate_t *lts = tunnelGetState(fixture->listener);
    twfRequire(! udplistenerDynamicEndpointHandleIsValid(result->handle) && result->bound_local_port == 0 &&
                   sockaddrPort((sockaddr_u *) &result->bound_local_addr) == 0,
               "failed dynamic endpoint open returned published metadata");
    twfRequire(udplistenerFindDynamicEndpoint(fixture->listener, expected_handle) == NULL,
               "failed dynamic endpoint open left a visible map handle");
    twfRequireEqualU32((uint32_t) udplistener_endpoint_map_t_size(&lts->worker_registries[0].endpoints),
                       0,
                       "failed dynamic endpoint open retained a registry entry");
    twfRequireEqualU32(
        countOpenFileDescriptors(), fd_count_before, "failed dynamic endpoint open retained a socket FD");
    twfRequireEqualU32(masterpoolGetCheckedOut(fixture->chain->masterpool_line_pool),
                       0,
                       "failed dynamic endpoint open created a provider-owned line");

    udplistenerDynamicEndpointClose(fixture->listener, expected_handle);
    udplistenerDynamicEndpointClose(fixture->listener, expected_handle);
}

static void testDynamicEndpointOpenRollbackFailures(void)
{
    twfSetCase("udplistener dynamic endpoint open and read-arm rollback release every resource");
    udplistener_test_fixture_t fixture;
    setupFixture(&fixture);

    ip_addr_t peer_ip = {.type = IPADDR_TYPE_V4};
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &peer_ip.u_addr.ip4) != 0, "failed to parse rollback peer IP");
    const udplistener_dynamic_endpoint_open_request_t req = {
        .expected_peer_ip     = peer_ip,
        .expected_source_port = 12345,
    };

    const udplistener_dynamic_endpoint_test_fault_t faults[] = {
        kUdpListenerDynamicEndpointTestFaultPublishEndpoint,
    };
    for (size_t index = 0; index < ARRAY_SIZE(faults); ++index)
    {
        udplistener_tstate_t                       *lts             = tunnelGetState(fixture.listener);
        const udplistener_dynamic_endpoint_handle_t expected_handle = {
            .owner_wid  = 0,
            .generation = lts->worker_registries[0].next_generation,
        };
        const uint32_t                             fd_count_before = countOpenFileDescriptors();
        udplistener_dynamic_endpoint_open_result_t result          = {
                     .handle           = {.owner_wid = 7, .generation = 7},
                     .bound_local_port = 7,
        };

        g_dynamic_endpoint_fault = faults[index];
        twfRequire(! fixture.provider.open(fixture.provider.instance, 0, &req, &result),
                   "injected dynamic endpoint open failure unexpectedly succeeded");
        requireDynamicOpenFailureLeavesNoResources(&fixture, expected_handle, &result, fd_count_before);
    }

    const uint32_t                             fd_count_before = countOpenFileDescriptors();
    udplistener_dynamic_endpoint_open_result_t result          = {0};
    twfRequire(fixture.provider.open(fixture.provider.instance, 0, &req, &result),
               "dynamic endpoint open failed before read-arm rollback test");
    g_fail_wio_read  = true;
    g_wio_read_calls = 0;
    twfRequire(! fixture.provider.activate(fixture.provider.instance, result.handle),
               "injected wioRead failure unexpectedly activated an endpoint");
    twfRequireEqualU32(g_wio_read_calls, 1, "read-arm rollback did not execute the real wioRead call site");
    requireDynamicOpenFailureLeavesNoResources(
        &fixture, result.handle, &(udplistener_dynamic_endpoint_open_result_t) {0}, fd_count_before);

    teardownFixture(&fixture);
}
#endif

static void testDynamicEndpointInitCanCloseItselfReentrantly(unsigned termination)
{
    twfSetCase("dynamic handle closes immediately inside another tunnel's Init");
    udplistener_test_fixture_t fixture;
    setupFixture(&fixture);
    fixture.next->fnInitU = closeEndpointDuringInit;

    ip_addr_t peer_ip = {.type = IPADDR_TYPE_V4};
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &peer_ip.u_addr.ip4) != 0, "failed to parse 127.0.0.1");
    const udplistener_dynamic_endpoint_open_request_t req = {
        .expected_peer_ip     = peer_ip,
        .expected_source_port = 12345,
    };
    udplistener_dynamic_endpoint_open_result_t res = {0};
    twfRequire(fixture.provider.open(fixture.provider.instance, 0, &req, &res), "provider.open failed");
    fixture.reentrant_close_handle = res.handle;
    twfRequire(fixture.provider.activate(fixture.provider.instance, res.handle), "provider.activate failed");

    udplistener_dynamic_endpoint_t *ep = udplistenerFindDynamicEndpoint(fixture.listener, res.handle);
    twfRequire(ep != NULL, "opened endpoint is absent from the provider registry");

    sockaddr_u peer = {0};
    twfRequire(sockaddrSetIpAddressPort(&peer, "127.0.0.1", 12345) == 0, "failed to build peer address");
    wioSetPeerAddr(ep->wio, &peer.sa, (int) sockaddrLen(&peer));

    sbuf_t *payload = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(payload, 1);
    sbufGetMutablePtr(payload)[0] = 0xA5;
    if (termination == 3)
        wloopBeginQuiesce(fixture.env.loop);
    wloopEnterOperation();
    udplistenerOnDynamicEndpointRead(ep->wio, payload);

    if (termination == 3)
    {
        wloopLeaveOperation(fixture.env.loop);
        twfRequire(fixture.reentrant_init_calls == 0 && ep->line == NULL,
                   "late endpoint receive published a peer after quiesce");
        fixture.provider.close(fixture.listener, res.handle);
        teardownFixture(&fixture);
        return;
    }
    twfRequireEqualU32(fixture.reentrant_init_calls, 1, "dynamic endpoint Init did not run once");
    twfRequire(udplistenerFindDynamicEndpoint(fixture.listener, res.handle) == NULL,
               "re-entrant endpoint close left a registry entry behind");
    line_t *line = fixture.accepted_line;
    twfRequire(tunnelNotifyPending(fixture.listener, line, false, kNotifyTurn), "provider close turn was lost");
    twfRequire(lineIsAlive(line) && fixture.accepted_payload_calls == 0,
               "retiring provider published its pending input or interrupted the other tunnel");
    twfRequire(! fixture.provider.get_line_info(fixture.listener, line, &(udplistener_dynamic_line_info_t) {0}),
               "retiring endpoint still authorized its handle");
    fixture.provider.close(fixture.listener, res.handle);
    if (termination == 1)
        tunnelCloseFrom(fixture.next, line);
    else if (termination == 2)
    {
        // The read has returned. Close admission before the pending provider turn can run.
        wloopBeginQuiesce(fixture.env.loop);
    }
    wloopLeaveOperation(fixture.env.loop);
    if (termination == 2)
    {
        twfRequire(tunnelNotifyPending(fixture.listener, line, false, kNotifyTurn),
                   "provider close did not remain pending until worker quiescence");
        udplistenerTunnelOnQuiesceRequest(fixture.listener);
        quiesceListenerWorker(fixture.listener, &fixture.env.worker);
        stopListenerWorker(fixture.listener, &fixture.env.worker);
    }
    twfRequireEqualU32(fixture.accepted_finish_calls,
                       termination == 0 ? 1 : 0,
                       "pending provider close duplicated, reflected or lost Finish");
    twfReleaseObservedLine(line);

    if (termination == 2)
        destroyStoppedFixture(&fixture);
    else
        teardownFixture(&fixture);
}

static void testDynamicEndpointIngressPinningPauseAndFinish(void)
{
    twfSetCase("udplistener dynamic endpoint enforces source pinning, pause, and provider ownership");
    udplistener_test_fixture_t fixture;
    setupFixture(&fixture);

    ip_addr_t peer_ip = {.type = IPADDR_TYPE_V4};
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &peer_ip.u_addr.ip4) != 0, "failed to parse 127.0.0.1");
    const udplistener_dynamic_endpoint_open_request_t req = {
        .expected_peer_ip     = peer_ip,
        .expected_source_port = 0,
    };
    udplistener_dynamic_endpoint_open_result_t res = {0};
    twfRequire(fixture.provider.open(fixture.provider.instance, 0, &req, &res), "provider.open failed");
    twfRequire(fixture.provider.activate(fixture.provider.instance, res.handle), "provider.activate failed");

    udplistener_dynamic_endpoint_t *ep = udplistenerFindDynamicEndpoint(fixture.listener, res.handle);
    twfRequire(ep != NULL, "opened endpoint is absent from registry");

    sockaddr_u peer = {0};
    twfRequire(sockaddrSetIpAddressPort(&peer, "127.0.0.2", 32000) == 0, "failed to build foreign peer");
    wioSetPeerAddr(ep->wio, &peer.sa, (int) sockaddrLen(&peer));
    sbuf_t *payload = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(payload, 1);
    udplistenerOnDynamicEndpointRead(ep->wio, payload);
    twfRequire(ep->line == NULL, "wrong source IP created a dynamic UDP client line");
    twfRequireEqualU32(fixture.accepted_init_calls, 0, "wrong source IP reached next Init");

    twfRequire(sockaddrSetIpAddressPort(&peer, "127.0.0.1", 32001) == 0, "failed to build legitimate peer");
    wioSetPeerAddr(ep->wio, &peer.sa, (int) sockaddrLen(&peer));
    payload = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(payload, 1);
    sbufGetMutablePtr(payload)[0] = 0xA1;
    udplistenerOnDynamicEndpointRead(ep->wio, payload);
    twfRequire(ep->line != NULL, "legitimate source did not create a dynamic UDP client line");
    twfRequire(ep->expected_source_port == 32001, "zero source-port request did not pin the first legitimate sender");
    twfRequireEqualU32(fixture.accepted_init_calls, 1, "legitimate source did not initialize next exactly once");
    twfRequireEqualU32(fixture.accepted_payload_calls, 1, "legitimate source payload did not reach next");

    line_t                         *line = ep->line;
    udplistener_dynamic_line_info_t info = {0};
    twfRequire(fixture.provider.get_line_info(fixture.provider.instance, line, &info),
               "dynamic client line did not report provider metadata");
    twfRequire(udplistenerDynamicEndpointHandleEquals(info.handle, res.handle) && info.expected_wid == 0 &&
                   info.generation == res.handle.generation && info.bound_local_port == res.bound_local_port,
               "dynamic client line metadata did not preserve exact handle, worker, generation, and port");
    twfRequire(lineGetRoutingContext(line)->local_listener_port == res.bound_local_port,
               "dynamic client line lost its bound listener port");

    tunnelHoldUpstreamInput(fixture.next, line);
    payload = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(payload, 1);
    udplistenerOnDynamicEndpointRead(ep->wio, payload);
    twfRequireEqualU32(fixture.accepted_payload_calls, 1, "pause did not drop dynamic endpoint ingress");
    tunnelReleaseUpstreamInput(fixture.next, line);

    payload = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(payload, 1);
    udplistenerOnDynamicEndpointRead(ep->wio, payload);
    twfRequireEqualU32(fixture.accepted_payload_calls, 2, "resume did not restore dynamic endpoint ingress");

    twfRequire(sockaddrSetIpAddressPort(&peer, "127.0.0.1", 32002) == 0, "failed to build mismatched peer port");
    wioSetPeerAddr(ep->wio, &peer.sa, (int) sockaddrLen(&peer));
    payload = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(payload, 1);
    udplistenerOnDynamicEndpointRead(ep->wio, payload);
    twfRequireEqualU32(fixture.accepted_payload_calls, 2, "pinned endpoint accepted a mismatched source port");
    twfRequire(ep->line == line, "one dynamic endpoint created more than one active client line");

    lineRef(line);
    tunnelCloseFrom(fixture.next, line);
    twfReleaseObservedLine(line);
    twfRequire(ep->line == NULL, "downstream Finish did not detach the provider-owned client line");
    twfRequireEqualU32(fixture.accepted_finish_calls,
                       0,
                       "downstream Finish reflected a provider-owned line close toward the sending next tunnel");
    fixture.provider.close(fixture.provider.instance, res.handle);

    const udplistener_dynamic_endpoint_open_request_t explicit_port_req = {
        .expected_peer_ip     = peer_ip,
        .expected_source_port = 32010,
    };
    udplistener_dynamic_endpoint_open_result_t explicit_port_res = {0};
    twfRequire(fixture.provider.open(fixture.provider.instance, 0, &explicit_port_req, &explicit_port_res),
               "explicit-source-port provider.open failed");
    twfRequire(fixture.provider.activate(fixture.provider.instance, explicit_port_res.handle),
               "explicit-source-port provider.activate failed");
    ep = udplistenerFindDynamicEndpoint(fixture.listener, explicit_port_res.handle);
    twfRequire(ep != NULL, "explicit-source-port endpoint is absent from registry");
    twfRequire(sockaddrSetIpAddressPort(&peer, "127.0.0.1", 32011) == 0, "failed to build wrong explicit source port");
    wioSetPeerAddr(ep->wio, &peer.sa, (int) sockaddrLen(&peer));
    payload = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(payload, 1);
    udplistenerOnDynamicEndpointRead(ep->wio, payload);
    twfRequire(ep->line == NULL, "configured nonzero source port accepted a mismatch");
    twfRequire(sockaddrSetIpAddressPort(&peer, "127.0.0.1", 32010) == 0, "failed to build configured source port");
    wioSetPeerAddr(ep->wio, &peer.sa, (int) sockaddrLen(&peer));
    payload = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(payload, 1);
    udplistenerOnDynamicEndpointRead(ep->wio, payload);
    twfRequire(ep->line != NULL, "configured nonzero source port rejected the legitimate sender");
    fixture.provider.close(fixture.provider.instance, explicit_port_res.handle);

    twfRequireEqualU32(masterpoolGetCheckedOut(fixture.chain->masterpool_line_pool),
                       0,
                       "dynamic endpoint ingress/Finish retained a provider-owned line");
    teardownFixture(&fixture);
}

static void testDynamicEndpointWorkerShutdownDrainsLiveLine(void)
{
    twfSetCase("udplistener worker quiesce and stop drain a live dynamic endpoint exactly once");
    udplistener_test_fixture_t fixture;
    setupFixture(&fixture);
    fixture.next->onLineCleanup = recordEndpointAbort;

    ip_addr_t peer_ip = {.type = IPADDR_TYPE_V4};
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &peer_ip.u_addr.ip4) != 0, "failed to parse 127.0.0.1");
    const udplistener_dynamic_endpoint_open_request_t req = {
        .expected_peer_ip     = peer_ip,
        .expected_source_port = 32100,
    };
    udplistener_dynamic_endpoint_open_result_t res = {0};
    twfRequire(fixture.provider.open(fixture.provider.instance, 0, &req, &res), "provider.open failed");
    twfRequire(fixture.provider.activate(fixture.provider.instance, res.handle), "provider.activate failed");

    udplistener_dynamic_endpoint_t *ep = udplistenerFindDynamicEndpoint(fixture.listener, res.handle);
    twfRequire(ep != NULL, "opened endpoint is absent from registry");
    sockaddr_u peer = {0};
    twfRequire(sockaddrSetIpAddressPort(&peer, "127.0.0.1", 32100) == 0, "failed to build peer");
    wioSetPeerAddr(ep->wio, &peer.sa, (int) sockaddrLen(&peer));
    sbuf_t *payload = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(payload, 1);
    udplistenerOnDynamicEndpointRead(ep->wio, payload);
    twfRequire(ep->line != NULL, "live endpoint did not create a provider-owned client line");

    lineRef(ep->line);
    wio_t    *endpoint_wio = ep->wio;
    const int fd           = wioGetFD(endpoint_wio);
    wioRef(endpoint_wio);
    udplistenerTunnelOnQuiesceRequest(fixture.listener);
    quiesceListenerWorker(fixture.listener, &fixture.env.worker);

    ep = udplistenerFindDynamicEndpoint(fixture.listener, res.handle);
    twfRequire(ep != NULL && ep->state == kDynamicEndpointClosing && ep->wio == NULL,
               "worker quiesce did not detach the endpoint WIO while retaining drain inventory");
    twfRequire(ep->line != NULL && lineIsAlive(ep->line),
               "worker quiesce destroyed a provider-owned line before worker stop");
    twfRequire(! wioExists(fixture.env.loop, fd) && wioGetFD(endpoint_wio) == -1 && wioGetEvents(endpoint_wio) == 0 &&
                   weventGetUserdata(endpoint_wio) == NULL && wioGetCallBackRead(endpoint_wio) == NULL,
               "worker quiesce left the dynamic endpoint WIO able to dispatch callbacks");
    wioUnref(endpoint_wio);
    twfRequireEqualU32(
        fixture.accepted_payload_calls, 1, "worker quiesce allowed another dynamic endpoint payload callback");
    twfRequireEqualU32(fixture.accepted_finish_calls, 0, "worker quiesce prematurely finished the provider-owned line");

    stopListenerWorker(fixture.listener, &fixture.env.worker);
    twfRequireEqualU32(fixture.accepted_finish_calls, 0, "worker shutdown sent upstream Finish");
    twfRequireEqualU32(fixture.abort_calls, 1, "worker shutdown did not abort the peer exactly once");
    twfRequire(udplistenerFindDynamicEndpoint(fixture.listener, res.handle) == NULL,
               "worker stop left a dynamic endpoint registry entry behind");
    twfReleaseObservedLine(fixture.accepted_line);
    twfRequireEqualU32(masterpoolGetCheckedOut(fixture.chain->masterpool_line_pool),
                       0,
                       "worker stop retained a provider-owned client line");
    destroyStoppedFixture(&fixture);
}

static void illegalEndpointFinishBody(void *argument)
{
    (void) argument;

    udplistener_test_fixture_t fixture;
    setupFixture(&fixture);

    fixture.next->fnFinishU = illegalEndpointFinishDestroysProviderLine;

    ip_addr_t peer_ip = {.type = IPADDR_TYPE_V4};
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &peer_ip.u_addr.ip4) != 0, "failed to parse 127.0.0.1");
    const udplistener_dynamic_endpoint_open_request_t req = {
        .expected_peer_ip     = peer_ip,
        .expected_source_port = 12345,
    };
    udplistener_dynamic_endpoint_open_result_t res = {0};
    twfRequire(fixture.provider.open(fixture.provider.instance, 0, &req, &res), "provider.open failed");

    udplistener_dynamic_endpoint_t *ep = udplistenerFindDynamicEndpoint(fixture.listener, res.handle);
    twfRequire(ep != NULL, "opened endpoint is absent from the provider registry");

    twfRequire(fixture.provider.activate(fixture.listener, res.handle), "provider activation failed");
    sockaddr_u peer = {0};
    twfRequire(sockaddrSetIpAddressPort(&peer, "127.0.0.1", 12345) == 0, "bad peer");
    wioSetPeerAddr(ep->wio, &peer.sa, (int) sockaddrLen(&peer));
    udplistenerOnDynamicEndpointRead(ep->wio, bufferpoolGetSmallBuffer(fixture.env.pool));
    twfRequire(fixture.accepted_payload_calls == 1, "illegal close fixture did not join the line");

    /* A child may not destroy a provider-owned normal line during Finish. */
    fixture.provider.close(fixture.provider.instance, res.handle);
    twfRequire(false, "provider close accepted downstream destruction of its owned line");
}

/* The dispatcher rejects direct destruction while any participant is still attached. */
static void testDynamicEndpointOwnerRejectsDownstreamLineDestruction(void)
{
    twfSetCase("udplistener dynamic endpoint owner rejects downstream line destruction");
    tosResetProcessApi(true);
    tosRequireChildExit(
        "downstream destruction during dynamic endpoint close", illegalEndpointFinishBody, NULL, kTosChildDirectAbort);
    tosResetProcessApi(true);
}

typedef enum udplistener_wrong_worker_entry_e
{
    kUdpListenerWrongWorkerPayload,
    kUdpListenerWrongWorkerFinish,
} udplistener_wrong_worker_entry_t;

#if defined(OS_UNIX)
static tunnel_t *makeWrongWorkerProtectedTunnel(uint32_t tstate_size, uint32_t lstate_size)
{
    const long page_size_long = sysconf(_SC_PAGESIZE);
    twfRequire(page_size_long > 0, "failed to determine page size for wrong-worker tunnel guard test");
    const size_t page_size = (size_t) page_size_long;
    const size_t state_at  = offsetof(tunnel_t, state);
    twfRequire(state_at < page_size, "tunnel header does not fit before wrong-worker state guard page");

    uint8_t *mapping = mmap(NULL, page_size * 2U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    twfRequire(mapping != MAP_FAILED, "failed to allocate wrong-worker tunnel guard pages");

    tunnel_t *t    = (tunnel_t *) (mapping + page_size - state_at);
    t->tstate_size = tstate_size;
    t->lstate_size = lstate_size;
    twfRequire(mprotect(mapping + page_size, page_size, PROT_NONE) == 0,
               "failed to protect wrong-worker tunnel state page");
    return t;
}

static line_t *makeWrongWorkerProtectedLine(void)
{
    const long page_size_long = sysconf(_SC_PAGESIZE);
    twfRequire(page_size_long > 0, "failed to determine page size for wrong-worker guard test");
    const size_t page_size     = (size_t) page_size_long;
    const size_t line_state_at = sizeof(line_t);
    twfRequire(line_state_at < page_size, "line header does not fit before wrong-worker guard page");

    uint8_t *mapping = mmap(NULL, page_size * 2U, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    twfRequire(mapping != MAP_FAILED, "failed to allocate wrong-worker guard pages");

    line_t *line = (line_t *) (mapping + page_size - line_state_at);
    twfRequire(mprotect(mapping + page_size, page_size, PROT_NONE) == 0,
               "failed to protect wrong-worker line state page");
    testRawLineInit(line, 0);
    return line;
}
#endif

static void wrongWorkerDownstreamEntryBody(void *argument)
{
    const udplistener_wrong_worker_entry_t entry = (udplistener_wrong_worker_entry_t) (uintptr_t) argument;
    udplistener_test_fixture_t             fixture;
    setupFixture(&fixture);

#if defined(OS_UNIX)
    tunnel_t *listener = makeWrongWorkerProtectedTunnel(sizeof(udplistener_tstate_t), sizeof(udplistener_lstate_t));
    line_t   *line     = makeWrongWorkerProtectedLine();
#else
    tunnel_t *listener = fixture.listener;
    line_t   *line     = twfObservedLine(fixture.listener);
#endif

    if (entry == kUdpListenerWrongWorkerPayload)
    {
        /* Intentionally violate the callback precondition. The worker
         * guard must reject before touching either the view or the slot. */
        testWorkerUnbindWID();
        discard udplistenerTunnelDownstreamPayload(listener, line, NULL);
        return;
    }

    testWorkerUnbindWID();
    udplistenerTunnelDownstreamFinish(listener, line);
}

static void testWrongWorkerDownstreamCallbacksAbortBeforeLineStateAccess(void)
{
    twfSetCase("udplistener rejects foreign-worker downstream callbacks before line state access");
    tosResetProcessApi(true);
    tosRequireChildExit("downstream Payload from a foreign worker",
                        wrongWorkerDownstreamEntryBody,
                        (void *) (uintptr_t) kUdpListenerWrongWorkerPayload,
                        kTosChildDirectAbort);
    tosRequireChildExit("downstream Finish from a foreign worker",
                        wrongWorkerDownstreamEntryBody,
                        (void *) (uintptr_t) kUdpListenerWrongWorkerFinish,
                        kTosChildDirectAbort);
    tosResetProcessApi(true);
}

#if WW_HAVE_SPLICE
static void retireStaticFixtureSocket(wio_t *io)
{
    udpsock_t *socket = weventGetUserdata(io);
    weventSetUserData(io, NULL);
    udpsockRetire(socket);
}

static local_idle_table_t *static_expiry_table;

static void observeStaticPeerExpiryFinish(tunnel_t *t, line_t *l)
{
    twfRequire(localidletableGetItemCount(static_expiry_table) == 0, "static peer was still indexed during Finish");
    twfNextFinish(t, l);
}

static void testStaticSpliceRetirement(void)
{
    for (unsigned canceled = 0; canceled < 2; ++canceled)
    {
        twfSetCase("static UDP retirement drains exact peer owners and detaches cached WIO slots");
        tos_worker_env_t env;
        tosWorkerEnvSetup(&env, 2, 8192, 1024);
        testSpliceInventoryInitialize(0);
        tunnel_t   *source = tunnelCreate(NULL, 0, sizeof(udplistener_lstate_t));
        twf_trace_t trace  = {0};
        tunnel_t   *next   = twfCreateNextTunnel(&trace);
        tunnelBind(source, next);
        source->onLineCleanup         = udplistenerLinestateDestroy;
        source->onProtocolProgress    = udplistenerProgress;
        source->fnPayloadD            = udplistenerTunnelDownstreamPayload;
        source->fnFinishD             = udplistenerTunnelDownstreamFinish;
        tunnel_t           *path[]    = {source, next};
        tunnel_chain_t     *chain     = twfChainCreateForWorkers(path, ARRAY_SIZE(path), false, 2);
        wio_t              *io        = controlled_endpoints ? activitySocket(env.loops[0], 35002)
                                                             : wloopCreateUdpServer(env.loops[0], "127.0.0.1", 0);
        twfRequire(io != NULL, "static listener WIO creation failed");
        local_idle_table_t *tables[2] = {0};
        udpsock_t           socket = {.io = io, .idle_tables = tables, .listener_fd = wioGetFD(io), .owner_slot = &io};
        weventSetUserData(io, &socket);
        wioSetCallBackClose(io, retireStaticFixtureSocket);
        sockaddr_u peer;
        sockaddrSetIpAddressPort(&peer, "127.0.0.1", 32001);
        sockaddr_u local;
        sockaddrSetIpAddressPort(&local, "127.0.0.1", 32000);
        line_t *lines[2];
        for (wid_t wid = 0; wid < 2; ++wid)
        {
            discard tosSetCurrentWorker(wid);
            lines[wid]               = twfObservedLine(source);
            udplistener_lstate_t *ls = lineGetState(lines[wid], source);
            udplistenerLinestateInitialize(ls, lines[wid], source, &socket, &peer, &local, &local);
            ls->idle_handle = localidletableCreateItem(
                udpsockGetWorkerIdleTable(&socket), 1, ls, udplistenerOnConnectionExpire, 30000);
            tunnelNextUpstreamInit(source, lines[wid]);
        }
        discard tosSetCurrentWorker(0);
        udp_test_retire_send = true;
        twfRequire(wioWriteDatagram(io, udpTestSplicePayload(env.pools[0]), &peer) == kWioWriteTerminal,
                   "static retirement injection");
        twfRequire(io == NULL && socket.io == NULL && udpsockIsRetired(&socket),
                   "static WIO slots survived retirement");
        tosPumpWorker(&env, 0);
        if (canceled)
        {
            discard tosSetCurrentWorker(1);
            workerMessagesCleanupPending(&env.workers[1]);
            /* Canceled notification keeps the existing finite owner inventory.
             * Retired sends cannot refresh it; expiry closes the line normally. */
            uint64_t deadline =
                localidletableTestGetDeadline(((udplistener_lstate_t *) lineGetState(lines[1], source))->idle_handle);
            tunnelPrevDownstreamPayload(next, lines[1], udpTestSplicePayload(env.pools[1]));
            twfRequire(localidletableTestGetDeadline(
                           ((udplistener_lstate_t *) lineGetState(lines[1], source))->idle_handle) == deadline,
                       "retired send extended peer lifetime");
            static_expiry_table = tables[1];
            next->fnFinishU     = observeStaticPeerExpiryFinish;
            localidletableTestSetNowMS(tables[1], deadline + 1);
            localidletableTestRunExpiry(tables[1]);
            static_expiry_table = NULL;
            socketmanagerDrainUdpSocketForWorker(&socket, 1);
        }
        else
            tosPumpWorker(&env, 1);
        twfRequire(! lineIsAlive(lines[0]) && ! lineIsAlive(lines[1]) && trace.next_finish == 2,
                   "static retirement left an owned line or duplicated Finish");
        for (wid_t wid = 0; wid < 2; ++wid)
        {
            discard tosSetCurrentWorker(wid);
            twfReleaseObservedLine(lines[wid]);
        }
        discard tosSetCurrentWorker(0);
        twfRequireNoLeakedBuffers();
        tosRequireNoProcessApiCall();
        twfChainDestroy(chain);
        tunnelDestroy(source);
        tunnelDestroy(next);
        tosWorkerEnvTeardown(&env);
    }
}

static void dynamicCloseBeforeQueuedFinish(wevent_t *event)
{
    udplistener_test_fixture_t     *fixture = weventGetUserdata(event);
    line_t                         *line    = fixture->accepted_line;
    udplistener_dynamic_endpoint_t *ep =
        udplistenerFindDynamicEndpoint(fixture->listener, fixture->reentrant_close_handle);
    twfRequire(ep != NULL && ep->line == line, "missing active dynamic association");
    const int    fd          = wioGetFD(ep->wio);
    const size_t checked_out = masterpoolGetCheckedOut(fixture->env.wios_master);
    tunnelPrevDownstreamPayload(fixture->next, line, udpTestSplicePayload(fixture->env.pool));
    twfRequire(! wioExists(event->loop, fd) && masterpoolGetCheckedOut(fixture->env.wios_master) + 1 == checked_out &&
                   ! lineTunnelIsAttached(line, fixture->listener) && tunnelDispatchHasRunnableEntries(line) &&
                   udplistenerFindDynamicEndpoint(fixture->listener, fixture->reentrant_close_handle) == NULL &&
                   ! fixture->provider.get_line_info(fixture->listener, line, &(udplistener_dynamic_line_info_t) {0}),
               "terminal write did not retire the dynamic endpoint before queuing Finish");
    tunnelCloseFrom(fixture->next, line);
    twfRequire(! lineIsAlive(line) && fixture->accepted_finish_calls == 0,
               "competing close reflected the pending upstream Finish");
}

static void testDynamicSpliceRetirement(bool finish_first)
{
    twfSetCase("dynamic UDP splice retirement closes endpoint and owned line");
    udplistener_test_fixture_t f;
    setupFixture(&f);
    ip_addr_t ip = {.type = IPADDR_TYPE_V4};
    twfRequire(ip4AddrAddressToNetwork("127.0.0.1", &ip.u_addr.ip4) != 0, "dynamic splice peer");
    udplistener_dynamic_endpoint_open_request_t req    = {.expected_peer_ip = ip, .expected_source_port = 32001};
    udplistener_dynamic_endpoint_open_result_t  result = {0};
    twfRequire(f.provider.open(f.provider.instance, 0, &req, &result) &&
                   f.provider.activate(f.provider.instance, result.handle),
               "dynamic splice endpoint");
    udplistener_dynamic_endpoint_t *ep = udplistenerFindDynamicEndpoint(f.listener, result.handle);
    sockaddr_u                      peer;
    sockaddrSetIpAddressPort(&peer, "127.0.0.1", 32001);
    wioSetPeerAddr(ep->wio, &peer.sa, SOCKADDR_LEN(&peer));
    sbuf_t *input = bufferpoolGetSmallBuffer(f.env.pool);
    sbufSetLength(input, 1);
    udplistenerOnDynamicEndpointRead(ep->wio, input);
    line_t *line = ep->line;
    lineRef(line);
    udp_test_retire_send = true;
    if (finish_first)
    {
        f.reentrant_close_handle = result.handle;
        wevent_t event           = {.cb = dynamicCloseBeforeQueuedFinish, .userdata = &f};
        twfRequire(wloopPostEvent(f.env.loop, &event) && wloopProcessEvents(f.env.loop, 0) >= 0,
                   "failed to dispatch dynamic retirement");
    }
    else
        tunnelPrevDownstreamPayload(f.next, line, udpTestSplicePayload(f.env.pool));
    twfRequire(! lineIsAlive(line) && udplistenerFindDynamicEndpoint(f.listener, result.handle) == NULL,
               "splice failure retained endpoint or owned line");
    twfRequireEqualU32(f.accepted_finish_calls, finish_first ? 0 : 1, "dynamic retirement lost or reflected Finish");
    twfReleaseObservedLine(line);
    twfRequireNoLeakedBuffers();
    teardownFixture(&f);
}
#endif

#if defined(OS_LINUX)
static void rejectStaticPeer(tunnel_t *t, line_t *line)
{
    udplistener_test_fixture_t *fixture = *(udplistener_test_fixture_t **) tunnelGetState(t);
    fixture->accepted_line              = line;
    lineRef(line);
    tunnelCloseFrom(t, line);
}

static void sendFiltered(udplistener_test_fixture_t *fixture, udpsock_t *socket)
{
    udp_payload_t input = {
        .sock   = socket,
        .tunnel = fixture->listener,
        .buf    = bufferpoolGetSmallBuffer(fixture->env.pool),
    };
    twfRequire(sockaddrSetIpAddressPort(&input.peer_addr, "127.0.0.1", 35001) == 0 &&
                   sockaddrSetIpAddressPort(&input.real_localaddr, "127.0.0.2", 35002) == 0,
               "UDP endpoints");
    input.reply_source = input.real_localaddr;
    wevent_t ev        = {.loop = fixture->env.loop, .userdata = &input};
    filtered_input     = &input;
    onUdpListenerFilteredPayloadReceived(&ev);
    twfRequire(filtered_input == NULL, "listener retained the filtered UDP dispatch object");
}

static void pauseStaticPeer(tunnel_t *t, line_t *line)
{
    recordEndpointInit(t, line);
    tunnelHoldUpstreamInput(t, line);
    tunnelReleaseUpstreamInput(t, line);
}

static void receiveStaticBatch(wevent_t *event)
{
    udplistener_test_fixture_t *fixture = weventGetUserdata(event);
    sendFiltered(fixture, event->privdata);
    sendFiltered(fixture, event->privdata);
    twfRequire(fixture->accepted_init_calls == 1 && fixture->accepted_payload_calls == 2,
               "a cleared startup hold discarded fresh UDP input");
}

/* A backlog can outlive a dispatch quantum. Queue the earlier handoff
 * directly and exercise the real socket root for subsequent arrivals. */
static void queueDatagram(void *context)
{
    udplistener_lstate_t *ls = context;
    tunnelNextUpstreamPayload(ls->tunnel, ls->line, bufferpoolGetSmallBuffer(lineGetBufferPool(ls->line)));
}

static void testStaticInitPause(bool yield_first)
{
    twfSetCase("static UDP uses current pressure at ingress and on private replay");
    udplistener_test_fixture_t fixture;
    setupFixture(&fixture);
    local_idle_table_t *tables[1] = {NULL};
    udpsock_t           socket    = {.idle_tables = tables, .listener_fd = -1};
    fixture.next->fnInitU         = pauseStaticPeer;
    twf_adapter_yield_t test      = {0};
    if (yield_first)
        twfAdapterYieldStart(&test, kTunnelDispatchQuantum);
    wevent_t event = {.cb = receiveStaticBatch, .userdata = &fixture, .privdata = &socket};
    twfRequire(wloopPostEvent(fixture.env.loop, &event) && wloopProcessEvents(fixture.env.loop, 0) >= 0,
               "failed to deliver static UDP wake");
    line_t *line = fixture.accepted_line;
    lineRef(line);
    udplistener_lstate_t *ls = lineGetState(line, fixture.listener);
    if (yield_first)
        twfAdapterYieldFinish(&test);

    // One datagram is already in dispatch. A private suffix must sample
    // the latest pressure on the next arrival or on its own turn.
    for (unsigned incoming = 0; incoming < 2; ++incoming)
    {
        const unsigned before = fixture.accepted_payload_calls;
        wloopEnterOperation();
        twfSubmitWhileBusy(NULL, fixture.next, line, true, queueDatagram, ls);
        sendFiltered(&fixture, &socket);
        twfRequire(lineQueuedPayloadCount(line, true) == 1 && ls->ingress != NULL,
                   "the second datagram crossed a still-pending handoff");
        tunnelHoldPressure(fixture.next, line, true);
        if (incoming)
        {
            sendFiltered(&fixture, &socket);
            twfRequire(! ls->ingress, "an observed hold retained the private backlog");
        }
        wloopLeaveOperation(fixture.env.loop);
        twfRequire(fixture.accepted_payload_calls == before + 1 && ls->ingress == NULL,
                   "an observed hold discarded an admitted datagram or released private input");
        tunnelReleaseUpstreamInput(fixture.next, line);
        sendFiltered(&fixture, &socket);
        twfRequire(fixture.accepted_payload_calls == before + 2 && fixture.accepted_init_calls == 1,
                   "static UDP peer did not accept fresh data after release");
    }
    socketmanagerDrainUdpSocketForWorker(&socket, 0);
    twfRequire(fixture.accepted_finish_calls == 1 && tables[0] == NULL, "peer drain failed");
    twfReleaseObservedLine(line);
    teardownFixture(&fixture);
}

static void testStaticInitRefusal(void)
{
    twfSetCase("rejected static Init drops first input and immediately permits the same peer");
    udplistener_test_fixture_t fixture;
    setupFixture(&fixture);
    local_idle_table_t *tables[1] = {NULL};
    udpsock_t           socket    = {.idle_tables = tables, .listener_fd = -1};
    fixture.next->fnInitU         = rejectStaticPeer;
    sendFiltered(&fixture, &socket);
    twfRequire(fixture.accepted_line != NULL && ! fixture.accepted_payload_calls && ! fixture.accepted_finish_calls &&
                   tables[0] != NULL && localidletableGetItemCount(tables[0]) == 0,
               "rejected peer survived Init");
    twfReleaseObservedLine(fixture.accepted_line);

    fixture.next->fnInitU = recordEndpointInit;
    sendFiltered(&fixture, &socket);
    line_t *line = fixture.accepted_line;
    lineRef(line);
    sendFiltered(&fixture, &socket);
    wloopBeginQuiesce(fixture.env.loop);
    sendFiltered(&fixture, &socket);
    twfRequire(fixture.accepted_init_calls == 1 && fixture.accepted_payload_calls == 2 &&
                   localidletableGetItemCount(tables[0]) == 1,
               "peer was duplicated or admitted work after quiesce");
    socketmanagerDrainUdpSocketForWorker(&socket, 0);
    twfRequire(! fixture.accepted_finish_calls && tables[0] == NULL, "quiescing peer drain sent Finish");
    twfReleaseObservedLine(line);
    teardownFixture(&fixture);
}
#endif

static void testStaticTimerRefusal(void)
{
    twfSetCase("static UDP peer registration tolerates first idle timer refusal");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, kTestLargeBuffer, 0);
    local_idle_table_t *tables[1] = {NULL};
    udpsock_t           socket    = {.idle_tables = tables};
    wloopBeginQuiesce(env.loop);
    twfRequire(udpsockGetWorkerIdleTable(&socket) == NULL && tables[0] == NULL,
               "first timer refusal left an idle table");
    socketmanagerDrainUdpSocketForWorker(&socket, 0);
    twfWorkerEnvTeardown(&env);
}

#ifdef OS_LINUX
#include "udplistener_activity.h"
#endif

int main(int argc, char **argv)
{
#ifdef OS_LINUX
    if (argc == 2 && stringCompare(argv[1], "--activity") == 0)
    {
        controlled_endpoints = true;
#if WW_HAVE_SPLICE
        testStaticSpliceRetirement();
        testDynamicSpliceRetirement(false);
        testDynamicSpliceRetirement(true);
#endif
        testProviderLoss();
        testStaticWriteReceipts();
        testPausedListenerReadAtDeadline();
        testDynamicActivity();
        testStaticInitRefusal();
        testStaticInitPause(false);
        testStaticInitPause(true);
        for (unsigned termination = 0; termination < 4; ++termination)
            testDynamicEndpointInitCanCloseItselfReentrantly(termination);
        testDynamicEndpointNonzeroOwnerWorker();
        testDynamicEndpointWorkerShutdownDrainsLiveLine();
        return 0;
    }
#endif
    discard argv;
    twfRequire(argc == 1, "unexpected argument");
    testStaticTimerRefusal();
#if WW_HAVE_SPLICE
    testStaticSpliceRetirement();
    testDynamicSpliceRetirement(false);
    testDynamicSpliceRetirement(true);
#endif
    testWrongWorkerDownstreamCallbacksAbortBeforeLineStateAccess();
    testDynamicEndpointOpenActivateClose();
    testProviderLoss();
    testDynamicEndpointNonzeroOwnerWorker();
    testDynamicEndpointAdmissionShutdown();
    testDynamicEndpointFailedActivationReclaimsPreparedEndpoint();
#if defined(OS_LINUX)
    testStaticInitRefusal();
    testStaticInitPause(false);
    testStaticInitPause(true);
    testDynamicEndpointOpenRollbackFailures();
#endif
    for (unsigned termination = 0; termination < 4; ++termination)
        testDynamicEndpointInitCanCloseItselfReentrantly(termination);
    testDynamicEndpointIngressPinningPauseAndFinish();
    testDynamicEndpointWorkerShutdownDrainsLiveLine();
    testDynamicEndpointOwnerRejectsDownstreamLineDestruction();

    puts("udplistener_dynamic_endpoint_test: all cases passed");
    return 0;
}
