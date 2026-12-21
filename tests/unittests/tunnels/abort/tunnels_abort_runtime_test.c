/*
 * Covers: tunnels abort runtime; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: caseAdapterChainHeadFinish, caseAdapterChainHeadPayload, caseAdapterChainEndFinish,
 * caseAdapterChainEndPayload, caseNormalDefaultReject, caseNormalDefaultUpstreamEst,
 * caseNormalDefaultDownstreamInit, casePacketLifecycleAnchorFinish; the driver lists the remaining cases
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: owning suite registration in tests/cmake/native/; this is a helper/conditional source, not a
 * separate selectable test
 */
/*
 * Runtime proof that the audited Category-D sites really do end the process
 * through abortProgramNow(1).
 *
 * The executable runs one named case per invocation and never owns a
 * subprocess: run_tunnels_abort_runtime_test.cmake provides the process
 * boundary and requires the exact hard-abort result of 1.
 *
 * Every case is compiled in only when its tunnel target exists, so an optional
 * or platform-specific tunnel removes its own case and nothing else.
 */
#include "loggers/internal_logger.h"
#include "wwapi.h"

#include "tunnels_abort_runtime_cases.h"

#include "adapter.h"
#include "fixtures/worker_registry_fixture.h"

/*
 * Fake worker table for the stubbed GSTATE below. Without it the identity
 * predicates correctly report "not an event worker" and the checked
 * current-worker accessors reject this test.
 */
static test_worker_registry_t g_test_worker_registry;

// Category-D callbacks under test. They are declared here rather than pulled in
// through their owning tunnel's structure.h so this translation unit stays free
// of per-tunnel state-size enumerators.
#if defined(WATERWALL_ABORT_TEST_HAS_TESTERCLIENT)
void testerclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_SPEEDLIMIT)
tunnel_t *speedlimitTunnelCreate(node_t *node);
#endif

static int caseAdapterGuard(adapter_edge_t edge, bool payload)
{
    node_t    node    = {.name = (char *) "AdapterGuardTest"};
    tunnel_t *adapter = adapterCreate(&node, 0, 0, edge);
    if (! payload)
        return tunnelsAbortPacketFinish(adapter, edge == kAdapterChainHead);
    line_t *line = tunnelsAbortPacketLine(adapter, NULL);
    if (line == NULL)
        return kAbortCaseAllocationFailed;
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    if (edge == kAdapterChainHead)
        tunnelNextUpstreamPayload(adapter->prev, line, buf);
    else
        tunnelPrevDownstreamPayload(adapter->next, line, buf);
    return 0;
}

static int caseAdapterChainHeadFinish(void)
{
    return caseAdapterGuard(kAdapterChainHead, false);
}

static int caseAdapterChainHeadPayload(void)
{
    return caseAdapterGuard(kAdapterChainHead, true);
}

static int caseAdapterChainEndFinish(void)
{
    return caseAdapterGuard(kAdapterChainEnd, false);
}

static int caseAdapterChainEndPayload(void)
{
    return caseAdapterGuard(kAdapterChainEnd, true);
}

static void acceptInit(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static int rejectReverseLifecycle(bool upstream, bool normal)
{
    tunnel_t *t = tunnelCreate(NULL, 0, 0);
    line_t   *line = tunnelsAbortPacketLine(t, NULL);
    if (line == NULL)
        return kAbortCaseAllocationFailed;
    if (normal)
    {
        t->fnInitU = acceptInit;
        line       = lineCreateForTunnel(t->prev, 0);
        tunnelNextUpstreamInit(t->prev, line);
        if (! lineCanStartWork(line, t))
            return kAbortCaseAllocationFailed;
    }
    if (upstream)
        tunnelUpstreamEst(t, line);
    else
        tunnelDownstreamInit(t, line);
    return 0;
}

static int caseNormalUpstreamEst(void)
{
    return rejectReverseLifecycle(true, true);
}

static int caseNormalDownstreamInit(void)
{
    return rejectReverseLifecycle(false, true);
}

static int caseNormalDefaultUpstreamEst(void)
{
    return rejectReverseLifecycle(true, false);
}

static int caseNormalDefaultDownstreamInit(void)
{
    return rejectReverseLifecycle(false, false);
}

static int casePacketLifecycleAnchorFinish(bool upstream)
{
    tunnel_t *anchor = packettunnelCreate(NULL, sizeof(packet_lifecycle_anchor_t), 0);
    if (anchor == NULL ||
        ! packettunnelConfigureLifecycleAnchor(
            anchor, "PacketAnchorTest", tunnelDefaultUpstreamPayload, kPacketLifecycleAnchorPublishUpstream))
    {
        return kAbortCaseAllocationFailed;
    }

    return tunnelsAbortPacketFinish(anchor, upstream);
}

static int casePacketLifecycleAnchorUpstreamFinish(void)
{
    return casePacketLifecycleAnchorFinish(true);
}

static int casePacketLifecycleAnchorDownstreamFinish(void)
{
    return casePacketLifecycleAnchorFinish(false);
}

#if defined(WATERWALL_ABORT_TEST_HAS_TESTERCLIENT)
// TesterClient is a chain head, so no previous tunnel can invoke this callback.
static int caseTesterClientDisabledUpstreamFinish(void)
{
    tunnel_t *t = tunnelCreate(NULL, 0, 0);
    if (t == NULL)
        return kAbortCaseAllocationFailed;
    t->fnFinishU = testerclientTunnelUpstreamFinish;
    return tunnelsAbortPacketFinish(t, true);
}
#endif

#if defined(WATERWALL_ABORT_TEST_HAS_SPEEDLIMIT)
static int caseSpeedLimitDisabledDownstreamInit(void)
{
    cJSON *settings = cJSON_Parse("{\"bytes-per-sec\":1024,\"limit-mode\":\"per-line\",\"work-mode\":\"pause\"}");
    if (settings == NULL)
    {
        return kAbortCaseAllocationFailed;
    }
    node_t    node = {.node_settings_json = settings};
    tunnel_t *t    = speedlimitTunnelCreate(&node);
    if (t == NULL)
    {
        cJSON_Delete(settings);
        return kAbortCaseAllocationFailed;
    }

    line_t *line = tunnelsAbortPacketLine(t, NULL);
    if (line == NULL)
        return kAbortCaseAllocationFailed;
    tunnelDownstreamInit(t, line);
    return 0;
}
#endif

typedef struct abort_case_s
{
    const char *name;
    int (*run)(void);

} abort_case_t;

static const abort_case_t kAbortCases[] = {
    {"normal_invalid_upstream_est", caseNormalUpstreamEst},
    {"normal_invalid_downstream_init", caseNormalDownstreamInit},
    {"normal_default_upstream_est", caseNormalDefaultUpstreamEst},
    {"normal_default_downstream_init", caseNormalDefaultDownstreamInit},
#if defined(WATERWALL_ABORT_TEST_HAS_HTTPCLIENT)
    {"httpclient_disabled_upstream_est", tunnelsAbortHttpClientUpstreamEstCase},
    {"httpclient_disabled_downstream_init", tunnelsAbortHttpClientDownstreamInitCase},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_ROUTER)
    {"router_disabled_upstream_est", tunnelsAbortRouterTargetEstCase},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_TLSSERVER)
    {"tlsserver_disabled_upstream_est", tunnelsAbortTlsServerClosingEstCase},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_REALITYSERVER)
    {"realityserver_disabled_upstream_est", tunnelsAbortRealityServerClosingEstCase},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_VLESSSERVER)
    {"vlessserver_disabled_downstream_init", tunnelsAbortVlessServerClosingInitCase},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_VLESSCLIENT)
    {"vlessclient_disabled_downstream_init", tunnelsAbortVlessClientUdpInitCase},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_TROJANSERVER)
    {"trojanserver_disabled_downstream_init", tunnelsAbortTrojanServerClosingInitCase},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_TROJANCLIENT)
    {"trojanclient_disabled_downstream_init", tunnelsAbortTrojanClientUdpInitCase},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_TLSSERVER)
    {"tlsserver_draining_downstream_init", tunnelsAbortTlsServerDrainingInitCase},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_SOCKS5CLIENT)
    {"socks5client_udp_application_downstream_init", tunnelsAbortSocks5ClientUdpApplicationInitCase},
    {"socks5client_udp_control_downstream_init", tunnelsAbortSocks5ClientUdpControlInitCase},
    {"socks5client_udp_relay_downstream_init", tunnelsAbortSocks5ClientUdpRelayInitCase},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_SPEEDLIMIT)
    {"speedlimit_disabled_downstream_init", caseSpeedLimitDisabledDownstreamInit},
#endif
    {"adapter_chain_head_finish", caseAdapterChainHeadFinish},
    {"adapter_chain_head_payload", caseAdapterChainHeadPayload},
    {"adapter_chain_end_finish", caseAdapterChainEndFinish},
    {"adapter_chain_end_payload", caseAdapterChainEndPayload},
    {"packet_lifecycle_anchor_upstream_finish", casePacketLifecycleAnchorUpstreamFinish},
    {"packet_lifecycle_anchor_downstream_finish", casePacketLifecycleAnchorDownstreamFinish},
#if defined(WATERWALL_ABORT_TEST_HAS_TESTERCLIENT)
    {"testerclient_disabled_upstream_finish", caseTesterClientDisabledUpstreamFinish},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_KCPCLIENT)
    {"kcpclient_impossible_kcp_mtu_rejection", tunnelsAbortKcpClientMtuCase},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_KCPSERVER)
    {"kcpserver_impossible_kcp_mtu_rejection", tunnelsAbortKcpServerMtuCase},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_ROUTER)
    {"router_geoip_rule_without_open_database", tunnelsAbortRouterGeoipUnopenedDatabaseCase},
#endif
};

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        fprintf(stderr, "usage: %s <case-name>\n", (argc > 0) ? argv[0] : "tunnels_abort_runtime_test");
        return kAbortCaseUsageError;
    }

    // Install worker zero for cases that need an owner worker or a finalized packet chain.
    GSTATE.workers_count = 1;
    testWorkerRegistryInstallForDispatch(&g_test_worker_registry);
    testWorkerBindWID(0);
    if (createInternalLogger(NULL, true) == NULL)
        return kAbortCaseAllocationFailed;

    int result = tunnelsAbortNamedPacketFinish(argv[1]);
    for (size_t i = 0; result == kAbortCaseUnknownName && i < ARRAY_SIZE(kAbortCases); ++i)
        if (strcmp(argv[1], kAbortCases[i].name) == 0)
            result = kAbortCases[i].run();
    if (result == kAbortCaseUnknownName)
        fprintf(stderr, "unknown abort case: %s\n", argv[1]);

    // The one-shot fixture intentionally lives until process exit.
    // A setup failure or a returning guard must never be reported as
    // exit 1 by a leak detector running on the failing path.
    fflush(NULL);
    _Exit(result);
}
