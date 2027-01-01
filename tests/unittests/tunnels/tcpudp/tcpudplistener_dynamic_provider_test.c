/*
 * Covers: tcpudplistener dynamic provider; the explicit inputs, callbacks and expected results below
 * define this suite.
 * CTest: waterwall.tcpudplistener_dynamic_provider_unit
 */
#include "TcpUdpListener/structure.h"

#include "UdpListener/interface.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "net/tunnel_flow_advanced.h"

static void testMergedIngress(void)
{
    twfSetCase("return to the child that accepted each line even after a source rewrite");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 0);
    twf_trace_t tcp = {0}, udp = {0}, service = {0};
    tunnel_t   *wrapper = tunnelCreate(NULL, sizeof(tcpudplistener_tstate_t), 0);
    twfRequire(wrapper != NULL, "listener wrapper construction failed");
    wrapper->fnEstD                = tcpudplistenerTunnelDownstreamEst;
    wrapper->fnFinishD             = tcpudplistenerTunnelDownstreamFinish;
    wrapper->fnPayloadD            = tcpudplistenerTunnelDownstreamPayload;
    tcpudplistener_tstate_t *state = tunnelGetState(wrapper);
    state->tcp_node.instance       = twfCreatePrevTunnel(&tcp);
    state->udp_node.instance       = twfCreatePrevTunnel(&udp);
    tunnel_t *end                  = twfCreateNextTunnel(&service);
    tunnelBindUp(state->tcp_node.instance, wrapper);
    tunnelBindUp(state->udp_node.instance, wrapper);
    tunnelBind(wrapper, end);
    tunnel_t       *path[] = {state->tcp_node.instance, state->udp_node.instance, wrapper, end};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);
    line_t         *a      = twfObservedLine(state->tcp_node.instance);
    line_t         *b      = twfObservedLine(state->udp_node.instance);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(a), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(b), IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(a), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(b), IP_PROTO_UDP);
    tunnelNextUpstreamInit(state->tcp_node.instance, a);
    tunnelNextUpstreamInit(state->udp_node.instance, b);
    twfRequire(wrapper->prev == NULL && lineCanStartWork(a, end) && lineCanStartWork(b, end),
               "expected both private listener edges");
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(a), IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(b), IP_PROTO_TCP);
    tunnelPrevDownstreamEst(end, b);
    tunnelPrevDownstreamEst(end, a);
    tunnelHoldUpstreamInput(end, b);
    twfRequire(tunnelConsumerPaused(state->udp_node.instance, b, true) &&
                   ! tunnelConsumerPaused(state->tcp_node.instance, a, true),
               "pressure crossed merged listeners after rewriting the source");
    tunnelPrevDownstreamPayload(end, a, bufferpoolGetSmallBuffer(lineGetBufferPool(a)));
    tunnelCloseFrom(end, a);
    twfReleaseObservedLine(a);
    twfRequireEqualText(tcp.seq, "epf", "TCP events were misrouted");
    twfRequire(lineCanStartWork(b, state->udp_node.instance), "TCP closure took down the UDP child");
    tunnelReleaseUpstreamInput(end, b);
    twfRequire(! tunnelConsumerPaused(state->udp_node.instance, b, true), "release missed the UDP source");
    tunnelPrevDownstreamPayload(end, b, bufferpoolGetSmallBuffer(lineGetBufferPool(b)));
    tunnelCloseFrom(state->udp_node.instance, b);
    twfReleaseObservedLine(b);
    twfRequireEqualText(udp.seq, "ep", "UDP events were misrouted");
    twfRequireEqualText(service.seq, "IIF", "listener finish was missed or reflected");
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    for (size_t i = 0; i < ARRAY_SIZE(path); ++i)
        tunnelDestroy(path[i]);
    twfWorkerEnvTeardown(&env);
}

int main(void)
{
    testMergedIngress();
    twfSetCase("tcpudplistener_dynamic_provider_test");
    tunnel_t *wrapper = tunnelCreate(NULL, sizeof(tcpudplistener_tstate_t), 0);
    tunnel_t *child   = tunnelCreate(NULL, 0, 0);
    twfRequire(wrapper != NULL && child != NULL, "failed to create TcpUdpListener provider delegation fixture");

    tcpudplistener_tstate_t *state = tunnelGetState(wrapper);
    state->udp_node.instance       = child;

    const udplistener_dynamic_provider_t delegated = tcpudplistenerGetDynamicProvider(wrapper);
    const udplistener_dynamic_provider_t direct    = udplistenerGetDynamicProvider(child);
    twfRequire(delegated.instance == child, "TcpUdpListener did not delegate the private UdpListener instance");
    twfRequire(delegated.open == direct.open && delegated.activate == direct.activate &&
                   delegated.close == direct.close && delegated.get_line_info == direct.get_line_info,
               "TcpUdpListener did not return the exact private UdpListener provider capability");

    state->udp_node.instance                    = NULL;
    const udplistener_dynamic_provider_t absent = tcpudplistenerGetDynamicProvider(wrapper);
    twfRequire(absent.instance == NULL && absent.open == NULL && absent.activate == NULL && absent.close == NULL &&
                   absent.get_line_info == NULL,
               "TcpUdpListener reported a provider without its private UdpListener child");

    tunnelDestroy(child);
    tunnelDestroy(wrapper);
    puts("tcpudplistener_dynamic_provider_test: all cases passed");
    return 0;
}
