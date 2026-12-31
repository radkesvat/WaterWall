/*
 * Compare ConnectionToPackets selection and TcpUdpConnector Init for every
 * source and destination flag combination. Mock entries record the branch
 * chosen on a normal line without opening sockets.
 * CTest: waterwall.transport_classifier_matrix_unit
 */
#define kTunnelStateSize kCtpTunnelStateSize
#define kLineStateSize   kCtpLineStateSize
#include "ConnectionToPackets/structure.h"
#undef kLineStateSize
#undef kTunnelStateSize

#define kTunnelStateSize kTcpUdpConnectorTunnelStateSize
#define kLineStateSize   kTcpUdpConnectorLineStateSize
#include "TcpUdpConnector/structure.h"
#undef kLineStateSize
#undef kTunnelStateSize

#include "fixtures/callback_trace.h"
#include "fixtures/single_worker.h"
#include "lwip/prot/ip4.h"

typedef struct classifier_case_s
{
    const char       *name;
    address_context_t context;
    uint8_t           expected_protocol;
} classifier_case_t;

#define FLAGS(tcp, udp, icmp, packet)                                                                                  \
    {.proto_tcp = (tcp), .proto_udp = (udp), .proto_icmp = (icmp), .proto_packet = (packet)}

static const classifier_case_t kCases[] = {
    {"absent", FLAGS(0, 0, 0, 0), 0},
    {"tcp", FLAGS(1, 0, 0, 0), IP_PROTO_TCP},
    {"udp", FLAGS(0, 1, 0, 0), IP_PROTO_UDP},
    {"icmp", FLAGS(0, 0, 1, 0), 0},
    {"packet", FLAGS(0, 0, 0, 1), 0},
    {"tcp+udp", FLAGS(1, 1, 0, 0), IP_PROTO_TCP},
    {"tcp+icmp", FLAGS(1, 0, 1, 0), 0},
    {"tcp+packet", FLAGS(1, 0, 0, 1), 0},
    {"udp+icmp", FLAGS(0, 1, 1, 0), 0},
    {"udp+packet", FLAGS(0, 1, 0, 1), 0},
    {"icmp+packet", FLAGS(0, 0, 1, 1), 0},
    {"tcp+udp+icmp", FLAGS(1, 1, 1, 0), 0},
    {"tcp+udp+packet", FLAGS(1, 1, 0, 1), 0},
    {"tcp+icmp+packet", FLAGS(1, 0, 1, 1), 0},
    {"udp+icmp+packet", FLAGS(0, 1, 1, 1), 0},
    {"all", FLAGS(1, 1, 1, 1), 0},
};

/* Domain diagnostic: both source/destination contexts and the selected node
 * identify the failing classifier matrix element. */
static void fail(const classifier_case_t *dest, const classifier_case_t *source, const char *node, const char *message)
{
    fprintf(stderr,
            "transport classifier failed for %s destination=%s source=%s: %s\n",
            node,
            dest->name,
            source->name,
            message);
    exit(1);
}

int main(void)
{
    twfSetCase("transport classifier matrix");
    twfRuntimeSetup();
    twf_trace_t prev_trace, tcp_trace, udp_trace;
    tunnel_t   *prev     = twfCreatePrevTunnel(&prev_trace);
    tunnel_t   *selector = tunnelCreate(NULL, sizeof(tcpudpconnector_tstate_t), 0);
    tunnel_t   *tcp      = twfCreateNextTunnel(&tcp_trace);
    tunnel_t   *udp      = twfCreateNextTunnel(&udp_trace);
    twfRequire(selector != NULL, "failed to create selector");
    selector->fnInitU = tcpudpconnectorTunnelUpstreamInit;
    tunnelBind(prev, selector);
    tunnelBindDown(selector, tcp);
    tunnelBindDown(selector, udp);
    tcpudpconnector_tstate_t *state = tunnelGetState(selector);
    state->tcp_entry                = tcp;
    state->udp_entry                = udp;
    tunnel_t       *path[]          = {prev, selector, tcp, udp};
    tunnel_chain_t *chain           = twfChainCreate(path, ARRAY_SIZE(path), false);

    for (size_t dest_index = 0; dest_index < ARRAY_SIZE(kCases); ++dest_index)
    {
        for (size_t source_index = 0; source_index < ARRAY_SIZE(kCases); ++source_index)
        {
            const classifier_case_t *dest   = &kCases[dest_index];
            const classifier_case_t *source = &kCases[source_index];
            line_t                  *line   = twfObservedLine(prev);
            line->routing_context.dest_ctx  = dest->context;
            line->routing_context.src_ctx   = source->context;

            const uint8_t expected = dest->expected_protocol;

            uint8_t protocol = UINT8_C(0xA5);
            bool    accepted = ctpSelectProtocol(NULL, line, &protocol);
            if (accepted != (expected != 0))
            {
                fail(dest, source, "ConnectionToPackets", "accept/reject result differed");
            }
            if (accepted && protocol != expected)
            {
                fail(dest, source, "ConnectionToPackets", "selected protocol differed");
            }
            if (! accepted && protocol != UINT8_C(0xA5))
            {
                fail(dest, source, "ConnectionToPackets", "rejection modified the output protocol");
            }

            prev_trace = tcp_trace = udp_trace = (twf_trace_t) {0};
            tunnelNextUpstreamInit(prev, line);
            if (tcp_trace.next_init != (expected == IP_PROTO_TCP) ||
                udp_trace.next_init != (expected == IP_PROTO_UDP) || prev_trace.prev_finish != (expected == 0))
            {
                fail(dest, source, "TcpUdpConnector", "selected connector differed");
            }
            if (expected != 0)
                tunnelCloseFrom(prev, line);
            twfReleaseObservedLine(line);
        }
    }

    twfChainDestroy(chain);
    tunnelDestroy(udp);
    tunnelDestroy(tcp);
    tunnelDestroy(selector);
    tunnelDestroy(prev);
    twfRuntimeTeardown();
    puts("transport classifier matrix tests passed");
    return 0;
}
