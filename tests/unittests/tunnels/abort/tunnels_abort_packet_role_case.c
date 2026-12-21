/* The dispatcher rejects reversed lifecycle on an owned normal before any
 * callback. A separate worker packet line can reach each installed guard.
 * These are deliberate negative probes, never a supported L4 topology.
 * The helper returns NULL on setup failure. A setup error must never use
 * the numeric exit code reserved for the production guard. */
#include "loggers/network_logger.h"
#include "tunnels_abort_runtime_cases.h"
#include "wwapi.h"

// The two stack and two stream bridges have overlapping private state enums.
#if defined(WATERWALL_ABORT_TEST_HAS_PACKETSTOSTREAM)
void packetstostreamTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void packetstostreamTunnelDownstreamFinish(tunnel_t *t, line_t *line);
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_STREAMTOPACKETS)
void streamtopacketsTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void streamtopacketsTunnelDownstreamFinish(tunnel_t *t, line_t *line);
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_CONNECTIONTOPACKETS)
void ctpTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void ctpTunnelDownstreamFinish(tunnel_t *t, line_t *line);
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_PACKETSTOCONNECTION)
void ptcTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void ptcTunnelDownstreamFinish(tunnel_t *t, line_t *line);
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_WIREGUARDSERVER)
#include "WireGuardServer/interface.h"
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_WIREGUARDCLIENT)
#include "WireGuardClient/interface.h"
#endif

static void acceptUnexpectedForward(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static void acceptUnexpectedPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard t;
    lineReuseBuffer(line, buf);
}

line_t *tunnelsAbortPacketLine(tunnel_t *target, tunnel_t *branch)
{
    if (target == NULL || createNetworkLogger(NULL, true) == NULL)
        return NULL;
    static buffer_pool_t *pool;
    master_pool_t *large  = masterpoolCreateWithCapacity(8);
    master_pool_t *medium = masterpoolCreateWithCapacity(8);
    master_pool_t *small  = masterpoolCreateWithCapacity(8);
    pool                         = bufferpoolCreate(large, medium, small, 4, 8192, 2048, 1024, 8192, 8192);
    if (pool == NULL)
        return NULL;
    GSTATE.shortcut_buffer_pools = &pool;
    getCurrentWorker()->buffer_pool = pool;
    static node_t probe             = {.type = (char *) "AbortProbe"};
    if (target->node == NULL)
        target->node = &probe;
    else if (target->node->type == NULL)
        target->node->type = probe.type;
    tunnel_t *prev = tunnelCreate(&probe, 0, 0);
    tunnel_t *next = tunnelCreate(&probe, 0, 0);
    if (prev == NULL || next == NULL)
        return NULL;
    // A mistakenly restored forwarding default must return and fail the test.
    prev->fnInitD = prev->fnFinishD = acceptUnexpectedForward;
    prev->fnPayloadD             = acceptUnexpectedPayload;
    next->fnEstU = next->fnFinishU = acceptUnexpectedForward;
    next->fnPayloadU            = acceptUnexpectedPayload;
    tunnelBind(prev, target);
    tunnelBind(target, next);
    if (branch != NULL)
    {
        branch->node   = &probe;
        branch->fnEstU = acceptUnexpectedForward;
        tunnelBindDown(target, branch);
    }
    tunnel_t       *path[] = {prev, target, next, branch};
    tunnel_chain_t *chain  = tunnelchainCreate(1);
    uint32_t        offset = 0;
    for (uint16_t i = 0; i < (branch == NULL ? 3 : 4); ++i)
    {
        tunnelchainInsert(chain, path[i]);
        if (path[i]->chain != chain)
            return NULL;
        path[i]->onIndex(path[i], i, &offset);
    }
    chain->contains_packet_node = true;
    tunnelchainFinalize(chain);
    if (! tunnelchainIsFinalized(chain))
        return NULL;
    return tunnelchainGetWorkerPacketLine(chain, 0);
}

int tunnelsAbortPacketFinish(tunnel_t *t, bool upstream)
{
    line_t *line = tunnelsAbortPacketLine(t, NULL);
    if (line == NULL)
        return kAbortCaseAllocationFailed;
    if (upstream)
        tunnelNextUpstreamFinish(t->prev, line);
    else
        tunnelPrevDownstreamFinish(t->next, line);
    return 0;
}

int tunnelsAbortNamedPacketFinish(const char *name)
{
    static const struct
    {
        const char          *name;
        TunnelFlowRoutineFinish guard;
        bool                 upstream;
    } cases[] = {
#if defined(WATERWALL_ABORT_TEST_HAS_PACKETSTOSTREAM)
        {"packetstostream_upstream_packet_finish", packetstostreamTunnelUpstreamFinish, true},
        {"packetstostream_packet_finish", packetstostreamTunnelDownstreamFinish, false},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_STREAMTOPACKETS)
        {"streamtopackets_upstream_packet_finish", streamtopacketsTunnelUpstreamFinish, true},
        {"streamtopackets_downstream_packet_finish", streamtopacketsTunnelDownstreamFinish, false},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_CONNECTIONTOPACKETS)
        {"connectiontopackets_upstream_packet_finish", ctpTunnelUpstreamFinish, true},
        {"connectiontopackets_downstream_packet_finish", ctpTunnelDownstreamFinish, false},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_PACKETSTOCONNECTION)
        {"packetstoconnection_upstream_packet_finish", ptcTunnelUpstreamFinish, true},
        {"packetstoconnection_downstream_packet_finish", ptcTunnelDownstreamFinish, false},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_WIREGUARDSERVER)
        {"wireguardserver_packet_finish", wireguardserverTunnelUpstreamFinish, true},
        {"wireguardserver_downstream_packet_finish", wireguardserverTunnelDownstreamFinish, false},
#endif
#if defined(WATERWALL_ABORT_TEST_HAS_WIREGUARDCLIENT)
        {"wireguardclient_upstream_packet_finish", wireguardclientTunnelUpstreamFinish, true},
        {"wireguardclient_downstream_packet_finish", wireguardclientTunnelDownstreamFinish, false},
#endif
        {NULL, NULL, false}};
    for (unsigned i = 0; cases[i].name != NULL; ++i)
    {
        if (strcmp(cases[i].name, name) != 0)
            continue;
        // A packet rejection must precede any normal-slot dereference.
        tunnel_t *receiver = tunnelCreate(NULL, 0, 0);
        if (receiver == NULL)
            return kAbortCaseAllocationFailed;
        if (cases[i].upstream)
            receiver->fnFinishU = cases[i].guard;
        else
            receiver->fnFinishD = cases[i].guard;
        return tunnelsAbortPacketFinish(receiver, cases[i].upstream);
    }
    return kAbortCaseUnknownName;
}
