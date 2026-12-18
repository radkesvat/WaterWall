#include "structure.h"

#include "loggers/network_logger.h"

void packetcounterTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    discard t;
    // Absorbing this is the whole job. PacketCounter terminates the chain, so
    // there is no next to forward to; it owns no per-line state, so there is
    // nothing to release; and its completion is timer- and report-driven, never
    // signalled by Finish.
    //
    // This layer-3 endpoint receives the chain's worker packet line. In a
    // UdpListener -> WireGuardServer -> PacketCounter chain the UDP ingress
    // is a different normal line. Its Finish ends at WireGuardServer.
    discard l;
}
