#include "structure.h"

void connectionfisherclientTunnelDownstreamFinish(tunnel_t *t, line_t *child)
{
    connectionfisherclient_lstate_t *ls = lineGetState(child, t);
    assert(ls->role == kConnectionFisherClientRoleChild);
    if (ls->child_handshake_complete &&
        (bufferqueueGetEntryCount(&ls->pending_up) != 0 || tunnelPayloadPending(child, true)))
        tunnelFailLine(t, child);
}
