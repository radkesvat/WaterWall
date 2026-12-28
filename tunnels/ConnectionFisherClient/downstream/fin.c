#include "structure.h"

void connectionfisherclientTunnelDownstreamFinish(tunnel_t *t, line_t *child)
{
    connectionfisherclient_lstate_t *ls = lineGetState(child, t);
    assert(ls->role == kConnectionFisherClientRoleChild);
    if (tunnelInputHasItem(t, child, false) ||
        (ls->child_handshake_complete && (ls->detached_upload || tunnelPayloadPending(child, true))))
        tunnelFailLine(t, child);
}
