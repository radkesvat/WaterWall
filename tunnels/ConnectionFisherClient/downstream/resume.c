#include "structure.h"

void connectionfisherclientTunnelDownstreamResume(tunnel_t *t, line_t *line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleChild);
    ls->pause_from_next = false;
    if (ls->child_handshake_complete)
        connectionfisherclientScheduleUploadDrain(ls);
}
