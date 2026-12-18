#include "structure.h"

void connectionfisherclientTunnelDownStreamResume(tunnel_t *t, line_t *line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleChild);
    ls->next_paused = false;
    if (ls->child_handshake_complete)
        connectionfisherclientScheduleReplay(ls);
}
