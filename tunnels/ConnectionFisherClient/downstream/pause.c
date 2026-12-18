#include "structure.h"

void connectionfisherclientTunnelDownStreamPause(tunnel_t *t, line_t *line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleChild);
    ls->next_paused = true;
    if (ls->child_handshake_complete && ls->main_line != NULL)
        connectionfisherclientPauseMain(t, ls->main_line);
}
