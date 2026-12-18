#include "structure.h"

void connectionfisherclientTunnelUpStreamPause(tunnel_t *t, line_t *line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleMain);
    ls->prev_paused = true;
    if (ls->selected_child != NULL)
        tunnelNextUpStreamPause(t, ls->selected_child);
}
