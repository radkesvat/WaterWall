#include "structure.h"

void connectionfisherclientTunnelUpStreamResume(tunnel_t *t, line_t *line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleMain);
    ls->prev_paused = false;
    if (ls->selected_child != NULL)
        tunnelNextUpStreamResume(t, ls->selected_child);
}
