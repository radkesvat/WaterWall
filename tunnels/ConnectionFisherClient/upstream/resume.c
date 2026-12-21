#include "structure.h"

void connectionfisherclientTunnelUpstreamResume(tunnel_t *t, line_t *line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleMain);
    ls->pause_from_prev = false;
    if (ls->selected_child != NULL)
        tunnelNextUpstreamResume(t, ls->selected_child);
}
