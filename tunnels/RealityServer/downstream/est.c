#include "structure.h"

void realityserverTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    realityserver_lstate_t *ls             = lineGetState(l, t);
    bool                    handoff_cutoff = ls->mode == kRealityServerModeHandoffAwaitConfirm;
    if (ls->closing_destination_for_authorized || handoff_cutoff || ls->prev_est_sent || ls->terminal_closing)
    {
        return;
    }

    ls->prev_est_sent = true;
    tunnelPrevDownStreamEst(t, l);
}
