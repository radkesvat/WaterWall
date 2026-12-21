#include "structure.h"

void connectionfisherclientTunnelDownstreamEst(tunnel_t *t, line_t *child)
{
    // The first associated child can report transport readiness before the probe selects a winner.
    connectionfisherclient_lstate_t *ls        = lineGetState(child, t);
    line_t                          *main_line = ls->main_line;
    if (main_line == NULL || ! lineCanStartWork(main_line, t))
        return;
    connectionfisherclient_lstate_t *main_ls = lineGetState(main_line, t);
    if (main_ls->main_est_forwarded)
        return;
    assert(main_ls->child_lines[ls->child_slot] == child);
    main_ls->main_est_forwarded = true;
    tunnelPrevDownstreamEst(t, main_line);
}
