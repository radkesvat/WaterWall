#include "structure.h"

void connectionfisherclientReportEst(tunnel_t *t, line_t *child)
{
    connectionfisherclient_lstate_t *ls        = lineGetState(child, t);
    line_t                          *main_line = ls->main_line;
    if (main_line == NULL || ! lineCanStartWork(main_line, t))
        return;
    connectionfisherclient_lstate_t *main_ls = lineGetState(main_line, t);
    if (main_ls->main_est_forwarded)
        return;
    assert(main_ls->child_lines[ls->child_slot] == child);
    main_ls->main_est_forwarded = true;
    discard wloopDeferCancel(getCurrentWorkerLoop(), &main_ls->wake);
    lineMarkEstablished(main_line);
    tunnelPrevDownStreamEst(t, main_line);
}

void connectionfisherclientTunnelDownStreamEst(tunnel_t *t, line_t *child)
{
    lineMarkEstablished(child);
    connectionfisherclientReportEst(t, child);
}
