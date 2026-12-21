#include "structure.h"

void connectionfisherclientTunnelDownstreamFinish(tunnel_t *t, line_t *child)
{
    connectionfisherclient_lstate_t *ls = lineGetState(child, t);
    assert(ls->role == kConnectionFisherClientRoleChild);
    line_t *main_line = ls->main_line;
    if (main_line != NULL)
    {
        connectionfisherclient_lstate_t *main_ls = lineGetState(main_line, t);
        assert(main_ls->child_lines[ls->child_slot] == child && main_ls->open_child_count > 0);
        ls->main_line                        = NULL;
        main_ls->child_lines[ls->child_slot] = NULL;
        if (main_ls->selected_child == child)
            main_ls->selected_child = NULL;
        if (--main_ls->open_child_count == 0)
            connectionfisherclientCloseMainLine(t, main_line);
        lineUnref(main_line);
    }
    connectionfisherclientLinestateDestroyChild(t, child);
}
