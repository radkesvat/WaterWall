#include "structure.h"

void connectionfisherclientTunnelUpstreamFinish(tunnel_t *t, line_t *line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    if (ls->selected_child != NULL)
    {
        if (! connectionfisherclientTransferWinner(t, line))
            tunnelFailLine(t, line);
        return;
    }

    if (bufferqueueGetEntryCount(&ls->pending_up) == 0)
        return;
    if (ls->open_child_count == 0 || getHRTimeUs() / 1000U >= ls->selection_deadline_ms)
    {
        tunnelFailLine(t, line);
        return;
    }

    /* A probe can still succeed. Keep this exact race and its original
     * timeout until a child posts the transfer or the last candidate fails. */
    tunnelDeferFinish(t, line);
    if (! tunnelRetainDrain(t, line, &ls->selection_timeout))
        tunnelFailLine(t, line);
}
