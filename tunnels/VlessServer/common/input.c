#include "internal.h"
#include "tunnel_dispatch.h"

void vlessserverResumeInput(tunnel_t *t, line_t *client)
{
    vlessserver_lstate_t *ls = lineGetState(client, t);
    ls->waiting_for_remote   = false;
    if (tunnelFinishIsDeferred(t, client))
    {
        if (tunnelDispatchHasTime(client) && ! tunnelRequestTurn(t, client, true, true))
            tunnelFailLine(t, client);
        return;
    }
    tunnelResumeInput(t, client, true);
}

void vlessserverFinishInput(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls)
{
    stream_input_t *stream = inputStream(tunnelInput(t, l, true));
    if (vlessserverDrainUdpPackets(t, l, ls, stream, true) == kInputBlocked || l->aborting)
        return;
    if (streamAvailable(stream))
    {
        tunnelFailLine(t, l);
        return;
    }
    ls->orderly_finish = true;
    tunnelCompleteFinish(t, l);
}
