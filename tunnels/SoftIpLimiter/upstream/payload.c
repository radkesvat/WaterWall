#include "structure.h"

input_result_t softiplimiterTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    softiplimiter_lstate_t *ls = lineGetState(l, t);
    if (! ls->next_init_submitted)
        softiplimiterHandleInitialPayload(t, l, input);
    else
        softiplimiterRelay(t, l, input);
    return kInputReady;
}
