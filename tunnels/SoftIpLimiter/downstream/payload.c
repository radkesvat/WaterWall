#include "structure.h"

void softiplimiterTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    softiplimiter_lstate_t *ls = lineGetState(l, t);

    if (ls->phase == kSoftIpLimiterPhasePassthrough)
    {
        tunnelPrevDownStreamPayload(t, l, buf);
        return;
    }

    assert(ls->phase == kSoftIpLimiterPhaseEstablished);

    softiplimiter_table_result_t result = {0};
    if (UNLIKELY(! softiplimiterTouchLine(t, ls, softiplimiterNowMs(), &result)))
    {
        lineReuseBuffer(l, buf);
        softiplimiterLogActiveClose(t, l, ls, NULL, &result);
        softiplimiterCloseLine(t, l, kSoftIpLimiterCloseInternal);
        return;
    }

    tunnelPrevDownStreamPayload(t, l, buf);
}
