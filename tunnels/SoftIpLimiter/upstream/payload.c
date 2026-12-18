#include "structure.h"

void softiplimiterTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    softiplimiter_lstate_t *ls = lineGetState(l, t);

    if (! ls->gate.opened)
    {
        softiplimiterHandleInitialPayload(t, l, buf);
        return;
    }

    if (ls->admitted)
    {
        softiplimiter_table_result_t result = {0};
        if (UNLIKELY(! softiplimiterTouchLine(t, ls, softiplimiterNowMs(), &result)))
        {
            lineReuseBuffer(l, buf);
            softiplimiterLogActiveClose(t, l, ls, NULL, &result);
            tunnelCloseFrom(t, l, softiplimiterLinestateDestroy);
            return;
        }
    }
    tunnelNextUpStreamPayload(t, l, buf);
}
