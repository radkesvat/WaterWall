#include "structure.h"

void softiplimiterTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    softiplimiter_lstate_t *ls = lineGetState(l, t);

    assert(ls->gate.opened);
    if (! ls->admitted)
    {
        tunnelPrevDownStreamPayload(t, l, buf);
        return;
    }

    softiplimiter_table_result_t result = {0};
    if (UNLIKELY(! softiplimiterTouchLine(t, ls, softiplimiterNowMs(), &result)))
    {
        lineReuseBuffer(l, buf);
        softiplimiterLogActiveClose(t, l, ls, NULL, &result);
        tunnelCloseFrom(t, l, softiplimiterLinestateDestroy);
        return;
    }

    tunnelPrevDownStreamPayload(t, l, buf);
}
