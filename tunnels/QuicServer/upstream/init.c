#include "structure.h"

void quicserverTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    quic_context_t *context = quicBeginLineInit(t, l);
    if (context == NULL)
    {
        tunnelCloseFrom(t, l, NULL);
        return;
    }

    /* The new next-side line has independent ownership from the caller. */
    tunnelNextUpStreamInit(t, quicNextLine(context));
    quicCompleteLineInit(context);
}
