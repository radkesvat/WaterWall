#include "structure.h"

/* Carrier input is routed to the associated application line's protocol state. */
void rdpclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rdpclient_lstate_t *cls = lineGetState(l, t);
    if (cls->tunnel != t || ! cls->is_carrier || cls->front == NULL)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    rdpclientIngestDown(t, cls->front, buf);
}
