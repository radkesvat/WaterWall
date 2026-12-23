#include "structure.h"

void rdpclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rdpclientSubmitApp(t, l, buf);
}
