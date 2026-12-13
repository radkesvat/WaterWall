#include "structure.h"

void reverseclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                 context;
    reverseclient_tstate_t *ts = tunnelGetState(t);
    // Construction rollback may skip the normal Stop stage.
    reverseclientVerifyDrained(ts);
    reverseclientHandshakeDestroy(ts->handshake_bytes);
    tunnelDestroy(t);
}
