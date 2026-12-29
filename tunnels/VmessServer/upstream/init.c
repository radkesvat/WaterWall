#include "auth.h"
#include "internal.h"
#include "tunnel_startup.h"

void vmessserverTunnelUpstreamInit(tunnel_t *t, line_t *line)
{
    if (tunnelSelectAndPublishTransport(t, line, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, line);
        return;
    }
    vmessserver_lstate_t *ls = lineGetState(line, t);
    vmessserverLinestateInitialize(ls, t, line, kVmessServerLineKindClient);
    if (! vmessserverAuthLineInit(ls))
    {
        vmessserverReason(ls, kVmessServerReasonAdmission);
        tunnelCloseFrom(t, line);
    }
}
