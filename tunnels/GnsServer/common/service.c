#include "GnsCommon/endpoint.h"
#include "GnsServer/interface.h"

line_t *gnsserverCreateApplication(tunnel_t *t, line_t *carrier)
{
    line_t *service = lineCreateForTunnel(t, lineGetWID(carrier));
    gnsEndpointCopyCompanionContext(service, carrier, IP_PROTO_TCP);
    return service;
}
