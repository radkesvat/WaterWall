#include "structure.h"

bool sniffrouterRouteMatchesHost(const sniffrouter_route_t *route, const uint8_t *host, uint32_t host_len)
{
    for (uint32_t i = 0; i < route->domains_count; ++i)
    {
        if (domainPatternMatches(&route->domains[i], host, host_len))
            return true;
    }
    return false;
}

void sniffrouterRouteTableDestroy(sniffrouter_tstate_t *ts)
{
    for (uint32_t ri = 0; ri < ts->routes_count; ++ri)
    {
        sniffrouter_route_t *route = &ts->routes[ri];
        domainPatternsDestroy(route->domains, route->domains_count);
    }

    memoryFree(ts->routes);
    ts->routes             = NULL;
    ts->routes_count       = 0;
    ts->enabled_detections = 0;
}
