#include "structure.h"

static bool domainMatches(const sniffrouter_domain_t *pattern, const uint8_t *host, uint32_t host_len)
{
    switch (pattern->kind)
    {
    case kSniffDomainAny:
        return host_len != 0;
    case kSniffDomainExact:
        if (host_len != pattern->length)
            return false;
        break;
    case kSniffDomainSuffix:
        if (host_len <= pattern->length)
            return false;
        host += host_len - pattern->length;
        break;
    }

    for (uint32_t i = 0; i < pattern->length; ++i)
    {
        if (asciiLower(host[i]) != (uint8_t) pattern->value[i])
            return false;
    }
    return true;
}

bool sniffrouterRouteMatchesHost(const sniffrouter_route_t *route, const uint8_t *host, uint32_t host_len)
{
    for (uint32_t i = 0; i < route->domains_count; ++i)
    {
        if (domainMatches(&route->domains[i], host, host_len))
            return true;
    }
    return false;
}

void sniffrouterRouteTableDestroy(sniffrouter_tstate_t *ts)
{
    for (uint32_t ri = 0; ri < ts->routes_count; ++ri)
    {
        sniffrouter_route_t *route = &ts->routes[ri];
        for (uint32_t di = 0; di < route->domains_count; ++di)
            memoryFree(route->domains[di].value);
        memoryFree(route->domains);
    }

    memoryFree(ts->routes);
    ts->routes             = NULL;
    ts->routes_count       = 0;
    ts->enabled_detections = 0;
}
