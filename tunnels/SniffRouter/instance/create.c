#include "structure.h"

#include "loggers/network_logger.h"

static bool loadDomainString(sniffrouter_domain_t *pattern, const cJSON *item, const char *json_path)
{
    const char *value = cJSON_GetStringValue(item);
    if (value == NULL || (item->type & cJSON_StringHasEmbeddedNul) != 0)
    {
        LOGF("JSON Error: %s (string field) : expected a domain pattern", json_path);
        return false;
    }

    // Only the literal "*" is a catch-all. Trimming "*.." first would widen an invalid route.
    if (stringCompare(value, "*") == 0)
    {
        pattern->kind = kSniffDomainAny;
        return true;
    }

    size_t length = stringLength(value);
    while (length > 0 && value[length - 1] == '.')
        --length;

    if (length == 0 || length > UINT32_MAX)
    {
        LOGF("JSON Error: %s (string field) : invalid domain pattern length", json_path);
        return false;
    }

    const bool wildcard = value[0] == '*';
    if (wildcard)
    {
        // Keep the dot so that "*.example.com" cannot match "myexample.com".
        ++value;
        --length;
    }
    if ((wildcard && (length < 2 || value[0] != '.' || value[1] == '.')) || strchr(value, '*') != NULL)
    {
        LOGF("JSON Error: %s (string field) : wildcard domains must use \"*.example.com\" form", json_path);
        return false;
    }
    if (strpbrk(value, ":/\\") != NULL)
    {
        LOGF("JSON Error: %s (string field) : expected a domain pattern, not a URL or host:port", json_path);
        return false;
    }

    pattern->kind   = wildcard ? kSniffDomainSuffix : kSniffDomainExact;
    pattern->length = (uint32_t) length;
    pattern->value  = memoryAllocate(length + 1U);
    for (size_t i = 0; i < length; ++i)
        pattern->value[i] = (char) asciiLower((uint8_t) value[i]);
    pattern->value[length] = '\0';
    return true;
}

static bool loadRouteDomains(sniffrouter_route_t *route, const cJSON *route_json, uint32_t route_index)
{
    const cJSON *domains = cJSON_GetObjectItemCaseSensitive(route_json, "domains");
    const cJSON *domain  = cJSON_GetObjectItemCaseSensitive(route_json, "domain");
    if (domains == NULL && domain == NULL)
    {
        if ((route->detection & (kSniffDetectionHttp1 | kSniffDetectionTlsClientHello)) == 0)
            return true;
        LOGF("SniffRouter: route %u uses http1/tls detection and requires \"domains\" or \"domain\"",
             (unsigned int) route_index);
        return false;
    }
    if (domains != NULL && domain != NULL)
    {
        LOGF("SniffRouter: route %u must use either \"domains\" or \"domain\", not both", (unsigned int) route_index);
        return false;
    }

    const cJSON *single = domain != NULL ? domain : domains;
    if (cJSON_IsString(single))
    {
        route->domains_count = 1;
        route->domains       = memoryAllocateZero(sizeof(*route->domains));
        return loadDomainString(route->domains,
                                single,
                                domain != NULL ? "SniffRouter->settings->routes[]->domain"
                                               : "SniffRouter->settings->routes[]->domains");
    }

    // Only the plural "domains" accepts an array.
    const int count = cJSON_IsArray(domains) ? cJSON_GetArraySize(domains) : 0;
    if (count <= 0)
    {
        LOGF("SniffRouter: route %u expects a string in \"domain\" or one or more patterns in \"domains\"",
             (unsigned int) route_index);
        return false;
    }

    route->domains = memoryCalloc((size_t) count, sizeof(*route->domains));
    if (route->domains == NULL)
    {
        LOGF("SniffRouter: route %u has too many domain patterns", (unsigned int) route_index);
        return false;
    }
    route->domains_count = (uint32_t) count;
    uint32_t     index   = 0;
    const cJSON *item    = NULL;
    cJSON_ArrayForEach(item, domains)
    {
        if (! loadDomainString(&route->domains[index], item, "SniffRouter->settings->routes[]->domains[]"))
            return false;
        ++index;
    }
    return true;
}

static bool loadDetectionString(uint8_t *detection, const cJSON *item, const char *json_path)
{
    const char *value = cJSON_GetStringValue(item);
    if (value == NULL || (item->type & cJSON_StringHasEmbeddedNul) != 0)
    {
        LOGF("JSON Error: %s (string field) : expected http1, tls, reverse, reverse-tls, or reverse-handshake",
             json_path);
        return false;
    }

    if (stringAsciiCaseEquals(value, "http1"))
        *detection |= kSniffDetectionHttp1;
    else if (stringAsciiCaseEquals(value, "tls"))
        *detection |= kSniffDetectionTlsClientHello;
    else if (stringAsciiCaseEquals(value, "reverse") || stringAsciiCaseEquals(value, "reverse-tls") ||
             stringAsciiCaseEquals(value, "reverse-handshake"))
        *detection |= kSniffDetectionReverse;
    else
    {
        if (stringAsciiCaseEquals(value, "http"))
            LOGF("JSON Error: %s (string field) : detection value \"http\" was removed and migrated to \"http1\"",
                 json_path);
        else if (stringAsciiCaseEquals(value, "client-hello") || stringAsciiCaseEquals(value, "tls-client-hello"))
            LOGF("JSON Error: %s (string field) : detection value \"%s\" was removed; use \"tls\"", json_path, value);
        else
            LOGF("JSON Error: %s (string field) : unsupported detection \"%s\"", json_path, value);
        return false;
    }
    return true;
}

static bool loadRouteDetection(sniffrouter_route_t *route, const cJSON *route_json)
{
    const cJSON *detection = cJSON_GetObjectItemCaseSensitive(route_json, "detection");

    if (detection == NULL)
    {
        route->detection = kSniffDetectionHttp1 | kSniffDetectionTlsClientHello;
        return true;
    }

    route->detection = 0;

    if (cJSON_IsString(detection))
    {
        return loadDetectionString(&route->detection, detection, "SniffRouter->settings->routes[]->detection");
    }

    if (! cJSON_IsArray(detection) || cJSON_GetArraySize(detection) <= 0)
    {
        LOGF("JSON Error: SniffRouter->settings->routes[]->detection (string or array field) : expected one or more "
             "detection modes");
        return false;
    }

    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, detection)
    {
        if (! loadDetectionString(&route->detection, item, "SniffRouter->settings->routes[]->detection[]"))
        {
            return false;
        }
    }

    return true;
}

static bool loadRouteTarget(sniffrouter_route_t *route, node_t *node, const cJSON *route_json, uint32_t route_index)
{
    char *target_name = NULL;
    if (! getStringFromJsonObject(&target_name, route_json, "next") &&
        ! getStringFromJsonObject(&target_name, route_json, "target"))
    {
        LOGF("SniffRouter: route %u requires \"next\" (target node name)", (unsigned int) route_index);
        return false;
    }

    route->node = nodemanagerGetConfigNodeByName(node->node_manager_config, target_name);
    if (route->node == NULL)
    {
        LOGF("SniffRouter: route %u target node \"%s\" not found", (unsigned int) route_index, target_name);
        memoryFree(target_name);
        return false;
    }

    memoryFree(target_name);

    if (route->node == node)
    {
        LOGF("SniffRouter: route %u must not reference the SniffRouter itself", (unsigned int) route_index);
        return false;
    }

    return true;
}

bool sniffrouterLoadRouteMatch(sniffrouter_tstate_t *ts, const cJSON *route_json, uint32_t route_index)
{
    assert(route_index < ts->routes_count);
    sniffrouter_route_t *route = &ts->routes[route_index];
    // A reverse-only route has no Host or SNI, so the detector decides whether domains are required.
    if (! loadRouteDetection(route, route_json) || ! loadRouteDomains(route, route_json, route_index))
        return false;
    ts->enabled_detections |= route->detection;
    return true;
}

static bool loadRoutes(sniffrouter_tstate_t *ts, node_t *node, const cJSON *settings)
{
    const cJSON *routes = cJSON_GetObjectItemCaseSensitive(settings, "routes");

    if (routes == NULL)
        return true;

    if (! cJSON_IsArray(routes))
    {
        LOGF("JSON Error: SniffRouter->settings->routes (array field) : expected an array of route objects");
        return false;
    }

    int routes_count = cJSON_GetArraySize(routes);
    if (routes_count <= 0)
    {
        LOGF("JSON Error: SniffRouter->settings->routes (array field) : The array was empty or invalid");
        return false;
    }

    ts->routes = memoryCalloc((size_t) routes_count, sizeof(*ts->routes));
    if (ts->routes == NULL)
    {
        LOGF("SniffRouter: too many routes");
        return false;
    }
    ts->routes_count = (uint32_t) routes_count;

    uint32_t     index      = 0;
    const cJSON *route_json = NULL;
    cJSON_ArrayForEach(route_json, routes)
    {
        if (! checkJsonIsObjectAndHasChild(route_json))
        {
            LOGF("JSON Error: SniffRouter->settings->routes[%u] (object field) : The object was empty or invalid",
                 (unsigned int) index);
            return false;
        }

        if (! loadRouteTarget(&ts->routes[index], node, route_json, index) ||
            ! sniffrouterLoadRouteMatch(ts, route_json, index))
        {
            return false;
        }

        ++index;
    }

    return true;
}

tunnel_t *sniffrouterTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(sniffrouter_tstate_t), sizeof(sniffrouter_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &sniffrouterTunnelUpStreamInit;
    t->fnEstU     = &sniffrouterTunnelUpStreamEst;
    t->fnFinU     = &sniffrouterTunnelUpStreamFinish;
    t->fnPayloadU = &sniffrouterTunnelUpStreamPayload;
    t->fnPauseU   = &sniffrouterTunnelUpStreamPause;
    t->fnResumeU  = &sniffrouterTunnelUpStreamResume;
    t->fnFinD     = &sniffrouterTunnelDownStreamFinish;
    t->onChain    = &sniffrouterTunnelOnChain;
    t->onDestroy  = &sniffrouterTunnelDestroy;

    if (! nodeHasNext(node))
    {
        LOGF("SniffRouter: must have a \"next\" fallback node");
        goto fail;
    }

    const cJSON *settings = node->node_settings_json;
    if (settings != NULL && ! cJSON_IsObject(settings))
    {
        LOGF("JSON Error: SniffRouter->settings (object field) : expected an object");
        goto fail;
    }

    sniffrouter_tstate_t *ts         = tunnelGetState(t);
    int64_t               timeout_ms = 0;
    if (jsonGetObjectIntegerInRange(settings, "sniff-timeout-ms", 1, INT_MAX, &timeout_ms) == kJsonValueInvalid)
    {
        LOGF("SniffRouter: sniff-timeout-ms must be an integer in [1, %d]", INT_MAX);
        goto fail;
    }
    ts->sniff_timeout_ms = (uint32_t) timeout_ms;

    if (! reverseclientHandshakeBuildFromSettings(
            settings, "SniffRouter", &ts->reverse_handshake_bytes, &ts->reverse_handshake_length))
    {
        goto fail;
    }

    if (settings != NULL && ! loadRoutes(ts, node, settings))
    {
        goto fail;
    }

    return t;

fail:
    sniffrouterTunnelDestroy(t, wwLifecycleStartupRollback());
    return NULL;
}
