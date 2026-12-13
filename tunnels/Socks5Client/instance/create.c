#include "internal.h"

#include "DomainResolver/interface.h"
#include "loggers/network_logger.h"

static bool socks5clientCreateInternalDomainResolver(tunnel_t *t, node_t *node)
{
    socks5client_tstate_t *ts = tunnelGetState(t);

    if (! ts->resolve_domains)
    {
        return true;
    }

    ts->domain_resolver_settings = dnsPolicyCreateResolverSettings(&ts->dns_policy);

    if (! nodeConfigureChild(&ts->domain_resolver_node,
                             nodeDomainResolverGet(),
                             node,
                             ".domain-resolver",
                             kNodeChildLinkNone,
                             ts->domain_resolver_settings))
    {
        LOGF("Socks5Client: failed to configure internal DomainResolver node");
        return false;
    }

    ts->domain_resolver_tunnel = nodemanagerCreateTunnelInstance(&ts->domain_resolver_node);
    if (ts->domain_resolver_tunnel == NULL)
    {
        LOGF("Socks5Client: failed to create internal DomainResolver");
        return false;
    }

    domainresolverTunnelUseLineStrategy(ts->domain_resolver_tunnel, true);
    domainresolverTunnelSetPrepareHook(ts->domain_resolver_tunnel, t, 0, socks5clientDomainResolverPrepare, NULL);
    ts->domain_resolver_node.instance = ts->domain_resolver_tunnel;
    return true;
}

static bool parseTargetAddress(socks5client_tstate_t *ts, const cJSON *settings)
{
    const cJSON *address_json = getJsonObjectItemByKeys(settings, "target-address", "address", "target");
    if (address_json == NULL)
    {
        LOGF("JSON Error: Socks5Client->settings->target-address (string field) is required");
        return false;
    }

    if (! cJSON_IsString(address_json) || ! jsonObjectFieldStringsAreExact(settings, address_json->string))
    {
        LOGF("JSON Error: Socks5Client->settings->target-address must be a string");
        return false;
    }

    const char  *address = address_json->valuestring;
    const size_t length  = stringLength(address);
    if (length == 0 || length > UINT8_MAX)
    {
        LOGF("JSON Error: Socks5Client->settings->target-address must be 1..%u bytes", (unsigned int) UINT8_MAX);
        return false;
    }

    if (stringCompare(address, "dest_context->address") == 0 || stringCompare(address, "line->dest_ctx->address") == 0)
    {
        ts->target_addr_source = kDvsFirstOption;
        return true;
    }

    ts->target_addr_source = kDvsConstant;

    if (! addresscontextSetIpAddress(&ts->target_addr, address))
    {
        addresscontextDomainSet(&ts->target_addr, address, (uint8_t) length);
    }

    return true;
}

static bool parseTargetPort(socks5client_tstate_t *ts, const cJSON *settings)
{
    const cJSON *port_json = cJSON_GetObjectItemCaseSensitive(settings, "port");
    if (port_json == NULL)
    {
        LOGF("JSON Error: Socks5Client->settings->port is required");
        return false;
    }

    if (cJSON_IsString(port_json) && jsonObjectFieldStringsAreExact(settings, "port"))
    {
        if (stringCompare(port_json->valuestring, "dest_context->port") == 0 ||
            stringCompare(port_json->valuestring, "line->dest_ctx->port") == 0)
        {
            ts->target_port_source = kDvsFirstOption;
            return true;
        }

        LOGF("JSON Error: Socks5Client->settings->port string supports only \"dest_context->port\"");
        return false;
    }

    int64_t val = 0;
    if (! jsonGetIntegerInRange(port_json, 1, UINT16_MAX, &val))
    {
        LOGF("JSON Error: Socks5Client->settings->port must be a valid number in range [1, %u] or "
             "\"dest_context->port\"",
             (unsigned int) UINT16_MAX);
        return false;
    }

    ts->target_port_source = kDvsConstant;
    addresscontextSetPort(&ts->target_addr, (uint16_t) val);
    return true;
}

static bool parseProtocol(socks5client_tstate_t *ts, const cJSON *settings)
{
    const cJSON *value = getJsonObjectItemByKeys(settings, "protocol", "proto", NULL);
    if (value == NULL)
    {
        ts->protocol = kSocks5ClientProtocolTcp;
        return true;
    }
    if (! cJSON_IsString(value) || ! jsonObjectFieldStringsAreExact(settings, value->string))
    {
        LOGF("JSON Error: Socks5Client->settings->%s must be a protocol string", value->string);
        return false;
    }

    const char *protocol = value->valuestring;
    if (stringAsciiCaseEquals(protocol, "tcp") || stringAsciiCaseEquals(protocol, "connect"))
        ts->protocol = kSocks5ClientProtocolTcp;
    else if (stringAsciiCaseEquals(protocol, "udp") || stringAsciiCaseEquals(protocol, "udp-associate"))
        ts->protocol = kSocks5ClientProtocolUdp;
    else if (stringAsciiCaseEquals(protocol, "dest_context->protocol") ||
             stringAsciiCaseEquals(protocol, "line->dest_ctx->protocol"))
        ts->protocol = kSocks5ClientProtocolDestContext;
    else
    {
        LOGF("JSON Error: Socks5Client->settings->%s expects tcp, connect, udp, udp-associate, "
             "dest_context->protocol or line->dest_ctx->protocol",
             value->string);
        return false;
    }
    return true;
}

static bool parseCredentials(socks5client_tstate_t *ts, const cJSON *settings)
{
    const cJSON *user = getJsonObjectItemByKeys(settings, "user", "username", NULL);
    const cJSON *pass = getJsonObjectItemByKeys(settings, "pass", "password", NULL);
    if (user == NULL && pass == NULL)
        return true;

    if (! cJSON_IsString(user) || ! cJSON_IsString(pass) || ! jsonObjectFieldStringsAreExact(settings, user->string) ||
        ! jsonObjectFieldStringsAreExact(settings, pass->string))
    {
        LOGF("JSON Error: Socks5Client username and password must be provided together as strings");
        return false;
    }

    const size_t user_len = stringLength(user->valuestring);
    const size_t pass_len = stringLength(pass->valuestring);
    if (user_len == 0 || pass_len == 0 || user_len > UINT8_MAX || pass_len > UINT8_MAX)
    {
        LOGF("JSON Error: Socks5Client credentials must be non-empty and at most %u bytes each",
             (unsigned int) UINT8_MAX);
        return false;
    }

    ts->username     = stringDuplicate(user->valuestring);
    ts->password     = stringDuplicate(pass->valuestring);
    ts->username_len = (uint8_t) user_len;
    ts->password_len = (uint8_t) pass_len;

    return true;
}

static bool parseUdpStartup(socks5client_tstate_t *ts, const cJSON *settings)
{
    int64_t datagrams = 64;
    int64_t bytes     = 64 * 1024;
    if (jsonGetObjectIntegerInRange(settings, "udp-startup-datagrams", 1, 1024, &datagrams) == kJsonValueInvalid)
    {
        LOGF("Socks5Client: udp-startup-datagrams must be an integer from 1 to 1024");
        return false;
    }
    if (jsonGetObjectIntegerInRange(settings, "udp-startup-bytes", 1, 1024 * 1024, &bytes) == kJsonValueInvalid)
    {
        LOGF("Socks5Client: udp-startup-bytes must be an integer from 1 to 1048576");
        return false;
    }

    ts->udp_startup_datagrams = (uint16_t) datagrams;
    ts->udp_startup_bytes     = (uint32_t) bytes;
    return true;
}

static bool parseDnsBehaviour(socks5client_tstate_t *ts, const cJSON *settings)
{
    const dns_policy_defaults_t defaults = {
        .resolve       = false,
        .strategy      = kDsInvalid,
        .core_strategy = GSTATE.domain_strategy,
    };
    if (! dnsPolicyParseSettings(&ts->dns_policy, settings, &defaults, "Socks5Client->settings->dns-behaviour"))
        return false;
    ts->resolve_domains = ts->dns_policy.resolve;
    ts->domain_strategy = ts->dns_policy.strategy;
    return true;
}

tunnel_t *socks5clientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(socks5client_tstate_t), sizeof(socks5client_lstate_t));
    if (! t)
    {
        return NULL;
    }

    socks5client_tstate_t *ts       = tunnelGetState(t);
    const cJSON           *settings = node->node_settings_json;

    t->fnInitU    = &socks5clientTunnelUpStreamInit;
    t->fnFinU     = &socks5clientTunnelUpStreamFinish;
    t->fnPayloadU = &socks5clientTunnelUpStreamPayload;
    t->fnPauseU   = &socks5clientTunnelUpStreamPause;
    t->fnResumeU  = &socks5clientTunnelUpStreamResume;
    t->fnEstD     = &socks5clientTunnelDownStreamEst;
    t->fnFinD     = &socks5clientTunnelDownStreamFinish;
    t->fnPayloadD = &socks5clientTunnelDownStreamPayload;
    t->fnPauseD   = &socks5clientTunnelDownStreamPause;
    t->fnResumeD  = &socks5clientTunnelDownStreamResume;

    t->onChain = &socks5clientTunnelOnChain;

    t->onDestroy = &socks5clientTunnelDestroy;

    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: Socks5Client->settings (object field) : The object was empty or invalid");
        tunnelDestroy(t);
        return NULL;
    }

    if (jsonGetObjectBoolean(settings, "verbose", &ts->verbose) == kJsonValueInvalid)
    {
        LOGF("JSON Error: Socks5Client->settings->verbose must be a boolean");
        tunnelDestroy(t);
        return NULL;
    }

    if (! parseTargetAddress(ts, settings) || ! parseTargetPort(ts, settings) || ! parseProtocol(ts, settings) ||
        ! parseUdpStartup(ts, settings) || ! parseCredentials(ts, settings) || ! parseDnsBehaviour(ts, settings))
    {
        socks5clientTunnelstateDestroy(ts);
        tunnelDestroy(t);
        return NULL;
    }

    if (! socks5clientCreateInternalDomainResolver(t, node))
    {
        socks5clientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    return t;
}
