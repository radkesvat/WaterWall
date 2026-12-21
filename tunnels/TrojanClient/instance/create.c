#include "internal.h"

#include "DomainResolver/interface.h"

#include "loggers/network_logger.h"

static bool trojanclientCreateInternalDomainResolver(tunnel_t *t, node_t *node)
{
    trojanclient_tstate_t *ts = tunnelGetState(t);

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
        LOGF("TrojanClient: failed to configure internal DomainResolver node");
        return false;
    }

    ts->domain_resolver_tunnel = nodemanagerCreateTunnelInstance(&ts->domain_resolver_node);
    if (ts->domain_resolver_tunnel == NULL)
    {
        LOGF("TrojanClient: failed to create internal DomainResolver");
        return false;
    }

    domainresolverTunnelUseLineStrategy(ts->domain_resolver_tunnel, true);
    domainresolverTunnelSetPrepareHook(ts->domain_resolver_tunnel, t, 0, trojanclientDomainResolverPrepare, NULL);
    ts->domain_resolver_node.instance = ts->domain_resolver_tunnel;
    return true;
}

static bool normalizeSha224Hex(const char *hex, uint8_t out[kTrojanPasswordHexLen])
{
    if (stringLength(hex) != kTrojanPasswordHexLen)
    {
        return false;
    }

    return asciiHexNormalizeLower((const uint8_t *) hex, kTrojanPasswordHexLen, out);
}

static bool parsePassword(trojanclient_tstate_t *ts, const cJSON *settings)
{
    const cJSON *password_json = getJsonObjectItemByKeys(settings, "password", "pass", NULL);
    const cJSON *sha224_json   = getJsonObjectItemByKeys(settings, "sha224", "password-sha224", "password_sha224");

    if (password_json != NULL && sha224_json != NULL)
    {
        LOGF("JSON Error: TrojanClient->settings must use either password or sha224, not both");
        return false;
    }

    if (sha224_json != NULL)
    {
        if (! cJSON_IsString(sha224_json) || sha224_json->valuestring == NULL ||
            ! normalizeSha224Hex(sha224_json->valuestring, ts->password_hex))
        {
            LOGF("JSON Error: TrojanClient->settings->sha224 must be a 56-character hexadecimal SHA224 digest");
            return false;
        }

        return true;
    }

    if (password_json == NULL || ! cJSON_IsString(password_json) || password_json->valuestring == NULL)
    {
        LOGF("JSON Error: TrojanClient->settings->password (string field) is required unless sha224 is provided");
        return false;
    }

    size_t password_len = stringLength(password_json->valuestring);
    if (password_len == 0)
    {
        LOGF("JSON Error: TrojanClient->settings->password must not be empty");
        return false;
    }

    sha224_hash_t digest = {0};
    if (wCryptoSHA224(&digest, (const unsigned char *) password_json->valuestring, password_len) != kWCryptoOk)
    {
        memoryZero(&digest, sizeof(digest));
        LOGF("TrojanClient: failed to calculate SHA224 password digest");
        return false;
    }

    asciiHexEncodeBytesLower(digest.bytes, SHA224_DIGEST_SIZE, ts->password_hex);
    memoryZero(&digest, sizeof(digest));
    return true;
}

static bool parseTargetAddress(trojanclient_tstate_t *ts, const cJSON *settings)
{
    const cJSON *address_json = getJsonObjectItemByKeys(settings, "target-address", "address", "target");
    if (address_json == NULL)
    {
        LOGF("JSON Error: TrojanClient->settings->target-address (string field) is required");
        return false;
    }

    if (! cJSON_IsString(address_json) || address_json->valuestring == NULL)
    {
        LOGF("JSON Error: TrojanClient->settings->target-address must be a string");
        return false;
    }

    const char *address = address_json->valuestring;
    size_t      len     = stringLength(address);

    if (len == 0 || len > UINT8_MAX)
    {
        LOGF("JSON Error: TrojanClient->settings->target-address must be 1..%u bytes", (unsigned int) UINT8_MAX);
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
        addresscontextDomainSet(&ts->target_addr, address, (uint8_t) len);
    }

    return true;
}

static bool parseTargetPort(trojanclient_tstate_t *ts, const cJSON *settings)
{
    const cJSON *port_json = cJSON_GetObjectItemCaseSensitive(settings, "port");
    if (port_json == NULL)
    {
        LOGF("JSON Error: TrojanClient->settings->port is required");
        return false;
    }

    if (cJSON_IsString(port_json) && port_json->valuestring != NULL)
    {
        if (stringCompare(port_json->valuestring, "dest_context->port") == 0 ||
            stringCompare(port_json->valuestring, "line->dest_ctx->port") == 0)
        {
            ts->target_port_source = kDvsFirstOption;
            return true;
        }

        LOGF("JSON Error: TrojanClient->settings->port string supports only \"dest_context->port\"");
        return false;
    }

    int64_t val = 0;
    if (! jsonGetIntegerInRange(port_json, 1, UINT16_MAX, &val))
    {
        LOGF("JSON Error: TrojanClient->settings->port must be a valid number in range [1, %u] or "
             "\"dest_context->port\"",
             (unsigned int) UINT16_MAX);
        return false;
    }

    ts->target_port_source = kDvsConstant;
    addresscontextSetPort(&ts->target_addr, (uint16_t) val);
    return true;
}

static bool parseProtocol(trojanclient_tstate_t *ts, const cJSON *settings)
{
    const cJSON *value = getJsonObjectItemByKeys(settings, "protocol", "proto", NULL);
    if (value == NULL)
    {
        ts->protocol = kProxyClientProtocolTcp;
        return true;
    }
    if (! cJSON_IsString(value) || ! jsonObjectFieldStringsAreExact(settings, value->string))
    {
        LOGF("JSON Error: TrojanClient->settings->%s must be a protocol string", value->string);
        return false;
    }

    const char *protocol = value->valuestring;
    if (stringAsciiCaseEquals(protocol, "tcp") || stringAsciiCaseEquals(protocol, "connect"))
        ts->protocol = kProxyClientProtocolTcp;
    else if (stringAsciiCaseEquals(protocol, "udp") || stringAsciiCaseEquals(protocol, "udp-associate"))
        ts->protocol = kProxyClientProtocolUdp;
    else if (stringAsciiCaseEquals(protocol, "dest_context->protocol") ||
             stringAsciiCaseEquals(protocol, "line->dest_ctx->protocol"))
        ts->protocol = kProxyClientProtocolDestContext;
    else
    {
        LOGF("JSON Error: TrojanClient->settings->%s expects tcp, connect, udp, udp-associate, "
             "dest_context->protocol or line->dest_ctx->protocol",
             value->string);
        return false;
    }
    return true;
}

static bool parseDnsBehaviour(trojanclient_tstate_t *ts, const cJSON *settings)
{
    const dns_policy_defaults_t defaults = {
        .resolve       = false,
        .strategy      = kDsInvalid,
        .core_strategy = GSTATE.domain_strategy,
    };
    if (! dnsPolicyParseSettings(&ts->dns_policy, settings, &defaults, "TrojanClient->settings->dns-behaviour"))
        return false;
    ts->resolve_domains = ts->dns_policy.resolve;
    ts->domain_strategy = ts->dns_policy.strategy;
    return true;
}

static bool parseFirstPayloadTimeout(trojanclient_tstate_t *ts, const cJSON *settings)
{
    const cJSON *value   = cJSON_GetObjectItemCaseSensitive(settings, "first-payload-timeout-ms");
    int64_t      timeout = 400;
    if (value != NULL && ! jsonGetIntegerInRange(value, 0, UINT32_MAX, &timeout))
    {
        LOGF("JSON Error: TrojanClient->settings->first-payload-timeout-ms must be an integer in [0, 4294967295]");
        return false;
    }
    ts->first_payload_timeout_ms = (uint32_t) timeout;
    return true;
}

tunnel_t *trojanclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(trojanclient_tstate_t), sizeof(trojanclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    trojanclient_tstate_t *ts       = tunnelGetState(t);
    const cJSON           *settings = node->node_settings_json;

    t->fnInitU    = &trojanclientTunnelUpstreamInit;
    t->fnFinishU  = &trojanclientTunnelUpstreamFinish;
    t->fnPayloadU = &trojanclientTunnelUpstreamPayload;
    t->fnPauseU   = &trojanclientTunnelUpstreamPause;
    t->fnResumeU  = &trojanclientTunnelUpstreamResume;
    t->fnEstD     = &trojanclientTunnelDownstreamEst;
    t->fnFinishD  = &trojanclientTunnelDownstreamFinish;
    t->fnPayloadD = &trojanclientTunnelDownstreamPayload;
    t->fnPauseD   = &trojanclientTunnelDownstreamPause;
    t->fnResumeD  = &trojanclientTunnelDownstreamResume;

    t->onChain   = &trojanclientTunnelOnChain;
    t->onDestroy = &trojanclientTunnelDestroy;

    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: TrojanClient->settings (object field) : The object was empty or invalid");
        tunnelDestroy(t);
        return NULL;
    }

    if (jsonGetObjectBoolean(settings, "verbose", &ts->verbose) == kJsonValueInvalid)
    {
        LOGF("JSON Error: TrojanClient->settings->verbose must be a boolean");
        tunnelDestroy(t);
        return NULL;
    }

    if (! parsePassword(ts, settings) || ! parseTargetAddress(ts, settings) || ! parseTargetPort(ts, settings) ||
        ! parseProtocol(ts, settings) || ! parseDnsBehaviour(ts, settings) || ! parseFirstPayloadTimeout(ts, settings))
    {
        trojanclientTunnelstateDestroy(ts);
        tunnelDestroy(t);
        return NULL;
    }

    if (! trojanclientCreateInternalDomainResolver(t, node))
    {
        trojanclientTunnelDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    return t;
}
