#include "PingCommon/ping6_node.h"

#include "loggers/network_logger.h"

static bool ping6SettingIsSupported(const char *key)
{
    static const char *const supported[] = {
        "mode",
        "local-ipv6",
        "peer-ipv6",
        "identifier",
        "sequence-start",
        "send-replies",
    };

    for (size_t i = 0; i < ARRAY_SIZE(supported); ++i)
    {
        if (stringCompare(key, supported[i]) == 0)
        {
            return true;
        }
    }
    return false;
}

static bool ping6RejectUnknownSettings(const char *name, const cJSON *settings)
{
    for (const cJSON *item = settings != NULL ? settings->child : NULL; item != NULL; item = item->next)
    {
        if (item->string == NULL || (item->type & cJSON_NameHasEmbeddedNul) != 0 ||
            ! configLexicalCheckEncodingQuiet(item->string, stringLength(item->string)))
        {
            LOGF("%s: configuration contains an invalid or embedded-NUL setting name", name);
            return false;
        }
        if (ping6SettingIsSupported(item->string))
        {
            continue;
        }

        LOGF("%s: unknown setting '%s'", name, item->string);
        return false;
    }
    return true;
}

static bool ping6LoadMode(const char *name, ping6_wire_config_t *wire, const cJSON *settings)
{
    const cJSON *mode = cJSON_GetObjectItemCaseSensitive(settings, "mode");
    wire->mode        = kPing6WireDirect;
    if (mode != NULL)
    {
        if (! jsonObjectFieldStringsAreExact(settings, "mode") || ! cJSON_IsString(mode) || mode->valuestring == NULL)
        {
            LOGF("%s: mode must be the exact string direct or ipv6-in-ipv4", name);
            return false;
        }
        if (stringCompare(mode->valuestring, "ipv6-in-ipv4") == 0)
        {
            wire->mode = kPing6WireIpv6InIpv4;
        }
        else if (stringCompare(mode->valuestring, "direct") != 0)
        {
            LOGF("%s: mode must be direct or ipv6-in-ipv4", name);
            return false;
        }
    }
    if (wire->mode == kPing6WireDirect && (cJSON_GetObjectItemCaseSensitive(settings, "local-ipv6") != NULL ||
                                           cJSON_GetObjectItemCaseSensitive(settings, "peer-ipv6") != NULL))
    {
        LOGF("%s: direct mode forbids local-ipv6 and peer-ipv6 settings", name);
        return false;
    }
    return true;
}

static bool ping6LoadIpv6(const char *name, ip6_addr_t *destination, const cJSON *settings, const char *key)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(settings, key);
    if (item == NULL)
    {
        LOGF("%s: ipv6-in-ipv4 mode requires %s", name, key);
        return false;
    }
    if (! jsonObjectFieldStringsAreExact(settings, key) || ! cJSON_IsString(item) || item->valuestring == NULL ||
        ! ping6wireParseIpv6Text(item->valuestring, destination) || ! ping6wireEndpointIsAdmissible(destination))
    {
        LOGF("%s: invalid %s; expected a bare unicast IPv6 endpoint excluding unspecified, loopback, "
             "multicast and IPv4-mapped addresses",
             name,
             key);
        return false;
    }
    return true;
}

static bool ping6LoadIdentifier(const char *name, ping6_node_state_t *state, const cJSON *settings)
{
    if (! jsonObjectFieldStringsAreExact(settings, "identifier"))
    {
        LOGF("%s: invalid identifier encoding or embedded NUL", name);
        return false;
    }
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(settings, "identifier");
    if (item == NULL ||
        (cJSON_IsString(item) && item->valuestring != NULL && stringCompare(item->valuestring, "random") == 0))
    {
        state->identifier_is_random = true;
        state->wire.identifier      = 0;
        return true;
    }

    int64_t value = 0;
    if (! jsonGetIntegerInRange(item, 0, UINT16_MAX, &value))
    {
        LOGF("%s: identifier must be 'random' or an integer from 0 to 65535", name);
        return false;
    }

    state->identifier_is_random = false;
    state->wire.identifier      = (uint16_t) value;
    return true;
}

bool ping6ReadSettings(const node_t *node, ping6_node_state_t *state)
{
    const cJSON *settings = node->node_settings_json;
    const char  *name     = node->type;
    if (settings != NULL && ! cJSON_IsObject(settings))
    {
        LOGF("%s: settings must be an object", name);
        return false;
    }

    if (! ping6RejectUnknownSettings(name, settings) || ! ping6LoadMode(name, &state->wire, settings) ||
        (state->wire.mode == kPing6WireIpv6InIpv4 &&
         (! ping6LoadIpv6(name, &state->wire.local_ipv6, settings, "local-ipv6") ||
          ! ping6LoadIpv6(name, &state->wire.peer_ipv6, settings, "peer-ipv6"))) ||
        ! ping6LoadIdentifier(name, state, settings))
    {
        return false;
    }

    if (jsonGetObjectBoolean(settings, "send-replies", &state->send_replies) == kJsonValueInvalid)
    {
        LOGF("%s: send-replies must be a boolean", name);
        return false;
    }

    int64_t sequence_start = 1;
    if (jsonGetObjectIntegerInRange(settings, "sequence-start", 0, UINT16_MAX, &sequence_start) == kJsonValueInvalid)
    {
        LOGF("%s: sequence-start must be an integer from 0 to 65535", name);
        return false;
    }
    atomicStoreRelaxed(&state->next_sequence, (unsigned int) sequence_start);
    return true;
}
