#include "structure.h"

#include "loggers/network_logger.h"

bool routerGeoipTokenHasPrefix(const char *pattern)
{
    return stringStartsWithIgnoreCase(pattern + (pattern[0] == '!'), "geoip:");
}

bool routerGeoipCodeParse(const char *pattern, router_geoip_code_t *out, const char *key)
{
    const bool  negated = pattern[0] == '!';
    const char *token   = pattern + negated;
    if (stringLength(token) != 8U || ! stringStartsWithIgnoreCase(token, "geoip:") ||
        ! asciiIsAlpha((uint8_t) token[6]) || ! asciiIsAlpha((uint8_t) token[7]))
    {
        LOGF("JSON Error: Router->settings->rules[]->%s : \"%s\" is not a valid geoip:<ISO-3166-alpha-2> or "
             "!geoip:<ISO-3166-alpha-2> token",
             key,
             pattern);
        return false;
    }

    out->code[0] = (char) asciiUpper((uint8_t) token[6]);
    out->code[1] = (char) asciiUpper((uint8_t) token[7]);
    out->code[2] = '\0';
    out->negated = negated;
    return true;
}

bool routerRuleTableNeedsGeoip(const router_tstate_t *ts)
{
    for (uint32_t i = 0; i < ts->rules_count; ++i)
    {
        const router_rule_t *rule = &ts->rules[i];
        if (rule->source_ips.geoip_codes_count > 0 || rule->destination_ip.geoip_codes_count > 0)
        {
            return true;
        }
    }
    return false;
}

/**
 * Read a two-letter ISO country code out of one MaxMind map.
 *
 * A missing entry is an ordinary no-country result. Any MaxMind access error, malformed container or ISO code
 * is a request-local evaluation failure: it is reported through @p out_evaluation_failed so the caller can refuse
 * to route the line instead of silently falling through to a later rule.
 */
static bool routerGeoipReadIsoCode(MMDB_entry_s *entry, const char *map_name, char out_code[3],
                                   bool *out_evaluation_failed)
{
    MMDB_entry_data_s data   = {0};
    int               status = MMDB_get_value(entry, &data, map_name, "iso_code", NULL);

    if (status == MMDB_LOOKUP_PATH_DOES_NOT_MATCH_DATA_ERROR)
    {
        // A path mismatch can mean an absent key or a non-map parent. Inspect
        // the country container, or the record root if that key is also absent.
        // Successful traversal of our nonnumeric keys already proves their
        // ancestors are maps; only a map can make the missing ISO path ordinary.
        status = MMDB_get_value(entry, &data, map_name, NULL);
        if (status == MMDB_LOOKUP_PATH_DOES_NOT_MATCH_DATA_ERROR)
        {
            status = MMDB_get_value(entry, &data, NULL);
        }

        if (UNLIKELY(status != MMDB_SUCCESS))
        {
            LOGE("Router: MaxMind parent lookup failed for %s.iso_code: %s", map_name, MMDB_strerror(status));
            *out_evaluation_failed = true;
        }
        else if (UNLIKELY(! data.has_data || data.type != MMDB_DATA_TYPE_MAP))
        {
            LOGE("Router: MaxMind parent of %s.iso_code is not a map", map_name);
            *out_evaluation_failed = true;
        }
        return false;
    }

    if (UNLIKELY(status != MMDB_SUCCESS))
    {
        LOGE("Router: MaxMind lookup failed at %s.iso_code: %s", map_name, MMDB_strerror(status));
        *out_evaluation_failed = true;
        return false;
    }

    if (! data.has_data)
    {
        return false;
    }

    if (UNLIKELY(data.type != MMDB_DATA_TYPE_UTF8_STRING || data.data_size != 2U))
    {
        LOGE("Router: MaxMind %s.iso_code is not a two-letter string", map_name);
        *out_evaluation_failed = true;
        return false;
    }

    if (UNLIKELY(! asciiIsAlpha((uint8_t) data.utf8_string[0]) || ! asciiIsAlpha((uint8_t) data.utf8_string[1])))
    {
        LOGE("Router: MaxMind %s.iso_code is not two ASCII letters", map_name);
        *out_evaluation_failed = true;
        return false;
    }

    out_code[0] = (char) asciiUpper((uint8_t) data.utf8_string[0]);
    out_code[1] = (char) asciiUpper((uint8_t) data.utf8_string[1]);
    out_code[2] = '\0';
    return true;
}

// A successful lookup can leave the country empty. Negative tokens may match
// that result, but never a missing address or a database error.
static bool routerGeoipLookupCountry(router_match_ctx_t *mctx, const ip_addr_t *ip, char country[3])
{
    if (UNLIKELY(mctx->router_state == NULL || ! mctx->router_state->geoip_db_opened))
    {
        // A table requiring GeoIP must have an open database, even for an absent address.
        LOGF("Router: GeoIP rule evaluated without an open MaxMind database");
        abortProgramNow(1);
    }

    // Only a supported IP can match a negative token.
    if (ip == NULL || (ip->type != IPADDR_TYPE_V4 && ip->type != IPADDR_TYPE_V6))
        return false;

    sockaddr_u addr = {0};
    if (ip->type == IPADDR_TYPE_V4)
    {
        addr.sin.sin_family      = AF_INET;
        addr.sin.sin_addr.s_addr = ip->u_addr.ip4.addr;
    }
    else
    {
        addr.sin6.sin6_family = AF_INET6;
        memoryCopy(addr.sin6.sin6_addr.s6_addr, &ip->u_addr.ip6, sizeof(addr.sin6.sin6_addr.s6_addr));
    }

    int                  mmdb_error = MMDB_SUCCESS;
    MMDB_lookup_result_s result     = MMDB_lookup_sockaddr(&mctx->router_state->geoip_db, &addr.sa, &mmdb_error);
    if (mmdb_error == MMDB_IPV6_LOOKUP_IN_IPV4_DATABASE_ERROR)
        return true;

    if (UNLIKELY(mmdb_error != MMDB_SUCCESS))
    {
        LOGE("Router: MaxMind IP lookup failed: %s", MMDB_strerror(mmdb_error));
        mctx->evaluation_failed = true;
        return false;
    }

    if (result.found_entry && ! routerGeoipReadIsoCode(&result.entry, "country", country, &mctx->evaluation_failed) &&
        ! mctx->evaluation_failed)
    {
        discard routerGeoipReadIsoCode(&result.entry, "registered_country", country, &mctx->evaluation_failed);
    }
    return ! mctx->evaluation_failed;
}

bool routerGeoipCodesMatch(const router_match_ip_t *field, const ip_addr_t *ip, router_match_ctx_t *mctx,
                           router_geoip_cache_t *cache)
{
    if (! cache->ready)
    {
        if (! routerGeoipLookupCountry(mctx, ip, cache->country))
            return false;
        cache->ready = true;
    }

    for (uint32_t i = 0; i < field->geoip_codes_count; ++i)
    {
        const router_geoip_code_t *token = &field->geoip_codes[i];
        const bool                 equal = token->code[0] == cache->country[0] && token->code[1] == cache->country[1];
        if (equal != token->negated)
            return true;
    }
    return false;
}

bool routerGeoipOpenIfNeeded(router_tstate_t *ts, const cJSON *settings)
{
    if (! routerRuleTableNeedsGeoip(ts))
    {
        return true;
    }

    if (settings == NULL)
    {
        LOGF("JSON Error: Router->settings->geoip-db-path (string field) : required when geoip rules are used");
        return false;
    }

    const cJSON *path_json = cJSON_GetObjectItemCaseSensitive(settings, "geoip-db-path");
    if (! cJSON_IsString(path_json) || path_json->valuestring == NULL || path_json->valuestring[0] == '\0')
    {
        LOGF("JSON Error: Router->settings->geoip-db-path (string field) : required when geoip rules are used");
        return false;
    }

    ts->geoip_db_path = stringDuplicate(path_json->valuestring);

    int status = MMDB_open(ts->geoip_db_path, MMDB_MODE_MMAP, &ts->geoip_db);
    if (UNLIKELY(status != MMDB_SUCCESS))
    {
        LOGF("Router: failed to open MaxMind DB \"%s\": %s", ts->geoip_db_path, MMDB_strerror(status));
        routerGeoipClose(ts);
        return false;
    }

    ts->geoip_db_opened = true;
    return true;
}

void routerGeoipClose(router_tstate_t *ts)
{
    if (ts->geoip_db_opened)
    {
        MMDB_close(&ts->geoip_db);
        ts->geoip_db_opened = false;
    }

    if (ts->geoip_db_path != NULL)
    {
        memoryFree(ts->geoip_db_path);
        ts->geoip_db_path = NULL;
    }
}
