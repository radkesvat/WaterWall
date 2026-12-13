#include "structure.h"

#include "loggers/network_logger.h"
#include "modules/protocol/protocol.h"

#ifdef ROUTER_ENABLE_HTTP2_SNIFFING
#include "http2_sniffing.h"
#endif

#ifdef ROUTER_ENABLE_QUIC_SNIFFING
#include "quic_sniffing.h"
#endif

bool routerLoadSniffing(router_tstate_t *ts, const cJSON *settings)
{
    ts->sniffing_modes                           = 0;
    ts->sniff_even_if_domain_is_already_provided = false;

    if (settings == NULL)
    {
        return true;
    }

    const cJSON *sniff_even_if_domain_is_already_provided =
        cJSON_GetObjectItemCaseSensitive(settings, "sniff-even-if-domain-is-already-provided");
    if (sniff_even_if_domain_is_already_provided != NULL)
    {
        if (! cJSON_IsBool(sniff_even_if_domain_is_already_provided))
        {
            LOGF("JSON Error: Router->settings->sniff-even-if-domain-is-already-provided (boolean field) : expected "
                 "a boolean");
            return false;
        }

        ts->sniff_even_if_domain_is_already_provided = cJSON_IsTrue(sniff_even_if_domain_is_already_provided);
    }

    const cJSON *sniffing = cJSON_GetObjectItemCaseSensitive(settings, "sniffing");
    if (sniffing == NULL)
    {
        return true;
    }

    if (! cJSON_IsArray(sniffing))
    {
        LOGF("JSON Error: Router->settings->sniffing (array field) : expected an array");
        return false;
    }

    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, sniffing)
    {
        char *value = NULL;
        if (! getStringFromJson(&value, item))
        {
            LOGF("JSON Error: Router->settings->sniffing[] (string field) : expected string entries");
            return false;
        }

        if (stringAsciiCaseEquals(value, "http"))
        {
#ifdef ROUTER_ENABLE_HTTP2_SNIFFING
            ts->sniffing_modes |= kRouterSniffHttp1 | kRouterSniffHttp2;
#else
            LOGF("JSON Error: Router->settings->sniffing[] : value \"http\" requires building with "
                 "-Drouter_enable_http2_sniffing=ON because it expands to \"http1\" + \"http2\"");
            memoryFree(value);
            return false;
#endif
        }
        else if (stringAsciiCaseEquals(value, "http1"))
        {
            ts->sniffing_modes |= kRouterSniffHttp1;
        }
        else if (stringAsciiCaseEquals(value, "http2"))
        {
#ifdef ROUTER_ENABLE_HTTP2_SNIFFING
            ts->sniffing_modes |= kRouterSniffHttp2;
#else
            LOGF("JSON Error: Router->settings->sniffing[] : value \"http2\" requires building with "
                 "-Drouter_enable_http2_sniffing=ON");
            memoryFree(value);
            return false;
#endif
        }
        else if (stringAsciiCaseEquals(value, "tls"))
        {
            ts->sniffing_modes |= kRouterSniffTls;
        }
        else if (stringAsciiCaseEquals(value, "quic") || stringAsciiCaseEquals(value, "http3"))
        {
#ifdef ROUTER_ENABLE_QUIC_SNIFFING
            ts->sniffing_modes |= kRouterSniffQuic;
#else
            LOGF("JSON Error: Router->settings->sniffing[] : value \"%s\" requires building with "
                 "-Drouter_enable_quic_sniffing=ON",
                 value);
            memoryFree(value);
            return false;
#endif
        }
        else
        {
            LOGF("JSON Error: Router->settings->sniffing[] : unsupported value \"%s\" (expected \"http\", "
                 "\"http1\", \"http2\", \"tls\", \"quic\", or \"http3\")",
                 value);
            memoryFree(value);
            return false;
        }

        memoryFree(value);
    }

    return true;
}

static void routerStoreSniffedDomain(address_context_t *dest, const uint8_t *host, uint32_t host_len)
{
    if (host_len > UINT8_MAX)
    {
        LOGW("Router: sniffed destination domain is longer than %u bytes; ignoring", (unsigned int) UINT8_MAX);
        return;
    }
    if (! addresscontextSetObservedDomain(dest, host, host_len))
        LOGW("Router: failed to store sniffed destination domain; ignoring");
}

// A detector can need more input even when none of its rules apply to this line.
// Keep the pending bits separate so the ordered rule scan decides when to wait.
static uint32_t routerSniffDetectProtocols(router_match_ctx_t *mctx, uint32_t missing)
{
    address_context_t                  *dest      = lineGetDestinationAddressContext(mctx->line);
    uint32_t                            pending   = 0;
    uint32_t                            count     = 0;
    const router_protocol_descriptor_t *protocols = routerProtocolDescriptors(&count);
    for (uint32_t i = 0; i < count; ++i)
    {
        const uint32_t flag = protocols[i].flag;
        if ((missing & flag) == 0)
            continue;

        const generic_sniffer_result_t result = protocols[i].sniff(mctx->payload, mctx->payload_len);
        if (result == kGenericSnifferFound)
            dest->detected_protocols |= flag;
        else if (result == kGenericSnifferNeedMore)
            pending |= flag;
    }
    return pending;
}

static bool routerSniffDetectDomain(uint8_t modes, router_match_ctx_t *mctx, uint32_t *missing_protocols)
{
    address_context_t *dest    = lineGetDestinationAddressContext(mctx->line);
    const uint8_t     *payload = mctx->payload;
    const uint32_t     len     = mctx->payload_len;
    uint8_t            scratch[kGenericSnifferMaxWindowBytes];
    const uint8_t     *host      = NULL;
    uint32_t           host_len  = 0;
    bool               need_more = false;

#ifdef ROUTER_ENABLE_HTTP2_SNIFFING
    if ((modes & kRouterSniffHttp2) != 0 && (mctx->line_state->network_offer & kRouterNetworkTcp) != 0)
    {
        const generic_sniffer_result_t result =
            routerHttp2SniffDomain(payload, len, scratch, UINT8_MAX + 1U, &host_len);
        if (result == kGenericSnifferFound)
        {
            routerStoreSniffedDomain(dest, scratch, host_len);
            return need_more;
        }
        need_more |= result == kGenericSnifferNeedMore;
    }
#endif

    if ((modes & kRouterSniffTls) != 0)
    {
        // This parse also decides the TLS protocol condition. Incomplete SNI
        // inspection already delays all routes, even a route with no TLS rule.
        const generic_sniffer_result_t result =
            genericsnifferInspectTlsClientHello(payload, len, scratch, &host, &host_len);
        if (result == kGenericSnifferFound)
            dest->detected_protocols |= *missing_protocols & kAddressContextProtocolTls;
        *missing_protocols &= ~kAddressContextProtocolTls;
        if (result == kGenericSnifferFound && host != NULL)
        {
            routerStoreSniffedDomain(dest, host, host_len);
            return need_more;
        }
        need_more |= result == kGenericSnifferNeedMore;
    }

#ifdef ROUTER_ENABLE_QUIC_SNIFFING
    if ((modes & kRouterSniffQuic) != 0 && (mctx->line_state->network_offer & kRouterNetworkUdp) != 0)
    {
        const generic_sniffer_result_t result =
            routerQuicSniffClientHelloSni(payload, len, scratch, UINT8_MAX + 1U, &host_len);
        if (result == kGenericSnifferFound)
            routerStoreSniffedDomain(dest, scratch, host_len);
        need_more |= result == kGenericSnifferNeedMore;
    }
#endif

    return need_more;
}

router_sniff_result_t routerSniffRun(router_tstate_t *ts, router_match_ctx_t *mctx)
{
    address_context_t    *dest              = lineGetDestinationAddressContext(mctx->line);
    uint32_t              missing_protocols = ts->needed_protocols & ~dest->detected_protocols;
    router_sniff_result_t result            = {0};

    uint8_t domain_modes = ts->sniffing_modes;
    if (! ts->sniff_even_if_domain_is_already_provided && dest->domain != NULL && dest->domain_len != 0)
        domain_modes = 0;

    // A supplied domain can disable Host inspection while Upgrade still matters.
    unsigned headers = (domain_modes & kRouterSniffHttp1) != 0 ? kGenericSnifferHttp1Host : 0U;
    if ((ts->sniffing_modes & kRouterSniffHttp1) != 0 && ts->needs_http_upgrade_attribute && mctx->line_state != NULL &&
        (mctx->line_state->sniffed_attributes & kRouterAttributeHttpUpgradePresent) == 0)
        headers |= kGenericSnifferHttp1Upgrade;

    if (headers != 0)
    {
        const generic_sniffer_http1_t http = genericsnifferInspectHttp1(mctx->payload, mctx->payload_len, headers);
        if (http.method == kGenericSnifferFound)
            dest->detected_protocols |= missing_protocols & kAddressContextProtocolHttp1;
        else if (http.method == kGenericSnifferNeedMore)
            result.pending_protocols |= missing_protocols & kAddressContextProtocolHttp1;
        missing_protocols &= ~kAddressContextProtocolHttp1;

        if (http.upgrade == kGenericSnifferFound)
            mctx->line_state->sniffed_attributes |= kRouterAttributeHttpUpgradePresent;
        result.pending_upgrade = http.upgrade == kGenericSnifferNeedMore;

        domain_modes &= ~kRouterSniffHttp1;
        if (http.host_result == kGenericSnifferFound)
        {
            routerStoreSniffedDomain(dest, http.host, http.host_len);
            domain_modes = 0;
        }
        result.pending_domain = http.host_result == kGenericSnifferNeedMore;
    }

    if (domain_modes != 0)
        result.pending_domain |= routerSniffDetectDomain(domain_modes, mctx, &missing_protocols);

    if (missing_protocols != 0)
        result.pending_protocols |= routerSniffDetectProtocols(mctx, missing_protocols);

    return result;
}
