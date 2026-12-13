#include "generic_sniffer.h"

#include "http_methods.h"
#include "tls_client_hello.h"

static bool headerNameEquals(const uint8_t *p, uint32_t n, const char *name)
{
    for (uint32_t i = 0; i < n; ++i)
    {
        if (name[i] == '\0' || asciiLower(p[i]) != (uint8_t) name[i])
        {
            return false;
        }
    }
    return name[n] == '\0';
}

generic_sniffer_result_t genericsnifferSniffHttp1Request(const uint8_t *p, uint32_t n)
{
    static const struct
    {
        const char *token;
        uint32_t    length;
    } methods[] = {
#define HTTP_METHOD_TOKEN(id, name) {name " ", sizeof(name " ") - 1U},
        WW_HTTP_METHOD_MAP(HTTP_METHOD_TOKEN)
#undef HTTP_METHOD_TOKEN
    };

    if (n == 0)
        return kGenericSnifferNeedMore;
    if (p[0] < 'A' || p[0] > 'Z')
        return kGenericSnifferMissing;

    for (size_t i = 0; i < ARRAY_SIZE(methods); ++i)
    {
        const uint32_t length = methods[i].length;
        if (p[0] == methods[i].token[0] && memoryCompare(p, methods[i].token, min(n, length)) == 0)
            return n < length ? kGenericSnifferNeedMore : kGenericSnifferFound;
    }

    return kGenericSnifferMissing;
}

static bool findLineFeed(const uint8_t *p, uint32_t start, uint32_t end, uint32_t *lf)
{
    for (uint32_t i = start; i < end; ++i)
    {
        if (p[i] == '\n')
        {
            *lf = i;
            return true;
        }
    }
    return false;
}

static bool findHeaderEnd(const uint8_t *p, uint32_t n, uint32_t *header_end)
{
    for (uint32_t i = 0; i + 3U < n; ++i)
    {
        if (p[i] == '\r' && p[i + 1U] == '\n' && p[i + 2U] == '\r' && p[i + 3U] == '\n')
        {
            *header_end = i;
            return true;
        }
    }

    for (uint32_t i = 0; i + 1U < n; ++i)
    {
        if (p[i] == '\n' && p[i + 1U] == '\n')
        {
            *header_end = i;
            return true;
        }
    }

    return false;
}

void genericsnifferStripHostPortAndDot(const uint8_t **host, uint32_t *host_len)
{
    if (host == NULL || *host == NULL || host_len == NULL)
    {
        return;
    }

    while (*host_len > 0 &&
           ((*host)[*host_len - 1U] == ' ' || (*host)[*host_len - 1U] == '\t' || (*host)[*host_len - 1U] == '\r'))
    {
        *host_len -= 1U;
    }

    if (*host_len > 0 && (*host)[0] == '[')
    {
        return;
    }

    int  colon_index     = -1;
    bool multiple_colons = false;

    for (uint32_t i = 0; i < *host_len; ++i)
    {
        if ((*host)[i] == ':')
        {
            if (colon_index >= 0)
            {
                multiple_colons = true;
                break;
            }
            colon_index = (int) i;
        }
    }

    if (colon_index > 0 && ! multiple_colons && (uint32_t) colon_index + 1U < *host_len)
    {
        bool port_is_numeric = true;
        for (uint32_t i = (uint32_t) colon_index + 1U; i < *host_len; ++i)
        {
            if ((*host)[i] < '0' || (*host)[i] > '9')
            {
                port_is_numeric = false;
                break;
            }
        }

        if (port_is_numeric)
        {
            *host_len = (uint32_t) colon_index;
        }
    }

    while (*host_len > 0 && (*host)[*host_len - 1U] == '.')
    {
        *host_len -= 1U;
    }
}

generic_sniffer_http1_t genericsnifferInspectHttp1(const uint8_t *p, uint32_t n, unsigned headers)
{
    generic_sniffer_http1_t result = {
        .method      = genericsnifferSniffHttp1Request(p, n),
        .host_result = kGenericSnifferMissing,
        .upgrade     = kGenericSnifferMissing,
    };
    // Header probes may wait on a partial HTTP/2 preface. PRI never identifies HTTP/1.
    if (headers == 0 || (result.method == kGenericSnifferMissing && memoryCompare(p, "PRI ", min(n, 4U)) != 0))
        return result;

    bool     want_host    = (headers & kGenericSnifferHttp1Host) != 0;
    bool     want_upgrade = (headers & kGenericSnifferHttp1Upgrade) != 0;
    uint32_t header_end   = 0;
    if (result.method == kGenericSnifferNeedMore || ! findHeaderEnd(p, n, &header_end))
    {
        if (n < kGenericSnifferMaxWindowBytes)
        {
            if (want_host)
                result.host_result = kGenericSnifferNeedMore;
            if (want_upgrade)
                result.upgrade = kGenericSnifferNeedMore;
        }
        return result;
    }

    uint32_t request_line_end = 0;
    if (! findLineFeed(p, 0, header_end, &request_line_end))
        return result;

    uint32_t line_start = request_line_end + 1U;
    while ((want_host || want_upgrade) && line_start < header_end)
    {
        uint32_t line_end = header_end;
        discard  findLineFeed(p, line_start, header_end, &line_end);

        uint32_t content_end = line_end;
        if (content_end > line_start && p[content_end - 1U] == '\r')
        {
            content_end -= 1U;
        }

        uint32_t colon = line_start;
        while (colon < content_end && p[colon] != ':')
        {
            ++colon;
        }

        uint32_t name_end = colon;
        while (name_end > line_start && (p[name_end - 1U] == ' ' || p[name_end - 1U] == '\t'))
        {
            name_end -= 1U;
        }

        if (want_host && colon < content_end && headerNameEquals(p + line_start, name_end - line_start, "host"))
        {
            // Only the first Host counts, even when it normalizes to an empty name.
            want_host            = false;
            uint32_t value_start = colon + 1U;
            while (value_start < content_end && (p[value_start] == ' ' || p[value_start] == '\t'))
            {
                ++value_start;
            }

            const uint8_t *value     = p + value_start;
            uint32_t       value_len = content_end - value_start;
            genericsnifferStripHostPortAndDot(&value, &value_len);
            if (value_len != 0)
            {
                result.host        = value;
                result.host_len    = value_len;
                result.host_result = kGenericSnifferFound;
            }
        }
        else if (want_upgrade && colon < content_end &&
                 headerNameEquals(p + line_start, name_end - line_start, "upgrade"))
        {
            want_upgrade   = false;
            result.upgrade = kGenericSnifferFound;
        }

        line_start = line_end + 1U;
    }

    return result;
}

generic_sniffer_result_t genericsnifferSniffHttp1Host(const uint8_t *payload, uint32_t payload_len,
                                                      const uint8_t **host, uint32_t *host_len)
{
    const generic_sniffer_http1_t result = genericsnifferInspectHttp1(payload, payload_len, kGenericSnifferHttp1Host);
    if (result.host_result == kGenericSnifferFound)
    {
        *host     = result.host;
        *host_len = result.host_len;
    }
    return result.host_result;
}

generic_sniffer_result_t genericsnifferSniffHttp1UpgradeHeader(const uint8_t *payload, uint32_t payload_len)
{
    return genericsnifferInspectHttp1(payload, payload_len, kGenericSnifferHttp1Upgrade).upgrade;
}

static tls_client_hello_result_t sniffTlsClientHelloRecords(const uint8_t *payload, uint32_t payload_len,
                                                            uint8_t scratch[kGenericSnifferMaxWindowBytes],
                                                            tls_client_hello_view_t *hello, const uint8_t **hello_bytes)
{
    // Preserve the direct view, including complete oversized first deliveries.
    // Record-rewriting callers keep using the separate single-record parser.
    *hello_bytes                     = payload;
    tls_client_hello_result_t result = tlsclienthelloParseRecord(payload, payload_len, hello);
    if (result != kTlsClientHelloMalformed)
    {
        return result;
    }

    uint32_t offset = 0;
    uint32_t used   = 0;
    uint32_t needed = 4U;
    while (offset < payload_len)
    {
        const uint8_t *record    = payload + offset;
        uint32_t       available = payload_len - offset;
        if (record[0] != 0x16U || (available >= 2U && record[1] != 0x03U) || (available >= 3U && record[2] > 0x03U))
        {
            return kTlsClientHelloMalformed;
        }
        if (available < 5U)
        {
            return kTlsClientHelloNeedMore;
        }

        uint32_t record_len = GET_BE16(record + 3U);
        if (record_len == 0)
        {
            return kTlsClientHelloMalformed;
        }
        if (record_len > available - 5U)
        {
            return kTlsClientHelloNeedMore;
        }

        uint32_t take = min(record_len, needed - used);
        memoryCopy(scratch + used, record + 5U, take);
        used += take;
        if (scratch[0] != 0x01U)
        {
            return kTlsClientHelloNotClientHello;
        }
        if (used == 4U && needed == 4U)
        {
            needed += GET_BE24(scratch + 1U);
            if (needed > kGenericSnifferMaxWindowBytes)
            {
                return kTlsClientHelloMalformed;
            }

            uint32_t rest = min(record_len - take, needed - used);
            memoryCopy(scratch + used, record + 5U + take, rest);
            used += rest;
        }
        if (used == needed)
        {
            *hello_bytes = scratch;
            return tlsclienthelloParseHandshake(scratch, used, hello);
        }
        offset += 5U + record_len;
    }

    return kTlsClientHelloNeedMore;
}

generic_sniffer_result_t genericsnifferSniffTlsClientHello(const uint8_t *payload, uint32_t payload_len)
{
    uint8_t scratch[kGenericSnifferMaxWindowBytes];
    return genericsnifferInspectTlsClientHello(payload, payload_len, scratch, NULL, NULL);
}

generic_sniffer_result_t genericsnifferInspectTlsClientHello(const uint8_t *payload, uint32_t payload_len,
                                                             uint8_t         scratch[kGenericSnifferMaxWindowBytes],
                                                             const uint8_t **host, uint32_t *host_len)
{
    assert((host == NULL) == (host_len == NULL));
    tls_client_hello_view_t   hello;
    const uint8_t            *hello_bytes = NULL;
    tls_client_hello_result_t result =
        sniffTlsClientHelloRecords(payload, payload_len, scratch, host != NULL ? &hello : NULL, &hello_bytes);
    if (result == kTlsClientHelloNeedMore)
    {
        return payload_len < (uint32_t) kGenericSnifferMaxWindowBytes ? kGenericSnifferNeedMore
                                                                      : kGenericSnifferMissing;
    }
    if (result != kTlsClientHelloFound && result != kTlsClientHelloNoSni)
    {
        return kGenericSnifferMissing;
    }

    if (host != NULL)
    {
        *host     = result == kTlsClientHelloFound ? hello_bytes + hello.sni_name_offset : NULL;
        *host_len = result == kTlsClientHelloFound ? hello.sni_name_length : 0;
        genericsnifferStripHostPortAndDot(host, host_len);
        if (*host_len == 0)
            *host = NULL;
    }
    return kGenericSnifferFound;
}

generic_sniffer_result_t genericsnifferSniffTlsClientHelloSni(const uint8_t *payload, uint32_t payload_len,
                                                              uint8_t         scratch[kGenericSnifferMaxWindowBytes],
                                                              const uint8_t **host, uint32_t *host_len)
{
    const generic_sniffer_result_t result =
        genericsnifferInspectTlsClientHello(payload, payload_len, scratch, host, host_len);
    return result == kGenericSnifferFound && *host == NULL ? kGenericSnifferMissing : result;
}

generic_sniffer_result_t genericsnifferSniffBittorrentHandshake(const uint8_t *payload, uint32_t payload_len)
{
    static const uint8_t bittorrent_prefix[20] = {
        19, 'B', 'i', 't', 'T', 'o', 'r', 'r', 'e', 'n', 't', ' ', 'p', 'r', 'o', 't', 'o', 'c', 'o', 'l',
    };

    if (payload_len == 0)
    {
        return kGenericSnifferNeedMore;
    }

    uint32_t compare_len =
        payload_len < (uint32_t) sizeof(bittorrent_prefix) ? payload_len : (uint32_t) sizeof(bittorrent_prefix);
    if (memoryCompare(payload, bittorrent_prefix, compare_len) != 0)
    {
        return kGenericSnifferMissing;
    }

    return payload_len < (uint32_t) sizeof(bittorrent_prefix) ? kGenericSnifferNeedMore : kGenericSnifferFound;
}
