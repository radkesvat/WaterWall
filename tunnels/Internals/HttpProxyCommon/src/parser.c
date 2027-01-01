#include "HttpProxyCommon/parser.h"

static bool token(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           (c != 0 && stringChr("!#$%&'*+-.^_`|~", c) != NULL);
}

static bool number(const char *p, uint64_t *value)
{
    uint64_t n = 0;
    if (! *p)
        return false;
    for (; *p; ++p)
    {
        if (*p < '0' || *p > '9' || n > (UINT64_MAX - (unsigned) (*p - '0')) / 10)
            return false;
        n = n * 10 + (unsigned) (*p - '0');
    }
    *value = n;
    return true;
}

bool hpsAuthority(const char *text, size_t len, bool explicit_port, hps_authority_t *out)
{
    *out = (hps_authority_t) {0};
    if (! len || len >= sizeof(out->wire))
        return false;
    char copy[264];
    memoryCopy(copy, text, len);
    copy[len]  = 0;
    char *host = copy;
    char *port = NULL;
    bool  ipv6 = copy[0] == '[';
    if (ipv6)
    {
        host++;
        char *end = stringChr(host, ']');
        if (! end || (end[1] && end[1] != ':'))
            return false;
        if (end[1])
            port = end + 2;
        *end = 0;
    }
    else
    {
        port = stringChr(host, ':');
        if (port)
            *port++ = 0;
    }
    uint64_t n = 80;
    if ((explicit_port && ! port) || (port && (! number(port, &n) || n == 0 || n > 65535)))
        return false;
    size_t hlen = stringLength(host);
    if (! hlen || hlen > 253)
        return false;
    for (size_t i = 0; i < hlen; ++i)
    {
        unsigned char c = (unsigned char) host[i];
        if (c <= 32 || c >= 127 || stringChr("@%/#?\\[]", c))
            return false;
        host[i] = (char) asciiLower(c);
    }
    if (ipv6)
    {
        if (! stringChr(host, ':') || ! ipaddr_aton(host, &out->ip) || out->ip.type != IPADDR_TYPE_V6)
            return false;
        out->literal = true;
    }
    else
    {
        bool numeric = true;
        for (size_t i = 0; i < hlen; ++i)
            if ((host[i] < '0' || host[i] > '9') && host[i] != '.')
                numeric = false;
        if (numeric)
        {
            unsigned parts = 0;
            char    *p     = host;
            while (*p)
            {
                char    *start = p;
                unsigned v     = 0;
                while (*p >= '0' && *p <= '9')
                {
                    v = v * 10 + (unsigned) (*p++ - '0');
                    if (v > 255)
                        return false;
                }
                if (p == start || (p - start > 1 && *start == '0') || ++parts > 4)
                    return false;
                if (*p && (*p++ != '.' || ! *p))
                    return false;
            }
            if (parts != 4 || ! ipaddr_aton(host, &out->ip))
                return false;
            out->literal = true;
        }
        else
        {
            /* Reject numeric address spellings accepted by legacy inet_aton. */
            if (ipaddr_aton(host, &out->ip))
                return false;
            size_t label = 0;
            for (size_t i = 0; i < hlen; ++i)
            {
                unsigned char c = (unsigned char) host[i];
                if (c == '.')
                {
                    if (! label || host[i - 1] == '-')
                        return false;
                    label = 0;
                }
                else
                {
                    if (! ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') || (! label && c == '-') ||
                        ++label > 63)
                        return false;
                }
            }
            if (host[hlen - 1] == '-')
                return false;
        }
    }
    memoryCopy(out->host, host, hlen + 1);
    out->port = (uint16_t) n;
    stringNPrintf(out->wire, sizeof(out->wire), ipv6 ? "[%s]:%u" : "%s:%u", host, (unsigned) n);
    return true;
}

/* Validate a whole field before testing its nominations. Compact only the
 * mutable copy. Empty list elements carry no name, even across fields. */
static unsigned parseConnection(char *value)
{
    char       *out = value;
    const char *p   = value;
    while (*p)
    {
        p += strspn(p, " \t,");
        if (! *p)
            break;
        if (! token((unsigned char) *p))
            return 400;
        if (out != value)
            *out++ = ',';
        do
            *out++ = *p++;
        while (token((unsigned char) *p));
        p += strspn(p, " \t");
        if (*p && *p != ',')
            return 400;
    }
    *out = 0;

    if (stringAsciiCaseContainsToken(value, "upgrade"))
        return 501;
    /* These fields cannot be erased by a Connection nomination. */
    static const char *const protected_names[] = {
        "host", "content-length", "transfer-encoding", "proxy-authorization", "expect"};
    for (size_t i = 0; i < ARRAY_SIZE(protected_names); ++i)
        if (stringAsciiCaseContainsToken(value, protected_names[i]))
            return 400;
    return 0;
}

static bool field(char *line, hps_field_t *f)
{
    char *p = line;
    while (token((unsigned char) *p))
        ++p;
    if (p == line || *p != ':')
        return false;
    *p++    = 0;
    f->name = line;
    while (*p == ' ' || *p == '\t')
        ++p;
    f->value = p;
    for (; *p; ++p)
        if (((unsigned char) *p < 32 && *p != '\t') || (unsigned char) *p == 127)
            return false;
    while (p > f->value && (p[-1] == ' ' || p[-1] == '\t'))
        *--p = 0;
    return true;
}

static unsigned parseHeader(char *block, size_t len, bool response, bool response_to_head, bool response_to_connect,
                            hps_header_t *h)
{
    *h = (hps_header_t) {0};
    if (len < 4 || memoryCompare(block + len - 4, "\r\n\r\n", 4) || memchr(block, 0, len))
        return 400;
    /* Validate every delimiter within the supplied block before mutating it. */
    for (size_t i = 0; i < len; ++i)
    {
        if (block[i] == '\r')
        {
            if (i + 1 == len || block[++i] != '\n')
                return 400;
        }
        else if (block[i] == '\n')
            return 400;
    }
    char *end = memchr(block, '\r', len);
    if (! end || (size_t) (end - block) > kHpsRequestLineLimit)
        return 414;
    *end = 0;
    if (response)
    {
        if (strncmp(block, "HTTP/1.0 ", 9) && strncmp(block, "HTTP/1.1 ", 9))
            return 505;
        h->http10 = block[7] == '0';
        if (stringLength(block) < 13 || block[9] < '1' || block[9] > '5' || block[10] < '0' || block[10] > '9' ||
            block[11] < '0' || block[11] > '9' || block[12] != ' ')
            return 400;
        h->status =
            (unsigned) (block[9] - '0') * 100 + (unsigned) (block[10] - '0') * 10 + (unsigned) (block[11] - '0');
        h->reason = block + 13;
        for (char *p = h->reason; *p; ++p)
            if (((unsigned char) *p < 32 && *p != '\t') || (unsigned char) *p == 127)
                return 400;
        if (h->status == 101)
            return 501;
    }
    else
    {
        h->method = block;
        char *p   = block;
        while (token((unsigned char) *p))
            ++p;
        if (p == block || *p != ' ')
            return 400;
        *p++      = 0;
        h->target = p;
        p         = stringChr(p, ' ');
        if (! p || p == h->target)
            return 400;
        *p++ = 0;
        if (stringCompare(p, "HTTP/1.1") && stringCompare(p, "HTTP/1.0"))
            return 505;
        h->http10  = p[7] == '0';
        h->connect = ! stringCompare(h->method, "CONNECT");
        h->head    = ! stringCompare(h->method, "HEAD");
        h->options = ! stringCompare(h->method, "OPTIONS");
        if (! stringCompare(h->method, "TRACE"))
            return 405;
        for (const char *target = h->target; *target; ++target)
            if ((unsigned char) *target <= 32 || (unsigned char) *target >= 127 || *target == '#' || *target == '\\')
                return 400;
        if (h->connect)
        {
            if (! hpsAuthority(h->target, stringLength(h->target), true, &h->authority))
                return 400;
        }
        else if (h->options && ! stringCompare(h->target, "*"))
            h->local_options = true;
        else
        {
            if (stringLength(h->target) < 7)
                return 400;
            char scheme[8];
            memoryCopy(scheme, h->target, 7);
            scheme[7] = 0;
            if (! stringAsciiCaseEquals(scheme, "http://"))
                return 501;
            const char *authority = h->target + 7;
            const char *path      = authority + strcspn(authority, "/?");
            if (! hpsAuthority(authority, (size_t) (path - authority), false, &h->authority))
                return 400;
            h->target = path;
            if (h->options && ! *path)
                h->target = "*";
            for (const char *escaped = h->target; *escaped; ++escaped)
            {
                if (*escaped == '%')
                {
                    if (! escaped[1] || ! escaped[2] || asciiHexValue((unsigned char) escaped[1]) < 0 ||
                        asciiHexValue((unsigned char) escaped[2]) < 0)
                        return 400;
                    escaped += 2;
                }
            }
        }
    }
    const bool tunnel_response = response && response_to_connect && h->status >= 200 && h->status < 300;
    unsigned   hosts = 0, auths = 0, expects = 0;
    char      *line = end + 2;
    while (line < block + len - 2)
    {
        end = memchr(line, '\r', (size_t) (block + len - line));
        if (! end || h->count == kHpsFieldLimit)
            return 431;
        *end           = 0;
        hps_field_t *f = &h->fields[h->count++];
        if (! field(line, f))
            return 400;
        if (tunnel_response &&
            (stringAsciiCaseEquals(f->name, "Content-Length") || stringAsciiCaseEquals(f->name, "Transfer-Encoding")))
        {
            /* A successful CONNECT switches protocols at the header terminator.
             * Generic field syntax still applies; body framing does not. */
        }
        else if (stringAsciiCaseEquals(f->name, "Content-Length"))
        {
            if (h->has_length || ! number(f->value, &h->length))
                return 400;
            h->has_length = true;
        }
        else if (stringAsciiCaseEquals(f->name, "Transfer-Encoding"))
        {
            if (h->chunked || ! stringAsciiCaseEquals(f->value, "chunked") || h->http10)
                return 501;
            h->chunked = true;
        }
        else if (stringAsciiCaseEquals(f->name, "Connection"))
        {
            const unsigned error = parseConnection(f->value);
            if (error)
                return error;
        }
        else if (stringAsciiCaseEquals(f->name, "Upgrade"))
            return 501;
        else if (! response && stringAsciiCaseEquals(f->name, "Host"))
        {
            hps_authority_t ignored;
            if (++hosts > 1 || ! hpsAuthority(f->value, stringLength(f->value), false, &ignored))
                return 400;
        }
        else if (! response && stringAsciiCaseEquals(f->name, "Proxy-Authorization"))
        {
            if (++auths > 1)
                return 400;
            h->credentials = f->value;
        }
        else if (! response && stringAsciiCaseEquals(f->name, "Expect"))
        {
            if (++expects > 1 || ! stringAsciiCaseEquals(f->value, "100-continue") || h->connect)
                return 417;
        }
        else if (! response && h->options && stringAsciiCaseEquals(f->name, "Max-Forwards"))
        {
            if (h->has_max_forwards || ! number(f->value, &h->max_forwards))
                return 400;
            h->has_max_forwards = true;
            h->local_options |= h->max_forwards == 0;
        }
        line = end + 2;
    }
    if (line != block + len - 2)
        return 400;
    if (tunnel_response)
    {
        h->body.kind = kHpsBodyDone;
        return 0;
    }
    if (h->chunked && h->has_length)
        return 400;
    if (! response && ! h->http10 && hosts != 1)
        return 400;
    if (! response && h->connect && (h->chunked || (h->has_length && h->length)))
        return 400;
    if (response && (h->status < 200 || h->status == 204) && (h->chunked || h->has_length))
        return 400;
    if (response && h->status == 205)
    {
        if (h->has_length && h->length)
            return 400;
        h->body.reject_data = true;
    }
    if (response && (response_to_head || h->status < 200 || h->status == 204 || h->status == 304))
        h->body.kind = kHpsBodyDone;
    else if (h->chunked)
        h->body.kind = kHpsBodyChunked;
    else if (h->has_length)
    {
        h->body.kind      = h->length ? kHpsBodyFixed : kHpsBodyDone;
        h->body.remaining = h->length;
    }
    else
        h->body.kind = response ? kHpsBodyEof : kHpsBodyDone;
    return 0;
}

unsigned hpsParseHeader(char *block, size_t len, bool response, bool response_to_head, hps_header_t *h)
{
    return parseHeader(block, len, response, response_to_head, false, h);
}

unsigned hpParseResponse(char *block, size_t len, hp_response_context_t context, hps_header_t *h)
{
    assert(context == kHpResponseOrdinary || context == kHpResponseToHead || context == kHpResponseToConnect);
    unsigned result = parseHeader(block, len, true, context == kHpResponseToHead, context == kHpResponseToConnect, h);
    return result ? result : h->http10 ? 505 : 0;
}

static bool fixedHopField(const char *name)
{
    static const char *const fixed[] = {"Connection",
                                        "Proxy-Connection",
                                        "Keep-Alive",
                                        "TE",
                                        "Trailer",
                                        "Transfer-Encoding",
                                        "Upgrade",
                                        "Proxy-Authorization",
                                        "Proxy-Authenticate",
                                        "Content-Length"};
    return stringAsciiCaseEqualsAny(name, fixed, ARRAY_SIZE(fixed));
}

bool hpHeaderIsHop(const hps_header_t *h, const char *name)
{
    if (fixedHopField(name))
        return true;
    for (unsigned i = 0; i < h->count; ++i)
        if (stringAsciiCaseEquals(h->fields[i].name, "Connection") &&
            stringAsciiCaseContainsToken(h->fields[i].value, name))
            return true;
    return false;
}

/* Each compacted field plus its separator fits in the original field line.
 * Measure and copy by byte count. One field can nominate many names. */
static size_t collectTrailerNames(const hps_header_t *h, char *out)
{
    size_t size = 0;
    for (unsigned i = 0; i < h->count; ++i)
    {
        const hps_field_t *f = &h->fields[i];
        if (! *f->value || ! stringAsciiCaseEquals(f->name, "Connection"))
            continue;
        const size_t n = stringLength(f->value);
        if (out)
        {
            memoryCopy(out + size, f->value, n);
            out[size + n] = ',';
        }
        size += n + 1;
    }
    return size;
}

char *hpCopyTrailerNames(const hps_header_t *h)
{
    if (h->body.kind != kHpsBodyChunked)
        return NULL;
    const size_t size = collectTrailerNames(h, NULL);
    if (! size)
        return NULL;
    char *names = memoryAllocate(size);
    collectTrailerNames(h, names);
    names[size - 1] = 0;
    return names;
}

void hpClearTrailerNames(char **names)
{
    char *owned = *names;
    if (! owned)
        return;
    *names = NULL;
    memorySecureZero(owned, stringLength(owned));
    memoryFree(owned);
}

static bool chunkSize(char *p, uint64_t *value)
{
    uint64_t n = 0;
    if (asciiHexValue((unsigned char) *p) < 0)
        return false;
    int digit;
    while ((digit = asciiHexValue((unsigned char) *p)) >= 0)
    {
        if (n > (UINT64_MAX - (unsigned) digit) / 16)
            return false;
        n = n * 16 + (unsigned) digit;
        ++p;
    }
    while (*p)
    {
        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p++ != ';')
            return false;
        while (*p == ' ' || *p == '\t')
            ++p;
        char *start = p;
        while (token((unsigned char) *p))
            ++p;
        if (p == start)
            return false;
        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p == '=')
        {
            ++p;
            while (*p == ' ' || *p == '\t')
                ++p;
            if (*p == '"')
            {
                ++p;
                while (*p && *p != '"')
                {
                    if (*p == '\\')
                        ++p;
                    if (! *p || ((unsigned char) *p < 32 && *p != '\t') || (unsigned char) *p == 127)
                        return false;
                    ++p;
                }
                if (*p++ != '"')
                    return false;
            }
            else
            {
                start = p;
                while (token((unsigned char) *p))
                    ++p;
                if (p == start)
                    return false;
            }
        }
    }
    *value = n;
    return true;
}

int hpsBodyStep(hps_body_t *b, const unsigned char *data, size_t len, bool decode, const char *trailer_names,
                size_t *used, bool *emit)
{
    *used = 0;
    *emit = true;
    if (! len || b->kind == kHpsBodyDone)
        return 0;
    if (b->kind == kHpsBodyEof)
    {
        if (b->reject_data)
            return -1;
        *used = len;
        return 1;
    }
    if (b->kind == kHpsBodyFixed || (b->kind == kHpsBodyChunked && b->chunk_phase == 1))
    {
        *used = (size_t) min((uint64_t) len, b->remaining);
        b->remaining -= *used;
        if (! b->remaining)
        {
            if (b->kind == kHpsBodyFixed)
                b->kind = kHpsBodyDone;
            else
                b->chunk_phase = 2;
        }
        return 1;
    }
    *emit = ! decode;
    if (b->chunk_phase == 2)
    {
        if (data[0] != '\r' || (len > 1 && data[1] != '\n'))
            return -1;
        if (len < 2)
            return 0;
        *used          = 2;
        b->chunk_phase = 0;
        return 1;
    }
    size_t n     = 0;
    size_t limit = b->chunk_phase == 3 ? kHpsTrailerLimit : kHpsChunkLineLimit;
    while (n + 1 < len && ! (data[n] == '\r' && data[n + 1] == '\n'))
        ++n;
    if (n + 1 == len || len == 1)
        return len >= limit ? -1 : 0;
    if (n + 2 > limit || memchr(data, 0, n))
        return -1;
    char line[kHpsTrailerLimit + 1];
    memoryCopy(line, data, n);
    line[n] = 0;
    if (b->chunk_phase == 3)
    {
        if (n + 2 > kHpsTrailerLimit - b->trailer_bytes)
            return -1;
        b->trailer_bytes += (unsigned) n + 2;
        if (! n)
            b->kind = kHpsBodyDone;
        else
        {
            hps_field_t f;
            if (++b->trailer_fields > kHpsTrailerFields || ! field(line, &f))
                return -1;
            static const char *const forbidden[] = {
                "Host", "Authorization", "Content-Encoding", "Content-Type", "Content-Range"};
            if (fixedHopField(f.name) || stringAsciiCaseEqualsAny(f.name, forbidden, ARRAY_SIZE(forbidden)) ||
                stringAsciiCaseContainsToken(trailer_names, f.name))
                return -1;
        }
    }
    else
    {
        if (! chunkSize(line, &b->remaining))
            return -1;
        if (b->reject_data && b->remaining)
            return -1;
        b->chunk_phase = b->remaining ? 1 : 3;
    }
    *used = n + 2;
    return 1;
}

int hpStreamHeader(stream_input_t *stream, size_t *scanned, size_t limit, hp_header_block_t **block)
{
    size_t bound = min(streamAvailable(stream), limit);
    /* Probe only a prefix on the first pass, even with a large coalesced
     * body. Revisit at most three bytes across the old delimiter boundary. */
    while (*scanned < bound)
    {
        const size_t   n = min(bound, max(*scanned * 2, *scanned + 128));
        const uint8_t *p = streamPeek(stream, n);
        if (! p)
            return kHpStreamFailed;
        if (*scanned <= kHpsRequestLineLimit && n > kHpsRequestLineLimit &&
            ! memchr(p, '\r', kHpsRequestLineLimit + 1) && ! memchr(p, '\n', kHpsRequestLineLimit + 1))
            return -414;
        for (size_t i = max(*scanned, (size_t) 3); i < n; ++i)
        {
            if (p[i] != '\n' || memoryCompare(p + i - 3, "\r\n\r\n", 4))
                continue;
            const size_t       length = i + 1;
            hp_header_block_t *copy   = memoryAllocate(sizeof(*copy) + length + 1);
            memoryCopy(copy->text, p, length);
            copy->text[length] = 0;
            *block             = copy;
            *scanned           = 0;
            return (int) length;
        }
        *scanned = n;
    }
    return bound == limit ? -431 : 0;
}

void hpReleaseHeader(hp_header_block_t *block, size_t length)
{
    /* Parsing inserts NULs throughout the copy, including before credentials. */
    memorySecureZero(block, sizeof(*block) + length + 1);
    memoryFree(block);
}

int hpStreamBodyStep(stream_input_t *stream, size_t limit, hps_body_t *body, bool decode, const char *trailer_names,
                     size_t *used, bool *emit)
{
    size_t         available = min(streamAvailable(stream), limit);
    const uint8_t *prefix    = NULL;
    if (available && body->kind == kHpsBodyChunked && body->chunk_phase != 1)
    {
        const size_t metadata = body->chunk_phase == 2   ? 2
                                : body->chunk_phase == 3 ? kHpsTrailerLimit
                                                         : kHpsChunkLineLimit;
        available             = min(available, metadata);
        /* Body data and fixed lengths never need to be read from a pipe.
         * Restrict inspection of a potentially large trailer to one line. */
        size_t n = min(available, (size_t) 64);
        for (;;)
        {
            prefix = streamPeek(stream, n);
            if (! prefix)
                return kHpStreamFailed;
            const uint8_t *lf = memchr(prefix, '\n', n);
            if (lf && (lf == prefix || lf[-1] != '\r'))
                return kHpBodyInvalid;
            if (n == available || lf)
            {
                available = n;
                break;
            }
            n = min(n * 2, available);
        }
    }
    return hpsBodyStep(body, prefix, available, decode, trailer_names, used, emit);
}
