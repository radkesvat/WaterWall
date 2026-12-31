#include "HttpCommon/http1.h"
#include "HttpCommon/buffers.h"

static const char *kWebSocketGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

static bool fieldNameByte(uint8_t c)
{
    static const char punctuation[] = "!#$%&'*+-.^_`|~";
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           memchr(punctuation, c, sizeof(punctuation) - 1) != NULL;
}

/* Delimit lines by byte count before any C string operation. An empty
 * value is legal. Only a completely empty line ends the header section. */
static bool validHeaderBlock(const uint8_t *line, size_t length)
{
    const uint8_t *end        = line + length;
    bool           start_line = true;
    while (line < end)
    {
        const uint8_t *cr = memchr(line, '\r', (size_t) (end - line));
        if (cr == NULL || end - cr < 2 || cr[1] != '\n')
            return false;
        if (line == cr)
            return ! start_line && cr + 2 == end;
        if (! start_line)
        {
            const uint8_t *name = line;
            while (line < cr && fieldNameByte(*line))
                ++line;
            if (line == name || line == cr || *line != ':')
                return false;
            ++line;
        }
        for (; line < cr; ++line)
        {
            if ((*line < 0x20 && *line != '\t') || *line == 0x7f)
                return false; /* Includes NUL and bare LF. */
        }
        start_line = false;
        line       = cr + 2;
    }
    return false;
}

bool http1PeekHeader(stream_input_t *stream, char **text, size_t *length)
{
    *text                  = NULL;
    *length = 0;
    const size_t available = streamAvailable(stream);
    const size_t limit     = min(available, (size_t) kHttp1MaxHeaderBytes);
    if (limit < 4)
        return true;
    const uint8_t *bytes = streamPeek(stream, limit);
    if (bytes == NULL)
        return false;
    for (size_t i = 3; i < limit; ++i)
    {
        if (bytes[i] != '\n' || bytes[i - 1] != '\r' || bytes[i - 2] != '\n' || bytes[i - 3] != '\r')
            continue;
        *length = i + 1;
        if (! validHeaderBlock(bytes, *length))
            return false;
        *text = memoryAllocate(*length + 1);
        memoryCopy(*text, bytes, *length);
        (*text)[*length] = '\0';
        return true;
    }
    return available <= kHttp1MaxHeaderBytes;
}

http1_header_t http1HeaderCreate(void)
{
    enum
    {
        kInitialCapacity = 1024
    };
    return (http1_header_t) {.data = memoryAllocate(kInitialCapacity), .capacity = kInitialCapacity};
}

bool http1Append(http1_header_t *header, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    bool ok = stringAppendFormatV(header->data, header->capacity, &header->length, format, args);
    if (! ok && header->capacity < kHttp1MaxHeaderBytes)
    {
        /* stringAppendFormatV copies args and commits the offset only on success.
         * Retry this field once, keeping the complete prefix and the same cap. */
        header->capacity = kHttp1MaxHeaderBytes;
        header->data     = memoryReAllocate(header->data, header->capacity);
        ok               = stringAppendFormatV(header->data, header->capacity, &header->length, format, args);
    }
    va_end(args);
    return ok;
}

bool httpParseContentLength(const char *value, int64_t *out)
{
    assert(value != NULL && out != NULL);

    while (*value == ' ' || *value == '\t')
    {
        ++value;
    }

    if (*value == '\0')
    {
        return false;
    }

    char              *endp = NULL;
    unsigned long long v    = strtoull(value, &endp, 10);
    if (endp == value)
    {
        return false;
    }

    while (*endp == ' ' || *endp == '\t')
    {
        ++endp;
    }

    if (*endp != '\0')
    {
        return false;
    }

    if (v > (unsigned long long) INT64_MAX)
    {
        return false;
    }

    *out = (int64_t) v;
    return true;
}

bool httpShouldSkipUpgradeExtraHeader(const char *name)
{
    return stringAsciiCaseEquals(name, "connection") || stringAsciiCaseEquals(name, "upgrade") ||
           stringAsciiCaseEquals(name, "http2-settings");
}

http1_span_t httpFindHeaderSpan(const char *headers, const char *name)
{
    const char *line = strstr(headers, "\r\n");
    if (line == NULL)
        return (http1_span_t) {0};
    line += 2;

    const size_t name_len = strlen(name);
    while (*line != '\0')
    {
        const char *next = strstr(line, "\r\n");
        if (next == NULL || next == line)
            break;

        const char *colon = memchr(line, ':', (size_t) (next - line));
        if (colon != NULL && (size_t) (colon - line) == name_len && stringStartsWithIgnoreCase(line, name))
        {
            const char *begin = colon + 1;
            while (begin < next && (*begin == ' ' || *begin == '\t'))
                ++begin;
            while (next > begin && (next[-1] == ' ' || next[-1] == '\t'))
                --next;
            return (http1_span_t) {.data = begin, .length = (size_t) (next - begin)};
        }
        line = next + 2;
    }
    return (http1_span_t) {0};
}

bool httpFindHeaderValue(const char *headers, const char *name, char *out, size_t out_cap)
{
    if (headers == NULL || name == NULL || out == NULL || out_cap == 0)
        return false;

    const http1_span_t value  = httpFindHeaderSpan(headers, name);
    const size_t       length = min(value.length, out_cap - 1U);
    if (length)
        memoryCopy(out, value.data, length);
    out[length] = '\0';
    return value.data != NULL;
}

bool httpValidateRequiredHeaders(const char *headers, const cJSON *required)
{
    if (! cJSON_IsObject(required))
    {
        return true;
    }

    char found_value[1024];

    cJSON *header = NULL;
    cJSON_ArrayForEach(header, required)
    {
        if (! cJSON_IsString(header) || header->valuestring == NULL || header->string == NULL)
        {
            continue;
        }

        if (httpShouldSkipUpgradeExtraHeader(header->string))
        {
            continue;
        }

        if (! httpFindHeaderValue(headers, header->string, found_value, sizeof(found_value)))
        {
            return false;
        }

        if (! stringAsciiCaseEquals(found_value, header->valuestring))
        {
            return false;
        }
    }

    return true;
}

void httpBuildWebSocketAccept(const char *key, char *out, size_t out_cap)
{
    char digest_input[160];
    int  input_len = snprintf(digest_input, sizeof(digest_input), "%s%s", key, kWebSocketGuid);
    if (input_len <= 0 || (size_t) input_len >= sizeof(digest_input) || out_cap == 0)
    {
        if (out_cap > 0)
        {
            out[0] = '\0';
        }
        return;
    }

    unsigned char digest[20];
    wwSHA1((unsigned char *) digest_input, (uint32_t) input_len, digest);

    if (out_cap <= BASE64_ENCODE_OUT_SIZE(sizeof(digest)))
    {
        out[0] = '\0';
        return;
    }

    int encoded = wwBase64Encode(digest, sizeof(digest), out);
    if (encoded < 0 || (size_t) encoded >= out_cap)
    {
        out[0] = '\0';
        return;
    }
    out[encoded] = '\0';
}

sbuf_t *http1TakeChunk(buffer_pool_t *pool, sbuf_t **source, bool cross_line, bool client)
{
    sbuf_t        *payload = *source;
    const uint32_t length  = sbufGetLength(payload);
    assert(length != 0);
    const size_t   headroom = sbufGetHeadroom(payload);
    const size_t   tailroom = sbufGetTailroom(payload);
    /* The trailing CRLF always counts against the handoff. A size line
     * prepended into space recovered by an earlier read counts too. */
    const uint32_t limit =
        ! client && headroom >= kHttp1ChunkPrefix && tailroom >= 2 ? kTunnelPayloadHandoffBytes - 2 : kHttp1ChunkBody;
    const uint32_t body_len = min(length, limit);
    char           prefix[kHttp1ChunkPrefix + 1];
    const int      prefix_len = snprintf(prefix, sizeof(prefix), "%x\r\n", body_len);
    assert(prefix_len > 0 && (size_t) prefix_len < sizeof(prefix));

    sbuf_t *frame;
    if (length == body_len && tunnelStreamCanFrame(payload, (uint16_t) prefix_len, 2))
    {
        frame   = payload;
        *source = NULL;
        sbufByteCopy(sbufShiftLeft(frame, prefix_len), prefix, prefix_len);
    }
    else
    {
        const size_t frame_len = prefix_len + body_len + 2;
        if (frame_len > kTunnelPayloadHandoffBytes)
        {
            /* The copy has its own padding. Put the size line there to
             * keep a full body slice and its trailer in one handoff. */
            const uint16_t padding = max(bufferpoolGetLargeBufferPadding(pool), (uint16_t) prefix_len);
            frame                  = tunnelStreamBuffer(pool, body_len + 2, padding);
            sbufByteCopy(sbufShiftLeft(frame, prefix_len), prefix, prefix_len);
        }
        else
        {
            frame = cross_line ? httpDataBuffer(pool, frame_len) : httpFrameBuffer(pool, frame_len);
            sbufAppendBytesInPlace(frame, prefix, prefix_len);
        }
        sbufSetRecalculateChecksum(frame, sbufGetRecalculateChecksum(payload));
        sbufAppendBytesInPlace(frame, sbufGetRawPtr(payload), body_len);
        if (body_len == length)
        {
            bufferpoolReuseBuffer(pool, payload);
            *source = NULL;
        }
        else
            sbufShiftRight(payload, body_len);
    }
    sbufAppendBytesInPlace(frame, "\r\n", 2);
    assert(tunnelStreamBufferFits(frame));
    return frame;
}
