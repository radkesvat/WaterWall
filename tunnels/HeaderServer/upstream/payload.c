#include "structure.h"

#include "loggers/network_logger.h"

static const uint8_t kHeaderServerProxyProtocolV2Signature[kHeaderServerProxyProtocolV2SignatureSize] = {
    0x0D,
    0x0A,
    0x0D,
    0x0A,
    0x00,
    0x0D,
    0x0A,
    0x51,
    0x55,
    0x49,
    0x54,
    0x0A,
};

enum
{
    kHeaderServerProxyProtocolV2VersionMask         = 0xF0,
    kHeaderServerProxyProtocolV2Version             = 0x20,
    kHeaderServerProxyProtocolV2VersionCommandProxy = 0x21,
    kHeaderServerProxyProtocolV2FamilyTcp4          = 0x11,
};

typedef enum headerserver_header_parse_result_e
{
    kHeaderServerHeaderParseStop = 0,
    kHeaderServerHeaderParseDone,
    kHeaderServerHeaderParseError
} headerserver_header_parse_result_t;

static bool headerserverParseUint16Token(const char *value, uint16_t *out)
{
    // The v1 tokenizer supplies only nonempty tokens.
    assert(value != NULL && value[0] != '\0');

    uint32_t parsed = 0;
    for (const char *p = value; *p != '\0'; ++p)
    {
        if (*p < '0' || *p > '9')
        {
            return false;
        }

        parsed = (parsed * 10U) + (uint32_t) (*p - '0');
        if (parsed > UINT16_MAX)
        {
            return false;
        }
    }

    *out = (uint16_t) parsed;
    return true;
}

static bool headerserverParseIpv4Token(const char *value, ip_addr_t *out)
{
    *out = (ip_addr_t) {0};
    return ipaddr_aton(value, out) && out->type == IPADDR_TYPE_V4;
}

static size_t headerserverSplitProxyProtocolV1Line(char *line, char **tokens, size_t token_capacity)
{
    size_t count  = 0;
    char  *cursor = line;

    while (*cursor != '\0')
    {
        while (*cursor == ' ')
        {
            ++cursor;
        }

        if (*cursor == '\0')
        {
            break;
        }

        if (count == token_capacity)
        {
            return token_capacity + 1U;
        }

        tokens[count++] = cursor;

        while (*cursor != '\0' && *cursor != ' ')
        {
            ++cursor;
        }

        if (*cursor == ' ')
        {
            *cursor = '\0';
            ++cursor;
        }
    }

    return count;
}

static headerserver_header_parse_result_t headerserverReadProxyProtocolV1(stream_input_t *stream, line_t *l)
{
    const size_t   count  = min(streamAvailable(stream), (size_t) kHeaderServerProxyProtocolV1MaxHeaderSize);
    const uint8_t *header = streamPeek(stream, count);
    if (header == NULL)
        return kHeaderServerHeaderParseStop;
    size_t line_end = 0;
    while (line_end + 1 < count && (header[line_end] != '\r' || header[line_end + 1] != '\n'))
        ++line_end;
    if (line_end + 1 >= count)
    {
        if (count < kHeaderServerProxyProtocolV1MaxHeaderSize)
            return kHeaderServerHeaderParseStop;
        LOGE("HeaderServer: rejecting incomplete PROXY protocol v1 header: protocol size limit exceeded "
             "(retained_bytes=%zu, protocol_limit_bytes=%u)",
             streamAvailable(stream),
             (unsigned) kHeaderServerProxyProtocolV1MaxHeaderSize);
        return kHeaderServerHeaderParseError;
    }

    char line[kHeaderServerProxyProtocolV1MaxHeaderSize + 1U];
    memoryCopy(line, header, line_end);
    line[line_end] = '\0';

    char  *tokens[6];
    size_t token_capacity = sizeof(tokens) / sizeof(tokens[0]);
    size_t token_count    = headerserverSplitProxyProtocolV1Line(line, tokens, token_capacity);

    if (token_count < 2 || stringCompare(tokens[0], "PROXY") != 0)
    {
        LOGE("HeaderServer: invalid PROXY protocol v1 header");
        return kHeaderServerHeaderParseError;
    }

    if (stringCompare(tokens[1], "UNKNOWN") == 0)
    {
        LOGE("HeaderServer: PROXY protocol v1 UNKNOWN header does not provide IPv4 source fields");
        return kHeaderServerHeaderParseError;
    }

    if (token_count != token_capacity || stringCompare(tokens[1], "TCP4") != 0)
    {
        LOGE("HeaderServer: unsupported PROXY protocol v1 address family");
        return kHeaderServerHeaderParseError;
    }

    ip_addr_t src_ip;
    ip_addr_t ignored_dest_ip;
    if (! headerserverParseIpv4Token(tokens[2], &src_ip) || ! headerserverParseIpv4Token(tokens[3], &ignored_dest_ip))
    {
        LOGE("HeaderServer: invalid PROXY protocol v1 IPv4 address");
        return kHeaderServerHeaderParseError;
    }

    uint16_t src_port;
    uint16_t ignored_dest_port;
    if (! headerserverParseUint16Token(tokens[4], &src_port) ||
        ! headerserverParseUint16Token(tokens[5], &ignored_dest_port))
    {
        LOGE("HeaderServer: invalid PROXY protocol v1 port");
        return kHeaderServerHeaderParseError;
    }

    addresscontextSetIpPortProtocol(lineGetSourceAddressContext(l), &src_ip, src_port, IP_PROTO_TCP);
    streamConsume(stream, line_end + 2U);
    return kHeaderServerHeaderParseDone;
}

/* Keep the parsed source private until the complete declared v2 header
 * has arrived. Optional TLVs can span deliveries and need no storage. */
static headerserver_header_parse_result_t headerserverConsumeProxyTail(headerserver_lstate_t *ls,
                                                                       stream_input_t *stream, line_t *l)
{
    const size_t skip = min(streamAvailable(stream), (size_t) ls->proxy_remaining);
    if (skip != 0)
    {
        streamConsume(stream, skip);
        ls->proxy_remaining -= (uint16_t) skip;
    }
    if (ls->proxy_remaining != 0)
        return kHeaderServerHeaderParseStop;
    addresscontextSetIpPortProtocol(lineGetSourceAddressContext(l), &ls->proxy_ip, ls->proxy_port, IP_PROTO_TCP);
    return kHeaderServerHeaderParseDone;
}

static headerserver_header_parse_result_t headerserverReadProxyProtocolV2(headerserver_lstate_t *ls,
                                                                          stream_input_t *stream, line_t *l)
{
    if (streamAvailable(stream) < kHeaderServerProxyProtocolV2BaseHeaderSize)
        return kHeaderServerHeaderParseStop;
    const uint8_t *header = streamPeek(stream, kHeaderServerProxyProtocolV2BaseHeaderSize);
    if (header == NULL)
        return kHeaderServerHeaderParseStop;

    // The dispatcher already matched the complete signature before selecting v2.
    assert(memoryCompare(header, kHeaderServerProxyProtocolV2Signature, kHeaderServerProxyProtocolV2SignatureSize) ==
           0);

    uint8_t version_command = header[12];
    if ((version_command & kHeaderServerProxyProtocolV2VersionMask) != kHeaderServerProxyProtocolV2Version)
    {
        LOGE("HeaderServer: unsupported PROXY protocol v2 version");
        return kHeaderServerHeaderParseError;
    }

    if (version_command != kHeaderServerProxyProtocolV2VersionCommandProxy)
    {
        LOGE("HeaderServer: unsupported PROXY protocol v2 command");
        return kHeaderServerHeaderParseError;
    }

    if (header[13] != kHeaderServerProxyProtocolV2FamilyTcp4)
    {
        LOGE("HeaderServer: unsupported PROXY protocol v2 address family or transport");
        return kHeaderServerHeaderParseError;
    }

    uint16_t len_network;
    memoryCopy(&len_network, header + 14, sizeof(len_network));

    uint16_t address_len = ntohs(len_network);
    if (address_len < kHeaderServerProxyProtocolV2Ipv4AddressSize)
    {
        LOGE("HeaderServer: PROXY protocol v2 TCP4 address block is too short");
        return kHeaderServerHeaderParseError;
    }

    const size_t fixed = kHeaderServerProxyProtocolV2BaseHeaderSize + kHeaderServerProxyProtocolV2Ipv4AddressSize;
    if (streamAvailable(stream) < fixed)
        return kHeaderServerHeaderParseStop;
    header = streamPeek(stream, fixed);
    if (header == NULL)
        return kHeaderServerHeaderParseStop;

    const uint8_t *address_block = header + kHeaderServerProxyProtocolV2BaseHeaderSize;
    ls->proxy_ip.type            = IPADDR_TYPE_V4;
    memoryCopy(&ls->proxy_ip.u_addr.ip4.addr, address_block, sizeof(ls->proxy_ip.u_addr.ip4.addr));
    uint16_t src_port_network;
    memoryCopy(&src_port_network, address_block + 8, sizeof(src_port_network));
    ls->proxy_port      = ntohs(src_port_network);
    ls->proxy_remaining = address_len - kHeaderServerProxyProtocolV2Ipv4AddressSize;
    streamConsume(stream, fixed);
    return headerserverConsumeProxyTail(ls, stream, l);
}

static headerserver_header_parse_result_t headerserverReadProxyProtocol(headerserver_lstate_t *ls,
                                                                        stream_input_t *stream, line_t *l)
{
    if (ls->proxy_remaining != 0)
        return headerserverConsumeProxyTail(ls, stream, l);

    static const uint8_t v1_prefix[] = "PROXY ";
    const size_t         count       = min(streamAvailable(stream), sizeof(kHeaderServerProxyProtocolV2Signature));
    const uint8_t       *prefix      = streamPeek(stream, count);
    if (prefix == NULL)
        return kHeaderServerHeaderParseStop;

    if (memoryEqual(prefix, kHeaderServerProxyProtocolV2Signature, count))
        return headerserverReadProxyProtocolV2(ls, stream, l);
    if (memoryEqual(prefix, v1_prefix, min(count, sizeof(v1_prefix) - 1U)))
        return headerserverReadProxyProtocolV1(stream, l);

    LOGE("HeaderServer: expected PROXY protocol v1 or v2 header");
    return kHeaderServerHeaderParseError;
}

static headerserver_header_parse_result_t headerserverReadConfiguredHeader(tunnel_t *t, line_t *l,
                                                                           stream_input_t *stream)
{
    const headerserver_tstate_t *ts = tunnelGetState(t);
    if (ts->override_mode == kHeaderServerOverrideModeProxyProtocolSourceFields)
        return headerserverReadProxyProtocol(lineGetState(l, t), stream, l);

    switch (ts->override_mode)
    {
    case kHeaderServerOverrideModeLineMark: {
        if (streamAvailable(stream) < kLineMarkSize)
            return kHeaderServerHeaderParseStop;
        const uint8_t *header = streamPeek(stream, kLineMarkSize);
        if (header == NULL)
            return kHeaderServerHeaderParseStop;
        line_mark_t mark;
        memoryCopy(mark.bytes, header, kLineMarkSize);
        streamConsume(stream, kLineMarkSize);
        lineSetMark(l, &mark);
        return kHeaderServerHeaderParseDone;
    }
    case kHeaderServerOverrideModeHeaderPort: {
        if (streamAvailable(stream) < kHeaderServerHeaderSize)
            return kHeaderServerHeaderParseStop;
        const uint8_t *header = streamPeek(stream, kHeaderServerHeaderSize);
        if (header == NULL)
            return kHeaderServerHeaderParseStop;
        uint16_t port_network;
        memoryCopy(&port_network, header, sizeof(port_network));
        const uint16_t port = ntohs(port_network);
        if (port < kHeaderServerMinAllowedPort)
        {
            LOGW("HeaderServer: received invalid header port %u, closing line", (unsigned int) port);
            return kHeaderServerHeaderParseError;
        }

        streamConsume(stream, kHeaderServerHeaderSize);
        addresscontextSetPort(lineGetDestinationAddressContext(l), port);
        return kHeaderServerHeaderParseDone;
    }

    case kHeaderServerOverrideModeHeaderProtocol: {
        const uint8_t *header = streamPeek(stream, kHeaderServerProtocolHeaderSize);
        if (header == NULL)
            return kHeaderServerHeaderParseStop;
        const uint8_t protocol = *header;
        if (protocol != IP_PROTO_TCP && protocol != IP_PROTO_UDP)
        {
            LOGW("HeaderServer: received invalid header protocol %u, closing line", (unsigned int) protocol);
            return kHeaderServerHeaderParseError;
        }

        streamConsume(stream, kHeaderServerProtocolHeaderSize);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), protocol);
        return kHeaderServerHeaderParseDone;
    }

    default:
        assert(false);
        return kHeaderServerHeaderParseError;
    }
}

input_result_t headerserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    if (streamAvailable(stream) == 0)
        return kInputReady;

    const headerserver_header_parse_result_t result = headerserverReadConfiguredHeader(t, l, stream);
    if (result == kHeaderServerHeaderParseStop)
        return kInputReady;
    if (result == kHeaderServerHeaderParseError)
    {
        tunnelCloseFrom(t, l);
        return kInputReady;
    }

    sbuf_t *tail = NULL;
    if (streamAvailable(stream))
    {
        // The protocol header can select UDP. Keep the entire first datagram together.
        const bool tcp =
            addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) == kAddressContextTransportTcp;
        tail = tcp ? streamTakeHandoff(stream) : streamTakeBytes(stream, streamAvailable(stream));
        if (! tail)
            return kInputReady;
    }
    tunnelNextUpstreamInit(t, l);
    while (tail)
    {
        tunnelNextUpstreamPayload(t, l, tail);
        if (! streamAvailable(stream))
            break;
        tail = streamTakeHandoff(stream);
        if (! tail)
            return kInputReady;
    }
    tunnelMakeTransparent(t, l);
    return kInputReady;
}

/* Once the header is complete a transparent relay handles Finish. Until
 * then the required opening is missing, even with no TLV bytes in WW. */
void headerserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    LOGW("HeaderServer: connection closed before the required header was complete");
    tunnelFailLine(t, l);
}
