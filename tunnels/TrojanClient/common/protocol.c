#include "internal.h"

#include "TrojanCommon/output.h"

/* UDP uses 0.0.0.0:0 in the request. The actual destination goes on each datagram. */
static const socks_address_t udpAssociateAddress = {.kind = kSocksAddressIpv4, .length = 4};

static_assert(kTrojanClientInitialPadding >= (int) kTrojanMaxRequestLen, "First UDP padding must also cover CONNECT");

static void writeRequest(uint8_t *header, size_t request_len, const trojanclient_tstate_t *ts,
                         const socks_address_t *target, bool udp)
{
    memoryCopy(header, ts->password_hex, kTrojanPasswordHexLen);
    memoryCopy(header + kTrojanPasswordHexLen, "\r\n", kTrojanCrlfLen);
    header[kTrojanCommandOffset] = udp ? kTrojanCmdUdpAssociate : kTrojanCmdConnect;

    const size_t address_len = request_len - kTrojanAddressOffset - kTrojanCrlfLen;
    size_t       written     = 0;
    const bool   encoded     = socksAddressEncode(target, header + kTrojanAddressOffset, address_len, &written);
    assert(encoded && written == address_len);
    discard encoded;
    memoryCopy(header + request_len - kTrojanCrlfLen, "\r\n", kTrojanCrlfLen);
}

/* Consumes body on every result. The request and first payload share one ordinary buffer. */
bool trojanclientSendInitialRequest(tunnel_t *t, line_t *l, trojanclient_lstate_t *ls, sbuf_t *body)
{
    assert(ls->kind == kTrojanClientLineKindDirect || ls->kind == kTrojanClientLineKindUdpCarrier);
    const bool      udp = ls->kind == kTrojanClientLineKindUdpCarrier;
    socks_address_t target;
    if (UNLIKELY(! trojanAddressFromContext(&ls->target_addr, &target)))
    {
        if (body != NULL)
            lineReuseBuffer(l, body);
        return false;
    }

    const size_t request_len =
        udp ? kTrojanUdpRequestLen : kTrojanAddressOffset + socksAddressEncodedLength(&target) + kTrojanCrlfLen;
    const size_t   udp_header_len = udp && body != NULL ? trojanUdpHeaderLength(&target) : 0;
    const size_t   header_len     = request_len + udp_header_len;
    const size_t   body_len       = body == NULL ? 0 : sbufGetLength(body);
    const uint64_t total          = (uint64_t) header_len + body_len;
    assert(header_len <= kTrojanClientInitialPadding && (! udp || body_len <= kTrojanMaxUdpBody));

    buffer_pool_t *pool    = lineGetBufferPool(l);
    const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
    const bool     reuse   = body != NULL && ! sbufIsSplice(body) && sbufGetHeadroom(body) >= header_len;
    sbuf_t        *buf     = reuse ? body : bufferpoolTryGetBestFit(pool, total, padding);
    if (UNLIKELY(buf == NULL))
    {
        if (body != NULL)
            lineReuseBuffer(l, body);
        return false;
    }

    uint8_t *header = reuse ? sbufShiftLeft(buf, header_len) : sbufGetMutablePtr(buf);
    writeRequest(header, request_len, tunnelGetState(t), udp ? &udpAssociateAddress : &target, udp);
    if (udp_header_len != 0)
        trojanWriteUdpHeader(header + request_len, udp_header_len, &target, (uint16_t) body_len);
    if (! reuse)
    {
        sbufSetLength(buf, header_len);
        if (body != NULL)
        {
            buf = sbufMoveRangeTo(pool, body, buf, body_len, total, padding);
            lineReuseBuffer(l, body);
        }
    }

    if (udp)
    {
        firstPayloadWindowCancel(&ls->first_payload);
        ls->request_sent = true;
    }
    else
    {
        /* Retire TCP setup before handoff so nested callbacks take the transparent path. */
        trojanclientLinestateDestroy(ls);
        tunnelBypassLine(t, l);
    }
    tunnelNextUpStreamPayload(t, l, buf);
    return true;
}
