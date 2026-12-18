#include "structure.h"

#include "tunnel_frame_reader.h"

void udpovertcpclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    udpovertcpclient_lstate_t *ls = lineGetState(l, t);
    if (! tunnelBeginFrameInput(t, l, &ls->input, buf, udpovertcpclientLinestateDestroy, "UdpOverTcpClient"))
        return;
    for (;;)
    {
        const uint8_t *header = spliceframereaderPeekHeader(&ls->input);
        if (header == NULL)
            break;
        uint16_t network_length;
        sbufByteCopy(&network_length, header, kHeaderSize);
        const uint32_t length = ntohs(network_length);

        if (! spliceframereaderBodyReady(&ls->input, length))
            break;
        sbuf_t *body = spliceframereaderTakeFrame(&ls->input, length);
        tunnelPrevDownStreamPayload(t, l, body);
    }
    /* Draining leaves at most 65,536 bytes in an incomplete frame, including its two-byte header. */
    assert(spliceframereaderLength(&ls->input) < kHeaderSize + UINT16_MAX);
    if (! spliceframereaderEndDrain(&ls->input))
    {
        LOGW("UdpOverTcpClient: closing line: incomplete frame storage limit exceeded "
             "(retained_bytes=%zu, retained_charge_bytes=%zu, charge_limit_bytes=%u)",
             spliceframereaderLength(&ls->input),
             spliceframereaderCharge(&ls->input),
             (unsigned) kReadChargeLimit);
        tunnelCloseFrom(t, l, udpovertcpclientLinestateDestroy);
    }
}
