#include "TrojanCommon/input.h"
#include "ProxyClientCommon/udp_progress.h"
#include "internal.h"

input_result_t trojanclientDrainUdp(tunnel_t *t, line_t *l, line_t *application, stream_input_t *stream, bool finishing)
{
    const size_t initial   = streamAvailable(stream);
    unsigned     remaining = kTrojanUdpBurst;
    while (streamAvailable(stream))
    {
        socks_address_t              target;
        uint16_t                     length;
        const socks_address_result_t result = trojanPeekUdp(stream, &target, &length, NULL);
        if (result == kSocksAddressNeedMore)
            break;
        if (result == kSocksAddressInvalid)
        {
            if (finishing)
                tunnelFailLine(t, l);
            else
                tunnelCloseFrom(t, l);
            return kInputReady;
        }
        const bool spent = initial - streamAvailable(stream) >= kTunnelPayloadHandoffBytes || ! remaining;
        if (proxyClientYieldUdp(t, l, application, kTrojanUdpBurst, spent, finishing))
            return kInputBlocked;
        sbuf_t *body = trojanTakeUdp(l, stream, &target, length);
        if (! body)
            break;
        --remaining;
        tunnelPrevDownstreamPayload(t, application, body);
        if (application->aborting)
            break;
    }
    return kInputReady;
}
