#include "structure.h"

#include "../../Internals/AuthenticationCommon/stream.h"

void authenticationclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    authenticationclient_lstate_t *ls = lineGetState(l, t);
    const uint32_t                 max_message =
        kAuthenticationClientMaxResponsePayload + kAuthenticationClientResponseEnvelopeHeaderSize;
    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    bufferstreamPush(&ls->read_stream, buf);
    if (authenticationclientProcessResponses(t, l, ls))
        authenticationStreamCompactIncomplete(&ls->read_stream, max_message);
}
