#include "structure.h"

input_result_t realityclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    realityclient_lstate_t *ls = lineGetState(l, t);

    if (ls->phase == kRealityClientPhaseTerminal)
    {
        inputDrop(input);
        return kInputReady;
    }

    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    if (ls->phase == kRealityClientPhaseTls13AwaitAck)
    {
        realityclientProcessHandoffDownstream(t, l, stream);
        return kInputReady;
    }

    if (ls->phase != kRealityClientPhaseRealityActive || ! ls->session_keys_ready)
    {
        realityclientCloseLineBidirectional(t, l);
        return kInputReady;
    }

    realityclientProcessDownstream(t, l, stream);
    return kInputReady;
}
