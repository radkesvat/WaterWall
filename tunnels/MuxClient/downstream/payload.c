#include "structure.h"

input_result_t muxclientTunnelDownstreamPayload(tunnel_t *t, line_t *parent_l, input_t *input)
{
    muxclient_tstate_t *ts     = tunnelGetState(t);
    muxclient_lstate_t *parent = lineGetState(parent_l, t);
    if (UNLIKELY(muxclientAdmissionClosedOnWorker(&ts->worker_states[lineGetWID(parent_l)]) ||
                 parent->parent_finishing))
    {
        while (inputHasItem(input))
            inputDrop(input);
        return kInputReady;
    }
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    if (parent->parent_state->credit)
        return muxCreditReceive(parent->parent_state->credit, stream);
    return muxReactiveReceive(parent, stream);
}
