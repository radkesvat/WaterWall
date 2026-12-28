#include "structure.h"

input_result_t preconnectclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    preconnectclient_lstate_t *ls    = lineGetState(l, t);
    preconnectclient_spare_t  *spare = ls->spare;
    if (! spare)
    {
        inputDrop(input);
        return kInputReady;
    }

    // Before assignment the server may speak first. Leave arrivals on
    // this carrier, with their original boundaries, until application Est.
    if (spare->phase != kPreConnectClientSpareActive)
    {
        if (! inputLength(input))
            inputDrop(input);
        else
            tunnelSetInputDrainable(t, l, false, true);
        return kInputReady;
    }

    const bool oversized =
        inputLength(input) > kTunnelPayloadHandoffBytes || inputCharge(input) > 2U * kTunnelPayloadHandoffBytes;
    if (spare->handing_off || oversized)
    {
        spare->handing_off = true;
        tunnelSetInputDrainable(t, l, false, true);
        tunnelHoldInput(t, l, false);
        preconnectclientAwaitDelivery(spare);
        if (oversized)
            return kInputReady;
    }
    tunnelPrevDownstreamPayload(t, spare->application, inputTake(input));
    return kInputReady;
}
