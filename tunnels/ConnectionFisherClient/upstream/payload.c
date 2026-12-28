#include "../../Internals/paired_streams.h"
#include "structure.h"

input_result_t connectionfisherclientTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleMain);
    if (! ls->open_child_count)
    {
        if (inputHasItem(input))
            inputDrop(input);
        return kInputReady;
    }

    line_t *winner = ls->selected_child;
    if (winner && ! inputIsRetry(input) && ! tunnelInputReleasing(t, line, true) &&
        ! tunnelConsumerPaused(t, winner, true) && inputLength(input) <= kTunnelPayloadHandoffBytes &&
        inputCharge(input) <= 2U * kTunnelPayloadHandoffBytes)
    {
        if (tunnelSubmitPayload(t, winner, true, inputTake(input), NULL, NULL) == kTunnelPayloadRefused)
            tunnelFailLine(t, line);
        return kInputReady;
    }

    // Before selection the candidate replies and the original selection
    // timer own the wake. Keep exactly one unresolved delivery on main.
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    if (! winner)
        return inputHasItem(input) ? kInputBlocked : kInputReady;
    if (! tunnelDispatchAdmitCallback(winner, t))
    {
        tunnelFailLine(t, line);
        return kInputReady;
    }
    if (tunnelDeliveryPending(winner, true))
    {
        if (! tunnelNotifyDelivery(t, winner, true, false))
            tunnelFailLine(t, line);
        return kInputBlocked;
    }
    if (pairedWaitWritable(t, winner, true))
        return kInputBlocked;
    if (! inputHasItem(input))
        return kInputReady;

    // Submit one bounded piece per delivery turn. The final confirmation
    // also runs through this callback, then WW can replay later uploads.
    sbuf_t *piece = streamTakeBytes(stream, min(streamAvailable(stream), (size_t) kTunnelPayloadHandoffBytes));
    if (! piece)
        return kInputReady;
    if (tunnelSubmitPayload(t, winner, true, piece, NULL, NULL) == kTunnelPayloadRefused)
    {
        tunnelFailLine(t, line);
        return kInputReady;
    }
    if (inputHasItem(input))
        connectionfisherclientScheduleUploadDrain(lineGetState(winner, t));
    else if (! tunnelNotifyDelivery(t, winner, true, false))
    {
        tunnelFailLine(t, line);
        return kInputReady;
    }
    return kInputBlocked;
}
