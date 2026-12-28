#include "structure.h"

input_result_t connectionfisherclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleChild);
    // A deferred main Finish can still need the handshake to drain its upload.
    line_t *main_line = ls->main_line;
    if (main_line != NULL && ls->child_handshake_complete)
        tunnelPrevDownstreamPayload(t, main_line, inputTake(input));
    else if (main_line != NULL && (lineCanStartWork(main_line, t) || tunnelFinishIsDeferred(t, main_line)))
        connectionfisherclientReadReply(t, line, inputStream(input));
    else
        while (inputHasItem(input))
            inputDrop(input);
    return kInputReady;
}
