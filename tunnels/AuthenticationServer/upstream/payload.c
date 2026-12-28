#include "structure.h"

#include "loggers/network_logger.h"

input_result_t authenticationserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    authenticationserver_lstate_t *ls = lineGetState(l, t);
    if (ls->reject_further_input)
    {
        authenticationserverCloseLine(t, l, "input after rejected authentication");
        return kInputReady;
    }

    stream_input_t *stream = inputStream(input);
    if (ts->verbose)
        LOGD("AuthenticationServer: upstream payload bytes=%zu", sbufGetLength(streamArrival(stream)));
    streamDiscardEmpty(stream);
    authenticationserverProcessRequests(t, l, ls, stream);
    return kInputReady;
}
