#include "structure.h"

input_result_t domainresolverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);

    if (ls->dns_transport != NULL)
    {
        domainresolverTransportPayload(t, l, inputTake(input));
        return kInputReady;
    }

    if (ls->phase != kDomainResolverPhaseOpen)
    {
        inputDrop(input);
        return kInputReady;
    }

    inputForward(input);
    return kInputReady;
}
