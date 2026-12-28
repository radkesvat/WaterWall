#include "structure.h"

input_result_t domainresolverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    if (ls->stream)
    {
        assert(ls->phase == kDomainResolverPhaseOpen);
        inputForward(input);
        return kInputReady;
    }

    /* In-flight input can arrive before an empty FIFO releases its hold. */
    if (ls->phase == kDomainResolverPhaseResolving || ls->init_dispatching || ls->draining || ls->pending_source_hold)
    {
        domainresolverQueuePayload(t, l, ls, inputTake(input));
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
