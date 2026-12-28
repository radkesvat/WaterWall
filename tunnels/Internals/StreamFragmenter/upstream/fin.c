#include "structure.h"

void streamfragmenterTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    streamfragmenter_lstate_t *ls = lineGetState(l, t);
    if (! tunnelInputHasItem(t, l, true))
        return;

    // There is no more input to complete a candidate. Preserve the
    // original bytes just as on assembly timeout.
    if (ls->protocol == kStreamFragmenterCollecting)
        streamfragmenterCandidateFallback(t, l);
    tunnelDeferFinish(t, l);
    streamfragmenterDrain(t, l);
}
