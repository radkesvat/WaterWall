#include "structure.h"

void halfduplexclientTunnelUpstreamFinish(tunnel_t *t, line_t *main)
{
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, main);
    if (pair->ending)
        return;
    pair->main = NULL;
    if (pair->upload == NULL || pair->download == NULL ||
        (pair->intro_phase == kHalfDuplexIntroPending && bufferqueueGetEntryCount(&pair->pending) == 0))
    {
        halfduplexclientEndPair(pair, NULL);
        return;
    }
    if (! halfduplexclientBeginDrain(pair, tunnelFinishTimeMS(t, main) + kCloseDrainTimeoutMs))
        tunnelFailLine(t, main);
}
