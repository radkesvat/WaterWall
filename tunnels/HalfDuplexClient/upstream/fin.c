#include "structure.h"

void halfduplexclientTunnelUpstreamFinish(tunnel_t *t, line_t *main)
{
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, main);
    if (pair->ending)
    {
        halfduplexclientCleanup(t, main);
        return;
    }
    pair->main = NULL;
    halfduplexclientCleanup(t, main);
    if (main->aborting || pair->upload == NULL || pair->download == NULL ||
        (pair->intro_phase == kHalfDuplexIntroPending && bufferqueueGetEntryCount(&pair->pending) == 0))
    {
        halfduplexclientEndPair(pair, NULL);
        return;
    }
    halfduplexclientBeginDrain(pair);
}
