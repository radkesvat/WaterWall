#include "structure.h"

void halfduplexclientTunnelUpstreamFinish(tunnel_t *t, line_t *main)
{
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, main);
    if (pair->ending)
        return;
    input_t *input = tunnelInput(t, main, true);
    if (inputHasItem(input))
    {
        pair->detached_pool   = lineGetBufferPool(main);
        pair->detached_upload = inputTake(input);
        assert(! inputHasItem(input));
    }
    pair->main = NULL;
    if (pair->upload == NULL || pair->download == NULL ||
        (pair->intro_phase == kHalfDuplexIntroPending && ! pair->detached_upload))
    {
        halfduplexclientEndPair(pair, NULL);
        return;
    }
    if (! halfduplexclientBeginDrain(pair, tunnelFinishTimeMS(t, main) + kCloseDrainTimeoutMs))
        tunnelFailLine(t, main);
}
