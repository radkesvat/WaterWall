#include "../../Internals/paired_streams.h"
#include "structure.h"

static void applicationChanged(halfduplexclient_pair_t *pair)
{
    if (! pair->main || ! pair->download)
        return;
    const bool held   = pairedConsumerPaused(pair->tunnel, pair->main, false);
    const bool behind = pairedBacklogPaused(pair->tunnel, pair->main, false);
    pairedSourcePressure(pair->tunnel, pair->download, false, held || behind);
}

static void transportChanged(halfduplexclient_pair_t *pair)
{
    tunnel_t *t = pair->tunnel;
    if (! tunnelDispatchAdmitCallback(pair->main, t))
        return;
    // Both transports must be ready before releasing application uploads.
    const bool upload   = pair->upload && pairedConsumerPaused(t, pair->upload, true);
    const bool download = pair->download && pairedConsumerPaused(t, pair->download, true);
    if (! pair->upload)
        // Keep accepting obsolete uploads for discard while the download survives.
        pairedSourcePressure(t, pair->main, true, download);
    else if (upload || download)
        tunnelHoldUpstreamInput(t, pair->main);
    else if (tunnelInputHeld(t, pair->main, true))
        halfduplexclientSchedulePump(pair);
}

void halfduplexclientBindPair(halfduplexclient_pair_t *pair)
{
    applicationChanged(pair);
    transportChanged(pair);
}
