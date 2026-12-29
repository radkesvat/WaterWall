#include "structure.h"

void halfduplexclientTunnelDownstreamFinish(tunnel_t *t, line_t *child)
{
    halfduplexclient_pair_t *pair   = halfduplexclientGetPair(t, child);
    const bool               upload = child == pair->upload;
    if (! upload && child != pair->download)
        return; // A received Finish beat an already requested local retirement.

    // Check before detaching the child. After an earlier upload Finish,
    // main can still have obsolete input waiting for its discard action.
    const bool upload_pending = pair->detached_upload != NULL ||
                                (pair->main && tunnelInputHasItem(t, pair->main, true)) ||
                                (pair->upload && tunnelPayloadPending(pair->upload, true));
    const bool main_pending = pair->upload && pair->main && tunnelReceiverPayloadPending(t, pair->main, true);

    if (upload)
        pair->upload = NULL;
    else
        pair->download = NULL;

    /* A detached upload no longer depends on the download once the
     * introduction was *delivered*. An in-flight intro can be canceled. */
    if (! upload && pair->main == NULL && pair->upload != NULL &&
        pair->intro_phase >= kHalfDuplexDownloadIntroDelivered && ! tunnelPayloadPending(child, true))
    {
        halfduplexclientSchedulePump(pair);
        return;
    }
    if (upload && pair->intro_phase == kHalfDuplexBothIntrosPrepared && pair->download != NULL && ! upload_pending)
    {
        // Keep the response path. Discard only this receiver's obsolete
        // uploads and let any later application input be recycled on entry.
        halfduplexclientDiscardUpload(pair);
        if (pair->main != NULL)
        {
            tunnelDiscardInput(t, pair->main, true);
            halfduplexclientBindPair(pair);
        }
        return;
    }

    halfduplexclientEndPair(pair, upload_pending || main_pending ? "lost transport before upload handoff" : NULL);
}
