#include "structure.h"

void halfduplexclientTunnelDownStreamFinish(tunnel_t *t, line_t *child)
{
    halfduplexclient_pair_t *pair   = halfduplexclientGetPair(t, child);
    const bool               upload = child == pair->upload;
    if (! upload && child != pair->download)
    {
        // A received Finish beat an already requested local retirement.
        halfduplexclientCleanup(t, child);
        return;
    }
    if (pair->delivery.line == child)
        tunnelCancelFeedback(&pair->delivery);
    if (upload)
    {
        pair->upload = NULL;
        halfduplexclientDiscardUpload(pair);
        pair->upload_paused = false;
    }
    else
        pair->download = NULL;
    halfduplexclientCleanup(t, child);

    if (child->aborting)
    {
        halfduplexclientEndPair(pair, NULL);
        return;
    }
    if (pair->main == NULL)
    {
        if ((pair->upload == NULL && pair->download == NULL) || pair->intro == kHalfDuplexIntroPending)
            halfduplexclientEndPair(pair, NULL);
        else
            halfduplexclientSchedulePump(pair);
        return;
    }
    if (upload && pair->intro == kHalfDuplexUploadIntroSent)
    {
        // Retiring upload releases only its own hold. Keep the download
        // attached for the response tail and repeated read notifications.
        if (pair->source_pause_sent && ! pair->download_paused)
            halfduplexclientSchedulePump(pair);
        return;
    }
    halfduplexclientEndPair(pair, NULL);
}
