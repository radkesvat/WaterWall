#include "structure.h"

void halfduplexclientSetPrevPaused(tunnel_t *t, line_t *main, bool paused)
{
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, main);
    if (pair->download == NULL)
        return;
    pair->download_read_paused = paused;
    if (paused)
        tunnelNextUpstreamPause(t, pair->download);
    else
        tunnelNextUpstreamResume(t, pair->download);
}

void halfduplexclientSetNextPaused(tunnel_t *t, line_t *child, bool paused)
{
    halfduplexclient_pair_t *pair = halfduplexclientGetPair(t, child);
    if (child == pair->upload)
        pair->upload_paused = paused;
    else if (child == pair->download)
        pair->download_paused = paused;
    else
        return;
    if (pair->main == NULL)
    {
        if (! paused)
            halfduplexclientSchedulePump(pair);
        return;
    }
    if (pair->upload_paused || pair->download_paused)
    {
        // After upload retirement, keep the advisory hold but let late input drain.
        if (pair->upload != NULL)
            tunnelBlockUpstreamPayload(t, pair->main);
        if (! pair->source_pause_sent)
        {
            pair->source_pause_sent = true;
            tunnelPrevDownstreamPause(t, pair->main);
        }
        return;
    }
    if (pair->source_pause_sent)
        halfduplexclientSchedulePump(pair);
}
