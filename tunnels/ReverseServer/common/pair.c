#include "structure.h"

/* A paired line can survive an independent Finish as a drain. Both exact
 * slots must still identify this pair before any further paired delivery. */
static bool pairIsActive(tunnel_t *t, line_t *user_line, line_t *reverse_line)
{
    if (! lineCanStartWork(user_line, t) || ! lineCanStartWork(reverse_line, t))
        return false;
    const reverseserver_lstate_t *user  = lineGetState(user_line, t);
    const reverseserver_lstate_t *spare = lineGetState(reverse_line, t);
    return user->phase == kReverseHalfPaired && spare->phase == kReverseHalfPaired &&
           user->reverse_line == reverse_line && spare->user_line == user_line;
}

static void beginReplay(reverseserver_lstate_t *half)
{
    half->replaying               = true;
    half->replay_admitted         = 0;
    half->replay_admitted_buffers = 0;
}

static void replayPair(void *userdata)
{
    reverseserver_lstate_t *user         = userdata;
    tunnel_t               *t            = user->tunnel;
    line_t                 *user_line    = user->line;
    line_t                 *reverse_line = user->reverse_line;
    if (user->phase != kReverseHalfPaired || ! pairIsActive(t, user_line, reverse_line))
        return;
    reverseserver_lstate_t *spare = lineGetState(reverse_line, t);
    // Each half receives only upstream callbacks. Replies to these
    // downstream handoffs and work on the other line wait for our return.
    unsigned remaining = 64;
    for (;;)
    {
        if (remaining-- == 0 || ! tunnelDispatchCanStartBatch(user_line) || ! tunnelDispatchCanStartBatch(reverse_line))
        {
            reverseserverDrainPair(t, user_line);
            return;
        }
        if (spare->activation != NULL)
        {
            // Only activation may cross consumer Pause. No admitted user
            // input can overtake this independently owned prefix.
            sbuf_t *activation = spare->activation;
            spare->activation  = NULL;
            user->prefix_sent  = true;
            tunnelPrevDownStreamPayload(t, reverse_line, activation);
            continue;
        }
        if (user->prefix_sent)
        {
            // Prefix delivery and application replay have independent
            // admission limits, even when feedback crosses a dispatch yield.
            user->prefix_sent = false;
            beginReplay(user);
            beginReplay(spare);
        }
        bool upload   = bufferqueueGetEntryCount(&user->pending) != 0 && ! spare->output_paused;
        bool download = bufferqueueGetEntryCount(&spare->pending) != 0 && ! user->output_paused;
        if (upload || download)
        {
            if (! user->replaying)
            {
                beginReplay(user);
                beginReplay(spare);
            }
            const bool send_upload         = upload && (! download || ! user->prefer_download);
            user->prefer_download          = send_upload;
            reverseserver_lstate_t *source = send_upload ? user : spare;
            tunnelPrevDownStreamPayload(
                t, send_upload ? reverse_line : user_line, bufferqueuePopFront(&source->pending));
            continue;
        }
        user->replaying = spare->replaying = false;
        reverseserverReconcileSource(t, user_line);
        if (! tunnelDispatchCanStartBatch(user_line) || ! tunnelDispatchCanStartBatch(reverse_line))
        {
            reverseserverDrainPair(t, user_line);
            return;
        }
        reverseserverReconcileSource(t, reverse_line);
        break;
    }
}

void reverseserverDrainPair(tunnel_t *t, line_t *user_line)
{
    reverseserver_lstate_t *user = lineGetState(user_line, t);
    if (wloopDeferPending(&user->wake))
        return;
    // A refused wake during quiescence leaves both halves in the worker inventory.
    discard wloopDefer(getCurrentWorkerLoop(), &user->wake, replayPair, user);
}

void reverseserverPair(tunnel_t *t, line_t *user_line, line_t *reverse_line)
{
    reverseserver_tstate_t *ts    = tunnelGetState(t);
    reverseserver_lstate_t *user  = lineGetState(user_line, t);
    reverseserver_lstate_t *spare = lineGetState(reverse_line, t);
    assert(lineGetWID(user_line) == lineGetWID(reverse_line));
    user->reverse_line = reverse_line;
    spare->user_line   = user_line;
    spare->activation  = reverseserverCreateActivation(ts, reverse_line);
    beginReplay(user);
    beginReplay(spare);
    reverseserverDrainPair(t, user_line);
}

void reverseserverForwardPairedPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    reverseserver_lstate_t *ls     = lineGetState(line, t);
    line_t                 *target = ls->user_line == line ? ls->reverse_line : ls->user_line;
    reverseserver_lstate_t *other  = lineGetState(target, t);
    if (ls->replaying || other->output_paused || bufferqueueGetEntryCount(&ls->pending) != 0)
    {
        if (reverseserverRetainPayload(t, line, buf) && ! other->output_paused)
            reverseserverDrainPair(t, ls->user_line);
        return;
    }
    tunnelPrevDownStreamPayload(t, target, buf);
}
