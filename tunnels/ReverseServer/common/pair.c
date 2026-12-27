#include "structure.h"
#include "tunnel_dispatch.h"
#include "tunnel_stream.h"

/* A paired line can survive an independent Finish as a drain. Both exact
 * slots must still identify this pair before any further paired delivery. */
static bool pairIsActive(tunnel_t *t, line_t *user_line, line_t *reverse_line)
{
    if (! tunnelDispatchAdmitCallback(user_line, t) || ! tunnelDispatchAdmitCallback(reverse_line, t))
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

static void deliverySettled(void *userdata)
{
    reverseserver_lstate_t *target = userdata;
    if (target->phase == kReverseHalfPaired)
        reverseserverDrainPair(target->tunnel, target->user_line);
    else if (target->phase == kReverseHalfDraining)
        reverseserverPumpClose(target->tunnel, target->line);
}

bool reverseserverOutputPending(reverseserver_lstate_t *target)
{
    if (! tunnelPayloadPending(target->line, false))
        return false;
    // The target survives a source Finish. Its wake then resumes the
    // detached drain. Target cleanup cancels either form of the wait.
    const bool waiting = tunnelAfterPayload(target->line, false, &target->delivery, deliverySettled, target);
    discard    waiting;
    return true;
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
    size_t   bytes     = 0;
    unsigned remaining = 64;
    for (;;)
    {
        if (remaining-- == 0 || bytes >= kTunnelPayloadHandoffBytes || ! tunnelDispatchCanStartBatch(user_line) ||
            ! tunnelDispatchCanStartBatch(reverse_line))
        {
            reverseserverDrainPair(t, user_line);
            return;
        }
        const bool reverse_busy = reverseserverOutputPending(spare);
        if (reverse_busy && (spare->activation != NULL || user->prefix_sent))
            return;
        if (spare->activation != NULL)
        {
            // Only activation may cross consumer Pause. No admitted user
            // input can overtake this independently owned prefix.
            sbuf_t *activation = spare->activation;
            spare->activation  = NULL;
            user->prefix_sent  = true;
            bytes += sbufGetLength(activation);
            tunnelPrevDownstreamPayload(t, reverse_line, activation);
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
        const bool user_busy = reverseserverOutputPending(user);
        const bool upload    = ! reverse_busy && ! spare->output_paused && bufferqueueGetEntryCount(&user->pending);
        const bool download  = ! user_busy && ! user->output_paused && bufferqueueGetEntryCount(&spare->pending);
        if (upload || download)
        {
            if (! user->replaying)
                beginReplay(user);
            if (! spare->replaying)
                beginReplay(spare);
            const bool send_upload         = upload && (! download || ! user->prefer_download);
            user->prefer_download          = send_upload;
            reverseserver_lstate_t *source = send_upload ? user : spare;
            line_t                 *target = send_upload ? reverse_line : user_line;
            sbuf_t                 *buf    = tunnelPopStreamPiece(target, &source->pending);
            bytes += sbufGetLength(buf);
            tunnelPrevDownstreamPayload(t, target, buf);
            continue;
        }
        // After activation each leg can make progress independently.
        user->replaying  = reverse_busy;
        spare->replaying = user_busy;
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
        // A late reply can overflow this FIFO before the reader's Finish
        // transfers the opposite queue to its surviving destination.
        if (tunnelOutputSealed(t, target, false))
        {
            lineReuseBuffer(line, buf);
            return;
        }
        if (reverseserverRetainPayload(t, line, buf) && ! other->output_paused &&
            ! tunnelFeedbackPending(&other->delivery))
            reverseserverDrainPair(t, ls->user_line);
        return;
    }
    tunnelPrevDownstreamPayload(t, target, buf);
}
