#include "structure.h"

/* Both halves enter and leave Paired together on their owner worker. Once
 * paired, neither half can match another line. */
static bool pairIsActive(tunnel_t *t, line_t *user_line, line_t *reverse_line)
{
    if (! lineIsAlive(user_line) || ! lineIsAlive(reverse_line))
        return false;
    reverseserver_lstate_t *user = lineGetState(user_line, t);
    return user->phase == kReverseHalfPaired;
}

static void beginReplay(reverseserver_lstate_t *half)
{
    half->replaying               = true;
    half->replay_admitted         = 0;
    half->replay_admitted_buffers = 0;
}

static void continueDrainAfterReplay(tunnel_t *t, line_t *line)
{
    if (! lineIsAlive(line))
        return;
    reverseserver_lstate_t *half = lineGetState(line, t);
    if (half->phase == kReverseHalfDraining)
    {
        half->replaying = false;
        reverseserverPumpClose(t, line);
    }
}

static void sendActivation(tunnel_t *t, line_t *user_line, line_t *reverse_line)
{
    /* Nested Pause, Resume or Payload must not release application bytes ahead of the prefix. */
    reverseserverReconcileSource(t, user_line);
    if (! pairIsActive(t, user_line, reverse_line))
        return;
    reverseserverReconcileSource(t, reverse_line);
    if (! pairIsActive(t, user_line, reverse_line))
        return;

    /* Only the activation may cross a consumer Pause. */
    reverseserver_lstate_t *reverse_state = lineGetState(reverse_line, t);
    sbuf_t                 *activation    = reverse_state->activation;
    reverse_state->activation             = NULL;
    tunnelPrevDownStreamPayload(t, reverse_line, activation);
}

void reverseserverDrainPair(tunnel_t *t, line_t *user_line)
{
    reverseserver_lstate_t *user_state = lineGetState(user_line, t);
    if (user_state->replaying)
        return;

    line_t                 *reverse_line  = user_state->reverse_line;
    reverseserver_lstate_t *reverse_state = lineGetState(reverse_line, t);
    lineRef(user_line);
    lineRef(reverse_line);

    if (reverse_state->activation != NULL)
    {
        beginReplay(user_state);
        beginReplay(reverse_state);
        sendActivation(t, user_line, reverse_line);
        if (! pairIsActive(t, user_line, reverse_line))
            goto done;
    }

    /* Prefix delivery and application replay have independent reentry limits. */
    beginReplay(user_state);
    beginReplay(reverse_state);
    while (pairIsActive(t, user_line, reverse_line))
    {
        bool progress = false;
        if (bufferqueueGetEntryCount(&user_state->pending) != 0 && ! reverse_state->output_paused)
        {
            sbuf_t *buf = bufferqueuePopFront(&user_state->pending);
            tunnelPrevDownStreamPayload(t, reverse_line, buf);
            progress = true;
        }
        if (! pairIsActive(t, user_line, reverse_line))
            break;
        if (bufferqueueGetEntryCount(&reverse_state->pending) != 0 && ! user_state->output_paused)
        {
            sbuf_t *buf = bufferqueuePopFront(&reverse_state->pending);
            tunnelNextUpStreamPayload(t, user_line, buf);
            progress = true;
        }
        if (! progress)
            break;
    }
    if (pairIsActive(t, user_line, reverse_line))
    {
        user_state->replaying = reverse_state->replaying = false;
        reverseserverReconcileSource(t, user_line);
        if (pairIsActive(t, user_line, reverse_line))
            reverseserverReconcileSource(t, reverse_line);
    }

done:
    continueDrainAfterReplay(t, user_line);
    continueDrainAfterReplay(t, reverse_line);
    lineUnref(reverse_line);
    lineUnref(user_line);
}

void reverseserverPair(tunnel_t *t, line_t *user_line, line_t *reverse_line)
{
    reverseserver_tstate_t *ts            = tunnelGetState(t);
    reverseserver_lstate_t *user_state    = lineGetState(user_line, t);
    reverseserver_lstate_t *reverse_state = lineGetState(reverse_line, t);
    assert(lineGetWID(user_line) == lineGetWID(reverse_line));
    user_state->reverse_line = reverse_line;
    reverse_state->user_line = user_line;

    reverse_state->activation = reverseserverCreateActivation(ts, reverse_line);
    reverseserverDrainPair(t, user_line);
}

void reverseserverForwardPairedPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    reverseserver_lstate_t *ls     = lineGetState(line, t);
    const bool              user   = ls->user_line == line;
    line_t                 *target = user ? ls->reverse_line : ls->user_line;
    reverseserver_lstate_t *other  = lineGetState(target, t);
    if (ls->replaying || other->output_paused || bufferqueueGetEntryCount(&ls->pending) != 0)
    {
        if (reverseserverRetainPayload(t, line, buf))
            reverseserverDrainPair(t, ls->user_line);
        return;
    }
    lineRef(target);
    ++other->handoff_depth;
    if (user)
        tunnelPrevDownStreamPayload(t, target, buf);
    else
        tunnelNextUpStreamPayload(t, target, buf);
    if (lineIsAlive(target) && (other->phase == kReverseHalfPaired || other->phase == kReverseHalfDraining))
    {
        --other->handoff_depth;
        reverseserverPumpClose(t, target);
    }
    lineUnref(target);
}
