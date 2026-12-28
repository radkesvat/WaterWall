#include "FallbackReplay/fallback_replay.h"

#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wfrand.h"

void fallbackReplayBegin(fallback_replay_t *replay, line_t *line, tunnel_t *branch,
                         const fallback_replay_config_t *config)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    assert(replay->branch == NULL && config != NULL && branch != NULL);
    replay->config = config;
    replay->branch = branch;

    address_context_t *destination = lineGetDestinationAddressContext(line);
    if (addresscontextClassifyTransport(destination) == kAddressContextTransportNone &&
        ! addresscontextDestinationIsPinned(destination))
        addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
}

void fallbackReplayMarkInitialized(fallback_replay_t *replay)
{
    assert(replay->branch != NULL && ! replay->initialized);
    replay->initialized = true;
}

static fallback_replay_result_e scheduleBatch(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                              LineTaskFnNoBuf task)
{
    input_t *input = tunnelInput(owner, line, true);
    streamDiscardEmpty(inputStream(input));
    if (replay->timer.line || ! inputHasItem(input))
        return kFallbackReplayOk;
    if (! tunnelRetainDrain(owner, line, &replay->timer))
        return kFallbackReplayRefused;

    /* A jittered zero is still a scheduled batch. More deliveries may join
     * it until the timer fires, without extending this deadline. */
    const uint32_t delay = fastRandJittered32(replay->config->delay_ms, replay->config->jitter_ms);
    if (lineScheduleDelayedTask(line, task, delay, owner, NULL) == kLineTaskSubmitRejectedSettled)
    {
        tunnelCancelDrain(&replay->timer);
        return kFallbackReplayRefused;
    }
    tunnelSetInputDrainable(owner, line, true, true);
    return kFallbackReplayOk;
}

static bool sendPiece(tunnel_t *branch, line_t *line, input_t *input)
{
    stream_input_t *stream = inputStream(input);
    const size_t    amount = min(streamAvailable(stream), kTunnelPayloadHandoffBytes);
    sbuf_t         *piece  = amount ? streamTakeBytes(stream, amount) : inputTake(input);
    if (piece == NULL)
        return false;
    tunnelUpstreamPayload(branch, line, piece);
    return ! line->aborting;
}

/* Initial replay without a delay and the terminal flush are admitted batches.
 * Neither waits for a new writer turn. A large batch still uses bounded sends. */
static fallback_replay_result_e sendBatch(fallback_replay_t *replay, tunnel_t *owner, line_t *line)
{
    input_t *input = tunnelInput(owner, line, true);
    while (inputHasItem(input))
    {
        if (! sendPiece(replay->branch, line, input))
            return kFallbackReplayGone;
    }
    return kFallbackReplayOk;
}

fallback_replay_result_e fallbackReplayInitDone(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                                LineTaskFnNoBuf task)
{
    assert(replay->initialized);
    if (replay->config->delay_ms)
        return scheduleBatch(replay, owner, line, task);
    return sendBatch(replay, owner, line);
}

fallback_replay_result_e fallbackReplaySubmit(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                              LineTaskFnNoBuf task)
{
    /* The branch may have closed during Init after submitting a nested
     * upload. That upload can enter before the queued reverse Finish. */
    if (! replay->initialized)
    {
        input_t *input = tunnelInput(owner, line, true);
        while (inputHasItem(input))
            inputDrop(input);
        return kFallbackReplayGone;
    }
    if (replay->config->delay_ms)
        return scheduleBatch(replay, owner, line, task);

    inputForward(tunnelInput(owner, line, true));
    return line->aborting ? kFallbackReplayGone : kFallbackReplayOk;
}

static fallback_replay_result_e writeBatch(fallback_replay_t *replay, tunnel_t *owner, line_t *line)
{
    input_t          *input    = tunnelInput(owner, line, true);
    tunnel_progress_t progress = tunnelWriteUpstream(owner, line);
    if (progress == kTunnelFlowProceed && inputHasItem(input))
    {
        if (! sendPiece(replay->branch, line, input))
            return kFallbackReplayGone;

        /* Keep any suffix due now. Never start a second timer or release
         * later arrivals ahead of the final handoff's admission check. */
        progress = inputHasItem(input) ? tunnelYieldWriter(owner, line, true) : tunnelWriteUpstream(owner, line);
    }
    if (progress == kTunnelFlowStopped)
        return tunnelOutputSealed(owner, line, true) ? kFallbackReplayGone : kFallbackReplayRefused;
    if (progress == kTunnelFlowWaiting)
        tunnelHoldUpstreamInput(owner, line);
    else
    {
        tunnelSetInputDrainable(owner, line, true, false);
        if (tunnelInputHeld(owner, line, true))
            tunnelReleaseUpstreamInput(owner, line);
    }
    return kFallbackReplayOk;
}

typedef struct replay_turn_s
{
    fallback_replay_t       *replay;
    tunnel_t                *owner;
    line_t                  *line;
    fallback_replay_result_e result;
} replay_turn_t;

static void delayedWrite(void *userdata)
{
    replay_turn_t *turn = userdata;
    turn->result        = writeBatch(turn->replay, turn->owner, turn->line);
}

fallback_replay_result_e fallbackReplayOnTask(fallback_replay_t *replay, tunnel_t *owner, line_t *line)
{
    if (! replay->initialized)
        return kFallbackReplayGone;
    if (! replay->timer.line)
        return writeBatch(replay, owner, line);

    replay_turn_t turn = {.replay = replay, .owner = owner, .line = line};
    if (! tunnelRunDrain(&replay->timer, delayedWrite, &turn) || ! lineCanStartWork(line, owner))
        return kFallbackReplayGone;
    return turn.result;
}

void fallbackReplayCloseFromPrev(fallback_replay_t *replay, tunnel_t *owner, line_t *line)
{
    if (replay->initialized)
        discard sendBatch(replay, owner, line);
}

void fallbackReplayDestroy(fallback_replay_t *replay)
{
    tunnelCancelDrain(&replay->timer);
    *replay = (fallback_replay_t) {0};
}
