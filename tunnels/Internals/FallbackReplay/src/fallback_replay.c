#include "FallbackReplay/fallback_replay.h"

#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wfrand.h"

static fallback_replay_result_e scheduleBatch(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                              LineTaskFnNoBuf task)
{
    input_t *input = tunnelInput(owner, line, true);
    streamDiscardEmpty(inputStream(input));
    if (replay->task_pending || ! inputHasItem(input))
        return kFallbackReplayOk;

    /* A jittered zero is still a scheduled batch. More deliveries may join
     * it until the timer fires, without extending this deadline. */
    const uint32_t delay = fastRandJittered32(replay->config->delay_ms, replay->config->jitter_ms);
    if (lineScheduleDelayedTask(line, task, delay, owner, NULL) == kLineTaskSubmitRejectedSettled)
        return kFallbackReplayRefused;
    replay->task_pending = true;
    tunnelSetInputDrainable(owner, line, true, true);
    return kFallbackReplayOk;
}

static fallback_replay_result_e discardBatch(tunnel_t *owner, line_t *line)
{
    input_t *input = tunnelInput(owner, line, true);
    while (inputHasItem(input))
        inputDrop(input);
    return kFallbackReplayGone;
}

static bool sendPiece(tunnel_t *owner, line_t *line, input_t *input)
{
    stream_input_t *stream = inputStream(input);
    const size_t    amount = min(streamAvailable(stream), kTunnelPayloadHandoffBytes);
    sbuf_t         *piece  = amount ? streamTakeBytes(stream, amount) : inputTake(input);
    if (piece == NULL)
        return false;
    tunnelNextUpstreamPayload(owner, line, piece);
    return ! line->aborting;
}

/* Initial replay without a delay and the terminal flush are admitted batches.
 * Neither waits for a new writer turn. A large batch still uses bounded sends. */
static fallback_replay_result_e sendBatch(tunnel_t *owner, line_t *line)
{
    input_t *input = tunnelInput(owner, line, true);
    while (inputHasItem(input))
    {
        if (! sendPiece(owner, line, input))
            return kFallbackReplayGone;
    }
    return kFallbackReplayOk;
}

fallback_replay_result_e fallbackReplayStart(fallback_replay_t *replay, tunnel_t *owner, line_t *line, tunnel_t *branch,
                                             const fallback_replay_config_t *config, LineTaskFnNoBuf task)
{
    assert(lineIsAlive(line) && lineIsOnCurrentWorker(line));
    assert(replay->config == NULL && config != NULL && branch != NULL);
    address_context_t *destination = lineGetDestinationAddressContext(line);
    if (addresscontextClassifyTransport(destination) == kAddressContextTransportNone &&
        ! addresscontextDestinationIsPinned(destination))
        addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);

    lineMarkFallback(line);
    tunnelSelectUpstreamInit(owner, line, branch);
    /* Queued Init accepts ordered output. An inline refusal seals this
     * edge before the server sees the reverse Finish. */
    if (! tunnelCanSend(owner, line, true))
        return discardBatch(owner, line);

    replay->config = config;
    if (config->delay_ms)
        return scheduleBatch(replay, owner, line, task);
    return sendBatch(owner, line);
}

fallback_replay_result_e fallbackReplaySubmit(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                              LineTaskFnNoBuf task)
{
    /* A nested upload can enter before the branch's reverse Finish.
     * Discard refused input and never arm a timer for a sealed edge. */
    if (replay->config == NULL)
        return discardBatch(owner, line);
    if (replay->config->delay_ms)
        return tunnelOutputSealed(owner, line, true) ? discardBatch(owner, line)
                                                     : scheduleBatch(replay, owner, line, task);

    inputForward(tunnelInput(owner, line, true));
    return line->aborting ? kFallbackReplayGone : kFallbackReplayOk;
}

fallback_replay_result_e fallbackReplayOnTask(fallback_replay_t *replay, tunnel_t *owner, line_t *line)
{
    if (replay->config == NULL)
        return kFallbackReplayGone;
    replay->task_pending = false;

    input_t          *input    = tunnelInput(owner, line, true);
    tunnel_progress_t progress = tunnelWriteUpstream(owner, line);
    if (progress == kTunnelFlowProceed && inputHasItem(input))
    {
        if (! sendPiece(owner, line, input))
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

void fallbackReplayCloseFromPrev(fallback_replay_t *replay, tunnel_t *owner, line_t *line)
{
    if (replay->config != NULL)
        discard sendBatch(owner, line);
}

void fallbackReplayDestroy(fallback_replay_t *replay)
{
    *replay = (fallback_replay_t) {0};
}
