#pragma once

#include "line.h"
#include "tunnel_progress.h"

/* Stable node-owned policy shared by all borrowed frontend lines. */
typedef struct fallback_replay_config_s
{
    uint32_t delay_ms;
    uint32_t jitter_ms;
} fallback_replay_config_t;

typedef enum fallback_replay_result_e
{
    kFallbackReplayOk,
    kFallbackReplayGone,
    kFallbackReplayRefused
} fallback_replay_result_e;

/* WW holds the selected route and the transcript. Only publish the replay
 * policy when the selected edge accepts output, including behind queued Init. */
typedef struct fallback_replay_s
{
    const fallback_replay_config_t *config;
    bool                            task_pending;
} fallback_replay_t;

/* Publish the server's fallback phase before entering this helper. Select
 * the branch and submit the unread transcript in one protected turn. */
fallback_replay_result_e fallbackReplayStart(fallback_replay_t *replay, tunnel_t *owner, line_t *line, tunnel_t *branch,
                                             const fallback_replay_config_t *config, LineTaskFnNoBuf task);

/* Delayed batches include all delivered bytes. Later zero-delay input
 * forwards its original segment. */
fallback_replay_result_e fallbackReplaySubmit(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                              LineTaskFnNoBuf task);

/* Use the same task as the upstream writer retry. Both entries
 * already hold a protected turn on the owner slot. */
fallback_replay_result_e fallbackReplayOnTask(fallback_replay_t *replay, tunnel_t *owner, line_t *line);

/* Upstream Finish submits remaining bytes ahead of the selected Finish.
 * Retirement revokes the timer's access even if the task outlives the slot. */
void fallbackReplayCloseFromPrev(fallback_replay_t *replay, tunnel_t *owner, line_t *line);
void fallbackReplayDestroy(fallback_replay_t *replay);
