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

/* WW retains the transcript in the server's upstream input. A scheduled
 * task and a writer retry never own the same turn. */
typedef struct fallback_replay_s
{
    const fallback_replay_config_t *config;
    tunnel_t                       *branch;
    tunnel_drain_t                  timer;
    bool                            initialized;
} fallback_replay_t;

/* Publish the fallback phase before the selected Init. Leave the original
 * transcript unread until that branch has accepted Init. */
void fallbackReplayBegin(fallback_replay_t *replay, line_t *line, tunnel_t *branch,
                         const fallback_replay_config_t *config);
void fallbackReplayMarkInitialized(fallback_replay_t *replay);

/* Use from the owner's protected frame. Initial and delayed batches include
 * all delivered bytes. Later zero-delay input forwards its original segment. */
fallback_replay_result_e fallbackReplayInitDone(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                                LineTaskFnNoBuf task);
fallback_replay_result_e fallbackReplaySubmit(fallback_replay_t *replay, tunnel_t *owner, line_t *line,
                                              LineTaskFnNoBuf task);

/* Use the same task as the upstream writer retry. A timer gives the writer
 * a protected turn before consulting the borrowed input. */
fallback_replay_result_e fallbackReplayOnTask(fallback_replay_t *replay, tunnel_t *owner, line_t *line);

/* Upstream Finish submits remaining bytes ahead of the selected Finish.
 * Retirement revokes the timer's access even if the task outlives the slot. */
void fallbackReplayCloseFromPrev(fallback_replay_t *replay, tunnel_t *owner, line_t *line);
void fallbackReplayDestroy(fallback_replay_t *replay);
