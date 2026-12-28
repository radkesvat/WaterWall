/*
 * Covers: lifecycle node abi fixture; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Opt-in fixture/header composition. The including suite owns setup, case publication, and
 * cleanup; this header has no independent CTest entry.
 * CTest: Shared header; see the including suite for execution.
 */
#pragma once

#include "instance/lifecycle.h"
#include "instance/worker.h"

enum
{
    kLifecycleNodeFixtureStageCount = 6,
};

typedef struct lifecycle_node_fixture_snapshot_s
{
    size_t                      tunnel_state_offset;
    size_t                      line_state_offset;
    unsigned int                normal_inits, normal_finishes, normal_cleanups, abort_cleanups;
    unsigned int                producer_wakes;
    unsigned int                protocol_wakes;
    bool                        invalid_progress;
    unsigned int                packet_pauses, packet_resumes, packet_finishes;
    bool                        init_admitted, finish_retiring, cleanup_retiring;
    unsigned int                count;
    unsigned int                stages[kLifecycleNodeFixtureStageCount];
    ww_lifecycle_scope_e        scopes[kLifecycleNodeFixtureStageCount];
    ww_lifecycle_close_policy_e close_policies[kLifecycleNodeFixtureStageCount];
    wid_t                       worker_wids[2];
    uintptr_t                   thread_tokens[kLifecycleNodeFixtureStageCount];
} lifecycle_node_fixture_snapshot_t;
