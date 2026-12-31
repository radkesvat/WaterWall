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
#include "net/tunnel_input.h"

/* Fixture-only imports from the test process. The unlinked module
 * must never load its own copy of the live worker runtime. */
typedef struct
{
    void *(*allocate)(size_t);
    stream_input_t *(*stream)(input_t *);
    sbuf_t *(*take)(input_t *);
    void (*destroy)(sbuf_t *);
} lifecycle_node_fixture_host_t;

enum
{
    kLifecycleNodeFixtureStageCount = 6,
};

typedef struct lifecycle_node_fixture_snapshot_s
{
    size_t                      tunnel_state_offset;
    size_t                      line_state_offset;
    size_t                      worker_size, worker_wid_offset;
    unsigned int                normal_inits, normal_finishes, normal_cleanups, abort_cleanups;
    unsigned int                stream_payloads, packet_payloads;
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
