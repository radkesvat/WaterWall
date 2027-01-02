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

enum lifecycle_fixture_stage_e
{
    kLifecycleFixtureQuiesceRequest = 1,
    kLifecycleFixtureWorkerQuiesce,
    kLifecycleFixtureQuiesceWait,
    kLifecycleFixtureWorkerStop,
    kLifecycleFixtureStop,
    kLifecycleFixtureDestroy,
};

typedef struct
{
    enum lifecycle_fixture_stage_e stage;
    wid_t                          wid;
    uintptr_t                      thread;
} lifecycle_fixture_event_t;

typedef struct lifecycle_node_fixture_snapshot_s
{
    size_t                      tunnel_state_offset;
    size_t                      line_state_offset;
    size_t                      worker_size, worker_wid_offset;
    size_t                      tcp_pcb_size, tcp_snd_buf_offset;
    unsigned int                normal_inits, normal_finishes, normal_cleanups, abort_cleanups;
    unsigned int                stream_payloads, packet_payloads;
    unsigned int                producer_wakes;
    unsigned int                protocol_wakes;
    bool                        invalid_progress;
    unsigned int                packet_pauses, packet_resumes, packet_finishes;
    bool                        init_admitted, finish_retiring, cleanup_retiring;
    unsigned int                count;
    lifecycle_fixture_event_t   events[8]; // Four main hooks and two hooks per worker.
    ww_lifecycle_context_t      destroy_context;
} lifecycle_node_fixture_snapshot_t;
