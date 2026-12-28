#pragma once

#include "buffer_budget.h"
#include "buffer_queue.h"
#include "line.h"
#include "loggers/log_rate_limiter.h"
#include "tunnel_progress.h"

typedef enum traffic_shaper_mode_e
{
    kTrafficShaperStream,
    kTrafficShaperDatagram
} traffic_shaper_mode_t;

typedef enum traffic_shaper_commit_e
{
    kTrafficShaperForward,
    kTrafficShaperWait,
    kTrafficShaperReject,
    kTrafficShaperForwardClose
} traffic_shaper_commit_t;

typedef struct traffic_shaper_preview_s
{
    size_t   bytes;
    uint32_t retry_ms;
    bool     reject;
} traffic_shaper_preview_t;

typedef struct traffic_shaper_ops_s
{
    /* Preview never consumes credit. queued distinguishes a retained FIFO head
     * from immediate input. A zero-length candidate is eligible when bytes==0
     * and retry_ms==0. Commit can reserve a reversible grant in context.
     * Every forward decision transfers that grant to forward exactly once,
     * without intervening fallible work or flow callbacks. A quota provider
     * debits only at eligible receiver entry. Only the final forward
     * and close hooks may emit a neighboring callback. */
    traffic_shaper_preview_t (*preview)(void *context, size_t requested, bool queued);
    traffic_shaper_commit_t (*commit)(void *context, size_t bytes, bool queued, bool remaining);
    void (*forward)(void *context, sbuf_t *buffer);
    void (*close)(void *context);
    /* Optional synchronized user/client costs, in addition to the owner-local
     * budget. Reserve is transactional; release is infallible. */
    bool (*reserve)(void *context, buffer_budget_cost_t cost);
    void (*release)(void *context, buffer_budget_cost_t cost);
    /* Publish FIFO/eligibility changes, including quiescence. On empty, remove
     * the ticket only after every cost has been released. */
    void (*state_changed)(void *context, bool has_work, bool externally_paused);
} traffic_shaper_ops_t;

typedef struct traffic_shaper_route_s        traffic_shaper_route_t;

typedef struct traffic_shaper_refusal_sample_s
{
    buffer_budget_cost_t used;
    buffer_budget_cost_t incoming;
    buffer_budget_cost_t limits;
    size_t               entries;
    wid_t                wid;
    const char          *reason;
} traffic_shaper_refusal_sample_t;

typedef struct traffic_shaper_s
{
    buffer_queue_t                  queue;
    buffer_budget_t                *budget;
    buffer_budget_cost_t            retained_cost;
    sbuf_t                         *candidate;
    wtimer_t                       *timer;
    wloop_deferred_t                continuation;
    tunnel_drain_t                  pacing;        // One protected timer or owner-local turn.
    tunnel_t                       *owner;
    traffic_shaper_route_t         *first_route;
    traffic_shaper_route_t         *last_route;
    const traffic_shaper_ops_t     *ops;
    void                           *context;
    line_t                         *line;
    uint32_t                        yield_ms;
    traffic_shaper_mode_t           mode;
    bool                            upstream;
    bool                            allocation_charge;
    bool                            explicit_pause; // Worker packet lines only.
    bool                            packet_hold;    // Worker packet lines have no managed input gate.
    bool                            stopped;
    log_rate_limiter_t              admission_refusals;
    traffic_shaper_refusal_sample_t last_refusal;
} traffic_shaper_t;

typedef enum traffic_shaper_submit_e
{
    kTrafficShaperConsumed, /* Forwarded, dropped, or settled by close. */
    kTrafficShaperRetained, /* Ownership entered the bounded FIFO. */
    kTrafficShaperRefused   /* Caller still owns its unchanged input. */
} traffic_shaper_submit_t;

/* owner and upstream identify the sending slot and physical direction. The stable budget
 * may be shared by both directions. Queues allocate lazily. Packet and
 * datagram costs include the route retained for each queued delivery.
 * yield_ms==0 defers one owner-local continuation per turn; a positive value
 * retains a consumer's historical timer cadence. allocation_charge chooses
 * resident allocation cost rather than splice logical queue geometry. Datagram
 * backlog does not pause its producer. External pressure still applies. */
void trafficshaperInit(traffic_shaper_t *shaper, line_t *line, tunnel_t *owner, bool upstream, buffer_budget_t *budget,
                       const traffic_shaper_ops_t *ops, void *context, traffic_shaper_mode_t mode, uint32_t yield_ms,
                       bool allocation_charge);
/* Submit from the owner's Payload frame. Normal streams retain at most one logical delivery until its final handoff.
 * Register a retry in each normal direction with private output. */
traffic_shaper_submit_t trafficshaperSubmit(traffic_shaper_t *shaper, sbuf_t *buffer);
/* The owner's requested writer retry enters here with the selected shaper. */
void                    trafficshaperWritable(traffic_shaper_t *shaper);
/* The owner's onProtocolProgress hook supplies both normal directions. */
void                    trafficshaperProgress(traffic_shaper_t *upload, traffic_shaper_t *download);
void                    trafficshaperTimerCallback(wtimer_t *timer);
void                    trafficshaperSetExternalPause(traffic_shaper_t *shaper, bool paused);
/* Reuses or resets an existing timer; scheduling refusal is reported without
 * emitting callbacks. delay_ms==0 selects owner-local deferral. */
bool trafficshaperSchedule(traffic_shaper_t *shaper, uint32_t delay_ms);
/* Owner-worker quiescence detaches every asynchronous root, retaining buffers
 * for the normal owner's subsequent Finish. No callback is emitted. */
void trafficshaperQuiesce(traffic_shaper_t *shaper);
/* Release retained buffers and costs after quiescence or permanent reader loss. */
void trafficshaperDiscardPending(traffic_shaper_t *shaper);
/* Pop the next accepted stream buffer during an orderly close, including a
 * previously prepared FIFO prefix. Quiesce first. Each pop releases all local
 * and provider retention costs before transferring ownership to the caller.
 * Returns NULL when empty or when preparing a bounded slice is refused. */
sbuf_t *trafficshaperPopForFinish(traffic_shaper_t *shaper, size_t max_bytes);
void    trafficshaperDestroy(traffic_shaper_t *shaper);
size_t  trafficshaperPending(const traffic_shaper_t *shaper);
