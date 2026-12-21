#pragma once

#include "buffer_budget.h"
#include "buffer_stream.h"
#include "routed_payload.h"
#include "wloop.h"

enum
{
    kIpv4StreamNestedBytes      = 128U * 1024U,
    kIpv4StreamNestedCharge     = 2U * 1024U * 1024U,
    kIpv4StreamIncompleteCharge = 128U * 1024U,
    kIpv4StreamDeferredBytes    = 16U * 1024U * 1024U,
    kIpv4StreamDeferredCharge   = 16U * 1024U * 1024U,
    kIpv4StreamTurnPackets      = 64
};

/* A complete input can outlive its delivery frame. Preserve each read's
 * independent packet route and, for heartbeat replies, its carrier route. */
typedef struct ipv4stream_batch_s
{
    sbuf_t              *buf;
    routing_context_t   *packet_route;
    routing_context_t   *reply_route;
    buffer_budget_cost_t cost;
} ipv4stream_batch_t;

#define i_type ipv4stream_batch_queue_t
#define i_key  ipv4stream_batch_t
#define i_opt  c_no_clone
#include "stc/queue.h"

/* The node owns execution and pressure. A deferred callback lives in the
 * parser slot and is canceled before its carrier detaches. The popped nested
 * batch keeps its charge until its last complete packet has been handed off. */
typedef struct ipv4stream_input_s
{
    ipv4stream_batch_queue_t pending;
    ipv4stream_batch_t       active;
    buffer_budget_t          budget;
    wloop_deferred_t         wake;
    tunnel_t                *owner;
    line_t                  *carrier;
    sbuf_t                  *ready;
    bool                     draining;
    bool                     paused;
} ipv4stream_input_t;

static inline bool ipv4streamInputHasPending(const ipv4stream_input_t *input)
{
    return ! ipv4stream_batch_queue_t_is_empty(&input->pending);
}

typedef enum ipv4stream_input_result_e
{
    kIpv4StreamInputDrain,
    kIpv4StreamInputQueued,
    kIpv4StreamInputEmpty,
    kIpv4StreamInputRejected
} ipv4stream_input_result_t;

void ipv4streamInputInit(ipv4stream_input_t *input);
void ipv4streamInputDestroy(ipv4stream_input_t *input);
void ipv4streamInputReset(ipv4stream_input_t *input);

/* Takes buf except on Rejected. A queued delivery follows every earlier
 * byte including the current batch's incomplete suffix. */
ipv4stream_input_result_t ipv4streamInputAdmit(ipv4stream_input_t *input, buffer_stream_t *stream, sbuf_t *buf,
                                               line_t *packet_line, line_t *reply_line);
void                      ipv4streamInputAdvance(ipv4stream_input_t *input, buffer_stream_t *stream);

/* Retain a large batch in place instead of expanding it into thousands of
 * worker dispatch records. A false result leaves all storage in the parser
 * for the node's carrier-close path. After the last packet the same wake
 * can wait to release a reader hold. The next read becomes a new active
 * batch and assumes responsibility for that release. */
bool ipv4streamInputDefer(ipv4stream_input_t *input, buffer_stream_t *stream, tunnel_t *owner, line_t *carrier,
                          WLoopDeferredFn run);
routing_context_t *ipv4streamInputCopyRoute(const routing_context_t *route);
