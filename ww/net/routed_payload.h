#pragma once

#include "line.h"

/* For payloads held beyond the current delivery. On the owner worker this
 * captures an independent route for a packet or UDP-capable destination.
 * Exact streams keep their live context and return NULL. */
routing_context_t *lineCapturePayloadRoute(const line_t *line);
void               lineDiscardPayloadRoute(routing_context_t *route);

/* Consume the snapshot (possibly NULL) and buffer. The caller must protect
 * this allocation across the callback, e.g. a flow frame or a task reference.
 * The callback may replace either address, forward again or close the line.
 * The live route is restored before queued work or decisions run. */
void lineDeliverRoutedPayload(line_t *line, LineTaskFnWithBuf fn, tunnel_t *t, sbuf_t *buf, routing_context_t *route);

/* For detached device and stack messages, the default (all-zero) packet
 * route needs no side allocation. A missing snapshot here explicitly installs
 * that empty route. A non-NULL snapshot is consumed in place, including names.
 * The caller still owns its enclosing record and protects the line. */
static inline bool lineHasPacketRoute(const line_t *line)
{
    static const routing_context_t empty = {0};
    assert(line->is_packet_line && lineIsOnCurrentWorker(line));
    return ! memoryEqual(&line->routing_context, &empty, sizeof(empty));
}
void lineDeliverPayloadSnapshot(line_t *line, LineTaskFnWithBuf fn, tunnel_t *t, sbuf_t *buf,
                                routing_context_t *snapshot);

/* Owner-only submission, with the same delay, buffer transfer, settlement
 * and cancellation rules as lineScheduleDelayedTaskWithBuf(). */
WW_MUST_USE line_task_submit_result_e lineScheduleRoutedTaskWithBuf(line_t *line, LineTaskFnWithBuf task,
                                                                    uint32_t delay_ms, tunnel_t *t, sbuf_t *buf,
                                                                    LineTaskCancelFn on_cancel);
