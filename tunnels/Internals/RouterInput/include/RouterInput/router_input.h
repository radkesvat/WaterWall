#pragma once

#include "buffer_queue.h"
#include "line.h"

// Startup storage on the borrowed line's worker. The router owns the replay
// guard and latches the delivery mode before branch Init can change the offer.
typedef struct router_input_s
{
    buffer_queue_t datagrams;
    sbuf_t        *pending; // stream bytes, or a private inspection copy while datagrams are queued
} router_input_t;

void routerinputInit(router_input_t *input);
void routerinputDestroy(router_input_t *input, line_t *line);

// Consumes buf even on refusal. NULL requires the router to close the line.
// The return value borrows ordinary storage until the next input operation.
// While replaying, only check for refusal. Nested input needs no inspection.
WW_MUST_USE const sbuf_t *routerinputSubmit(router_input_t *input, line_t *line, sbuf_t *buf, bool preserve_deliveries,
                                            bool replaying, const char *router_name);

// Before branch Init, detach the original stream batch from the nested input
// budget. Its caller owns the nullable result even across a callback-driven
// close. Datagram originals stay queued. Only the inspection copy is freed.
WW_MUST_USE sbuf_t *routerinputDetachFirst(router_input_t *input);

// After the detached batch, take successive owned buffers until NULL.
WW_MUST_USE sbuf_t *routerinputTake(router_input_t *input);
