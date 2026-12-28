#pragma once

#include "buffer_queue.h"
#include "line.h"

// The router latches the delivery mode before branch Init can change the offer.
typedef struct router_input_s
{
    buffer_queue_t datagrams;
    sbuf_t        *pending; // stream bytes, or a private inspection copy while datagrams are queued
} router_input_t;

void routerinputInit(router_input_t *input);
void routerinputDestroy(router_input_t *input, line_t *line);

// Consumes buf even on refusal. NULL requires the router to close the line.
// The return value borrows ordinary storage until the next input operation.
WW_MUST_USE const sbuf_t *routerinputSubmit(router_input_t *input, line_t *line, sbuf_t *buf, bool preserve_deliveries,
                                            const char *router_name);

// Called from the router's upstream Init or Payload after publishing the
// selection. The flow frame protects the classification batch until submitted.
void routerinputReplay(router_input_t *input, tunnel_t *t, line_t *line, tunnel_t *entry);
