#pragma once

#include "wwapi.h"

/* A single large read may complete the header after a short undecided prefix. */
enum
{
    kRouterInputMaxPrefix = kGenericSnifferMaxWindowBytes + kTunnelPayloadHandoffBytes
};

/* Resolved stream bytes stay in WW. Only UDP and undecided inputs need
 * individually owned records while the classifier waits for a decision. */
typedef struct router_input_s
{
    buffer_queue_t datagrams;
    sbuf_t        *inspection;
} router_input_t;

void routerinputInit(router_input_t *input);
void routerinputDestroy(router_input_t *input);

/* Takes a complete record on every result. The borrowed view can combine
 * several submissions for inspection without disturbing replay boundaries. */
WW_MUST_USE const sbuf_t *routerinputDatagram(router_input_t *input, line_t *line, sbuf_t *buf,
                                              const char *router_name);

/* The classifier borrows this prefix only until the next cursor mutation.
 * A null data pointer means admission failed and the caller must stop. */
sbuf_read_view_t routerinputInspect(router_input_t *input, line_t *line, input_t *incoming, const char *router_name);

/* Submit Init and the classification batch to the selected entry (NULL
 * selects next). On success become transparent. On failure Abort owns
 * the line. In both cases the router's cleanup releases the input. */
WW_MUST_USE bool routerinputReplay(router_input_t *input, tunnel_t *t, line_t *line, tunnel_t *target);
