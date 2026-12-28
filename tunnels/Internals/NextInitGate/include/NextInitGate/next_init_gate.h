#pragma once

#include "line.h"

/* Zero-initialize with the owner's borrowed normal-line state. */
typedef struct next_init_gate_s
{
    bool opened;
} next_init_gate_t;

/* Only the owner's upstream flow handler may open its gate. Submit Init
 * and any first input in order. The new edge inherits current pressure.
 * Dispatch consumes first even if the receiver retired during Init. */
void nextinitgateOpen(next_init_gate_t *gate, tunnel_t *t, line_t *line, sbuf_t *first);
