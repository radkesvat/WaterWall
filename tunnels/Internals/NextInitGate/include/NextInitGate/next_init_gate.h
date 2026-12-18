#pragma once

#include "line.h"

/* Zero-initialize with the owner's borrowed normal-line state. */
typedef struct next_init_gate_s
{
    bool opened : 1;
    bool pause_latched : 1;
} next_init_gate_t;

/* Remember only the latest early request. After opening relay every signal. */
bool nextinitgateSignal(next_init_gate_t *gate, bool paused);

/* Only the owner's upstream flow handler may open its gate. Submit Init,
 * the outstanding Pause and the nullable first input in order. Dispatch
 * consumes first even if the receiver retired during Init or Pause. */
void nextinitgateOpen(next_init_gate_t *gate, tunnel_t *t, line_t *line, sbuf_t *first);
