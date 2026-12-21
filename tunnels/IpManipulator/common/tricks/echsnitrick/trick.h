#pragma once

#include "structure.h"

bool echsnitrickUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
bool echsnitrickDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
bool echsnitrickInitializeState(tunnel_t *t);
void echsnitrickDestroyState(tunnel_t *t);
