#pragma once

#include "structure.h"

bool overlapsnitrickUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
bool overlapsnitrickDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
bool overlapsnitrickInitializeState(tunnel_t *t);
void overlapsnitrickDestroyState(tunnel_t *t);
