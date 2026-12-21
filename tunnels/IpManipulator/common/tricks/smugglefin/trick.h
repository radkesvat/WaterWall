#pragma once

#include "structure.h"

bool smugglefintrickUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
bool smugglefintrickDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
bool smugglefintrickInitializeState(tunnel_t *t);
void smugglefintrickDestroyState(tunnel_t *t);
