#pragma once

#include "structure.h"

bool smugglesnitrickUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void smugglesnitrickLogDownstreamServerHello(tunnel_t *t, line_t *l, sbuf_t *buf);
bool smugglesnitrickInitializeState(tunnel_t *t);
void smugglesnitrickDestroyState(tunnel_t *t);
