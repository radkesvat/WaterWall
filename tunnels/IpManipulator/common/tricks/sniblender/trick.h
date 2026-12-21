#pragma once
#include "structure.h"

bool sniblendertrickUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void sniblendertrickDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
