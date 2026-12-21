#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeSynReplyGet(void);

tunnel_t *synreplyTunnelCreate(node_t *node);
void      synreplyTunnelUpstreamFinish(tunnel_t *t, line_t *line);
void      synreplyTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *payload);
void      synreplyTunnelDownstreamFinish(tunnel_t *t, line_t *line);
