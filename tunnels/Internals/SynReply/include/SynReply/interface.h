#pragma once

#include "wwapi.h"

WW_EXPORT node_t nodeSynReplyGet(void);

tunnel_t *synreplyTunnelCreate(node_t *node);
void      synreplyTunnelUpstreamFinish(tunnel_t *t, line_t *line);
input_result_t synreplyTunnelUpstreamPayload(tunnel_t *t, line_t *line, input_t *input);
void      synreplyTunnelDownstreamFinish(tunnel_t *t, line_t *line);
