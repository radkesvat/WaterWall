#pragma once

#include "../../../Internals/Bgp4Common/stream.h"
#include "wwapi.h"

typedef bgp_stream_t bgp4server_lstate_t;

WW_EXPORT tunnel_t *bgp4serverTunnelCreate(node_t *node);

void bgp4serverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void bgp4serverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t bgp4serverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

input_result_t bgp4serverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
