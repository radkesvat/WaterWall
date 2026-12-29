#pragma once

#include "wwapi.h"

typedef struct packetsplitstream_tstate_s
{
    node_t   *up_node;
    node_t   *down_node;
    tunnel_t *up_tunnel;
} packetsplitstream_tstate_t;

WW_EXPORT tunnel_t *packetsplitstreamTunnelCreate(node_t *node);

bool packetsplitstreamTunnelDescribe(tunnel_t *t, topology_t *graph);

void           packetsplitstreamTunnelUpstreamInit(tunnel_t *t, line_t *l);
void           packetsplitstreamTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t packetsplitstreamTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void           packetsplitstreamTunnelDownstreamFinish(tunnel_t *t, line_t *l);
