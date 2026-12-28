#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeRtmpServerGet(void);
WW_EXPORT tunnel_t *rtmpserverTunnelCreate(node_t *node);

void rtmpserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
input_result_t rtmpserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void rtmpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);

void rtmpserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
input_result_t rtmpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void rtmpserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
