#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeRtmpClientGet(void);
WW_EXPORT tunnel_t *rtmpclientTunnelCreate(node_t *node);

void rtmpclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
input_result_t rtmpclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void rtmpclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);

void rtmpclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
input_result_t rtmpclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void rtmpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
