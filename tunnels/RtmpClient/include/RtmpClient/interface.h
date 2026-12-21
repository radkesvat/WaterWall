#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeRtmpClientGet(void);
WW_EXPORT tunnel_t *rtmpclientTunnelCreate(node_t *node);

void rtmpclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void rtmpclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void rtmpclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void rtmpclientTunnelUpstreamPause(tunnel_t *t, line_t *l);
void rtmpclientTunnelUpstreamResume(tunnel_t *t, line_t *l);

void rtmpclientTunnelDownstreamEst(tunnel_t *t, line_t *l);
void rtmpclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void rtmpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void rtmpclientTunnelDownstreamPause(tunnel_t *t, line_t *l);
void rtmpclientTunnelDownstreamResume(tunnel_t *t, line_t *l);
