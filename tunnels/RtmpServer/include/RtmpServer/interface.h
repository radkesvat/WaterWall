#pragma once

#include "wwapi.h"

WW_EXPORT node_t    nodeRtmpServerGet(void);
WW_EXPORT tunnel_t *rtmpserverTunnelCreate(node_t *node);

void rtmpserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void rtmpserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void rtmpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void rtmpserverTunnelUpstreamPause(tunnel_t *t, line_t *l);
void rtmpserverTunnelUpstreamResume(tunnel_t *t, line_t *l);

void rtmpserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
void rtmpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void rtmpserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void rtmpserverTunnelDownstreamPause(tunnel_t *t, line_t *l);
void rtmpserverTunnelDownstreamResume(tunnel_t *t, line_t *l);
