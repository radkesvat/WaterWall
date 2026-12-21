#pragma once

#include "wwapi.h"

node_t    nodeAPIServerGet(void);
tunnel_t *apiserverTunnelCreate(node_t *node);

void apiserverOnPrepair(tunnel_t *t);
void apiserverOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context);
void apiserverOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void apiserverDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);

void apiserverUpstreamInit(tunnel_t *t, line_t *line);
void apiserverUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *payload);
void apiserverUpstreamFinish(tunnel_t *t, line_t *line);
void apiserverUpstreamPause(tunnel_t *t, line_t *line);
void apiserverUpstreamResume(tunnel_t *t, line_t *line);
