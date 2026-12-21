#pragma once

#include "wwapi.h"

typedef struct template_tstate_s
{
    int unused;
} template_tstate_t;

typedef struct template_lstate_s
{
    int unused;
} template_lstate_t;

enum
{
    kTunnelStateSize = sizeof(template_tstate_t),
    kLineStateSize   = sizeof(template_lstate_t)
};

WW_EXPORT void         templateTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *templateTunnelCreate(node_t *node);
WW_EXPORT api_result_t templateTunnelApi(tunnel_t *instance, sbuf_t *message);

void templateTunnelOnIndex(tunnel_t *t, uint16_t index, uint32_t *mem_offset);
void templateTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain);
void templateTunnelOnPrepair(tunnel_t *t);
void templateTunnelOnStart(tunnel_t *t);
void templateTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context);

void templateTunnelUpstreamInit(tunnel_t *t, line_t *l);
void templateTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void templateTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void templateTunnelUpstreamPause(tunnel_t *t, line_t *l);
void templateTunnelUpstreamResume(tunnel_t *t, line_t *l);

void templateTunnelDownstreamEst(tunnel_t *t, line_t *l);
void templateTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void templateTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void templateTunnelDownstreamPause(tunnel_t *t, line_t *l);
void templateTunnelDownstreamResume(tunnel_t *t, line_t *l);

void templateLinestateInitialize(template_lstate_t *ls);
void templateLinestateDestroy(tunnel_t *t, line_t *l);
