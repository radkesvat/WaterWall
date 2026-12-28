#pragma once

#include "wwapi.h"

typedef struct blackhole_tstate_s
{
    uint8_t mode;
} blackhole_tstate_t;

enum
{
    kTunnelStateSize = sizeof(blackhole_tstate_t),
    kLineStateSize   = 0
};

enum blackhole_mode_e
{
    kBlackHoleModePassive = 0,
    kBlackHoleModeActive  = 1
};

WW_EXPORT tunnel_t    *blackholeTunnelCreate(node_t *node);
WW_EXPORT api_result_t blackholeTunnelApi(tunnel_t *instance, sbuf_t *message);

void blackholeTunnelUpstreamInit(tunnel_t *t, line_t *l);
void blackholeTunnelUpstreamEst(tunnel_t *t, line_t *l);
void blackholeTunnelUpstreamFinish(tunnel_t *t, line_t *l);
input_result_t blackholeTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void blackholeTunnelUpstreamPause(tunnel_t *t, line_t *l);
void blackholeTunnelUpstreamResume(tunnel_t *t, line_t *l);
