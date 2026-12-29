#pragma once

#include "../../../Internals/Bgp4Common/stream.h"
#include "wwapi.h"

enum
{
    kBgp4ClientRequiredPaddingLeft = kBgpFramePrefix + kBgpMaxOpenLength,
};

typedef bgp_open_identity_t bgp4client_tstate_t;
typedef bgp_stream_t bgp4client_lstate_t;

WW_EXPORT tunnel_t *bgp4clientTunnelCreate(node_t *node);

void bgp4clientTunnelUpstreamInit(tunnel_t *t, line_t *l);
input_result_t bgp4clientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void bgp4clientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
input_result_t bgp4clientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
