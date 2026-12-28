#pragma once

#include "EncryptionCommon/packet.h"
#include "EncryptionCommon/record.h"

typedef struct encryptionclient_tstate_s
{
    uint32_t                  algorithm;
    uint32_t                  kdf_iterations;
    uint32_t                  max_frame_payload;
    uint8_t                   key[32];
    uint8_t                   packet_download_key[32];
    atomic_log_rate_limiter_t packet_drop_log_limiter;
    bool                      packet_mode;
} encryptionclient_tstate_t;

enum
{
    kTunnelStateSize = sizeof(encryptionclient_tstate_t),
    kLineStateSize   = 0,
};

WW_EXPORT void         encryptionclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *encryptionclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t encryptionclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void encryptionclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
input_result_t encryptionclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void encryptionclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
input_result_t encryptionclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void encryptionclientTunnelstateDestroy(encryptionclient_tstate_t *ts);

input_result_t encryptionclientPacketUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
input_result_t encryptionclientPacketDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);
