#pragma once

#include "wwapi.h"

#include "ObfuscatorCommon/codec.h"

typedef struct obfuscatorserver_tstate_s
{
    uint32_t skip; // Headers that remain unobfuscated inside packet payloads

    uint8_t xor_key; // Key for XOR obfuscation, if used
    bool    tls_record_header;
} obfuscatorserver_tstate_t;

WW_EXPORT tunnel_t    *obfuscatorserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t obfuscatorserverTunnelApi(tunnel_t *instance, sbuf_t *message);

input_result_t obfuscatorserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

input_result_t obfuscatorserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void obfuscatorserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void obfuscatorserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void obfuscatorserverEncodeStream(tunnel_t *t, line_t *l, input_t *input);
void obfuscatorserverDecodeStream(tunnel_t *t, line_t *l, stream_input_t *stream);
