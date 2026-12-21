#pragma once

#include "wwapi.h"

#include "ObfuscatorCommon/codec.h"

typedef struct obfuscatorclient_tstate_s
{
    uint32_t skip; // Headers that remain unobfuscated inside packet payloads

    uint8_t xor_key; // Key for XOR obfuscation, if used
    bool    tls_record_header;
} obfuscatorclient_tstate_t;

typedef obfuscator_stream_t obfuscatorclient_lstate_t;

enum
{
    kTunnelStateSize = sizeof(obfuscatorclient_tstate_t),
    kLineStateSize   = sizeof(obfuscatorclient_lstate_t)
};

WW_EXPORT tunnel_t    *obfuscatorclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t obfuscatorclientTunnelApi(tunnel_t *instance, sbuf_t *message);

void obfuscatorclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

void obfuscatorclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

void obfuscatorclientLinestateInitialize(obfuscatorclient_lstate_t *ls, line_t *l);
void obfuscatorclientLinestateDestroy(tunnel_t *t, line_t *l);

void obfuscatorclientTunnelUpstreamInit(tunnel_t *t, line_t *l);
void obfuscatorclientTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void obfuscatorclientTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void obfuscatorclientEncodeStream(tunnel_t *t, line_t *l, sbuf_t *buf);
void obfuscatorclientDecodeStream(tunnel_t *t, line_t *l, sbuf_t *buf);
