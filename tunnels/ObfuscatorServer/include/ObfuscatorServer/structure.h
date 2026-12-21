#pragma once

#include "wwapi.h"

#include "ObfuscatorCommon/codec.h"

typedef struct obfuscatorserver_tstate_s
{
    uint32_t skip; // Headers that remain unobfuscated inside packet payloads

    uint8_t xor_key; // Key for XOR obfuscation, if used
    bool    tls_record_header;
} obfuscatorserver_tstate_t;

typedef obfuscator_stream_t obfuscatorserver_lstate_t;

enum
{
    kTunnelStateSize = sizeof(obfuscatorserver_tstate_t),
    kLineStateSize   = sizeof(obfuscatorserver_lstate_t)
};

WW_EXPORT tunnel_t    *obfuscatorserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t obfuscatorserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void obfuscatorserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

void obfuscatorserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

void obfuscatorserverLinestateInitialize(obfuscatorserver_lstate_t *ls, line_t *l);
void obfuscatorserverLinestateDestroy(tunnel_t *t, line_t *l);

void obfuscatorserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
void obfuscatorserverTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void obfuscatorserverTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void obfuscatorserverEncodeStream(tunnel_t *t, line_t *l, sbuf_t *buf);
void obfuscatorserverDecodeStream(tunnel_t *t, line_t *l, sbuf_t *buf);
