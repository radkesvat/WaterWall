#pragma once

#include "NextInitGate/next_init_gate.h"
#include "wwapi.h"

typedef enum headerserver_override_mode_e
{
    kHeaderServerOverrideModeNone = 0,
    kHeaderServerOverrideModeConstant,
    kHeaderServerOverrideModeHeaderPort,
    kHeaderServerOverrideModeProxyProtocolSourceFields,
    kHeaderServerOverrideModeHeaderProtocol,
    kHeaderServerOverrideModeLineMark
} headerserver_override_mode_e;

typedef struct headerserver_tstate_s
{
    headerserver_override_mode_e override_mode;
    uint16_t                     constant_port;
} headerserver_tstate_t;

typedef struct headerserver_lstate_s
{
    buffer_stream_t      read_stream;
    next_init_gate_t     gate;
} headerserver_lstate_t;

enum
{
    kHeaderServerHeaderSize                     = 2,
    kHeaderServerProtocolHeaderSize             = 1,
    kHeaderServerMinAllowedPort                 = 10,
    kHeaderServerProxyProtocolV1MaxHeaderSize   = 108,
    kHeaderServerProxyProtocolV2SignatureSize   = 12,
    kHeaderServerProxyProtocolV2BaseHeaderSize  = 16,
    kHeaderServerProxyProtocolV2Ipv4AddressSize = 12,
    kTunnelStateSize                            = sizeof(headerserver_tstate_t),
    kLineStateSize                              = sizeof(headerserver_lstate_t)
};

WW_EXPORT tunnel_t    *headerserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t headerserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void headerserverTunnelUpStreamInit(tunnel_t *t, line_t *l);
void headerserverTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void headerserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void headerserverTunnelUpStreamPause(tunnel_t *t, line_t *l);
void headerserverTunnelUpStreamResume(tunnel_t *t, line_t *l);

void headerserverTunnelDownStreamFinish(tunnel_t *t, line_t *l);

bool headerserverLoadSettings(headerserver_tstate_t *ts, const cJSON *settings);
void headerserverLinestateInitialize(headerserver_lstate_t *ls, line_t *l);
void headerserverLinestateDestroy(tunnel_t *t, line_t *l);
void headerserverOpen(tunnel_t *t, line_t *l, sbuf_t *first);
