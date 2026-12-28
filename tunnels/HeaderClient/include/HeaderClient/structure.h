#pragma once

#include "wwapi.h"

typedef enum headerclient_data_mode_e
{
    kHeaderClientDataModeNone = 0,
    kHeaderClientDataModeConstant,
    kHeaderClientDataModeSourcePort,
    kHeaderClientDataModeProxyProtocolV1,
    kHeaderClientDataModeProxyProtocolV2,
    kHeaderClientDataModeSourceProtocol,
    kHeaderClientDataModeDestinationProtocol,
    kHeaderClientDataModeLineMark
} headerclient_data_mode_e;

typedef struct headerclient_tstate_s
{
    headerclient_data_mode_e data_mode;
    uint16_t                 constant_port;
    bool                     has_configured_mark;
    line_mark_t              configured_mark;
    address_context_t        proxy_frontend_ipv4;
} headerclient_tstate_t;

typedef union headerclient_lstate_u {
    uint8_t protocol;
    line_mark_t mark;
} headerclient_lstate_t;

enum
{
    kHeaderClientPortHeaderSize                 = 2,
    kHeaderClientProtocolHeaderSize             = 1,
    kHeaderClientProxyProtocolV1MaxHeaderSize   = 108,
    kHeaderClientProxyProtocolV2BaseHeaderSize  = 16,
    kHeaderClientProxyProtocolV2Ipv4AddressSize = 12,
    kHeaderClientMaxHeaderSize                  = kHeaderClientProxyProtocolV1MaxHeaderSize,
    kTunnelStateSize                            = sizeof(headerclient_tstate_t),
    kLineStateSize                              = sizeof(headerclient_lstate_t)
};

WW_EXPORT tunnel_t    *headerclientTunnelCreate(node_t *node);
WW_EXPORT api_result_t headerclientTunnelApi(tunnel_t *instance, sbuf_t *message);

input_result_t headerclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);
void headerclientTunnelUpstreamInit(tunnel_t *t, line_t *l);

void headerclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);

bool headerclientLoadSettings(headerclient_tstate_t *ts, const cJSON *settings);
