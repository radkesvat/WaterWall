#pragma once

#include "wwapi.h"

typedef struct connectionfisherserver_lstate_s
{
    bool            probe_received;
} connectionfisherserver_lstate_t;

enum
{
    kConnectionFisherServerHandshakeLength   = 5,
    kTunnelStateSize                         = 0,
    kLineStateSize                           = sizeof(connectionfisherserver_lstate_t)
};

WW_EXPORT tunnel_t    *connectionfisherserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t connectionfisherserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void connectionfisherserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
input_result_t connectionfisherserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void connectionfisherserverLinestateInitialize(connectionfisherserver_lstate_t *ls);
void connectionfisherserverLinestateDestroy(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);

void connectionfisherserverTunnelUpstreamFinish(tunnel_t *t, line_t *line);
bool connectionfisherserverReadProbe(tunnel_t *t, line_t *line, stream_input_t *stream);
