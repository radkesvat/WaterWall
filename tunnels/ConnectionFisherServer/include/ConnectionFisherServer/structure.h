#pragma once

#include "wwapi.h"

typedef struct connectionfisherserver_lstate_s
{
    bool            probe_received;
    bool            pending_next_pause;
    buffer_stream_t in_stream;
} connectionfisherserver_lstate_t;

enum
{
    kConnectionFisherServerHandshakeLength   = 5,
    kConnectionFisherServerMaxPendingBytes   = 2 * 1024 * 1024,
    kConnectionFisherServerMaxPendingCharge  = 8U * 1024U * 1024U,
    kTunnelStateSize                         = 0,
    kLineStateSize                           = sizeof(connectionfisherserver_lstate_t)
};

WW_EXPORT tunnel_t    *connectionfisherserverTunnelCreate(node_t *node);
WW_EXPORT api_result_t connectionfisherserverTunnelApi(tunnel_t *instance, sbuf_t *message);

void connectionfisherserverTunnelUpStreamInit(tunnel_t *t, line_t *l);
void connectionfisherserverTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void connectionfisherserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void connectionfisherserverTunnelUpStreamPause(tunnel_t *t, line_t *l);
void connectionfisherserverTunnelUpStreamResume(tunnel_t *t, line_t *l);

void connectionfisherserverTunnelDownStreamFinish(tunnel_t *t, line_t *l);

void connectionfisherserverLinestateInitialize(connectionfisherserver_lstate_t *ls, line_t *l);
void connectionfisherserverLinestateDestroy(tunnel_t *t, line_t *l);

/* Consumes buf. Returns only a valid probe's coalesced body, if present. */
sbuf_t *connectionfisherserverHandleHandshakePayload(tunnel_t *t, line_t *l, sbuf_t *buf);
