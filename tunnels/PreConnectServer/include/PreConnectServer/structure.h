#pragma once

#include "NextInitGate/next_init_gate.h"
#include "wwapi.h"

typedef struct preconnectserver_tstate_s
{
    uint32_t            initial_idle_timeout_ms;
    local_idle_table_t *waiting_lines[];
} preconnectserver_tstate_t;

typedef struct preconnectserver_lstate_s
{
    next_init_gate_t         gate;
    tunnel_t                *t;
    line_t                  *l;
    local_idle_item_t       *idle_handle;
} preconnectserver_lstate_t;

enum
{
    kTunnelStateSize                           = sizeof(preconnectserver_tstate_t),
    kLineStateSize                             = sizeof(preconnectserver_lstate_t),
    kPreConnectServerDefaultInitialIdleTimeout = 60 * 1000
};

WW_EXPORT void      preconnectserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t *preconnectserverTunnelCreate(node_t *node);

void preconnectserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void preconnectserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void preconnectserverTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context);

void preconnectserverTunnelUpstreamInit(tunnel_t *t, line_t *l);
input_result_t preconnectserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void preconnectserverTunnelDownstreamEst(tunnel_t *t, line_t *l);
input_result_t preconnectserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input);

void preconnectserverLinestateInitialize(preconnectserver_lstate_t *ls, tunnel_t *t, line_t *l);
void preconnectserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);

void preconnectserverDetachIdleItem(preconnectserver_lstate_t *ls);
void preconnectserverOnWaitExpire(local_idle_item_t *item);
