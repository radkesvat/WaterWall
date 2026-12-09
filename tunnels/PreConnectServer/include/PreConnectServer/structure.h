#pragma once

#include "NextInitGate/next_init_gate.h"
#include "wwapi.h"

typedef enum preconnectserver_phase_e
{
    kPreConnectServerPhaseNone = 0,
    kPreConnectServerPhaseWaiting,
    kPreConnectServerPhaseOpening
} preconnectserver_phase_e;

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
    preconnectserver_phase_e phase;
} preconnectserver_lstate_t;

enum
{
    kTunnelStateSize                           = sizeof(preconnectserver_tstate_t),
    kLineStateSize                             = sizeof(preconnectserver_lstate_t),
    kPreConnectServerDefaultInitialIdleTimeout = 60 * 1000,
    kPreConnectServerMaxReentryBytes           = 2U * 1024U * 1024U,
    kPreConnectServerMaxReentryCharge          = 8U * 1024U * 1024U
};

WW_EXPORT void      preconnectserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t *preconnectserverTunnelCreate(node_t *node);

void preconnectserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void preconnectserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void preconnectserverTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context);

void preconnectserverTunnelUpStreamInit(tunnel_t *t, line_t *l);
void preconnectserverTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void preconnectserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void preconnectserverTunnelUpStreamPause(tunnel_t *t, line_t *l);
void preconnectserverTunnelUpStreamResume(tunnel_t *t, line_t *l);

void preconnectserverTunnelDownStreamEst(tunnel_t *t, line_t *l);
void preconnectserverTunnelDownStreamFinish(tunnel_t *t, line_t *l);
void preconnectserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void preconnectserverTunnelDownStreamPause(tunnel_t *t, line_t *l);
void preconnectserverTunnelDownStreamResume(tunnel_t *t, line_t *l);

void preconnectserverLinestateInitialize(preconnectserver_lstate_t *ls, tunnel_t *t, line_t *l);
void preconnectserverLinestateDestroy(preconnectserver_lstate_t *ls);

void preconnectserverDetachIdleItem(preconnectserver_lstate_t *ls);
void preconnectserverOnWaitExpire(local_idle_item_t *item);
void preconnectserverCloseLineFromUpstream(tunnel_t *t, line_t *l);
void preconnectserverCloseLineFromDownstream(tunnel_t *t, line_t *l);
void preconnectserverCloseLineFromRefusal(tunnel_t *t, line_t *l);
