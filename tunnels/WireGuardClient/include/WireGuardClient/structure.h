#pragma once

#include "WireGuardClient/interface.h"
#include "WireGuardCommon/dispatch.h"
#include "WireGuardCommon/engine.h"
#include "tunnel_progress.h"

enum
{
    kCarrierRetryIntervalMs  = 400,
    kClientPendingMaxPackets = 128,
    kClientPendingMaxBytes   = 1024U * 1024U
};

typedef enum wireguardclient_carrier_phase_e
{
    kCarrierUnused = 0,
    kCarrierStarting,
    kCarrierOpen,
} wireguardclient_carrier_phase_t;

typedef struct wireguardclient_tstate_s
{
    wireguard_device_t     engine;
    wireguard_dispatch_t   dispatch;
    tunnel_t              *tunnel;
    line_t                *carrier; /* Owned normal, worker 0. Inner lines are chain packet lines. */
    uint64_t               carrier_id;
    address_context_t      endpoint;
    wtimer_t              *timer;
    uint32_t               last_attempt;
    bool                   attempted;
    sbuf_t                *pending[kClientPendingMaxPackets];
    unsigned               pending_head, pending_count;
    size_t                 pending_charge;
    uint32_t               pending_demand_millis;
    sbuf_t                *key_refused_packet;
} wireguardclient_tstate_t;

extern const wireguard_callbacks_t wireguardclientEngineCallbacks;

void    wireguardclientCarrierProgress(tunnel_t *t, line_t *line);
void    wireguardclientRetireCarrier(tunnel_t *t, line_t *line, line_cleanup_reason_t reason);
void    wireguardclientWaitForCarrier(wireguardclient_tstate_t *state);
line_t *wireguardclientEnsureCarrier(wireguardclient_tstate_t *state);
bool    wireguardclientReadyForData(wireguardclient_tstate_t *state);
bool    wireguardclientCarrierWritable(wireguardclient_tstate_t *state);
void    wireguardclientStartPendingHandshake(wireguardclient_tstate_t *state);
void    wireguardclientFlushPending(wireguardclient_tstate_t *state);
void    wireguardclientDiscardPending(wireguardclient_tstate_t *state);
void    wireguardclientSendInner(tunnel_t *t, sbuf_t *packet, void *argument);
sbuf_t *wireguardclientTrySendInner(wireguardclient_tstate_t *state, sbuf_t *packet);
