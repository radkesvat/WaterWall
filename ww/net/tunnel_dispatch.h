#pragma once

#include "tunnel.h"

/* Runtime only. Ordinary deferrals are canceled before worker drain.
 * The queue remains in the worker inventory until its lines are settled. */
enum
{
    kTunnelDispatchQuantum        = 64,
    kTunnelDispatchEntryLimit     = 4096,
    kTunnelDispatchControlReserve = 2 * kMaxChainLen,
    kTunnelDispatchByteLimit      = 16 * 1024 * 1024,
    kTunnelDispatchChargeLimit    = 16 * 1024 * 1024
};

/* Only creator registration and Init delivery attach a normal participant. */
void                           lineRegisterParticipant(line_t *line, const tunnel_t *t);
extern const tunnel_line_ops_t tunnelLineOps;
void tunnelDispatchDirectional(tunnel_t *start, line_t *line, tunnel_flow_kind_t kind, bool upstream, sbuf_t *payload,
                               tunnel_t *sender);
void tunnelDispatchQuiesce(worker_t *worker);
void tunnelDispatchDrain(worker_t *worker);
