#pragma once
#include "wwapi.h"

/* Bounded datagram handoff. Kept alive until worker messages have settled. */
enum
{
    kWireGuardDispatchMaxMessages = 512,
    kWireGuardDispatchMaxBytes    = 8U * 1024U * 1024U
};

typedef struct wireguard_dispatch_s
{
    atomic_bool   open;
    atomic_size_t bytes;
    atomic_uint   count;
} wireguard_dispatch_t;
typedef void (*wireguard_dispatch_fn)(tunnel_t *, sbuf_t *, void *);
void wireguardDispatchInit(wireguard_dispatch_t *dispatch);
/* Advisory only. A second producer can claim the last slot before submission. */
bool wireguardDispatchHasCapacity(const wireguard_dispatch_t *dispatch);
/* Advisory only; borrows packet and reserves nothing. A second producer can claim space before submission. */
bool wireguardDispatchCanFitPacket(const wireguard_dispatch_t *dispatch, const sbuf_t *packet);
/* Owner-delayed output competes for the same reservations as worker jobs.
 * Include the complete retained record and packet allocation in charge. */
bool wireguardDispatchReserve(wireguard_dispatch_t *dispatch, size_t charge);
void wireguardDispatchRelease(wireguard_dispatch_t *dispatch, size_t charge);
/* Returns true on admission. Consumes packet and argument on every result. release may run on any thread. */
bool wireguardDispatch(wireguard_dispatch_t *dispatch, wid_t worker, tunnel_t *t, sbuf_t *packet, void *argument,
                       wireguard_dispatch_fn run, void (*release)(void *));
