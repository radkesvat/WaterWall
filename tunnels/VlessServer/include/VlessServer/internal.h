#pragma once

#include "interface.h"
#include "structure.h"

static inline int vlessserverCompareUserUuid(const void *left, const void *right)
{
    const vlessserver_user_t *a = left;
    const vlessserver_user_t *b = right;
    return memoryCompare(a->uuid, b->uuid, kWwUuidBytesLen);
}

void vlessserverLinestateInitialize(vlessserver_lstate_t *ls, tunnel_t *t, line_t *l, vlessserver_line_kind_t kind);
void vlessserverCleanup(tunnel_t *t, line_t *l);
void vlessserverLinestateDestroy(vlessserver_lstate_t *ls);
void vlessserverTunnelstateDestroy(vlessserver_tstate_t *ts);

bool vlessserverDrainInput(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls);
void vlessserverCloseLineFromUpstream(tunnel_t *t, line_t *l);
void vlessserverCloseLineFromDownstream(tunnel_t *t, line_t *l);
void vlessserverCloseLineBidirectional(tunnel_t *t, line_t *l);
void vlessserverForwardResponse(tunnel_t *t, line_t *l, sbuf_t *buf);
void vlessserverOnSelectedEstablished(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls);
bool vlessserverSendFallbackPayload(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls, sbuf_t *buf);

bool    vlessserverStartFallback(tunnel_t *t, line_t *l);
void    vlessserverCloseFallbackFromUpstream(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls);

void                      vlessserverSetUdpBackendPaused(tunnel_t *t, line_t *remote_l, bool paused);
vlessserver_auth_result_t vlessserverAuthenticateUuid(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls,
                                                      const uint8_t uuid[kWwUuidBytesLen]);
void                      vlessserverRecordLineUser(line_t *l, vlessserver_lstate_t *ls);
void                      vlessserverApplyDestinationContext(line_t *l, const address_context_t *target, bool udp);
void                      vlessserverReconcileUdpSourcePermission(tunnel_t *t, line_t *client_l);
bool vlessserverStartUdpBranch(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls, const address_context_t *target);
bool vlessserverHandleInitialRequest(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls);
bool vlessserverDrainUdpPackets(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls);
