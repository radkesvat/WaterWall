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
void vlessserverProgress(tunnel_t *t, line_t *line);
void vlessserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void vlessserverLinestateDestroy(vlessserver_lstate_t *ls);
void vlessserverTunnelstateDestroy(vlessserver_tstate_t *ts);

void vlessserverFinishInput(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls);
void vlessserverForwardResponse(tunnel_t *t, line_t *l, sbuf_t *buf);
void vlessserverOnSelectedEstablished(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls);
void vlessserverFallbackTask(tunnel_t *t, line_t *l);
void vlessserverSendFallbackPayload(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls);

bool vlessserverStartFallback(tunnel_t *t, line_t *l);

vlessserver_auth_result_t vlessserverAuthenticateUuid(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls,
                                                      const uint8_t uuid[kWwUuidBytesLen]);
void                      vlessserverRecordLineUser(line_t *l, vlessserver_lstate_t *ls);
void                      vlessserverApplyDestinationContext(line_t *l, const address_context_t *target, bool udp);
bool vlessserverStartUdpBranch(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls, const address_context_t *target);
bool           vlessserverHandleInitialRequest(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls, input_t *input);
input_result_t vlessserverDrainUdpPackets(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls, stream_input_t *stream,
                                          bool finishing);
void           vlessserverResumeInput(tunnel_t *t, line_t *client);
