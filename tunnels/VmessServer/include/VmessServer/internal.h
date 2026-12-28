#pragma once

#include "interface.h"
#include "structure.h"

void vmessserverLinestateInitialize(vmessserver_lstate_t *ls, tunnel_t *t, line_t *l, vmessserver_line_kind_t kind);
void vmessserverLinestateDestroy(vmessserver_lstate_t *ls);
void vmessserverTunnelstateDestroy(vmessserver_tstate_t *ts);

extern const tunnel_payload_admission_t vmessserverResponseAdmission;

void vmessserverProgress(tunnel_t *t, line_t *line);
void vmessserverCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason);
void vmessserverForwardResponse(vmessserver_lstate_t *backend, sbuf_t *buf, size_t application_bytes);
void vmessserverUdpWritable(tunnel_t *t, line_t *line);
void vmessserverFinishResponse(tunnel_t *t, line_t *l);
void vmessserverOnSelectedEstablished(tunnel_t *t, line_t *l, vmessserver_lstate_t *ls);
void vmessserverFallbackTask(tunnel_t *t, line_t *l);
bool vmessserverSendFallbackPayload(tunnel_t *t, line_t *l, vmessserver_lstate_t *ls, sbuf_t *buf);

bool vmessserverGatherHeader(vmessserver_lstate_t *ls, uint16_t needed);
void vmessserverRetainActiveHead(vmessserver_lstate_t *ls);
bool vmessserverStartFallback(tunnel_t *t, line_t *l);

void vmessserverHoldPacketWriter(vmessserver_lstate_t *backend);
void vmessserverReleasePacketWriters(vmessserver_lstate_t *client);
void vmessserverSchedulePacketReplies(vmessserver_lstate_t *client);
bool vmessserverLineAuthenticated(const vmessserver_lstate_t *ls);
void vmessserverRecordLineUser(line_t *l, vmessserver_lstate_t *ls);
void vmessserverApplyDestinationContext(line_t *l, const address_context_t *target, bool udp);
void vmessserverWatchUdpPermission(vmessserver_lstate_t *client);
void vmessserverBackendChanged(vmessserver_lstate_t *remote);
void vmessserverResumeInput(vmessserver_lstate_t *ls);
void vmessserverUpdateUdpSourcePause(tunnel_t *t, line_t *client_l);
bool vmessserverStartUdpBranch(tunnel_t *t, line_t *l, vmessserver_lstate_t *ls, const address_context_t *target);
bool vmessserverHandleInitialRequest(tunnel_t *t, line_t *l, vmessserver_lstate_t *ls);

/* The wire carrier is borrowed normal; TCP service and UDP backend lines are owned normal. */
void        vmessserverProcessInput(tunnel_t *t, line_t *line);
void        vmessserverFinishInput(vmessserver_lstate_t *ls);
bool vmessserverDeliverUdp(tunnel_t *t, line_t *line, vmessserver_lstate_t *ls, sbuf_t *payload, line_t **selected);
bool        vmessserverRegisterApi(tunnel_t *t);
void        vmessserverReason(vmessserver_lstate_t *ls, vmessserver_reason_t reason);
void        vmessserverDrop(vmessserver_lstate_t *ls, vmessserver_reason_t reason);
const char *vmessserverReasonName(vmessserver_reason_t reason);
bool        vmessserverUdpMember(tunnel_t *t, const vmessserver_lstate_t *client, line_t *remote);
