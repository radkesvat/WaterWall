#pragma once
#include "interface.h"
#include "structure.h"
void vmessclientLinestateInitialize(vmessclient_lstate_t *ls, line_t *l);
void vmessclientLinestateDestroy(vmessclient_lstate_t *ls);
void vmessclientTunnelstateDestroy(vmessclient_tstate_t *ts);
bool vmessclientApplyTargetContext(tunnel_t *t, line_t *l);
void vmessclientStartUdpCarrier(tunnel_t *t, line_t *l, vmessclient_lstate_t *ls);
void vmessclientStartNext(tunnel_t *t, line_t *l);
void vmessclientOnNextEstablished(tunnel_t *t, line_t *l, vmessclient_lstate_t *ls);
void vmessclientCloseLine(tunnel_t *t, line_t *l, vmessclient_close_origin_t origin);
void vmessclientSendIdleHeader(vmessclient_lstate_t *ls);
void vmessclientProgress(tunnel_t *t, line_t *line);
void vmessclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
bool vmessclientCommitRequest(vmessclient_lstate_t *ls, uint8_t *out, size_t capacity, size_t *written);
void vmessclientTransmit(tunnel_t *t, line_t *l, sbuf_t *buf);
void vmessclientReceive(tunnel_t *t, line_t *l);

/* Consumes buf on every path. On refusal the association is already closed. */
bool vmessclientAdmitInput(vmessclient_lstate_t *ls, sbuf_t **buf, buffer_budget_reservation_t *transmit);

bool        vmessclientRegisterApi(tunnel_t *t);
const char *vmessclientReasonName(vmessclient_reason_t reason);
void        vmessclientRecordReason(tunnel_t *t, vmessclient_reason_t reason, bool udp);
void        vmessclientSetReason(vmessclient_lstate_t *ls, vmessclient_reason_t reason);
void        vmessclientCountLine(vmessclient_lstate_t *ls);
bool        vmessclientPacketTarget(const address_context_t *target, vmess_packet_addr_t *out);
