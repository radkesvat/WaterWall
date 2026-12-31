#pragma once
#include "ProxyClientCommon/destination.h"
#include "interface.h"
#include "structure.h"

static inline proxy_client_protocol_t vmessclientTargetProtocol(vmessclient_protocol_t protocol)
{
    return protocol == kVmessClientProtocolDestContext ? kProxyClientProtocolDestContext
           : protocol == kVmessClientProtocolTcp       ? kProxyClientProtocolTcp
                                                       : kProxyClientProtocolUdp;
}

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
bool           vmessclientTransmit(tunnel_t *t, line_t *l, sbuf_t *buf);
input_result_t vmessclientReceive(tunnel_t *t, line_t *l, input_t *input);
void           vmessclientFinishInput(tunnel_t *t, line_t *l);
bool        vmessclientRegisterApi(tunnel_t *t);
const char *vmessclientReasonName(vmessclient_reason_t reason);
void        vmessclientRecordReason(tunnel_t *t, vmessclient_reason_t reason, bool udp);
void        vmessclientSetReason(vmessclient_lstate_t *ls, vmessclient_reason_t reason);
void        vmessclientCountLine(vmessclient_lstate_t *ls);
bool        vmessclientPacketTarget(const address_context_t *target, vmess_packet_addr_t *out);
