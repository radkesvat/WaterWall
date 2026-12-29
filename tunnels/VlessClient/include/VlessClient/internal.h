#pragma once

#include "interface.h"
#include "structure.h"

void vlessclientLinestateInitialize(vlessclient_lstate_t *ls, line_t *l);
void vlessclientLinestateDestroy(vlessclient_lstate_t *ls);

void vlessclientTunnelstateDestroy(vlessclient_tstate_t *ts);
bool vlessclientApplyTargetContext(tunnel_t *t, line_t *l);
void vlessclientStartUdpCarrier(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls);
void vlessclientStartNext(tunnel_t *t, line_t *l, line_t *application);
void vlessclientOnNextEstablished(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls);

void vlessclientSendIdleHeader(vlessclient_lstate_t *ls);
void vlessclientProgress(tunnel_t *t, line_t *line);
void vlessclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void vlessclientTryCompleteTcp(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls);

/* Shared implementation helpers; callbacks retain their directional admission. */
bool    vlessclientSendInitialRequest(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls, sbuf_t *body);
vless_header_result_t vlessclientReadResponse(vlessclient_lstate_t *ls, stream_input_t *stream);
