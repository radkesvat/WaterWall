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
void vlessclientCloseLine(tunnel_t *t, line_t *l, vlessclient_close_origin_t origin);

bool vlessclientAssociationAlive(tunnel_t *t, line_t *next_line, line_t *prev_line);
void vlessclientTryBypass(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls);
void vlessclientSendDueRequest(tunnel_t *t, line_t *l);
void vlessclientSetNextPaused(tunnel_t *t, line_t *l, bool paused);

/* Shared implementation helpers; callbacks retain their directional admission. */
bool    vlessclientSendInitialRequest(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls, sbuf_t *body);
vless_header_result_t vlessclientReadResponse(vlessclient_lstate_t *ls);
