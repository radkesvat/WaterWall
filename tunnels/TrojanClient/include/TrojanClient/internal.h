#pragma once

#include "interface.h"
#include "structure.h"

void trojanclientLinestateInitialize(trojanclient_lstate_t *ls, line_t *l);
void trojanclientLinestateDestroy(trojanclient_lstate_t *ls);

void trojanclientTunnelstateDestroy(trojanclient_tstate_t *ts);
bool trojanclientApplyTargetContext(tunnel_t *t, line_t *l);
void trojanclientStartUdpCarrier(tunnel_t *t, line_t *l, trojanclient_lstate_t *ls);
void trojanclientStartNext(tunnel_t *t, line_t *l, line_t *application);
void trojanclientOnNextEstablished(tunnel_t *t, line_t *l, trojanclient_lstate_t *ls);

void trojanclientSendIdleHeader(trojanclient_lstate_t *ls);
void trojanclientProgress(tunnel_t *t, line_t *line);
void trojanclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);

/* Shared implementation helpers; callbacks retain their directional admission. */
bool                   trojanclientSendInitialRequest(tunnel_t *t, line_t *l, trojanclient_lstate_t *ls, sbuf_t *body);
input_result_t         trojanclientDrainUdp(tunnel_t *t, line_t *l, line_t *application, stream_input_t *stream,
                                            bool finishing);
