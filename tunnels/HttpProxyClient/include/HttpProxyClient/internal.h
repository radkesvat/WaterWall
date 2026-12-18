#pragma once
#include "interface.h"
#include "structure.h"

bool     hpcParseSettings(hpc_tstate_t *ts, node_t *node);
bool     hpcBuildRequest(tunnel_t *t, line_t *l);
/* Internal request, framing and body buffers fit within kHpcDeliveryLimit. */
sbuf_t  *hpcBuffer(line_t *l, size_t n);
uint64_t hpcNow(line_t *l);
bool     hpcAllowed(tunnel_t *t, line_t *l);
void     hpcDetachTimer(hpc_lstate_t *ls);
bool     hpcStartTimer(tunnel_t *t, line_t *l);
void     hpcReleaseResponseStorage(hpc_lstate_t *ls);
void     hpcDestroyState(tunnel_t *t, line_t *l);
void     hpcClose(tunnel_t *t, line_t *l);
void     hpcPressure(tunnel_t *t, line_t *l);
void     hpcSetNextPaused(tunnel_t *t, line_t *l, bool paused);
bool     hpcDrainUpload(tunnel_t *t, line_t *l);
bool     hpcQueueUpload(tunnel_t *t, line_t *l, sbuf_t *b);
