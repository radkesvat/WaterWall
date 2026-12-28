#pragma once
#include "interface.h"
#include "structure.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"

/* Only accepted framed responses keep one of these kinds until the
 * last fixed byte or the empty line after the chunk trailers. */
static inline bool hpcResponseBodyIncomplete(const hpc_lstate_t *ls)
{
    return ls->body.kind == kHpsBodyFixed || ls->body.kind == kHpsBodyChunked;
}

bool     hpcParseSettings(hpc_tstate_t *ts, node_t *node);
bool     hpcBuildRequest(tunnel_t *t, line_t *l);
sbuf_t  *hpcBuffer(line_t *l, size_t n);
uint64_t hpcNow(line_t *l);
bool     hpcAllowed(tunnel_t *t, line_t *l);
void     hpcDetachTimer(hpc_lstate_t *ls);
bool     hpcStartTimer(tunnel_t *t, line_t *l);
void     hpcReleaseResponseStorage(hpc_lstate_t *ls);
void     hpcDestroyState(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void     hpcClose(tunnel_t *t, line_t *l);

void           hpcRetryUpload(tunnel_t *t, line_t *l);
void           hpcRetryResponse(tunnel_t *t, line_t *l);
void           hpcDrainTurn(tunnel_t *t, line_t *l);
void           hpcDrainUpload(tunnel_t *t, line_t *l);
void           hpcDrainResponse(tunnel_t *t, line_t *l);
void           hpcFinishUpload(tunnel_t *t, line_t *l);
void           hpcFinishResponse(tunnel_t *t, line_t *l);
input_result_t hpcYield(tunnel_t *t, line_t *l, bool up, bool draining);
