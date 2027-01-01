#pragma once
#include "interface.h"
#include "structure.h"

/* Small shared state accessors; callers own session/line lifetime. */
static inline uint64_t hpsNowMs(const hps_session_t *s)
{
    return wloopNowMonotonicMS(getWorkerLoop(lineGetWID(s->line)));
}

static inline hps_tstate_t *hpsSettings(hps_session_t *s)
{
    return tunnelGetState(s->t);
}

static inline void hpsBeginBody(hps_session_t *s, const hps_header_t *header)
{
    assert(! s->trailer_names);
    s->body          = header->body;
    s->trailer_names = hpCopyTrailerNames(header);
}

void           hpsCleanupLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
input_result_t hpsRun(hps_session_t *s, hps_direction_t incoming);
void           hpsProgress(tunnel_t *t, line_t *l);
void           hpsSchedulePump(hps_session_t *s);
void           hpsFinish(hps_session_t *s, hps_direction_t d);
input_result_t hpsReceive(hps_session_t *s, hps_direction_t d, input_t *input);
void           hpsStopUpload(hps_session_t *s);
void           hpsClearDirection(hps_session_t *s, hps_direction_t d);
bool           hpsCanWrite(hps_session_t *s, hps_direction_t d);
size_t         hpsPendingBytes(hps_session_t *s);
bool           hpsQueueOutput(hps_session_t *s, hps_direction_t d, const char *data, size_t n);
void           hpsFail(hps_session_t *s, unsigned status);
void           hpsDeliverPayload(hps_session_t *s, hps_direction_t d, sbuf_t *b);
int            hpsReadHeader(hps_session_t *s, hps_direction_t d, hp_header_block_t **block);
bool           hpsRewriteHeaderOutput(hps_session_t *s, const hps_header_t *h, hps_direction_t d);
bool           hpsProcessBody(hps_session_t *s, hps_direction_t d);
bool           hpsProcessRequest(hps_session_t *s);
bool           hpsProcessResponse(hps_session_t *s);

/* Evaluation only: the request orchestrator owns commitment and branch selection. */
typedef enum hps_auth_result_e
{
    kHpsAuthAccepted,
    kHpsAuthDenied,
    kHpsAuthUnavailable,
    kHpsAuthInternalFailure
} hps_auth_result_t;

bool              hpsParseSettings(hps_tstate_t *ts, node_t *node);
hps_auth_result_t hpsEvaluateAuth(const hps_tstate_t *ts, const char *credentials, char username[256],
                                  char password[256], char key[512], user_handle_t *identity);
