#pragma once
#include "interface.h"
#include "structure.h"
#include "tunnel_dispatch.h"

/* Small shared state accessors; callers own session/line lifetime. */
static inline uint64_t hpsNowMs(const hps_session_t *s)
{
    return wloopNowMonotonicMS(getWorkerLoop(lineGetWID(s->line)));
}

static inline hps_tstate_t *hpsSettings(hps_session_t *s)
{
    return tunnelGetState(s->t);
}

void hpsDetachTimer(hps_session_t *s);
void hpsCleanupLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void hpsRun(hps_session_t *s);
void hpsProgress(tunnel_t *t, line_t *l);
void hpsSchedulePump(hps_session_t *s);
void hpsFinish(hps_session_t *s, hps_direction_t d);
void hpsReceive(hps_session_t *s, hps_direction_t d, sbuf_t *buf);
void hpsStopUpload(hps_session_t *s);
void hpsClearDirection(hps_session_t *s, hps_direction_t d);
bool hpsCanWrite(hps_session_t *s, hps_direction_t d);
void hpsDiscardBuffer(hps_session_t *s, sbuf_t **slot);
void hpsClearHeader(hps_session_t *s, hps_direction_t d);
/* Transfers storage to the session. */
void   hpsRetainTrailer(hps_session_t *s, hps_direction_t d, const hps_header_t *header, char *storage, size_t length);
size_t hpsPendingBytes(hps_session_t *s);
bool   hpsAppendInput(hps_session_t *s, hps_direction_t direction, const unsigned char *data, size_t n);
bool   hpsQueueOutput(hps_session_t *s, hps_direction_t d, const char *data, size_t n);
void   hpsFail(hps_session_t *s, unsigned status);
void       hpsDeliverPayload(hps_session_t *s, hps_direction_t d, sbuf_t *b);
int    hpsReadHeader(hps_session_t *s, hps_direction_t d, char **block);
bool   hpsRewriteHeaderOutput(hps_session_t *s, const hps_header_t *h, hps_direction_t d);
hps_step_t hpsProcessBody(hps_session_t *s, hps_direction_t d);
void       hpsPump(hps_session_t *s);
bool       hpsProcessRequest(hps_session_t *s);
bool       hpsProcessResponse(hps_session_t *s);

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
