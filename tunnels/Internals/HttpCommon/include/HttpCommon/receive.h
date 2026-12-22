#pragma once

#include "HttpCommon/websocket_decoder.h"
#include "line.h"

enum
{
    kHttpReceiveSliceBytes   = 16 * 1024,
    kHttpReceiveStreamBytes  = 64 * 1024,
    kHttpReceiveStreamCharge = 2 * 1024 * 1024
};

/* Only the current parser cursor can outlive a turn. Later wire deliveries
 * wait at the dispatcher, even during pairing and service retirement. */
typedef struct http_receive_s
{
    sbuf_t                *active;
    sbuf_t                *websocket_body;
    tunnel_feedback_wait_t wake;
    unsigned               bodies;
    bool                   draining, held, paused, paired_prefix;
} http_receive_t;

typedef enum http_receive_result_e
{
    kHttpReceiveReady,
    kHttpReceiveWaiting,
    kHttpReceiveRejected
} http_receive_result_t;

/* Decoding the last wire byte can still leave one body to deliver. */
static inline bool httpReceiveHasInput(const http_receive_t *receive)
{
    return receive->active != NULL || receive->websocket_body != NULL;
}

/* Split one owned delivery into receive slices. Clear *active when the
 * last slice transfers. The caller retains any remaining suffix. */
sbuf_t *httpReceiveTakeSlice(sbuf_t **active, buffer_pool_t *pool);
void httpReceiveDestroy(http_receive_t *receive, buffer_pool_t *pool);
bool httpReceiveSettle(buffer_stream_t *stream, size_t max_bytes);

/* A yielded body stays owned by the receive cursor until the next pass.
 * Pass the separate application/service line, or NULL for direct or detached input. */
http_websocket_result_t httpReceiveWebSocketStep(http_receive_t *receive, http_websocket_decoder_t *decoder,
                                                 buffer_stream_t *stream, line_t *target, bool upstream, sbuf_t **out);

/* Check the other line before continuing a coalesced receive or releasing
 * its producer. A paused drain restarts only on Resume or peer departure. */
http_receive_result_t httpReceiveCheck(http_receive_t *receive, tunnel_t *t, line_t *wire, line_t *target,
                                       bool upstream, unsigned slices, TunnelFeedbackFn resume);
void                  httpReceiveDone(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream);
void httpReceivePressure(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, bool paused,
                         TunnelFeedbackFn resume);
