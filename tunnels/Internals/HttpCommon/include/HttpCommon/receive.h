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
    bool                   draining, held, paused, paired_prefix, separate, control_input, pause_sent;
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
 * Pass the application/service line, or NULL when the body has no consumer. */
http_websocket_result_t httpReceiveWebSocketStep(http_receive_t *receive, http_websocket_decoder_t *decoder,
                                                 buffer_stream_t *stream, line_t *target, bool upstream, sbuf_t **out);

/* Bound both shared-line and independent receives. A protocol expecting
 * handshake bytes or credit can keep its wire reader open through pressure. */
http_receive_result_t httpReceiveCheck(http_receive_t *receive, tunnel_t *t, line_t *wire, line_t *target,
                                       bool upstream, unsigned slices, TunnelFeedbackFn resume);
void httpReceiveDone(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, TunnelFeedbackFn release);
/* After detaching a split body consumer, discard its cursor and release
 * the wire producer while the opposite transport finishes writing. */
void httpReceiveRetireSplit(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream);
void httpReceivePressure(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, bool paused,
                         TunnelFeedbackFn resume);
void httpReceiveControl(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, bool required,
                        TunnelFeedbackFn resume);
