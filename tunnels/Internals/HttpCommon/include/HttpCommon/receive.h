#pragma once

#include "HttpCommon/websocket_decoder.h"
#include "buffer_queue.h"
#include "line.h"
#include "nghttp2/nghttp2.h"
#include "tunnel_progress.h"

enum
{
    kHttpReceiveProgress     = kNotifyTurn | kNotifyIdle | kNotifyGateOpen | kNotifyPressure | kNotifyDelivery,
    kHttpReceiveSliceBytes   = 16 * 1024
};

/* WW owns all wire input across turns, including unpaired split uploads. */
typedef struct http_receive_s
{
    /* Ordinary DATA drains after one nghttp2 feed. WebSocket bytes can
     * span feeds or survive a yielded decoder step. */
    buffer_queue_t h2_chunks;
    sbuf_t        *decoded;
    uint32_t       h2_remaining;
    uint8_t        h2_length_bytes;
    /* Only a separate application/service needs to map its receiver to
     * the wire. Cancel notifications before either association retires. */
    tunnel_t              *owner;
    line_t                *wire, *target;
    bool                   upstream;
    unsigned               websocket_steps_left;
    bool                   draining, held, websocket_blocked, separate, control_input;
} http_receive_t;

typedef enum http_receive_result_e
{
    kHttpReceiveReady,
    kHttpReceiveWaiting,
    kHttpReceiveRejected
} http_receive_result_t;

/* A prefix waiting for more bytes cannot run by itself. */
static inline bool httpReceiveCanResume(const http_receive_t *receive)
{
    return receive->draining;
}

/* A resumed WebSocket step can finish a decoded batch without advancing
 * the wire cursor. Otherwise unchanged wire bytes need another arrival. */
static inline void httpReceiveFinishStep(http_receive_t *receive, const stream_input_t *wire, size_t before,
                                         bool resumed)
{
    const size_t after = streamAvailable(wire);
    receive->draining  = receive->websocket_blocked || (after && (after < before || resumed));
}

void httpReceiveDestroy(http_receive_t *receive, buffer_pool_t *pool);
bool httpReceiveHttp2(http_receive_t *receive, stream_input_t *wire, nghttp2_session *session);
int  httpReceiveHttp2Data(http_receive_t *receive, bool websocket, const uint8_t *data, size_t length);
bool httpReceiveWebSocketPush(http_receive_t *receive, buffer_pool_t *pool, const uint8_t *data, size_t length);
void httpReceiveWebSocketClear(http_receive_t *receive, buffer_pool_t *pool);
http_websocket_result_t httpReceiveWebSocketStep(http_receive_t *receive, http_websocket_decoder_t *decoder,
                                                 stream_input_t *wire, line_t *target, bool upstream, sbuf_t **out);

/* Bound both shared-line and independent receives. A protocol expecting
 * handshake bytes or credit can keep its wire reader open through pressure. */
http_receive_result_t httpReceiveCheck(http_receive_t *receive, tunnel_t *t, line_t *wire, line_t *target,
                                       bool upstream, unsigned slices);
void                  httpReceiveDone(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream);
/* After detaching a split body consumer, discard its cursor and release
 * the wire producer while the opposite transport finishes writing. */
void httpReceiveRetireSplit(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream);
void httpReceiveLink(http_receive_t *receive, tunnel_t *t, line_t *wire, line_t *target, bool upstream);
void httpReceiveTargetProgress(http_receive_t *receive);
void httpReceiveUnlink(http_receive_t *receive);
void httpReceiveControl(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, bool required);
