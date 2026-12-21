#pragma once

#include "buffer_stream.h"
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
    tunnel_feedback_wait_t wake;
    bool                   draining, held, paused, paired_prefix;
} http_receive_t;

typedef enum http_receive_result_e
{
    kHttpReceiveReady,
    kHttpReceiveWaiting,
    kHttpReceiveRejected
} http_receive_result_t;

/* Split one owned delivery into receive slices. Clear *active when the
 * last slice transfers. The caller retains any remaining suffix. */
sbuf_t *httpReceiveTakeSlice(sbuf_t **active, buffer_pool_t *pool);
void httpReceiveDestroy(http_receive_t *receive, buffer_pool_t *pool);
bool httpReceiveSettle(buffer_stream_t *stream, size_t max_bytes);

/* Check the other line before continuing a coalesced receive or releasing
 * its producer. A paused drain restarts only on Resume or peer departure. */
http_receive_result_t httpReceiveCheck(http_receive_t *receive, tunnel_t *t, line_t *wire, line_t *target,
                                       bool upstream, bool more, unsigned slices, void (*resume)(void *));
void                  httpReceiveDone(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream);
void httpReceivePressure(http_receive_t *receive, tunnel_t *t, line_t *wire, bool upstream, bool paused,
                         void (*resume)(void *));
