#pragma once

#include "buffer_pool.h"
#include "tunnel_input.h"

enum
{
    kHttpWebSocketBodySliceBytes = 16 * 1024
};

typedef struct http_websocket_decoder_s
{
    uint32_t remaining;
    uint8_t  mask_key[4];
    uint8_t  mask_offset;
    uint8_t  opcode;
    bool     active;
    bool     masked;
} http_websocket_decoder_t;

typedef enum http_websocket_result_e
{
    kHttpWebSocketNeedMore,
    kHttpWebSocketYield, /* A complete event or body slice can resume on a later turn. */
    kHttpWebSocketData,
    kHttpWebSocketPing,
    kHttpWebSocketPong,
    kHttpWebSocketClose,
    kHttpWebSocketError
} http_websocket_result_t;

/* HTTP/1 reads the wire directly. HTTP/2 consumes the single decoded
 * DATA batch produced by nghttp2 before the next feed. Only one source
 * is set. Both are borrowed for this call. */
typedef struct http_websocket_input_s
{
    stream_input_t *wire;
    sbuf_t        **decoded;
    buffer_pool_t  *pool;
} http_websocket_input_t;

/* A new decoder starts zeroed. Consume framing and return at most one
 * owned body. Empty controls, NeedMore, Yield and Error return NULL.
 * When allow_data is false, leave a ready body at the cursor. Control
 * frames remain eligible. Each body slice, empty data frame and control
 * consumes one step from this turn. An incomplete frame needs more wire
 * input even when the last step has been spent. */
http_websocket_result_t httpWebSocketDecoderStep(http_websocket_decoder_t *state, http_websocket_input_t input,
                                                 bool expect_masked, bool allow_data, unsigned *steps_left,
                                                 sbuf_t **out);
