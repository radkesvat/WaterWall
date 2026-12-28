#pragma once

#include "line_types.h"
#include "tunnel_input.h"

typedef struct input_segment_s
{
    struct input_segment_s *next;
    sbuf_t                 *buf;
    uint64_t                time_us;
} input_segment_t;

/* A slot owns this list between turns. During a callback its stack view
 * owns the list and may additionally reference the current delivery. */
typedef struct input_storage_s
{
    input_segment_t *first, *last;
    size_t           bytes, charge;
    bool             sensitive, has_empty;
} input_storage_t;

struct stream_input_s
{
    input_t *owner;
};

struct input_s
{
    tunnel_t            *self;
    line_t              *line;
    input_storage_t      delivered;
    input_segment_t      arrival;
    stream_input_t       stream;
    struct input_peek_s *peek;
    size_t               peek_size;
    size_t               take_size, take_charge;
    int                  discard_fd;
    bool                 upstream, charged, retry, coalesce, take_pipe, borrowed_head;
};

static inline size_t dispatchInputBytes(const input_t *view)
{
    return view->delivered.bytes + (view->arrival.buf ? sbufGetLength(view->arrival.buf) : 0);
}

/* charged transfers a queued buffer's existing cost. Inline delivery
 * keeps the original allocation on the stack until retention is needed. */
void dispatchInputOpen(input_t *view, tunnel_t *self, line_t *line, bool upstream, bool is_stream, sbuf_t *incoming,
                       uint64_t time_us, bool charged);
void dispatchInputClose(input_t *view, bool keep);
void dispatchInputClear(line_t *line, bool upstream, input_storage_t *storage);

/* Cost for a byte reader's gathered storage and simultaneous working
 * space. The chain accounts independently for queued delivery records. */
bool tunnelInputRequiredCharge(size_t bytes, uint16_t padding, size_t *charge);
