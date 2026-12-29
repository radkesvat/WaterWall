#pragma once

#include "buffer_budget.h"

/* Both views borrow the receiving cursor for the current callback only.
 * A fresh delivery has an item, even if it is empty. A retry or Finish
 * can have older, unconsumed input, or no item at all. */
typedef struct input_s        input_t;
typedef struct stream_input_s stream_input_t;
typedef enum
{
    kInputReady,  // Accept more input, including a fragment needed by this decoder.
    kInputBlocked // Keep later submissions parked until an independently armed wake.
} input_result_t;

bool inputHasItem(const input_t *input);
bool inputIsRetry(const input_t *input);

/* Require a current item. Forward and drop settle it here. Take transfers
 * the entire item (or the unread part of a stream segment) to the caller.
 * An empty datagram is an item and transfers a real, zero-length buffer. */
void                inputForward(input_t *input);
WW_MUST_USE sbuf_t *inputTake(input_t *input);
void                inputDrop(input_t *input);

/* Current item only. Time and boundaries survive a partial consume.
 * Buffer charges exclude WW's segment or delivery record. */
size_t   inputLength(const input_t *input);
size_t   inputHeadroom(const input_t *input);
size_t   inputCharge(const input_t *input);
size_t   inputAllocationCharge(const input_t *input);
uint64_t inputTimeUS(const input_t *input);
uint64_t inputTimeMS(const input_t *input);

/* NULL for records (including packets) and unresolved transport.
 * Byte operations require 0 < n <= streamAvailable(stream).
 * A peek expires on the next peek, take reservation, cursor mutation or
 * callback return. A failed peek or take returns NULL and fails the
 * normal line. Stop processing immediately. */
stream_input_t     *inputStream(input_t *input);
size_t              streamAvailable(const stream_input_t *stream);
const uint8_t      *streamPeek(stream_input_t *stream, size_t n);
void                streamConsume(stream_input_t *stream, size_t n);
WW_MUST_USE sbuf_t *streamTakeBytes(stream_input_t *stream, size_t n);

/* Byte-only decoders can discard all empty segments and allow coalescing
 * when this turn ends. Omit for protocols that observe individual arrivals.
 * Before peeking or mutating, streamArrival borrows the newly delivered segment
 * (NULL on retry or Finish), even behind an unread prefix. */
void          streamDiscardEmpty(stream_input_t *stream);
const sbuf_t *streamArrival(const stream_input_t *stream);
uint64_t      streamArrivalTimeUS(const stream_input_t *stream);

/* Finish peeking before reserving a take. A peek can change headroom.
 * Reserve before acquiring a delivery grant, then take the matching
 * range or cancel before peeking again. A cursor mutation or callback
 * return releases an unused reservation. Failure already stopped the line. */
WW_MUST_USE bool streamReserveTake(stream_input_t *stream, size_t n);
void             streamCancelTake(stream_input_t *stream);

/* Additional limits for a shared or protocol-specific owner. Settle the
 * delivered suffix now, including segment storage. False leaves the bytes
 * in WW, possibly compacted. The caller handles its own ceiling refusal.
 * RetainedCost reports stable storage after successful settlement. */
WW_MUST_USE bool     streamSettle(stream_input_t *stream, size_t max_charge);
buffer_budget_cost_t streamRetainedCost(const stream_input_t *stream);
size_t               tunnelInputSegmentSize(void);

/* For an ordinary, sensitive parser. Wipe consumed and discarded bytes,
 * including on cleanup, and keep each allocation stable for accounting.
 * Call before consuming the fresh arrival. */
void streamSensitive(stream_input_t *stream);

/* Consolidate exactly n sensitive bytes for local parsing only. Reuse an
 * adequate first allocation or request unpadded capacity. folded counts
 * original items wholly covered, including a reused first item. The caller
 * reserves any independent parser budget before requesting storage. */
size_t           streamPrefixExtraCharge(const stream_input_t *stream, size_t n, size_t capacity);
WW_MUST_USE bool streamCompactPrefix(stream_input_t *stream, size_t n, size_t capacity, size_t *folded);
