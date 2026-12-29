#pragma once

#include "rtmp_session.h"
#include "wmem.h"

#include <string.h>

/* The standalone in-memory peer has no line. Its synthetic transport holds
 * submitted arrivals until the test clock steps, just as a real line supplies
 * fresh input to the pump. The production session only borrows a codec span. */
typedef struct rtmp_test_arrival_s
{
    struct rtmp_test_arrival_s *next;
    size_t                      offset;
    size_t                      length;
    uint8_t                     bytes[];
} rtmp_test_arrival_t;

typedef struct rtmp_test_input_s
{
    rtmp_test_arrival_t *first;
    rtmp_test_arrival_t *last;
    size_t               bytes;
} rtmp_test_input_t;

typedef struct rtmp_test_peer_s
{
    rtmp_session_t   *session;
    rtmp_test_input_t app;
    rtmp_test_input_t wire;
} rtmp_test_peer_t;

static inline rtmp_test_peer_t *rtmpPeerCreate(bool server, const char *app, const char *stream, const char *tc_url,
                                               size_t block_size, uint32_t window)
{
    rtmp_session_t *session = rtmpSessionCreate(server, app, stream, tc_url, block_size, window);
    if (! session)
        return NULL;
    rtmp_test_peer_t *peer = memoryAllocateZero(sizeof(*peer));
    peer->session          = session;
    return peer;
}

static inline bool rtmpPeerSubmit(rtmp_test_input_t *input, const uint8_t *bytes, size_t length)
{
    if (! length)
        return true;
    if (length > SIZE_MAX - sizeof(rtmp_test_arrival_t) || length > SIZE_MAX - input->bytes)
        return false;
    rtmp_test_arrival_t *item = memoryAllocate(sizeof(*item) + length);
    *item                     = (rtmp_test_arrival_t) {.length = length};
    memcpy(item->bytes, bytes, length);
    if (input->last)
        input->last->next = item;
    else
        input->first = item;
    input->last = item;
    input->bytes += length;
    return true;
}

static inline void rtmpPeerConsume(rtmp_test_input_t *input, size_t count)
{
    rtmp_test_arrival_t *item = input->first;
    item->offset += count;
    input->bytes -= count;
    if (item->offset == item->length)
    {
        input->first = item->next;
        if (! input->first)
            input->last = NULL;
        memoryFree(item);
    }
}

static inline void rtmpPeerDestroy(rtmp_test_peer_t *peer)
{
    rtmp_test_input_t *inputs[] = {&peer->wire, &peer->app};
    for (unsigned i = 0; i < 2; ++i)
        while (inputs[i]->first)
            rtmpPeerConsume(inputs[i], inputs[i]->first->length - inputs[i]->first->offset);
    rtmpSessionDestroy(peer->session);
    memoryFree(peer);
}

static inline bool rtmpPeerQueueCarrier(rtmp_test_peer_t *peer, const uint8_t *bytes, size_t length)
{
    return rtmpPeerSubmit(&peer->wire, bytes, length);
}

static inline bool rtmpPeerQueuePlain(rtmp_test_peer_t *peer, const uint8_t *bytes, size_t length)
{
    return rtmpPeerSubmit(&peer->app, bytes, length);
}

static inline size_t rtmpPeerPendingRx(const rtmp_test_peer_t *peer)
{
    return peer->wire.bytes + rtmpSessionDecodedBytes(peer->session);
}

static inline bool rtmpPeerHasTxTail(const rtmp_test_peer_t *peer)
{
    return peer->app.bytes || rtmpSessionHasWireData(peer->session);
}

static inline bool rtmpPeerStep(rtmp_test_peer_t *peer, uint32_t now, bool *progress)
{
    *progress                 = false;
    rtmp_test_arrival_t *item = peer->wire.first;
    if (item && ! rtmpSessionPeerClosed(peer->session))
    {
        size_t count = item->length - item->offset;
        if (count > RTMP_SESSION_INPUT_SLICE)
            count = RTMP_SESSION_INPUT_SLICE;
        if (! rtmpSessionReceive(peer->session, item->bytes + item->offset, count, false))
            return false;
        rtmpPeerConsume(&peer->wire, count);
        *progress = true;
    }
    const size_t block = rtmpSessionWritableBlock(peer->session);
    item               = peer->app.first;
    if (item && block)
    {
        const size_t remaining = item->length - item->offset;
        const size_t count     = block < remaining ? block : remaining;
        if (! rtmpSessionEncode(peer->session, item->bytes + item->offset, count, now))
            return false;
        rtmpPeerConsume(&peer->app, count);
        *progress = true;
    }
    return true;
}
