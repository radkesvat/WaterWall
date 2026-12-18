#pragma once

#include "line.h"

/* An owner that needs the sender of each reply reserves at least this much
 * left padding. A UDP adapter can temporarily use the start of that reservation.
 * Queues can retain the complete buffer without borrowing a socket or changing
 * the line's route. Consume the snapshot before prepending the reply header. */
typedef struct datagram_peer_s
{
    ip_addr_t address;
    uint16_t  port;
} datagram_peer_t;

static inline void datagramPeerStore(sbuf_t *buf, const sockaddr_u *source)
{
    assert(! sbufIsSplice(buf) && sbufGetHeadroom(buf) >= sizeof(datagram_peer_t));
    datagram_peer_t peer = {0};
    sockaddrToIpAddr(source, &peer.address);
    peer.port = ntohs(source->sa.sa_family == AF_INET ? source->sin.sin_port : source->sin6.sin6_port);
    memoryCopy(buf->head, &peer, sizeof(peer));
    buf->flags |= kSbufFlagDatagramPeer;
}

/* Transfer only the observed sender of this same reply to a fresh ordinary
 * replacement. The caller owns both buffers and reserves the owner's padding. */
static inline void datagramPeerCopy(const sbuf_t *source, sbuf_t *replacement)
{
    assert(source != replacement && ! sbufIsSplice(source) && ! sbufIsSplice(replacement));
    assert((replacement->flags & kSbufFlagDatagramPeer) == 0);
    if ((source->flags & kSbufFlagDatagramPeer) == 0)
        return;
    assert(sbufGetHeadroom(source) >= sizeof(datagram_peer_t) &&
           sbufGetHeadroom(replacement) >= sizeof(datagram_peer_t));
    memoryCopy(replacement->head, source->head, sizeof(datagram_peer_t));
    replacement->flags |= kSbufFlagDatagramPeer;
}

static inline bool datagramPeerTake(sbuf_t *buf, address_context_t *out)
{
    if ((buf->flags & kSbufFlagDatagramPeer) == 0)
        return false;

    assert(! sbufIsSplice(buf) && sbufGetHeadroom(buf) >= sizeof(datagram_peer_t));
    datagram_peer_t peer;
    memoryCopy(&peer, buf->head, sizeof(peer));
    buf->flags &= (uint16_t) ~kSbufFlagDatagramPeer;
    addresscontextSetIpPort(out, &peer.address, peer.port);
    return true;
}
