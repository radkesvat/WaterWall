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
