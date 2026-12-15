#include "internal.h"

#include "net/datagram_peer.h"

static_assert(kSocks5ServerUdpHeaderMaxLen >= sizeof(datagram_peer_t), "UDP reply reservation must fit the peer");

static line_t *getOrCreateRemote(tunnel_t *t, line_t *client_l, socks5server_lstate_t *client_ls,
                                 socks5server_remote_key_t *lookup)
{
    assert(client_ls->kind == kSocks5ServerLineKindUdpClient);
    const socks5server_remote_map_t_value *entry = socks5server_remote_map_t_get(&client_ls->udp_remote_lines, lookup);
    if (entry != NULL)
        return entry->second;

    socks5server_remote_key_t *remote_key = memoryAllocate(sizeof(*remote_key));
    *remote_key                           = *lookup;

    line_t                *remote_l  = lineCreateForTunnel(t, lineGetWID(client_l));
    socks5server_lstate_t *remote_ls = lineGetState(remote_l, t);

    socks5serverLinestateInitialize(remote_ls, t, remote_l, kSocks5ServerLineKindUdpRemote);
    remote_ls->client_line          = client_l;
    remote_ls->client_line_ref_held = true;
    remote_ls->remote_key           = remote_key;
    remote_ls->dynamic_handle       = client_ls->dynamic_handle;
    lineRef(client_l);

    lineCopyIngressContext(remote_l, client_l);
    socks5AddressToContext(&remote_key->address, lineGetDestinationAddressContext(remote_l));
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(remote_l), IP_PROTO_UDP);
    remote_l->wants_datagram_peer = true;

    if (! socks5server_remote_map_t_insert(&client_ls->udp_remote_lines, remote_key, remote_l).inserted)
        goto unpublished;

    if (! lineCallWithRef(remote_l, tunnelNextUpStreamInit, t))
    {
        return NULL;
    }

    return remote_l;

unpublished:
    /* No next Init occurred. Settle this creator's ownership without a callback. */
    socks5serverDetachRemoteFromClient(remote_ls);
    socks5serverLinestateDestroy(remote_ls);
    lineDestroy(remote_l);
    return NULL;
}

bool socks5serverHandleUdpClientPayload(tunnel_t *t, line_t *l, socks5server_lstate_t *ls, sbuf_t *buf)
{
    socks5serverRequireCurrentLineWorker(l, "UDP client payload");

    /* A remote Init/Payload can close the provider endpoint and therefore this
     * different line.  Keep the allocation and pool identity independent of
     * that callback before touching any remote-line helper. */
    buffer_pool_t *const client_pool = lineGetBufferPool(l);
    lineRef(l);

    const bool first_payload     = ! ls->udp_first_payload_validated;
    const bool association_valid = socks5serverValidateUdpClientAssociation(t, l, ls, first_payload);
    if (! lineIsAlive(l))
    {
        bufferpoolReuseBuffer(client_pool, buf);
        lineUnref(l);
        return false;
    }

    if (! association_valid)
    {
        bufferpoolReuseBuffer(client_pool, buf);
        socks5serverRejectUdpClientLine(t, l);
        lineUnref(l);
        return false;
    }
    ls->udp_first_payload_validated = true;

    buf                                = sbufEnsureOrdinary(client_pool, buf);
    const uint8_t                 *raw = sbufGetRawPtr(buf);
    socks5server_remote_key_t      lookup;
    socks5_datagram_result_t       result = socks5DecodeDatagram(raw, sbufGetLength(buf), &lookup.address);
    /* The byte-counted remote key must name the same destination as the routing and DNS string. */
    if (result == kSocks5DatagramValid && lookup.address.kind == kSocksAddressDomain &&
        memchr(lookup.address.bytes, 0, lookup.address.length) != NULL)
        result = kSocks5DatagramDrop;
    if (result != kSocks5DatagramValid)
    {
        bufferpoolReuseBuffer(client_pool, buf);
        if (result == kSocks5DatagramReject)
            socks5serverCloseUdpClientLine(t, l);
        lineUnref(l);
        return result == kSocks5DatagramDrop;
    }

    /* Hash exactly the validated address and port, excluding payload. */
    lookup.hash      = calcHashBytes(raw + 3, lookup.address.consumed);
    line_t *remote_l = getOrCreateRemote(t, l, ls, &lookup);
    if (! lineIsAlive(l) || remote_l == NULL)
    {
        bufferpoolReuseBuffer(client_pool, buf);
        lineUnref(l);
        return false;
    }

    sbufShiftRight(buf, (3 + lookup.address.consumed));
    const bool remote_alive = lineCallWithRefWithBuf(remote_l, tunnelNextUpStreamPayload, t, buf);

    lineUnref(l);
    return remote_alive;
}
