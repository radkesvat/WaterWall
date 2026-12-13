#include "internal.h"

void vlessserverSetUdpBackendPaused(tunnel_t *t, line_t *remote_l, bool paused)
{
    vlessserver_lstate_t *remote   = lineGetState(remote_l, t);
    line_t               *client_l = remote->client_line;
    if (client_l == NULL || ! lineIsAlive(client_l))
        return;
    vlessserver_lstate_t *client = lineGetState(client_l, t);
    if (client->udp_remote_line != remote_l)
        return;
    client->udp_backend_paused = paused;
    vlessserverReconcileUdpSourcePermission(t, client_l);
}

static line_t *vlessserverGetOrCreateUdpRemoteLine(tunnel_t *t, line_t *client_l, vlessserver_lstate_t *client_ls)
{
    if (client_ls->udp_remote_line != NULL && lineIsAlive(client_ls->udp_remote_line))
    {
        return client_ls->udp_remote_line;
    }

    assert(addresscontextHasPort(&client_ls->udp_target));

    line_t               *remote_l  = lineCreateForTunnel(t, lineGetWID(client_l));
    vlessserver_lstate_t *remote_ls = lineGetState(remote_l, t);

    vlessserverLinestateInitialize(remote_ls, t, remote_l, kVlessServerLineKindUdpRemote);
    remote_ls->client_line          = client_l;
    remote_ls->client_line_ref_held = true;
    remote_ls->user_handle          = client_ls->user_handle;
    remote_ls->phase                = kVlessServerPhaseUdp;

    lineRef(client_l);

    lineCopyIngressContext(remote_l, client_l);
    vlessserverApplyDestinationContext(remote_l, &client_ls->udp_target, true);
    client_ls->udp_remote_line = remote_l;
    client_ls->pending_receiver_pause = client_ls->response_paused;

    if (UNLIKELY(! lineCallWithRef(remote_l, tunnelNextUpStreamInit, t)))
    {
        return NULL;
    }
    /* The caller holds client_l throughout Init; callbacks can replace or
     * close either exact association. Replay existing receiver pressure onto
     * the newly initialized backend before it becomes an independent source. */
    if (UNLIKELY(! lineIsAlive(client_l)))
    {
        return NULL;
    }
    client_ls = lineGetState(client_l, t);
    if (UNLIKELY(client_ls->udp_remote_line != remote_l))
    {
        return NULL;
    }
    if (! vlessserverReplayReceiverPause(t, remote_l, client_ls) || ! lineIsAlive(client_l) ||
        client_ls->udp_remote_line != remote_l)
        return NULL;
    return remote_l;
}

bool vlessserverStartUdpBranch(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls, const address_context_t *target)
{
    addresscontextCopy(&ls->udp_target, target);
    ls->phase = kVlessServerPhaseUdp;

    lineRef(l);
    line_t *remote_l = vlessserverGetOrCreateUdpRemoteLine(t, l, ls);
    if (UNLIKELY(remote_l == NULL))
    {
        bool client_open = lineIsAlive(l) && ls->tunnel == t;
        lineUnref(l);
        if (client_open)
            vlessserverCloseLineBidirectional(t, l);
        return false;
    }
    lineUnref(l);
    return true;
}

bool vlessserverDrainUdpPackets(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls)
{
    while (bufferreaderLength(&ls->reader) != 0)
    {
        sbuf_t *packet = vlessTakeUdpPacket(&ls->reader);
        if (packet == NULL)
        {
            if (! bufferreaderSettle(&ls->reader, kVlessServerMaxInputCharge))
            {
                vlessserverCloseLineBidirectional(t, l);
                return false;
            }
            return true;
        }
        buffer_pool_t *pool = lineGetBufferPool(l);

        lineRef(l);
        line_t *remote_l = vlessserverGetOrCreateUdpRemoteLine(t, l, ls);
        if (UNLIKELY(remote_l == NULL))
        {
            bool client_open = lineIsAlive(l) && ls->tunnel == t;
            lineUnref(l);
            bufferpoolReuseBuffer(pool, packet);
            if (client_open)
                vlessserverCloseLineBidirectional(t, l);
            return false;
        }

        discard lineCallWithRefWithBuf(remote_l, tunnelNextUpStreamPayload, t, packet);
        bool    client_alive = lineIsAlive(l);
        lineUnref(l);

        if (UNLIKELY(! client_alive || ls->tunnel != t))
        {
            return false;
        }
    }

    return true;
}
