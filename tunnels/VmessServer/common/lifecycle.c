#include "auth.h"
#include "internal.h"

static void vmessserverUnregisterBackend(vmessserver_lstate_t *remote_ls)
{
    vmessserver_tstate_t *ts = tunnelGetState(remote_ls->tunnel);
    if (remote_ls->owned_prev != NULL)
        remote_ls->owned_prev->owned_next = remote_ls->owned_next;
    else
        ts->owned_backends[lineGetWID(remote_ls->line)] = remote_ls->owned_next;
    if (remote_ls->owned_next != NULL)
        remote_ls->owned_next->owned_prev = remote_ls->owned_prev;
    remote_ls->owned_prev = remote_ls->owned_next = NULL;
}

static void vmessserverDetachRemoteFromClient(vmessserver_lstate_t *remote_ls)
{
    line_t *client_line = remote_ls->client_line;
    vmessserverUnregisterBackend(remote_ls);
    if (client_line != NULL && remote_ls->client_line_ref_held)
    {
        /* The persistent association reference preserves allocation. If the
         * creator marks the parent dead during a backend Finish, its matching
         * Closing state still belongs to the outer synchronous owner drain.
         * Unlink that retained storage without sending callbacks to the parent. */
        vmessserver_lstate_t *client_ls = lineGetState(client_line, remote_ls->tunnel);
        if (client_ls->tunnel == remote_ls->tunnel &&
            (lineIsAlive(client_line) || client_ls->phase == kVmessServerPhaseClosing) &&
            vmessserverUdpMember(remote_ls->tunnel, client_ls, remote_ls->line))
        {
            if (client_ls->packetaddr)
            {
                client_ls->udp_destinations[remote_ls->udp_slot] = NULL;
                assert(client_ls->udp_destination_count != 0);
                --client_ls->udp_destination_count;
            }
            else
                client_ls->udp_remote_line = NULL;
            if (remote_ls->backend_paused)
            {
                assert(client_ls->paused_backends != 0);
                --client_ls->paused_backends;
            }
            client_ls->udp_backend_paused = client_ls->paused_backends != 0;
        }

        lineUnref(client_line);
    }

    remote_ls->client_line          = NULL;
    remote_ls->client_line_ref_held = false;
}

static bool vmessserverHasTcpUpstreamPeer(const vmessserver_lstate_t *ls)
{
    /* Protected TCP uses a different, owned service line. Only raw fallback
     * initializes a next-side peer on the borrowed wire line itself. */
    return ls->line_kind == kVmessServerLineKindClient && ls->phase == kVmessServerPhaseFallback;
}

void vmessserverCloseUdpRemoteLineInternal(tunnel_t *t, line_t *remote_l, bool close_next)
{
    vmessserver_lstate_t *remote_ls = lineGetState(remote_l, t);
    assert(remote_ls->tunnel == t && remote_ls->line_kind == kVmessServerLineKindUdpRemote);
    lineRef(remote_l);
    /* Detach releases the persistent association reference. Retain the client
     * independently until the old remote is dead and permission is reconciled. */
    line_t *client_l = remote_ls->client_line;
    if (client_l != NULL && lineIsAlive(client_l))
        lineRef(client_l);
    else
        client_l = NULL;

    vmessserverDetachRemoteFromClient(remote_ls);
    vmessserverLinestateDestroy(remote_ls);

    if (close_next)
    {
        tunnelNextUpStreamFinish(t, remote_l);
    }

    lineDestroy(remote_l);

    if (client_l != NULL)
    {
        if (lineIsAlive(client_l))
            vmessserverReconcileUdpSourcePermission(t, client_l);
        lineUnref(client_l);
    }
    lineUnref(remote_l);
}

static void vmessserverCloseOwnedUdpRemoteLine(tunnel_t *t, vmessserver_lstate_t *client_ls)
{
    if (client_ls->packetaddr)
    {
        /* Authenticated policy/replay/admission refusal can close before the
         * destination table is committed. No backend ownership exists yet. */
        if (client_ls->udp_destinations == NULL)
        {
            assert(client_ls->udp_destination_count == 0);
            return;
        }
        const vmessserver_tstate_t *ts = tunnelGetState(t);
        /* No iterator/raw sibling pointer survives a callback. Admission was
         * closed by the carrier's Closing phase before this drain begins. */
        for (;;)
        {
            line_t *remote = NULL;
            for (size_t i = 0; i < ts->packetaddr_max_destinations; ++i)
                if (client_ls->udp_destinations[i] != NULL)
                {
                    remote = client_ls->udp_destinations[i];
                    break;
                }
            if (remote == NULL)
                return;
            vmessserverCloseUdpRemoteLineInternal(t, remote, true);
        }
    }
    line_t *remote_l = client_ls->udp_remote_line;

    if (remote_l == NULL)
    {
        return;
    }

    vmessserverCloseUdpRemoteLineInternal(t, remote_l, true);
}

static void vmessserverCloseTcpServiceLine(tunnel_t *t, line_t *service, bool close_next)
{
    vmessserver_lstate_t *ls = lineGetState(service, t);
    assert(ls->tunnel == t && ls->line_kind == kVmessServerLineKindTcpService);
    lineRef(service);
    line_t *client        = ls->client_line;
    bool    notify_client = false;
    if (client != NULL && lineIsAlive(client))
    {
        lineRef(client);
        vmessserver_lstate_t *client_ls = lineGetState(client, t);
        assert(client_ls->tunnel == t && client_ls->tcp_service_line == service);
        client_ls->tcp_service_line = NULL;
        client_ls->next_finished    = true;
        notify_client               = client_ls->phase != kVmessServerPhaseClosing;
    }
    else
        client = NULL;

    vmessserverUnregisterBackend(ls);
    if (ls->client_line_ref_held)
        lineUnref(ls->client_line);
    ls->client_line          = NULL;
    ls->client_line_ref_held = false;
    vmessserverLinestateDestroy(ls);
    if (close_next)
        tunnelNextUpStreamFinish(t, service);
    lineDestroy(service);
    lineUnref(service);

    /* The exact service is already logically dead. Reentrant response output
     * continues only on the independent borrowed wire line and its own FIFO. */
    if (client != NULL)
    {
        if (notify_client && lineIsAlive(client))
        {
            vmessserver_lstate_t *client_ls = lineGetState(client, t);
            if (client_ls->tunnel == t && client_ls->phase != kVmessServerPhaseClosing)
                vmessserverFinishResponse(t, client);
        }
        lineUnref(client);
    }
}

static void vmessserverCloseLine(tunnel_t *t, line_t *l, vmessserver_close_origin_t origin)
{
    vmessserver_lstate_t *ls = lineGetState(l, t);

    if (ls->line_kind == kVmessServerLineKindTcpService)
    {
        assert(origin != kVmessServerCloseFromPrev);
        vmessserverCloseTcpServiceLine(t, l, origin == kVmessServerCloseInternal);
        return;
    }
    if (ls->line_kind == kVmessServerLineKindUdpRemote)
    {
        assert(origin != kVmessServerCloseFromPrev);
        vmessserverCloseUdpRemoteLineInternal(t, l, origin == kVmessServerCloseInternal);
        return;
    }

    if (UNLIKELY(ls->phase == kVmessServerPhaseClosing))
    {
        return;
    }

    assert(origin != kVmessServerCloseFromNext || vmessserverHasTcpUpstreamPeer(ls));
    ls->prev_finished |= origin == kVmessServerCloseFromPrev;
    ls->next_finished |= origin == kVmessServerCloseFromNext;
    bool      close_next = ! ls->next_finished && vmessserverHasTcpUpstreamPeer(ls);
    bool      close_prev = ! ls->prev_finished;
    bool      use_target = ls->phase == kVmessServerPhaseFallback;
    tunnel_t *target     = use_target ? ((vmessserver_tstate_t *) tunnelGetState(t))->fallback_tunnel : NULL;

    assert(! use_target || target != NULL);
    if (origin == kVmessServerCloseFromPrev && use_target)
    {
        vmessserverCloseFallbackFromUpstream(t, l, ls, target);
        return;
    }

    ls->phase = kVmessServerPhaseClosing;
    vmessserverReason(ls, kVmessServerReasonNormal);
    lineRef(l);

    if (ls->tcp_service_line != NULL)
        vmessserverCloseTcpServiceLine(t, ls->tcp_service_line, true);
    vmessserverCloseOwnedUdpRemoteLine(t, ls);
    vmessserverLinestateDestroy(ls);

    if (close_next && LIKELY(lineIsAlive(l)))
    {
        if (use_target)
        {
            tunnelUpStreamFin(target, l);
        }
        else
        {
            tunnelNextUpStreamFinish(t, l);
        }
    }

    if (close_prev && LIKELY(lineIsAlive(l)))
    {
        tunnelPrevDownStreamFinish(t, l);
    }

    lineUnref(l);
}

void vmessserverCloseLineFromUpstream(tunnel_t *t, line_t *l)
{
    vmessserverCloseLine(t, l, kVmessServerCloseFromPrev);
}

void vmessserverCloseLineFromDownstream(tunnel_t *t, line_t *l)
{
    vmessserverCloseLine(t, l, kVmessServerCloseFromNext);
}

void vmessserverCloseLineBidirectional(tunnel_t *t, line_t *l)
{
    vmessserverCloseLine(t, l, kVmessServerCloseInternal);
}

void vmessserverTunnelstateDestroy(vmessserver_tstate_t *ts)
{
    vmessserverAuthDestroy(ts->auth);
    vmessReplayDestroy(ts->replay);
    if (ts->user_controller_tunnel != NULL)
    {
        tunnelOwnedChildDestroy(ts->user_controller_tunnel);
        ts->user_controller_tunnel = NULL;
    }

    nodeClearChild(&ts->user_controller_node);

    for (uint32_t i = 0; i < ts->user_count; ++i)
    {
        memoryFree(ts->users[i].username);
    }
    memoryFree(ts->users);
    if (ts->owned_backends != NULL)
        for (size_t i = 0; i < getWorkersCount(); ++i)
            assert(ts->owned_backends[i] == NULL);
    memoryFree(ts->owned_backends);
    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}
