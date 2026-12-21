#include "internal.h"

#include "loggers/network_logger.h"

void socks5serverRequireCurrentLineWorker(const line_t *l, const char *callback_name)
{
    if (UNLIKELY(l == NULL || ! lineIsOnCurrentWorker(l)))
    {
        LOGF("Socks5Server: %s arrived outside its line owner worker",
             callback_name != NULL ? callback_name : "flow callback");
        abortProgramNow(1);
    }
}

static void socks5serverDestroyInternalUserController(socks5server_tstate_t *ts)
{
    if (ts->user_controller_tunnel != NULL)
    {
        tunnelOwnedChildDestroy(ts->user_controller_tunnel);
        ts->user_controller_tunnel = NULL;
    }

    ts->user_controller_node.instance = NULL;
}

void socks5serverDetachRemoteFromClient(socks5server_lstate_t *remote_ls)
{
    line_t *client_line = remote_ls->client_line;

    if (client_line != NULL && remote_ls->client_line_ref_held)
    {
        if (lineIsAlive(client_line))
        {
            socks5server_lstate_t         *client_ls = lineGetState(client_line, remote_ls->tunnel);
            socks5server_remote_map_t_iter it =
                socks5server_remote_map_t_find(&client_ls->udp_remote_lines, remote_ls->remote_key);
            if (it.ref != socks5server_remote_map_t_end(&client_ls->udp_remote_lines).ref &&
                it.ref->second == remote_ls->line)
            {
                socks5server_remote_map_t_erase_at(&client_ls->udp_remote_lines, it);
            }
        }

        lineUnref(client_line);
    }

    remote_ls->client_line          = NULL;
    remote_ls->client_line_ref_held = false;
}

void socks5serverTunnelstateDestroy(socks5server_tstate_t *ts)
{
    socks5serverDestroyInternalUserController(ts);
    nodeClearChild(&ts->user_controller_node);

    if (ts->worker_associations != NULL)
    {
        for (wid_t wid = 0; wid < ts->workers_count; ++wid)
        {
            assert(socks5server_assoc_map_t_size(&ts->worker_associations[wid]) == 0);
            c_foreach(it, socks5server_assoc_map_t, ts->worker_associations[wid])
            {
                socks5serverAssocEntryFreeCreds(&it.ref->second);
            }
            socks5server_assoc_map_t_drop(&ts->worker_associations[wid]);
        }
        memoryFree(ts->worker_associations);
        ts->worker_associations = NULL;
    }

    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}

void socks5serverCleanup(tunnel_t *t, line_t *line)
{
    socks5server_lstate_t *ls = lineGetState(line, t);
    if (ls->kind == kSocks5ServerLineKindControlTcp)
    {
        udplistener_dynamic_endpoint_handle_t handle = socks5serverDetachUdpAssociation(t, ls);
        socks5server_tstate_t                *ts     = tunnelGetState(t);
        if (udplistenerDynamicEndpointHandleIsValid(handle) && ts->dynamic_provider.close != NULL)
            ts->dynamic_provider.close(ts->dynamic_provider.instance, handle);
    }
    else if (ls->kind == kSocks5ServerLineKindUdpRemote)
        socks5serverDetachRemoteFromClient(ls);

    socks5serverLinestateDestroy(ls);
}

void socks5serverCloseControlLine(tunnel_t *t, line_t *l, socks5server_close_origin_t origin, int reply_code,
                                  sbuf_t *final_reply)
{
    socks5serverRequireCurrentLineWorker(l, "control close");
    socks5server_lstate_t *ls = lineGetState(l, t);
    assert(origin != kSocks5ServerCloseInternal || ls->phase != kSocks5ServerPhaseClosing);
    const bool opened = ls->next_initialized;
    assert(origin != kSocks5ServerCloseFromNext || opened);

    const bool reply_due = origin != kSocks5ServerCloseFromPrev && reply_code >= 0 && ! ls->connect_reply_sent &&
                           (ls->phase == kSocks5ServerPhaseConnectStarting || ! opened);
    ls->phase = kSocks5ServerPhaseClosing;
    if (reply_due || final_reply != NULL)
    {
        sbuf_t *reply =
            final_reply != NULL ? final_reply : socks5serverCreateCommandReply(l, (uint8_t) reply_code, NULL);
        ls->connect_reply_sent = true;
        tunnelPrevDownstreamPayload(t, l, reply);
    }
    if (origin == kSocks5ServerCloseInternal)
    {
        tunnelCloseFrom(t, l, socks5serverCleanup);
        return;
    }
    socks5serverCleanup(t, l);
    if (origin == kSocks5ServerCloseFromNext)
        tunnelPrevDownstreamFinish(t, l);
    else if (opened)
        tunnelNextUpstreamFinish(t, l);
}

void socks5serverCloseControlLineFromUpstream(tunnel_t *t, line_t *l)
{
    socks5serverCloseControlLine(t, l, kSocks5ServerCloseFromPrev, -1, NULL);
}

void socks5serverCloseControlLineFromDownstream(tunnel_t *t, line_t *l)
{
    socks5serverCloseControlLine(t, l, kSocks5ServerCloseFromNext, kSocks5ReplyGeneralFailure, NULL);
}

void socks5serverCloseControlLineBidirectional(tunnel_t *t, line_t *l)
{
    socks5serverCloseControlLine(t, l, kSocks5ServerCloseInternal, -1, NULL);
}

/* Detach every remote before any outward callback. Hold each allocation
 * because a callback can independently Finish a remote still in this drain. */
static line_t **socks5serverDetachUdpRemotes(tunnel_t *t, socks5server_lstate_t *client_ls, size_t *count)
{
    *count = (size_t) socks5server_remote_map_t_size(&client_ls->udp_remote_lines);
    if (*count == 0)
        return NULL;

    line_t **remotes = memoryAllocate(*count * sizeof(*remotes));
    size_t   i       = 0;
    c_foreach(it, socks5server_remote_map_t, client_ls->udp_remote_lines)
    {
        line_t *remote = it.ref->second;
        if (UNLIKELY(remote == NULL || ! lineIsAlive(remote)))
        {
            LOGF("Socks5Server: UDP remote registry contains a dead or null line during client teardown");
            abortProgramNow(1);
        }

        socks5server_lstate_t *remote_ls = lineGetState(remote, t);
        if (UNLIKELY(remote_ls->client_line != client_ls->line || ! remote_ls->client_line_ref_held))
        {
            LOGF("Socks5Server: UDP remote registry contains a line without its client ownership link");
            abortProgramNow(1);
        }

        lineRef(remote);
        remotes[i++] = remote;
        lineUnref(client_ls->line);
        remote_ls->client_line          = NULL;
        remote_ls->client_line_ref_held = false;
        remote_ls->phase                = kSocks5ServerPhaseClosing;
    }
    socks5server_remote_map_t_drop(&client_ls->udp_remote_lines);
    client_ls->udp_remote_lines = socks5server_remote_map_t_init();
    return remotes;
}

static void socks5serverFinishDetachedUdpRemotes(tunnel_t *t, line_t **remotes, size_t count)
{
    for (size_t i = 0; i < count; ++i)
    {
        line_t *remote = remotes[i];
        if (lineCanStartWork(remote, t))
            tunnelCloseFrom(t, remote, socks5serverCleanup);
        lineUnref(remote);
    }
    memoryFree(remotes);
}

void socks5serverRejectUdpClientLine(tunnel_t *t, line_t *client_l)
{
    socks5serverRequireCurrentLineWorker(client_l, "UDP client rejection");

    socks5server_lstate_t *client_ls = lineGetState(client_l, t);
    if (client_ls->kind != kSocks5ServerLineKindUdpClient)
        return;

    size_t   count;
    line_t **remotes = socks5serverDetachUdpRemotes(t, client_ls, &count);
    client_ls->kind  = kSocks5ServerLineKindRejected;
    socks5serverFinishDetachedUdpRemotes(t, remotes, count);
}

static void socks5serverCloseUdpClientLineInternal(tunnel_t *t, line_t *client_l, bool close_prev)
{
    socks5serverRequireCurrentLineWorker(client_l, "UDP client close");

    socks5server_lstate_t *client_ls = lineGetState(client_l, t);
    size_t                 count;
    line_t               **remotes = socks5serverDetachUdpRemotes(t, client_ls, &count);
    client_ls->kind                = kSocks5ServerLineKindRejected;
    /* Close the exact client first. Its detached remote snapshot keeps
     * independent Finish callbacks safe until the last release. */
    if (close_prev)
        tunnelCloseFrom(t, client_l, socks5serverCleanup);
    else
        socks5serverCleanup(t, client_l);
    socks5serverFinishDetachedUdpRemotes(t, remotes, count);
}

void socks5serverCloseUdpClientLineFromUpstream(tunnel_t *t, line_t *client_l)
{
    socks5serverCloseUdpClientLineInternal(t, client_l, false);
}

void socks5serverCloseUdpClientLine(tunnel_t *t, line_t *client_l)
{
    socks5serverCloseUdpClientLineInternal(t, client_l, true);
}

void socks5serverCloseUdpRemoteLine(tunnel_t *t, line_t *remote_l)
{
    socks5serverRequireCurrentLineWorker(remote_l, "UDP remote close");
    socks5server_lstate_t *remote_ls = lineGetState(remote_l, t);

    remote_ls->phase = kSocks5ServerPhaseClosing;
    socks5serverDetachRemoteFromClient(remote_ls);
    tunnelCloseFrom(t, remote_l, socks5serverCleanup);
}
