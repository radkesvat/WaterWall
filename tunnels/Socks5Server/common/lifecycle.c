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

static void socks5serverClearInternalNode(node_t *node)
{
    memoryFree(node->name);
    memoryFree(node->type);
    memoryFree(node->next);
    memoryZero(node, sizeof(*node));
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
    socks5serverClearInternalNode(&ts->user_controller_node);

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

    if (ts->udp_reply_ipv4 != NULL)
    {
        memoryFree(ts->udp_reply_ipv4);
        ts->udp_reply_ipv4 = NULL;
    }

    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}

static bool socks5serverControlHasUpstreamPeer(const socks5server_lstate_t *ls)
{
    return ls->next_initialized;
}

static void socks5serverMarkControlFinishedSide(socks5server_lstate_t *ls, socks5server_close_origin_t origin)
{
    if (origin == kSocks5ServerCloseFromPrev)
    {
        ls->prev_finished = true;
    }
    else if (origin == kSocks5ServerCloseFromNext)
    {
        ls->next_finished = true;
    }
}

void socks5serverCloseControlLine(tunnel_t *t, line_t *l, socks5server_close_origin_t origin, int reply_code,
                                  sbuf_t *final_reply)
{
    socks5serverRequireCurrentLineWorker(l, "control close");
    socks5server_lstate_t *ls = lineGetState(l, t);

    assert(origin != kSocks5ServerCloseInternal || ls->phase != kSocks5ServerPhaseClosing);

    bool has_peer = socks5serverControlHasUpstreamPeer(ls);
    assert(origin != kSocks5ServerCloseFromNext || has_peer);

    bool connect_starting = ls->phase == kSocks5ServerPhaseConnectStarting;
    bool close_next       = origin != kSocks5ServerCloseFromNext && has_peer;
    bool close_prev       = origin != kSocks5ServerCloseFromPrev;
    bool send_reply = close_prev && reply_code >= 0 && ! ls->connect_reply_sent && (connect_starting || ! has_peer);

    socks5serverMarkControlFinishedSide(ls, origin);

    ls->phase = kSocks5ServerPhaseClosing;
    lineRef(l);

    udplistener_dynamic_endpoint_handle_t handle = socks5serverDetachUdpAssociation(t, ls);

    if (send_reply || final_reply != NULL)
    {
        sbuf_t *reply =
            final_reply != NULL ? final_reply : socks5serverCreateCommandReply(l, (uint8_t) reply_code, NULL);
        ls->connect_reply_sent = true;
        tunnelPrevDownStreamPayload(t, l, reply);
        if (! lineIsAlive(l) || ls->kind != kSocks5ServerLineKindControlTcp)
            goto done;
    }

    bool send_next_finish = close_next && ! ls->next_finished;
    bool send_prev_finish = close_prev && ! ls->prev_finished;

    socks5serverLinestateDestroy(ls);

    if (send_next_finish)
    {
        tunnelNextUpStreamFinish(t, l);
    }

    if (send_prev_finish && lineIsAlive(l))
    {
        tunnelPrevDownStreamFinish(t, l);
    }

done:
    lineUnref(l);

    /* A UDP control line has no next peer. Close its relay endpoint after
     * settling the exact control line and any owed prev notification. */
    socks5server_tstate_t *ts = tunnelGetState(t);
    if (udplistenerDynamicEndpointHandleIsValid(handle) && ts->dynamic_provider.close != NULL)
        ts->dynamic_provider.close(ts->dynamic_provider.instance, handle);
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
    return remotes;
}

static void socks5serverFinishUdpRemote(tunnel_t *t, line_t *remote)
{
    socks5serverLinestateDestroy(lineGetState(remote, t));
    tunnelNextUpStreamFinish(t, remote);
    if (UNLIKELY(! lineIsAlive(remote)))
    {
        LOGF("Socks5Server: next/upstream tunnel destroyed a Socks5Server-owned UDP remote during Finish");
        abortProgramNow(1);
    }
    lineDestroy(remote);
}

static void socks5serverFinishDetachedUdpRemotes(tunnel_t *t, line_t **remotes, size_t count)
{
    for (size_t i = 0; i < count; ++i)
    {
        line_t *remote = remotes[i];
        if (lineIsAlive(remote))
            socks5serverFinishUdpRemote(t, remote);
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
    socks5serverLinestateDestroy(client_ls);
    socks5serverLinestateInitialize(client_ls, t, client_l, kSocks5ServerLineKindRejected);
    socks5serverFinishDetachedUdpRemotes(t, remotes, count);
}

static void socks5serverCloseUdpClientLineInternal(tunnel_t *t, line_t *client_l, bool close_prev)
{
    socks5serverRequireCurrentLineWorker(client_l, "UDP client close");

    socks5server_lstate_t *client_ls = lineGetState(client_l, t);
    size_t                 count;
    line_t               **remotes = socks5serverDetachUdpRemotes(t, client_ls, &count);
    socks5serverLinestateDestroy(client_ls);

    /* The client never initialized next, and provider-originated Finish
     * already closed prev. For a local close, settle prev before the remotes. */
    if (close_prev)
        tunnelPrevDownStreamFinish(t, client_l);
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

    lineRef(remote_l);
    socks5serverDetachRemoteFromClient(remote_ls);
    socks5serverFinishUdpRemote(t, remote_l);
    lineUnref(remote_l);
}
