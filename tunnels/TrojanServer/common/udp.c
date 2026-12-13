#include "internal.h"

void trojanserverCloseUdpRemoteLineInternal(tunnel_t *t, line_t *remote_l, bool close_next)
{
    trojanserver_lstate_t *remote = lineGetState(remote_l, t);
    assert(remote->line_kind == kTrojanServerLineKindUdpRemote);
    lineRef(remote_l);
    line_t *client_l = remote->client_line; // Persistent association reference remains held through cleanup.
    trojanserver_lstate_t *client           = lineGetState(client_l, t);
    bool                   next_initialized = remote->next_initialized;
    trojanserver_remote_map_t_erase(&client->udp_remote_lines, remote->remote_key);
    if (remote->next_paused)
    {
        assert(client->paused_remotes != 0);
        --client->paused_remotes;
    }
    if (client->selected_remote == remote_l)
        client->selected_remote = NULL;
    remote->client_line = NULL;
    trojanserverLinestateDestroy(remote);
    if (close_next && next_initialized)
        tunnelNextUpStreamFinish(t, remote_l);
    lineDestroy(remote_l);
    /* Pump admission suppresses restart during whole-association teardown. */
    if (lineIsAlive(client_l))
        trojanserverPump(t, client_l);
    lineUnref(client_l);
    lineUnref(remote_l);
}

void trojanserverCloseUdpRemoteLines(tunnel_t *t, trojanserver_lstate_t *client)
{
    /* Removal happens before callbacks. Restart from the authoritative map:
     * nested cleanup may remove any sibling, so no raw snapshot survives. */
    while (trojanserver_remote_map_t_size(&client->udp_remote_lines) != 0)
    {
        line_t *remote = trojanserver_remote_map_t_begin(&client->udp_remote_lines).ref->second;
        trojanserverCloseUdpRemoteLineInternal(t, remote, true);
    }
}

line_t *trojanserverGetOrCreateUdpRemoteLine(tunnel_t *t, line_t *client_l, trojanserver_lstate_t *client,
                                             const socks_address_t *target)
{
    /* The validated SOCKS prefix still contains the original destination.
     * Exclude the datagram length and CRLF from backend identity. */
    assert(target->consumed + kTrojanUdpTrailerLen == bufferreaderHeaderLength(&client->reader));
    trojanserver_remote_key_t lookup  = {.address = *target, .hash = calcHashBytes(client->header, target->consumed)};
    trojanserver_remote_map_t_iter it = trojanserver_remote_map_t_find(&client->udp_remote_lines, &lookup);
    if (it.ref != NULL)
        return it.ref->second;
    trojanserver_remote_key_t *key = memoryAllocate(sizeof(*key));
    *key                           = lookup;
    line_t                *line    = lineCreateForTunnel(t, lineGetWID(client_l));
    trojanserver_lstate_t *remote  = lineGetState(line, t);
    trojanserverLinestateInitialize(remote, t, line, kTrojanServerLineKindUdpRemote);
    remote->client_line = client_l;
    remote->remote_key  = key;
    remote->branch      = kTrojanServerBranchTrojan;
    remote->phase       = kTrojanServerPhaseUdpConnecting;
    lineRef(client_l);
    /* The client already carries this account after earlier authentication layers. */
    lineCopyIngressContext(line, client_l);
    trojanserverApplyDestinationContext(line, target, true);
    trojanserver_remote_map_t_result result = trojanserver_remote_map_t_insert(&client->udp_remote_lines, key, line);
    if (UNLIKELY(! result.inserted))
        goto unpublished;
    client->selected_remote = line;
    if (client->prev_paused)
        client->remote_permissions_dirty = true;
    lineRef(line);
    remote->next_initialized = true;
    tunnelNextUpStreamInit(t, line);
    /* Client teardown closes every registered backend before returning. */
    bool remote_alive = lineIsAlive(line);
    assert(! remote_alive || remote->client_line == client_l);
    lineUnref(line);
    return remote_alive ? line : NULL;

unpublished:
    /* No map membership or next Init: settle only this creator's resources. */
    remote->client_line = NULL;
    trojanserverLinestateDestroy(remote);
    lineDestroy(line);
    lineUnref(client_l);
    trojanserverCloseLineBidirectional(t, client_l);
    return NULL;
}

/* Restart traversal after every callback: no iterator or unretained sibling
 * pointer survives notifications, which may close or create other backends. */
bool trojanserverNotifyRemotePermission(tunnel_t *t, trojanserver_lstate_t *ls)
{
    if (! ls->remote_permissions_dirty)
        return false;

    c_foreach(i, trojanserver_remote_map_t, ls->udp_remote_lines)
    {
        trojanserver_lstate_t *remote = lineGetState(i.ref->second, t);
        if (remote->next_pause_sent == ls->prev_paused)
            continue;

        line_t *notify          = i.ref->second;
        remote->next_pause_sent = ls->prev_paused;
        lineRef(notify);
        if (ls->prev_paused)
            tunnelNextUpStreamPause(t, notify);
        else
            tunnelNextUpStreamResume(t, notify);
        lineUnref(notify);
        return true;
    }

    /* Only a callback-free pass proves every backend has the latest permission. */
    ls->remote_permissions_dirty = false;
    return false;
}
