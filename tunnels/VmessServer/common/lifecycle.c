#include "../../Internals/paired_pressure.h"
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

/* Each published backend holds its carrier. Return that allocation
 * reference to the caller, which can then safely finish the association
 * even if the carrier's own close request is already in flight. */
static line_t *detachBackend(vmessserver_lstate_t *backend)
{
    line_t *wire = backend->client_line;
    if (wire == NULL)
        return NULL;

    vmessserver_lstate_t *client = lineGetState(wire, backend->tunnel);
    assert(backend->client_line_ref_held && client->tunnel == backend->tunnel);
    if (backend->line_kind == kVmessServerLineKindTcpService)
    {
        assert(client->tcp_service_line == backend->line);
        pairedPressureStop(backend->tunnel, wire, backend->line);
        client->tcp_service_line = NULL;
        client->next_finished    = true;
    }
    else
    {
        assert(vmessserverUdpMember(backend->tunnel, client, backend->line));
        if (client->packetaddr)
        {
            client->udp_destinations[backend->udp_slot] = NULL;
            assert(client->udp_destination_count != 0);
            --client->udp_destination_count;
        }
        else
        {
            client->udp_remote_line = NULL;
            tunnelCancelNotify(backend->tunnel, wire, false, kNotifyPressure);
        }
        if (backend->backend_paused)
        {
            assert(client->paused_backends);
            --client->paused_backends;
        }
    }
    backend->client_line          = NULL;
    backend->client_line_ref_held = false;
    return wire;
}

static void releaseBackend(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    vmessserver_lstate_t *backend = lineGetState(line, t);
    const bool            tcp     = backend->line_kind == kVmessServerLineKindTcpService;
    const bool            backend_was_paused = backend->backend_paused;
    line_t               *wire    = detachBackend(backend);
    vmessserverUnregisterBackend(backend);
    vmessserverLinestateDestroy(backend);
    if (wire == NULL)
        return;

    /* Only the wire owns the response suffix, EOF and record counters.
     * Start its deadline at service loss. A failed stream owes no EOF.
     * Loss of one UDP backend is local to that exact association. */
    if (tcp && tunnelFinishIsDeferred(t, wire))
    {
        // The retiring service can no longer accept the wire's final input.
        tunnelFailLine(t, wire);
    }
    else if (! tcp && tunnelFinishIsDeferred(t, wire))
    {
        vmessserver_lstate_t *client = lineGetState(wire, t);
        if (client->waiting_for_remote == line)
        {
            client->waiting_for_remote = NULL;
            if (tunnelDispatchHasTime(wire) && ! tunnelRequestTurn(t, wire, true, true))
                tunnelFailLine(t, wire);
        }
    }
    else if (lineCanStartWork(wire, t))
    {
        vmessserver_lstate_t *client = lineGetState(wire, t);
        const bool            wake_reader = client->waiting_for_remote == line;
        if (wake_reader)
            client->waiting_for_remote = NULL;
        if (tcp && reason == kLineCleanupAbort)
            tunnelFailLine(t, wire);
        else if (tcp || wake_reader || (backend_was_paused && ! client->paused_backends))
        {
            if (tcp)
            {
                tunnelDiscardInput(t, wire, true);
                tunnelCloseSide(t, wire, true);
            }
            if (! wloopIsQuiescing(getWorkerLoop(lineGetWID(wire))) && ! tunnelRequestTurn(t, wire, false, tcp))
                tunnelFailLine(t, wire);
        }
    }
    lineUnref(wire);
}

static void closeBackend(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    vmessserver_lstate_t *backend = lineGetState(line, t);
    line_t               *wire    = detachBackend(backend);
    assert(wire != NULL);
    backend->phase = kVmessServerPhaseClosing;
    lineUnref(wire);
    /* Keep its preparation and inventory until this exact slot retires.
     * An earlier received Finish can still claim the same cleanup. */
    if (reason == kLineCleanupAbort)
        tunnelFailLine(t, line);
    else
        tunnelCloseFrom(t, line);
}

void vmessserverCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    vmessserver_lstate_t *client = lineGetState(line, t);
    if (! client->line)
        return; // Refused transport before parser setup.
    if (client->line_kind != kVmessServerLineKindClient)
    {
        releaseBackend(t, line, reason);
        return;
    }
    client->phase = kVmessServerPhaseClosing;
    vmessserverReason(client, kVmessServerReasonNormal);
    if (client->tcp_service_line)
        closeBackend(t, client->tcp_service_line, reason);
    if (client->udp_remote_line)
        closeBackend(t, client->udp_remote_line, reason);
    if (client->udp_destinations != NULL)
    {
        /* Both an incoming Finish and a managed destructor protect the
         * whole traversal. No sibling callback can enter it. A denied
         * packetaddr request may have closed before table allocation. */
        const vmessserver_tstate_t *ts = tunnelGetState(t);
        for (size_t i = 0; i < ts->packetaddr_max_destinations; ++i)
            if (client->udp_destinations[i] != NULL)
            {
                /* The wire is gone. An ordered backend close cannot wait
                 * behind replies parked for its shared queue. */
                tunnelDiscardInput(t, client->udp_destinations[i], false);
                closeBackend(t, client->udp_destinations[i], reason);
            }
    }
    vmessserverLinestateDestroy(client);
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
