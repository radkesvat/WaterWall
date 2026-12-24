#include "internal.h"
#include "tunnel_admission.h"

void vlessserverSetUdpBackendPaused(tunnel_t *t, line_t *remote_l, bool paused)
{
    vlessserver_lstate_t *remote   = lineGetState(remote_l, t);
    line_t               *client_l = remote->client_line;
    if (client_l == NULL || ! lineCanStartWork(client_l, t))
        return;
    vlessserver_lstate_t *client = lineGetState(client_l, t);
    if (client->udp_remote_line != remote_l)
        return;
    client->udp_backend_paused = paused;
    vlessserverReconcileUdpSourcePermission(t, client_l);
}

static line_t *vlessserverGetOrCreateUdpRemoteLine(tunnel_t *t, line_t *client_l, vlessserver_lstate_t *client_ls)
{
    if (client_ls->udp_remote_line != NULL)
        return lineCanStartWork(client_ls->udp_remote_line, t) ? client_ls->udp_remote_line : NULL;

    assert(addresscontextHasPort(&client_ls->udp_target));

    line_t               *remote_l  = lineCreateForTunnel(t, lineGetWID(client_l));
    vlessserver_lstate_t *remote_ls = lineGetState(remote_l, t);

    vlessserverLinestateInitialize(remote_ls, t, remote_l, kVlessServerLineKindUdpRemote);
    remote_ls->client_line          = client_l;
    remote_ls->user_handle          = client_ls->user_handle;
    remote_ls->phase                = kVlessServerPhaseUdp;

    lineRef(client_l);

    lineCopyIngressContext(remote_l, client_l);
    vlessserverApplyDestinationContext(remote_l, &client_ls->udp_target, true);
    client_ls->udp_remote_line = remote_l;
    /* A fresh backend owns the line. Even during an independent wake,
     * backend feedback cannot reenter the client or detach this link.
     * Submit permission and datagrams behind the selected Init. */
    tunnelNextUpstreamInit(t, remote_l);
    if (client_ls->response_paused)
        tunnelNextUpstreamPause(t, remote_l);
    return remote_l;
}

bool vlessserverStartUdpBranch(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls, const address_context_t *target)
{
    addresscontextCopy(&ls->udp_target, target);
    ls->phase = kVlessServerPhaseUdp;

    if (UNLIKELY(vlessserverGetOrCreateUdpRemoteLine(t, l, ls) == NULL))
    {
        vlessserverCloseLineBidirectional(t, l);
        return false;
    }
    return true;
}

/* Yield between batches of datagrams. Receiver Pause still applies to every new
 * backend, including one recreated for the suffix on a later turn. */
static void continueInput(void *userdata)
{
    vlessserver_lstate_t *ls = userdata;
    tunnel_t             *t  = ls->tunnel;
    line_t               *l  = ls->line;
    if (! lineCanStartWork(l, t))
        return;
    if (tunnelLinkedDeliveryPending(l, ls->udp_remote_line, true))
    {
        if (! tunnelAfterLinkedPayload(l, ls->udp_remote_line, true, &ls->input_ready, continueInput, ls))
            vlessserverCloseLineBidirectional(t, l);
        return;
    }
    discard vlessserverDrainUdpPackets(t, l, ls);
}

bool vlessserverDrainUdpPackets(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls)
{
    const bool independent = tunnelDispatchCanStartBatch(l);
    /* A legal coalesced read can exceed the other line's entire
     * allowance. Yield between whole datagrams as well as by count. */
    const size_t initial   = bufferreaderLength(&ls->reader);
    unsigned remaining = kVlessUdpBurst;
    while (bufferreaderLength(&ls->reader) != 0)
    {
        if (initial - bufferreaderLength(&ls->reader) >= kTunnelPayloadHandoffBytes || remaining-- == 0 ||
            (ls->udp_remote_line != NULL && tunnelPayloadBatchShouldYield(ls->udp_remote_line, true, kVlessUdpBurst)))
        {
            if (! bufferreaderSettle(&ls->reader, kVlessServerMaxInputCharge) ||
                ! wloopDefer(getCurrentWorkerLoop(), &ls->input_wake, continueInput, ls))
            {
                vlessserverCloseLineBidirectional(t, l);
                return false;
            }
            /* Leave later input in the queue, where the line's allowance slows its
             * producer. Finish waits there too, behind datagrams the wire already sent. */
            tunnelPacePayload(t, l, true, &ls->input_ready);
            return true;
        }
        sbuf_t *packet = vlessTakeUdpPacket(&ls->reader);
        if (packet == NULL)
        {
            if (! bufferreaderSettle(&ls->reader, kVlessServerMaxInputCharge))
            {
                vlessserverCloseLineBidirectional(t, l);
                return false;
            }
            break;
        }
        line_t *remote_l = vlessserverGetOrCreateUdpRemoteLine(t, l, ls);
        if (UNLIKELY(remote_l == NULL))
        {
            lineReuseBuffer(l, packet);
            vlessserverCloseLineBidirectional(t, l);
            return false;
        }
        tunnelNextUpstreamPayload(t, remote_l, packet);
        /* An independent wake can reach a backend immediately. Let a
         * resulting source close or backend replacement win before
         * selecting a destination for another datagram. */
        if (independent && tunnelLinkedDeliveryPending(l, remote_l, true))
            remaining = 0;
    }
    tunnelUnblockUpstreamPayload(t, l);
    return true;
}
