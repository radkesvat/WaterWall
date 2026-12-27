#include "internal.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"

void vlessserverSetUdpBackendPaused(tunnel_t *t, line_t *remote_l, bool paused)
{
    vlessserver_lstate_t *remote   = lineGetState(remote_l, t);
    line_t               *client_l = remote->client_line;
    /* WW withdraws a delivered Pause as the edge seals. Keep the
     * carrier hold until cleanup removes the retired association. */
    if (client_l == NULL || ! tunnelDispatchAdmitCallback(client_l, t) || ! tunnelCanSend(t, remote_l, true))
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
        return client_ls->udp_remote_line;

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
    /* A protected carrier turn publishes the association before Init.
     * Submit permission and datagrams behind that selected Init. */
    tunnelNextUpstreamInit(t, remote_l);
    if (client_ls->response_paused && tunnelCanSend(t, client_l, false))
        tunnelNextUpstreamPause(t, remote_l);
    return remote_l;
}

bool vlessserverStartUdpBranch(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls, const address_context_t *target)
{
    addresscontextCopy(&ls->udp_target, target);
    ls->phase = kVlessServerPhaseUdp;

    discard vlessserverGetOrCreateUdpRemoteLine(t, l, ls);
    return true;
}

/* Yield between batches of datagrams. Receiver Pause still applies to every new
 * backend, including one recreated for the suffix on a later turn. */
static void resumeParser(void *userdata)
{
    vlessserver_lstate_t *ls = userdata;
    discard               vlessserverDrainUdpPackets(ls->tunnel, ls->line, ls);
}

static void continueInput(void *userdata)
{
    vlessserver_lstate_t *ls = userdata;
    tunnel_t             *t  = ls->tunnel;
    line_t               *l  = ls->line;
    if (! lineCanStartWork(l, t))
        return;
    line_t *remote = ls->udp_remote_line;
    if (remote && tunnelPayloadBatchShouldYield(remote, true, kVlessUdpBurst))
    {
        if (! tunnelContinueProducer(t, l, remote, true, kVlessUdpBurst, &ls->input_ready, resumeParser, ls))
            tunnelFailLine(t, l);
        return;
    }
    if (! tunnelDecide(t, l, true, kTunnelDecisionReady, false, &ls->input_ready, resumeParser, ls))
        tunnelFailLine(t, l);
}

static bool drainPackets(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls)
{
    /* A legal coalesced read can exceed the other line's entire
     * allowance. Yield between whole datagrams as well as by count. */
    const size_t initial   = bufferreaderLength(&ls->reader);
    unsigned remaining = kVlessUdpBurst;
    while (bufferreaderLength(&ls->reader) != 0)
    {
        /* A sealed peer can still own the previous reply and its Finish.
         * Leave the next frame unassigned until that exact member detaches. */
        line_t *old = ls->udp_remote_line;
        if (old && (! lineCanStartWork(old, t) || ! tunnelCanSend(t, old, true)))
        {
            ls->waiting_for_remote = true;
            if (bufferreaderSettle(&ls->reader, kVlessServerMaxInputCharge))
                return true;
            tunnelCloseFrom(t, l);
            return false;
        }
        if (initial - bufferreaderLength(&ls->reader) >= kTunnelPayloadHandoffBytes || remaining-- == 0 ||
            (ls->udp_remote_line != NULL && tunnelPayloadBatchShouldYield(ls->udp_remote_line, true, kVlessUdpBurst)))
        {
            if (! bufferreaderSettle(&ls->reader, kVlessServerMaxInputCharge) ||
                ! wloopDefer(getCurrentWorkerLoop(), &ls->input_wake, continueInput, ls))
            {
                tunnelCloseFrom(t, l);
                return false;
            }
            return true;
        }
        sbuf_t *packet = vlessTakeUdpPacket(&ls->reader);
        if (packet == NULL)
        {
            if (! bufferreaderSettle(&ls->reader, kVlessServerMaxInputCharge))
            {
                tunnelCloseFrom(t, l);
                return false;
            }
            return true;
        }
        line_t *remote_l = vlessserverGetOrCreateUdpRemoteLine(t, l, ls);
        tunnelNextUpstreamPayload(t, remote_l, packet);
    }
    return true;
}

bool vlessserverDrainUdpPackets(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls)
{
    if (! drainPackets(t, l, ls))
        return false;
    /* Later input waits in the queue, where the line's allowance slows
     * its producer. In the reader it would only fill the private limit. */
    tunnelInputHoldSet(&ls->input_hold, t, l, true, ls->waiting_for_remote || wloopDeferPending(&ls->input_wake));
    return true;
}
