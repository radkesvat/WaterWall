#include "../../Internals/paired_pressure.h"
#include "internal.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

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
     * Publish permission before the queued Init and datagrams can run. */
    tunnelNextUpstreamInit(t, remote_l);
    pairedPressureStart(t, client_l, remote_l);
    return remote_l;
}

bool vlessserverStartUdpBranch(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls, const address_context_t *target)
{
    addresscontextCopy(&ls->udp_target, target);
    ls->phase = kVlessServerPhaseUdp;

    discard vlessserverGetOrCreateUdpRemoteLine(t, l, ls);
    return true;
}

/* A destination slot reports capacity. Only the carrier runs the parser.
 * Retirement of the same destination can wake it for a replacement. */
void vlessserverProgress(tunnel_t *t, line_t *line)
{
    vlessserver_lstate_t *ls = lineGetState(line, t);
    if (ls->line_kind == kVlessServerLineKindUdpRemote)
    {
        line_t *client = ls->client_line;
        if (! client || ! tunnelDispatchAdmitCallback(client, t))
            return;
        pairedPressureProgress(t, line, client, true);
        if (tunnelNotified(t, line, true, kNotifyCapacity) && ! tunnelRequestTurn(t, client, true, false))
            tunnelFailLine(t, client);
        return;
    }
    if (ls->udp_remote_line)
        pairedPressureProgress(t, line, ls->udp_remote_line, false);
    if (tunnelNotified(t, line, true, kNotifyTurn))
    {
        ls->waiting_for_remote = false;
        discard vlessserverDrainUdpPackets(t, line, ls);
    }
}

static void continueInput(void *userdata)
{
    vlessserver_lstate_t *ls = userdata;
    tunnel_t             *t  = ls->tunnel;
    line_t               *l  = ls->line;
    if (! tunnelDispatchAdmitCallback(l, t))
        return;
    line_t *remote = ls->udp_remote_line;
    if (remote && tunnelPayloadBatchShouldYield(remote, true, kVlessUdpBurst))
    {
        ls->waiting_for_remote = true;
        if (tunnelDispatchAdmitCallback(remote, t) && ! tunnelNotifyCapacity(t, remote, true, false, kVlessUdpBurst))
            tunnelFailLine(t, l);
        return;
    }
    if (! tunnelRequestTurn(t, l, true, false))
        tunnelFailLine(t, l);
}

bool vlessserverDrainUdpPackets(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls)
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
