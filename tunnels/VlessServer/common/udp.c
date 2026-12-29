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
    if (! tunnelFinishIsDeferred(t, client_l))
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
        if (! client)
            return;
        if (tunnelDispatchAdmitCallback(client, t))
            pairedPressureProgress(t, line, client, true);
        if (tunnelNotified(t, line, true, kNotifyCapacity))
            vlessserverResumeInput(t, client);
        return;
    }
    if (tunnelFinishIsDeferred(t, line))
    {
        vlessserverFinishInput(t, line, ls);
        return;
    }
    if (ls->udp_remote_line)
        pairedPressureProgress(t, line, ls->udp_remote_line, false);
}

input_result_t vlessserverDrainUdpPackets(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls, stream_input_t *stream,
                                          bool finishing)
{
    streamDiscardEmpty(stream);
    const size_t initial   = streamAvailable(stream);
    unsigned remaining = kVlessUdpBurst;
    uint16_t     length;
    while (vlessPeekUdpPacket(stream, &length))
    {
        /* A sealed peer can still own the previous reply and its Finish.
         * Leave the next frame unassigned until that exact member detaches. */
        line_t *remote = ls->udp_remote_line;
        if (remote && (! lineCanStartWork(remote, t) || ! tunnelCanSend(t, remote, true)))
        {
            ls->waiting_for_remote = true;
            return kInputBlocked;
        }
        if (remote && tunnelPayloadBatchShouldYield(remote, true, kVlessUdpBurst))
        {
            ls->waiting_for_remote = true;
            if (! tunnelNotifyCapacity(t, remote, true, false, kVlessUdpBurst))
                tunnelFailLine(t, l);
            return kInputBlocked;
        }
        if (initial - streamAvailable(stream) >= kTunnelPayloadHandoffBytes || remaining-- == 0)
        {
            if (finishing)
                vlessserverResumeInput(t, l);
            else
                tunnelYieldInput(t, l, true);
            return kInputBlocked;
        }
        sbuf_t *packet = vlessTakeUdpPacket(l, stream, length);
        if (! packet)
            break;
        tunnelNextUpstreamPayload(t, vlessserverGetOrCreateUdpRemoteLine(t, l, ls), packet);
    }
    return kInputReady;
}
