#include "structure.h"

#include "loggers/network_logger.h"

static void ctpFailEstablishedTaskAdmission(tunnel_t *t, line_t *l)
{
    LOGF("ConnectionToPackets: failed to admit required established task");
    ctpCloseLineTowardPrevWithoutDrain(t, l);
    if (! signalmanagerRequestShutdownPreservingAcceptedStatus(1))
    {
        abortProgramNow(1);
    }
}

void ctpTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (UNLIKELY(ctpLineIsPacketLine(t, l)))
    {
        LOGF("ConnectionToPackets: unexpected upstream Init on the packet line");
        abortProgramNow(1);
        return;
    }

    ctp_tstate_t                 *ts       = tunnelGetState(t);
    ctp_lstate_t                 *ls       = lineGetState(l, t);
    address_context_t            *dest_ctx = lineGetDestinationAddressContext(l);
    ctp_domain_resolver_lstate_t *rls      = domainresolverTunnelGetUserLineState(ts->domain_resolver.instance, l);

    if (UNLIKELY(rls == NULL))
    {
        LOGF("ConnectionToPackets: internal DomainResolver prepare state is missing");
        abortProgramNow(1);
        return;
    }

    const ctp_line_kind_t kind = rls->protocol == IP_PROTO_UDP ? kCtpLineKindUdp : kCtpLineKindTcp;
    lineResolveInputTransport(
        t, l, kind == kCtpLineKindTcp ? kAddressContextTransportTcp : kAddressContextTransportUdp);

    // Line state exists before any resolver, lwIP or scheduling work can observe it.
    ctpLinestateInitialize(ls, t, l, kind);

    if (UNLIKELY(ctpTunnelIsStopping(t)))
    {
        LOGD("ConnectionToPackets: refusing a new flow because the node is stopping");
        ctpCloseLineTowardPrevWithoutDrain(t, l);
        return;
    }

    if (! addresscontextCanConvertToSockAddr(dest_ctx) || ! addresscontextHasPort(dest_ctx))
    {
        LOGE("ConnectionToPackets: destination address or port is not initialized");
        ctpCloseLineTowardPrevWithoutDrain(t, l);
        return;
    }

    if (dest_ctx->ip_address.type != IPADDR_TYPE_V4)
    {
        // The node is IPv4-only by design. Configuration already refuses an
        // IPv6-selecting DNS strategy, so reaching here means a literal IPv6
        // destination or a chain that resolved one on this node's behalf.
        LOGE("ConnectionToPackets: this node emits IPv4 only, but the destination is IPv6. "
             "Give this chain an IPv4 destination");
        ctpCloseLineTowardPrevWithoutDrain(t, l);
        return;
    }

    if (ls->kind == (uint8_t) kCtpLineKindUdp)
    {
        if (! ctpUdpOpenFlow(t, l, ls, &dest_ctx->ip_address, dest_ctx->port))
        {
            ctpCloseLineTowardPrevWithoutDrain(t, l);
            return;
        }

        // A connected UDP pcb is usable the moment it is registered, but Est is
        // still scheduled so prev is never re-entered from inside its own Init.
        ls->connected                          = true;
        const line_task_submit_result_e result = lineScheduleTask(l, ctpEstablishedTask, t, NULL);
        if (result == kLineTaskSubmitRejectedSettled)
        {
            ctpFailEstablishedTaskAdmission(t, l);
        }
        else
        {
            assert(result == kLineTaskSubmitAcceptedAsync);
        }
        return;
    }

    if (! ctpTcpOpenFlow(t, l, ls, &dest_ctx->ip_address, dest_ctx->port))
    {
        ctpCloseLineTowardPrevWithoutDrain(t, l);
        return;
    }

    if (! ctpArmConnectDeadline(t, l, ls))
    {
        LOGE("ConnectionToPackets: could not arm the connect deadline timer, refusing the flow");
        ctpCloseLineTowardPrevWithoutDrain(t, l);
    }
}
