#include "structure.h"

#include "routed_payload.h"
#include "tunnel_progress.h"

#include "loggers/network_logger.h"

static void  ptcEmitPacketOnWorker(void *worker_arg, void *arg1, void *arg2, void *arg3);
static err_t ptcCreateTcpListener(interface_route_context_t *route_ctx);
static err_t ptcCreateUdpListener(interface_route_context_t *route_ctx);

enum
{
    kPtcScopedOutputEntries = 4096,
    kPtcScopedOutputCharge  = 16U * 1024U * 1024U,
    kPtcScopedOutputTurn    = 64
};

struct ptc_output_record_s
{
    routing_context_t    route;
    uint64_t             epoch;
    ptc_output_record_t *next;
    sbuf_t              *buf;
    size_t               charge;
};

static void ptcOutputRecordDestroy(ptc_output_record_t *record)
{
    if (record != NULL)
    {
        routingcontextReset(&record->route);
        memoryFree(record);
    }
}

static void ptcEmitPacketCleanup(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard reason;
    discard arg1;
    ptcOutputRecordDestroy(arg3);
    sbufDestroy(arg2);
}

static void ptcEmitPacketBufferAdmitted(tunnel_t *t, line_t *packet_line, sbuf_t *buf)
{
#ifdef DEBUG
    lineRef(packet_line);
#endif

    tunnelPrevDownstreamPayload(t, packet_line, buf);

#ifdef DEBUG
    if (! lineIsAlive(packet_line))
    {
        LOGF("PacketsToConnection: packet line died during runtime, packet tunnel contract was violated");
        abortProgramNow(1);
    }

    lineUnref(packet_line);
#endif
}

static void ptcPublishOutput(tunnel_t *t, line_t *packet_line, sbuf_t *buf, ptc_output_record_t *record)
{
    if (record != NULL && ! ptcPacketEpochValid(t, buf, true, record->epoch))
        lineReuseBuffer(packet_line, buf);
    else
        lineDeliverPayloadSnapshot(
            packet_line, ptcEmitPacketBufferAdmitted, t, buf, record == NULL ? NULL : &record->route);
    ptcOutputRecordDestroy(record);
}

static ptc_output_record_t *ptcPopScopedOutput(interface_route_context_t *route)
{
    ptc_output_record_t *record = route->output_head;
    route->output_head          = record->next;
    if (route->output_head == NULL)
        route->output_tail = NULL;
    assert(route->output_count != 0 && route->output_charge >= record->charge);
    --route->output_count;
    route->output_charge -= record->charge;
    return record;
}

static void ptcCancelScopedOutput(interface_route_context_t *route)
{
    if (wloopDeferPending(&route->output_wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &route->output_wake);
    while (route->output_head != NULL)
    {
        ptc_output_record_t *record = ptcPopScopedOutput(route);
        sbufDestroy(record->buf);
        ptcOutputRecordDestroy(record);
    }
}

static void ptcFlushScopedOutput(void *userdata)
{
    interface_route_context_t *route = userdata;
    tunnel_t                  *t     = route->tunnel;
    ptc_tstate_t              *state = tunnelGetState(t);
    line_t                    *line  = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), route->packet_wid);
    for (unsigned i = 0; i < kPtcScopedOutputTurn && route->output_head != NULL; ++i)
    {
        if (! tunnelDispatchCanStartBatch(line))
            break;
        if (! quiescenceGateEnter(&state->output_gate))
        {
            ptcCancelScopedOutput(route);
            return;
        }
        ptc_output_record_t *record = ptcPopScopedOutput(route);
        if (! ptcTunnelIsStopping(t))
            ptcPublishOutput(t, line, record->buf, record);
        else
        {
            sbufDestroy(record->buf);
            ptcOutputRecordDestroy(record);
        }
        quiescenceGateLeave(&state->output_gate);
    }
    if (route->output_head != NULL &&
        ! wloopDefer(getCurrentWorkerLoop(), &route->output_wake, ptcFlushScopedOutput, route))
        ptcCancelScopedOutput(route);
}

static bool ptcQueueScopedOutput(interface_route_context_t *route, sbuf_t *buf, ptc_output_record_t *record)
{
    const size_t extra  = sizeof(*record) - sizeof(record->route) + routingcontextSnapshotCharge(&record->route);
    const size_t charge = sbufGetAllocationCharge(buf);
    if (route->output_count == kPtcScopedOutputEntries || charge > kPtcScopedOutputCharge - route->output_charge ||
        extra > kPtcScopedOutputCharge - route->output_charge - charge)
        return false;
    if (route->output_head == NULL &&
        ! wloopDefer(getCurrentWorkerLoop(), &route->output_wake, ptcFlushScopedOutput, route))
        return false;
    record->buf    = buf;
    record->charge = charge + extra;
    if (route->output_tail != NULL)
        route->output_tail->next = record;
    else
        route->output_head = record;
    route->output_tail = record;
    ++route->output_count;
    route->output_charge += record->charge;
    return true;
}

static void ptcEmitPacketOnWorker(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t            *worker = worker_arg;
    tunnel_t            *t      = arg1;
    sbuf_t              *buf    = arg2;
    ptc_output_record_t *record = arg3;
    ptc_tstate_t *state = tunnelGetState(t);
    if (UNLIKELY(! quiescenceGateEnter(&state->output_gate)))
    {
        ptcOutputRecordDestroy(record);
        bufferpoolReuseBuffer(worker->buffer_pool, buf);
        return;
    }
    line_t *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), worker->wid);
    assert(packet_line != NULL);
    if (! ptcTunnelIsStopping(t))
    {
        const bool                 scoped = state->source_epoch != NULL;
        interface_route_context_t *route = scoped && state->routes_v4 != NULL && worker->wid < state->route_worker_count
                                               ? state->routes_v4[worker->wid]
                                               : NULL;
        // A scoped response cannot enter the ordinary dispatcher FIFO with
        // a checked epoch. Hold it here and check again at the actual handoff.
        if (! scoped || (route != NULL && route->output_head == NULL && tunnelDispatchCanStartBatch(packet_line)))
        {
            ptcPublishOutput(t, packet_line, buf, record);
            quiescenceGateLeave(&state->output_gate);
            return;
        }
        if (route != NULL && ptcQueueScopedOutput(route, buf, record))
        {
            quiescenceGateLeave(&state->output_gate);
            return;
        }
    }
    quiescenceGateLeave(&state->output_gate);
    ptcOutputRecordDestroy(record);
    bufferpoolReuseBuffer(worker->buffer_pool, buf);
}

static err_t interfaceInit(struct netif *netif)
{
    netif->flags |= NETIF_FLAG_PRETEND;
    netif->output = ptcNetifOutput;

    const interface_route_context_t *route = netif->state;
    const ptc_tstate_t              *state = tunnelGetState(route->tunnel);
    netif->mtu                             = state->mtu;
    if (packettunnelTrustedReceiveChecksumsActive(route->tunnel))
    {
        netif->chksum_flags &=
            (uint16_t) ~(NETIF_CHECKSUM_CHECK_IP | NETIF_CHECKSUM_CHECK_TCP | NETIF_CHECKSUM_CHECK_UDP);
        netif->ww_trusted_receive_checksums = 1;
    }
    netif->ww_partial_transport_checksum = packettunnelTrustedChecksumsActive(route->tunnel);

    return ERR_OK;
}

static void ptcDestroyUdpFlowPcbs(interface_route_context_t *route)
{
    /* Owner drain unregisters every normal UDP line before route teardown.
     * A route-construction rollback has never published one. */
    assert(ptc_udp_flow_map_t_is_empty(&route->udp_flows));

    /* Acceptance publishes an exact-netif child before the first receive
     * callback creates its normal line. The engine list owns that interim
     * state too, including a child whose first delivery was refused. */
    struct udp_pcb *pcb = udp_pcbs;
    while (pcb != NULL)
    {
        struct udp_pcb *next = pcb->next;
        if (pcb != route->udp_pcb && pcb->netif_idx == netif_get_index(&route->netif) &&
            pcb->netif_generation == route->netif.generation &&
            pcb->pretend_netif_idx == netif_get_index(&route->netif) &&
            pcb->pretend_netif_generation == route->netif.generation)
        {
            udp_recv(pcb, NULL, NULL);
            udp_remove(pcb);
        }
        pcb = next;
    }
}

static void ptcDestroyRouteContext(interface_route_context_t *route)
{
    ptcDestroyUdpFlowPcbs(route);
    ptc_udp_flow_map_t_drop(&route->udp_flows);
    if (route->tcp_pcb != NULL)
    {
        tcp_arg(route->tcp_pcb, NULL);
        tcp_accept(route->tcp_pcb, NULL);
        if (tcp_close(route->tcp_pcb) != ERR_OK)
        {
            tcp_abort(route->tcp_pcb);
        }
    }
    if (route->udp_pcb != NULL)
    {
        udp_recv(route->udp_pcb, NULL, NULL);
        udp_remove(route->udp_pcb);
    }
    discard ip4_reass_purge_netif(&route->netif);
    netif_remove(&route->netif);
    memoryFree(route);
}

void ptcDestroyWorkerRoute(tunnel_t *t, wid_t wid)
{
    ptc_tstate_t *state = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    if (state->routes_v4 == NULL)
        return;
    assert(wid < state->route_worker_count);
    interface_route_context_t *route = state->routes_v4[wid];
    state->routes_v4[wid]            = NULL;
    if (route != NULL)
    {
        ptcCancelScopedOutput(route);
        ww_lwip_engine_t *engine = route->engine;
        ww_lwip_engine_t *previous;
        const bool        entered = wwLwipEngineEnter(engine, &previous);
        assert(entered);
        discard entered;
        ptcTcpDrainDestroyRoute(route);
        ptcDestroyRouteContext(route);
        wwLwipEngineLeave(engine, previous);
    }
}

static interface_route_context_t **ptcRouteSlot(ptc_tstate_t *state, wid_t packet_wid)
{
    return &state->routes_v4[(uint32_t) packet_wid];
}

interface_route_context_t *ptcFindOrCreateRouteContextV4(tunnel_t *t, wid_t packet_wid)
{
    assert(currentThreadOwnsWorker(packet_wid));
    wwLwipEngineAssertCurrent();

    ptc_tstate_t *state = tunnelGetState(t);
    if (UNLIKELY(! workerWIDIsRegistered(packet_wid) || state->routes_v4 == NULL ||
                 (uint32_t) packet_wid >= state->route_worker_count))
    {
        return NULL;
    }

    interface_route_context_t **slot = ptcRouteSlot(state, packet_wid);
    interface_route_context_t  *cur  = *slot;
    if (cur != NULL)
    {
        assert(cur->engine == wwLwipEngineCurrent());
        return cur;
    }

    cur             = memoryAllocateZero(sizeof(*cur));
    cur->engine     = wwLwipEngineCurrent();
    cur->tunnel     = t;
    cur->packet_wid = packet_wid;
    cur->udp_flows  = ptc_udp_flow_map_t_with_capacity(64);

    assert(ptc_udp_flow_map_t_capacity(&cur->udp_flows) >= 64);

    if (netif_add_noaddr(&cur->netif, cur, interfaceInit, ip_input) == NULL)
    {
        ptc_udp_flow_map_t_drop(&cur->udp_flows);
        memoryFree(cur);
        return NULL;
    }

    ip4_addr_t addr;
    ip4_addr_t mask;
    ip4_addr_t gw;

    ip4_addr_set_loopback(&addr);
    ip4_addr_set_any(&mask);
    ip4_addr_set_any(&gw);
    netif_set_addr(&cur->netif, &addr, &mask, &gw);

    netif_set_up(&cur->netif);
    netif_set_link_up(&cur->netif);

    if (ptcCreateTcpListener(cur) != ERR_OK || ptcCreateUdpListener(cur) != ERR_OK)
    {
        ptcDestroyRouteContext(cur);
        return NULL;
    }

    /* A published route always has both wildcard listeners. */
    *slot = cur;

    return cur;
}

static err_t ptcCreateTcpListener(interface_route_context_t *route_ctx)
{
    assert(route_ctx->tcp_pcb == NULL);

    struct tcp_pcb *original_pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
    err_t           err          = ERR_OK;

    if (original_pcb == NULL)
    {
        return ERR_MEM;
    }

    err = tcp_bind_netif_checked(original_pcb, &route_ctx->netif);
    if (err != ERR_OK)
    {
        if (tcp_close(original_pcb) != ERR_OK)
        {
            tcp_abort(original_pcb);
        }
        return err;
    }

    err = tcp_bind(original_pcb, NULL, 0);
    if (err != ERR_OK)
    {
        if (tcp_close(original_pcb) != ERR_OK)
        {
            tcp_abort(original_pcb);
        }
        return err;
    }

    struct tcp_pcb *listener_pcb = tcp_listen_with_backlog_and_err(original_pcb, TCP_DEFAULT_LISTEN_BACKLOG, &err);
    if (listener_pcb == NULL || err != ERR_OK)
    {
        struct tcp_pcb *failed_pcb = listener_pcb != NULL ? listener_pcb : original_pcb;
        if (tcp_close(failed_pcb) != ERR_OK)
        {
            tcp_abort(failed_pcb);
        }
        return err != ERR_OK ? err : ERR_MEM;
    }

    route_ctx->tcp_pcb = listener_pcb;
    tcp_arg(listener_pcb, route_ctx);
    tcp_accept(listener_pcb, lwipThreadPtcTcpAccptCallback);

    return ERR_OK;
}

static err_t ptcCreateUdpListener(interface_route_context_t *route_ctx)
{
    assert(route_ctx->udp_pcb == NULL);

    struct udp_pcb *pcb = udp_new_ip_type(IPADDR_TYPE_ANY);
    err_t           err;

    if (pcb == NULL)
    {
        return ERR_MEM;
    }

    err = udp_bind_netif_checked(pcb, &route_ctx->netif);
    if (err != ERR_OK)
    {
        udp_remove(pcb);
        return err;
    }
    err = udp_bind(pcb, NULL, 0);
    if (err != ERR_OK)
    {
        udp_remove(pcb);
        return err;
    }

    route_ctx->udp_pcb = pcb;
    udp_recv(pcb, ptcUdpAccept, route_ctx);

    return ERR_OK;
}

err_t ptcNetifOutput(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr)
{
    discard ipaddr;

    interface_route_context_t *route_ctx  = netif->state;
    tunnel_t                  *t          = route_ctx->tunnel;
    wid_t                      packet_wid = route_ctx->packet_wid;
    ptc_tstate_t              *state      = tunnelGetState(t);

    assert(currentThreadOwnsWorker(packet_wid));
    assert(route_ctx->engine == wwLwipEngineCurrent());
    /* Owner cleanup can emit while removing protocol objects; the closed node
     * gate prevents publication to a neighbor that has already stopped. */
    if (UNLIKELY(ptcTunnelIsStopping(t) || ! quiescenceGateEnter(&state->output_gate)))
    {
        return ERR_IF;
    }

    if (UNLIKELY(ptcTunnelIsStopping(t)))
    {
        quiescenceGateLeave(&state->output_gate);
        return ERR_IF;
    }

    line_t *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), packet_wid);
    assert(packet_line != NULL && lineIsOnCurrentWorker(packet_line));
    buffer_pool_t *pool   = lineGetBufferPool(packet_line);
    const uint16_t length = p->tot_len;
    sbuf_t        *buf    = bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    if (UNLIKELY(pbufLargeCopyToPtr(p, sbufGetMutablePtr(buf)) != length))
    {
        lineReuseBuffer(packet_line, buf);
        quiescenceGateLeave(&state->output_gate);
        return ERR_BUF;
    }
    sbufSetLength(buf, length);

    const uint64_t captured_epoch = ptcPacketSourceEpoch(t, buf, true);
    if (state->source_epoch != NULL && UNLIKELY(captured_epoch == 0))
    {
        lineReuseBuffer(packet_line, buf);
        quiescenceGateLeave(&state->output_gate);
        return ERR_IF;
    }
    if (packettunnelCanEnqueueDownstreamInline(t, packet_line))
    {
        ptcEmitPacketBufferAdmitted(t, packet_line, buf);
        quiescenceGateLeave(&state->output_gate);
        return ERR_OK;
    }

    /* Arbitrary neighbours can reenter TCP input scratch. Queue the same sbuf;
     * synchronous refusal and foreign cancellation destroy it exactly once. */
    ptc_output_record_t *record = NULL;
    if (captured_epoch != 0 || lineHasPacketRoute(packet_line))
    {
        record        = memoryAllocateZero(sizeof(*record));
        record->epoch = captured_epoch;
        record->route = routingcontextSnapshot(&packet_line->routing_context);
    }
    const worker_message_submit_result_e queued =
        sendWorkerMessageForceQueueWithCleanup(packet_wid, ptcEmitPacketOnWorker, ptcEmitPacketCleanup, t, buf, record);
    quiescenceGateLeave(&state->output_gate);
    return queued == kWorkerMessageSubmitAccepted ? ERR_OK : ERR_MEM;
}
