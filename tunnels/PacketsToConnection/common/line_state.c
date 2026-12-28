#include "structure.h"

#include "loggers/network_logger.h"

/* UDP allocates its ingress queue only while waiting for delivery. */
void ptcLinestateInitialize(ptc_lstate_t *ls, tunnel_t *t, line_t *l, ptc_line_kind_t kind, void *pcb)
{
    lineRef(l);

    lineZeroState(ls, sizeof(*ls));
    ls->tunnel = t;
    ls->line   = l;
    ls->engine = wwLwipEngineCurrent();
    assert(ls->engine != NULL && currentThreadOwnsWorker(lineGetWID(l)));
    ls->kind   = (uint8_t) kind;

    if (kind == kPtcLineKindTcp)
    {
        ls->tcp_pcb   = pcb;
        ls->ack_queue = sbuf_ack_queue_t_init();

        const bool reserved = sbuf_ack_queue_t_reserve(&ls->ack_queue, kPtcAckQueueCapacity);
        assert(reserved);
        discard reserved;
    }
    else if (kind == kPtcLineKindUdp)
    {
        ls->udp_pcb = pcb;
    }

    ptcOwnedLineRegister(ls);
}

/*
 * Dropping the queue removes every remaining record at once, so the retained
 * byte counter is reconciled here rather than per record. It must reach exactly
 * zero: any residue means a record entered without being counted, or left
 * without being subtracted.
 */
static void ptcReleaseAckQueue(ptc_lstate_t *ls)
{
    c_foreach(i, sbuf_ack_queue_t, ls->ack_queue)
    {
        assert(ls->pending_bytes >= (*i.ref).total);
        ls->pending_bytes -= (*i.ref).total;
    }

    sbuf_ack_queue_t_drop(&ls->ack_queue);
    assert(ls->pending_bytes == 0);
    ls->pending_bytes = 0;
}

void ptcLinestateDestroy(ptc_lstate_t *ls)
{
    wid_t          wid  = lineGetWID(ls->line);
    line_t        *l    = ls->line;
    buffer_pool_t *pool = getWorkerBufferPool(wid);

    udpIngressDrop(&ls->udp_ingress, l, ls->tunnel);
    wwLwipBridgeCancelCredit(&ls->receive_credit, ls->line);
    ptcCancelUdpIdleTimer(ls);
    ptcOwnedLineUnregister(ls);

    if (ls->kind == kPtcLineKindTcp)
    {
        if (ls->rx_delivery != NULL)
        {
            bufferpoolReuseBuffer(pool, ls->rx_delivery);
            ls->rx_delivery = NULL;
        }
        ptcReleaseAckQueue(ls);
    }

#ifdef DEBUG
    assert(ls->tcp_pcb == NULL);
    assert(ls->udp_pcb == NULL);
    assert(ls->route_ctx == NULL);
#endif

    lineZeroState(ls, sizeof(*ls));
    lineUnref(l);
}
