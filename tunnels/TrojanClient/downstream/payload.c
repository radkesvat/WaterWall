#include "internal.h"
#include "loggers/network_logger.h"

/* Nested input settles before returning to the active parser. Otherwise
 * drain complete datagrams before settling the incomplete suffix. */
static bool settleUdpInput(trojanclient_lstate_t *ls)
{
    if (bufferreaderSettle(&ls->reader, kTrojanClientMaxInputCharge))
        return true;

    LOGW("TrojanClient: closing connection: retained input charge limit exceeded "
         "(retained_charge_bytes=%zu, limit_charge_bytes=%u)",
         bufferreaderCharge(&ls->reader),
         (unsigned) kTrojanClientMaxInputCharge);
    trojanclientCloseLine(ls->tunnel, ls->line, kTrojanClientCloseInternal);
    return false;
}

void trojanclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->phase != kTrojanClientPhaseClosed);
    assert(ls->kind != kTrojanClientLineKindUdpApplication);
    if (ls->kind == kTrojanClientLineKindDirect)
    {
        tunnelPrevDownStreamPayload(t, l, buf);
        return;
    }
    if (UNLIKELY(sbufGetLength(buf) == 0))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (UNLIKELY(! bufferreaderTryPush(&ls->reader, &buf, kTrojanClientMaxUdpBufferedBytes)))
    {
        LOGW("TrojanClient: closing connection: receive input admission refused "
             "(retained_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu, retained_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu)",
             bufferreaderLength(&ls->reader),
             sbufGetLength(buf),
             (size_t) kTrojanClientMaxUdpBufferedBytes,
             bufferreaderCharge(&ls->reader),
             sbufGetQueueCharge(buf));
        lineReuseBuffer(l, buf);
        trojanclientCloseLine(t, l, kTrojanClientCloseInternal);
        return;
    }
    if (ls->receiving)
    {
        discard settleUdpInput(ls);
        return;
    }
    assert(ls->kind == kTrojanClientLineKindUdpCarrier);
    line_t *application = ls->application_line;
    lineRef(l);
    lineRef(application);
    ls->receiving = true;
    /* A nested call appends behind older bytes. Drain all complete frames
     * through Pause. Closing either side destroys the owned carrier. */
    while (lineIsAlive(l))
    {
        const socks_address_result_t header = trojanclientReadUdpHeader(ls);
        if (UNLIKELY(header == kSocksAddressInvalid))
        {
            trojanclientCloseLine(t, l, kTrojanClientCloseInternal);
            break;
        }
        if (header == kSocksAddressNeedMore || ! bufferreaderBodyReady(&ls->reader, ls->body_length))
            break;
        sbuf_t *body = trojanclientExtractUdpBody(ls);
        /* Parser cursor and accounting are committed before any reentrant callback. */
        tunnelPrevDownStreamPayload(t, application, body);
    }
    if (lineIsAlive(l) && settleUdpInput(ls))
        ls->receiving = false;
    lineUnref(application);
    lineUnref(l);
}
