#include "internal.h"
#include "loggers/network_logger.h"

/* A successful admission transfers buf to the reader. Refusal leaves it with the caller. */
static bool admitInput(vlessclient_lstate_t *ls, sbuf_t *buf)
{
    size_t limit = kVlessClientMaxUdpBufferedBytes;
    if (ls->kind == kVlessClientLineKindDirect)
    {
        limit = ls->response_complete ? kVlessClientMaxOrderBytes : kVlessClientMaxTcpWireBytes;
        /* Only reentrant TCP body input waits in the ordering queue. */
        if (ls->response_complete)
        {
            const size_t charge = bufferreaderCharge(&ls->reader);
            if (UNLIKELY(charge > kVlessClientMaxOrderCharge ||
                         sbufGetQueueCharge(buf) > kVlessClientMaxOrderCharge - charge))
            {
                LOGW("VlessClient: closing connection: receive input admission refused: storage charge limit exceeded "
                     "(retained_charge_bytes=%zu, incoming_charge_bytes=%zu, charge_limit_bytes=%u, "
                     "retained_bytes=%zu, incoming_bytes=%zu)",
                     charge,
                     sbufGetQueueCharge(buf),
                     (unsigned) kVlessClientMaxOrderCharge,
                     bufferreaderLength(&ls->reader),
                     sbufGetLength(buf));
                return false;
            }
        }
    }
    if (bufferreaderTryPush(&ls->reader, &buf, limit))
        return true;

    const size_t retained   = bufferreaderLength(&ls->reader);
    const size_t incoming   = sbufGetLength(buf);
    const bool   byte_limit = retained > limit || incoming > limit - retained;
    LOGW("VlessClient: closing connection: receive input admission refused: %s "
         "(retained_bytes=%zu, incoming_bytes=%zu, byte_limit=%zu, retained_charge_bytes=%zu, "
         "incoming_charge_bytes=%zu)",
         byte_limit ? "byte limit exceeded" : "queue admission failed",
         retained,
         incoming,
         limit,
         bufferreaderCharge(&ls->reader),
         sbufGetQueueCharge(buf));
    return false;
}

/* Nested input must settle before returning to the outer parser. Otherwise
 * complete frames drain first and only the incomplete suffix needs settlement. */
static bool settleInput(vlessclient_lstate_t *ls)
{
    if (ls->kind == kVlessClientLineKindDirect || bufferreaderSettle(&ls->reader, kVlessClientMaxInputCharge))
        return true;

    LOGW("VlessClient: closing connection: retained input charge limit exceeded "
         "(retained_charge_bytes=%zu, limit_charge_bytes=%u)",
         bufferreaderCharge(&ls->reader),
         (unsigned) kVlessClientMaxInputCharge);
    vlessclientCloseLine(ls->tunnel, ls->line, kVlessClientCloseInternal);
    return false;
}

static void drainInput(tunnel_t *t, line_t *l, line_t *application, vlessclient_lstate_t *ls)
{
    if (! ls->response_complete)
    {
        const vless_header_result_t response = vlessclientReadResponse(ls);
        if (UNLIKELY(response == kVlessHeaderInvalid))
        {
            vlessclientCloseLine(t, l, kVlessClientCloseInternal);
            return;
        }
        if (response == kVlessHeaderIncomplete)
            return;
    }

    /* Commit each body before calling out. Nested input follows older bytes
     * in this same FIFO and all complete frames drain through Pause. */
    while (vlessclientAssociationAlive(t, l, application))
    {
        sbuf_t *body = ls->kind == kVlessClientLineKindDirect ? bufferreaderTakeChunk(&ls->reader)
                                                              : vlessTakeUdpPacket(&ls->reader);
        if (body == NULL)
            return;
        tunnelPrevDownStreamPayload(t, application, body);
    }
}

void vlessclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->phase != kVlessClientPhaseClosed);
    assert(ls->kind != kVlessClientLineKindUdpApplication);
    if (ls->kind == kVlessClientLineKindDirect && ls->response_complete && ! ls->receiving)
    {
        tunnelPrevDownStreamPayload(t, l, buf);
        return;
    }
    if (UNLIKELY(sbufGetLength(buf) == 0))
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (UNLIKELY(! admitInput(ls, buf)))
    {
        lineReuseBuffer(l, buf);
        vlessclientCloseLine(t, l, kVlessClientCloseInternal);
        return;
    }
    if (ls->receiving)
    {
        discard settleInput(ls);
        return;
    }

    line_t *application = ls->kind == kVlessClientLineKindUdpCarrier ? ls->application_line : l;
    lineRef(l);
    if (application != l)
        lineRef(application);
    ls->receiving = true;
    drainInput(t, l, application, ls);
    if (vlessclientAssociationAlive(t, l, application) && settleInput(ls))
    {
        ls->receiving = false;
        vlessclientTryBypass(t, l, ls);
    }
    if (application != l)
        lineUnref(application);
    lineUnref(l);
}
