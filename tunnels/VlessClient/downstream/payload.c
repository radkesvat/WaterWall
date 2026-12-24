#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_admission.h"

/* A successful admission transfers buf to the reader. Refusal leaves it with the caller. */
static bool admitInput(vlessclient_lstate_t *ls, sbuf_t *buf)
{
    const size_t limit =
        ls->kind == kVlessClientLineKindDirect ? kVlessClientMaxTcpWireBytes : kVlessClientMaxUdpBufferedBytes;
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

/* A yielded suffix and a partial datagram share the same charge limit. */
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

/* Keep a coalesced wire suffix in the bounded reader. Its complete
 * datagrams remain admitted through Pause. A later turn waits for older
 * application deliveries. Only that wake needs to recheck both slots.
 * A downstream application handoff cannot reenter the carrier or deliver
 * reverse Finish until the enclosing callback returns. */
static void runInput(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls);

static void continueInput(void *userdata)
{
    vlessclient_lstate_t *ls = userdata;
    line_t               *l  = ls->line;
    tunnel_t             *t  = ls->tunnel;
    if (! lineCanStartWork(l, t) || ! lineCanStartWork(ls->application_line, t))
        return;
    if (tunnelLinkedDeliveryPending(l, ls->application_line, false))
    {
        if (! tunnelAfterLinkedPayload(l, ls->application_line, false, &ls->input_ready, continueInput, ls))
            vlessclientCloseLine(t, l, kVlessClientCloseInternal);
        return;
    }
    runInput(t, l, ls);
}

static bool drainInput(tunnel_t *t, line_t *l, line_t *application, vlessclient_lstate_t *ls)
{
    if (! ls->response_complete)
    {
        const vless_header_result_t response = vlessclientReadResponse(ls);
        if (UNLIKELY(response == kVlessHeaderInvalid))
        {
            vlessclientCloseLine(t, l, kVlessClientCloseInternal);
            return false;
        }
        if (response == kVlessHeaderIncomplete)
            return true;
    }

    /* Complete UDP frames drain through Pause, including after a worker yield. */
    const bool independent = application != l && tunnelDispatchCanStartBatch(l);
    /* A legal coalesced read can exceed the other line's entire
     * allowance. Yield between whole datagrams as well as by count. */
    const size_t initial   = bufferreaderLength(&ls->reader);
    unsigned remaining = kVlessUdpBurst;
    for (;;)
    {
        if (application != l && bufferreaderLength(&ls->reader) != 0 &&
            (initial - bufferreaderLength(&ls->reader) >= kTunnelPayloadHandoffBytes || remaining-- == 0 ||
             tunnelPayloadBatchShouldYield(application, false, kVlessUdpBurst)))
        {
            if (wloopDefer(getCurrentWorkerLoop(), &ls->input_wake, continueInput, ls))
            {
                /* Leave later input in the queue, where the line's allowance slows its
                 * producer. The reader would fill up and close the line. */
                tunnelBlockDownstreamPayload(t, l);
                return true;
            }
            vlessclientCloseLine(t, l, kVlessClientCloseInternal);
            return false;
        }
        sbuf_t *body = ls->kind == kVlessClientLineKindDirect ? bufferreaderTakeChunk(&ls->reader)
                                                              : vlessTakeUdpPacket(&ls->reader);
        if (body == NULL)
            break;
        tunnelPrevDownstreamPayload(t, application, body);
        if (independent && tunnelLinkedDeliveryPending(l, application, false))
            remaining = 0;
    }
    tunnelUnblockDownstreamPayload(t, l);
    return true;
}

static void runInput(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls)
{
    line_t *application = ls->kind == kVlessClientLineKindUdpCarrier ? ls->application_line : l;
    if (drainInput(t, l, application, ls) && settleInput(ls))
        vlessclientTryCompleteTcp(t, l, ls);
}

void vlessclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVlessClientPhaseClosed)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    assert(ls->kind != kVlessClientLineKindUdpApplication);
    if (ls->kind == kVlessClientLineKindDirect && ls->response_complete)
    {
        tunnelPrevDownstreamPayload(t, l, buf);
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
    if (wloopDeferPending(&ls->input_wake) || tunnelFeedbackPending(&ls->input_ready))
    {
        discard settleInput(ls);
        return;
    }

    runInput(t, l, ls);
}
