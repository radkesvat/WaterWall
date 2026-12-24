#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_admission.h"

/* A yielded suffix and a partial datagram share the same charge limit. */
static void settleUdpInput(trojanclient_lstate_t *ls)
{
    if (bufferreaderSettle(&ls->reader, kTrojanClientMaxInputCharge))
        return;

    LOGW("TrojanClient: closing connection: retained input charge limit exceeded "
         "(retained_charge_bytes=%zu, limit_charge_bytes=%u)",
         bufferreaderCharge(&ls->reader),
         (unsigned) kTrojanClientMaxInputCharge);
    trojanclientCloseLine(ls->tunnel, ls->line, kTrojanClientCloseInternal);
}

/* Keep a coalesced wire suffix in the bounded reader. Its complete
 * datagrams remain admitted through Pause. A later turn waits for older
 * application deliveries. Only that wake needs to recheck both slots.
 * A downstream application handoff cannot reenter the carrier or deliver
 * reverse Finish until the enclosing callback returns. */
static void runInput(tunnel_t *t, line_t *l, trojanclient_lstate_t *ls);

static void continueInput(void *userdata)
{
    trojanclient_lstate_t *ls = userdata;
    line_t                *l  = ls->line;
    tunnel_t              *t  = ls->tunnel;
    if (! lineCanStartWork(l, t) || ! lineCanStartWork(ls->application_line, t))
        return;
    if (tunnelLinkedDeliveryPending(l, ls->application_line, false))
    {
        if (! tunnelAfterLinkedPayload(l, ls->application_line, false, &ls->input_ready, continueInput, ls))
            trojanclientCloseLine(t, l, kTrojanClientCloseInternal);
        return;
    }
    runInput(t, l, ls);
}

static void runInput(tunnel_t *t, line_t *l, trojanclient_lstate_t *ls)
{
    assert(ls->kind == kTrojanClientLineKindUdpCarrier);
    line_t *application = ls->application_line;
    const bool independent = tunnelDispatchCanStartBatch(l);
    /* A legal coalesced read can exceed the other line's entire
     * allowance. Yield between whole datagrams as well as by count. */
    const size_t initial   = bufferreaderLength(&ls->reader);
    unsigned remaining = kTrojanUdpBurst;
    for (;;)
    {
        if (bufferreaderLength(&ls->reader) != 0 &&
            (initial - bufferreaderLength(&ls->reader) >= kTunnelPayloadHandoffBytes || remaining-- == 0 ||
             tunnelPayloadBatchShouldYield(application, false, kTrojanUdpBurst)))
        {
            if (! wloopDefer(getCurrentWorkerLoop(), &ls->input_wake, continueInput, ls))
            {
                trojanclientCloseLine(t, l, kTrojanClientCloseInternal);
                return;
            }
            /* Leave later input in the queue, where the line's allowance slows its
             * producer. The reader would fill up and close the line. */
            tunnelBlockDownstreamPayload(t, l);
            settleUdpInput(ls);
            return;
        }
        const socks_address_result_t header = trojanclientReadUdpHeader(ls);
        if (UNLIKELY(header == kSocksAddressInvalid))
        {
            trojanclientCloseLine(t, l, kTrojanClientCloseInternal);
            return;
        }
        if (header == kSocksAddressNeedMore || ! bufferreaderBodyReady(&ls->reader, ls->body_length))
            break;
        sbuf_t *body = trojanclientExtractUdpBody(ls);
        /* Parser cursor and accounting are committed before any reentrant callback. */
        tunnelPrevDownstreamPayload(t, application, body);
        if (independent && tunnelLinkedDeliveryPending(l, application, false))
            remaining = 0;
    }
    tunnelUnblockDownstreamPayload(t, l);
    settleUdpInput(ls);
}

void trojanclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kTrojanClientPhaseClosed)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    assert(ls->kind != kTrojanClientLineKindUdpApplication);
    if (ls->kind == kTrojanClientLineKindDirect)
    {
        tunnelPrevDownstreamPayload(t, l, buf);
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
    if (wloopDeferPending(&ls->input_wake) || tunnelFeedbackPending(&ls->input_ready))
    {
        settleUdpInput(ls);
        return;
    }
    runInput(t, l, ls);
}
