#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"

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
    tunnelCloseFrom(ls->tunnel, ls->line);
    return false;
}

/* Keep a coalesced wire suffix in the bounded reader. Its complete
 * datagrams remain admitted through Pause. A later turn rechecks the
 * application association and its downstream queue capacity.
 * A downstream application handoff cannot reenter the carrier or deliver
 * reverse Finish until the enclosing callback returns. */
static void runInput(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls);

static void resumeInput(void *userdata)
{
    vlessclient_lstate_t *ls = userdata;
    if (ls->application_line && lineCanStartWork(ls->application_line, ls->tunnel))
        runInput(ls->tunnel, ls->line, ls);
}

static void continueInput(void *userdata)
{
    vlessclient_lstate_t *ls = userdata;
    line_t               *l           = ls->line;
    tunnel_t             *t           = ls->tunnel;
    line_t               *application = ls->application_line;
    if (! tunnelDispatchAdmitCallback(l, t) || ! application || ! tunnelDispatchAdmitCallback(application, t))
        return;
    if (tunnelPayloadBatchShouldYield(application, false, kVlessUdpBurst))
    {
        if (! tunnelContinueProducer(t, l, application, false, kVlessUdpBurst, &ls->input_ready, resumeInput, ls))
            tunnelCloseFrom(t, l);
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
            tunnelCloseFrom(t, l);
            return false;
        }
        if (response == kVlessHeaderIncomplete)
            return true;
    }

    /* Complete UDP frames drain through Pause, including after a worker yield. */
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
                return true;
            tunnelCloseFrom(t, l);
            return false;
        }
        sbuf_t *body = ls->kind == kVlessClientLineKindDirect ? bufferreaderTakeChunk(&ls->reader)
                                                              : vlessTakeUdpPacket(&ls->reader);
        if (body == NULL)
            break;
        tunnelPrevDownstreamPayload(t, application, body);
    }
    return true;
}

static void runInput(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls)
{
    line_t *application = ls->kind == kVlessClientLineKindUdpCarrier ? ls->application_line : l;
    if (! drainInput(t, l, application, ls) || ! settleInput(ls))
        return;
    if (application == l)
        vlessclientTryCompleteTcp(t, l, ls);
    else
        /* Later input waits in the queue, where the line's allowance slows
         * its producer. In the reader it would only fill the private limit. */
        tunnelInputHoldSet(&ls->input_hold, t, l, false, wloopDeferPending(&ls->input_wake));
}

void vlessclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVlessClientPhaseClosed ||
        (ls->kind == kVlessClientLineKindUdpCarrier && ! tunnelDispatchAdmitCallback(ls->application_line, t)))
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
        if (ls->kind == kVlessClientLineKindDirect)
            tunnelFailLine(t, l);
        else
            tunnelCloseFrom(t, l);
        return;
    }
    assert(! wloopDeferPending(&ls->input_wake) && ! tunnelFeedbackPending(&ls->input_ready));
    runInput(t, l, ls);
}
