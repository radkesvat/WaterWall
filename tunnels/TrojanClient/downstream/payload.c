#include "ProxyClientCommon/udp_progress.h"
#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"

/* A yielded suffix and a partial datagram share the same charge limit. */
static void settleUdpInput(trojanclient_lstate_t *ls)
{
    if (bufferreaderSettle(&ls->reader, kTrojanClientMaxInputCharge))
        return;

    LOGW("TrojanClient: closing connection: retained input charge limit exceeded "
         "(retained_charge_bytes=%zu, limit_charge_bytes=%u)",
         bufferreaderCharge(&ls->reader),
         (unsigned) kTrojanClientMaxInputCharge);
    tunnelCloseFrom(ls->tunnel, ls->line);
}

/* Keep a coalesced wire suffix in the bounded reader. Its complete
 * datagrams remain admitted through Pause. A later turn rechecks the
 * application association and its downstream queue capacity.
 * A downstream application handoff cannot reenter the carrier or deliver
 * reverse Finish until the enclosing callback returns. */
static void runInput(tunnel_t *t, line_t *l, trojanclient_lstate_t *ls);

static void continueInput(void *userdata)
{
    trojanclient_lstate_t *ls = userdata;
    line_t                *l           = ls->line;
    tunnel_t              *t           = ls->tunnel;
    line_t                *application = ls->application_line;
    if (! tunnelDispatchAdmitCallback(l, t) || ! application || ! tunnelDispatchAdmitCallback(application, t))
        return;
    if (tunnelPayloadBatchShouldYield(application, false, kTrojanUdpBurst))
    {
        if (! tunnelNotifyCapacity(t, application, false, false, kTrojanUdpBurst))
            tunnelCloseFrom(t, l);
        return;
    }
    runInput(t, l, ls);
}

static void runInput(tunnel_t *t, line_t *l, trojanclient_lstate_t *ls)
{
    assert(ls->kind == kTrojanClientLineKindUdpCarrier);
    line_t *application = ls->application_line;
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
                tunnelCloseFrom(t, l);
                return;
            }
            break;
        }
        const socks_address_result_t header = trojanclientReadUdpHeader(ls);
        if (UNLIKELY(header == kSocksAddressInvalid))
        {
            tunnelCloseFrom(t, l);
            return;
        }
        if (header == kSocksAddressNeedMore || ! bufferreaderBodyReady(&ls->reader, ls->body_length))
            break;
        sbuf_t *body = trojanclientExtractUdpBody(ls);
        /* Parser cursor and accounting are committed before any reentrant callback. */
        tunnelPrevDownstreamPayload(t, application, body);
    }
    settleUdpInput(ls);
}

void trojanclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kTrojanClientPhaseClosed ||
        (ls->kind == kTrojanClientLineKindUdpCarrier && ! tunnelDispatchAdmitCallback(ls->application_line, t)))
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
        tunnelCloseFrom(t, l);
        return;
    }
    if (wloopDeferPending(&ls->input_wake) || proxyClientInputPending(t, l, ls->application_line))
    {
        settleUdpInput(ls);
        return;
    }
    runInput(t, l, ls);
}

void trojanclientProgress(tunnel_t *t, line_t *line)
{
    trojanclient_lstate_t *ls = lineGetState(line, t);
    if (ls->carrier_line)
    {
        proxyClientApplicationProgress(t, line, ls->carrier_line);
        return;
    }
    if (! ls->application_line)
        return;
    pairedPressureProgress(t, line, ls->application_line, true);
    if (tunnelNotified(t, line, true, kNotifyPressure) && firstPayloadWindowIsDue(&ls->first_payload))
        trojanclientSendIdleHeader(ls);
    if (tunnelNotified(t, line, false, kNotifyTurn))
        continueInput(ls);
}
