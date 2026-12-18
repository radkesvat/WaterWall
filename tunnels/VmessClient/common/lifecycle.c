#include "internal.h"

static void setLineProtocol(line_t *l, uint8_t protocol)
{
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), protocol);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(l), protocol);
}

void vmessclientTunnelstateDestroy(vmessclient_tstate_t *ts)
{
    dnsPolicyDestroy(&ts->dns_policy);
    addresscontextReset(&ts->target_addr);
    memorySecureZero(&ts->key, sizeof(ts->key));
    memorySecureZero(ts->uuid, sizeof(ts->uuid));
    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}

void vmessclientStartUdpCarrier(tunnel_t *t, line_t *l, vmessclient_lstate_t *ls)
{
    line_t               *carrier    = lineCreateForTunnel(t, lineGetWID(l));
    vmessclient_lstate_t *carrier_ls = lineGetState(carrier, t);
    vmessclientLinestateInitialize(carrier_ls, carrier);
    carrier_ls->tunnel           = t;
    carrier_ls->kind             = kVmessClientLineKindUdpCarrier;
    carrier_ls->application_line = l;
    carrier_ls->packet_target    = ls->packet_target;
    vmessclientCountLine(carrier_ls);
    addresscontextCopy(&carrier_ls->target_addr, &ls->target_addr);
    setLineProtocol(carrier, IP_PROTO_TCP);
    ls->carrier_line = carrier;
    vmessclientStartNext(t, carrier);
}

static sbuf_t *termination(line_t *l, vmessclient_lstate_t *ls)
{
    vmessclient_tstate_t *ts = tunnelGetState(ls->tunnel);
    if (! ts->send_termination || ! ls->request_sent || ls->output_crypto.ended)
        return NULL;
    buffer_pool_t   *pool    = lineGetBufferPool(l);
    const size_t     capacity = vmessBodyMaxOverhead(ts->security, ts->options);
    sbuf_t          *frame    = bufferpoolGetBestFit(pool, capacity, bufferpoolGetLargeBufferPadding(pool));
    uint32_t         ordinal = ls->output_crypto.counter;
    size_t           length  = 0;
    wcrypto_status_t status  = vmessBodySeal(
        &ls->output_crypto, NULL, 0, true, sbufGetMutablePtr(frame), sbufGetWritableCapacity(frame), &length);
    if (status != kWCryptoOk || length == 0)
    {
        lineReuseBuffer(l, frame);
        return NULL;
    }
    sbufSetLength(frame, length);
    atomicAddU64Explicit(&ts->stats.tx_wire_bytes, length, memory_order_relaxed);
    if (! ls->output_crypto.raw)
        atomicIncU64Relaxed(&ts->stats.tx_records);
    if (ls->output_crypto.security != VMESS_SECURITY_NONE && ts->counter_policy == kVmessCounterWrap &&
        ordinal == UINT16_MAX)
        atomicIncU64Relaxed(&ts->stats.tx_wraps);
    return frame;
}

/* A queued peer Init still needs its prepared state. Break both links before
 * requesting peer cleanup, leaving its slot intact until its own dispatch.
 * An earlier received Finish can take over that cleanup. */
void vmessclientCleanup(tunnel_t *t, line_t *l)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    line_t *peer             = ls->kind == kVmessClientLineKindUdpApplication ? ls->carrier_line : ls->application_line;
    if (peer != NULL)
    {
        vmessclient_lstate_t *other = lineGetState(peer, t);
        other->application_line = other->carrier_line = NULL;
        other->phase                                  = kVmessClientPhaseClosed;
        ls->application_line = ls->carrier_line = NULL;
        tunnelCloseFrom(t, peer, vmessclientCleanup);
    }
    vmessclientLinestateDestroy(ls);
}

void vmessclientCloseLine(tunnel_t *t, line_t *l, vmessclient_close_origin_t origin)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    const bool            direct = ls->kind == kVmessClientLineKindDirect;
    assert(ls->kind != kVmessClientLineKindUdpCarrier || origin != kVmessClientCloseFromPrev);
    assert(ls->kind != kVmessClientLineKindUdpApplication || origin != kVmessClientCloseFromNext);

    if (ls->phase != kVmessClientPhaseClosed)
    {
        line_t               *wire    = ls->kind == kVmessClientLineKindUdpApplication ? ls->carrier_line : l;
        vmessclient_lstate_t *carrier = lineGetState(wire, t);
        vmessclientSetReason(carrier, kVmessClientReasonNormalClose);
        /* Publish the last write before handing off either slot. No new
         * application data may follow it, even on a nested same-line send. */
        carrier->phase = kVmessClientPhaseClosed;
        if (carrier->application_line != NULL)
        {
            vmessclient_lstate_t *application = lineGetState(carrier->application_line, t);
            application->phase                = kVmessClientPhaseClosed;
        }
        if (origin != kVmessClientCloseFromNext)
        {
            sbuf_t *final = termination(wire, carrier);
            if (final != NULL)
                tunnelNextUpStreamPayload(t, wire, final);
        }
    }

    if (origin == kVmessClientCloseInternal)
    {
        /* The timer or parser wake hands off its final record before
         * reverse Finish can enter the carrier. */
        tunnelCloseFrom(t, l, vmessclientCleanup);
        return;
    }
    vmessclientCleanup(t, l);
    if (! direct)
        return;
    if (origin == kVmessClientCloseFromPrev)
        tunnelNextUpStreamFinish(t, l);
    else
        tunnelPrevDownStreamFinish(t, l);
}
