#include "structure.h"

#include "loggers/network_logger.h"

static void logQueueOverflow(tcpconnector_lstate_t *ls, size_t incoming_bytes, bool charge_known,
                             size_t incoming_charge)
{
    const buffer_budget_cost_t used = awqGetUsage(&ls->write_queue);
    if (charge_known)
        LOGE("TcpConnector: closing connection: write retention admission refused "
             "(fd=%d, retained_bytes=%zu, incoming_bytes=%zu, byte_limit=%u, "
             "retained_charge_bytes=%zu, incoming_charge_bytes=%zu, charge_limit_bytes=%u)",
             wioGetFD(ls->io),
             used.bytes,
             incoming_bytes,
             (unsigned) kAwqMaxRetained,
             used.charge,
             incoming_charge,
             (unsigned) kAwqMaxRetained);
    else
        LOGE("TcpConnector: closing connection: incoming write allocation charge is unrepresentable "
             "(fd=%d, incoming_bytes=%zu)",
             wioGetFD(ls->io),
             incoming_bytes);
}

void tcpconnectorTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tcpconnector_tstate_t *ts = tunnelGetState(t);
    tcpconnector_lstate_t *ls = lineGetState(l, t);

    tcpconnectorApplyReadPreference(ls);
    awqRefreshPending(&ls->write_queue, wioGetWriteBufSize(ls->io));
    const size_t incoming_bytes  = sbufGetLength(buf);
    size_t       incoming_charge = 0;
    const bool   charge_known    = sbufTryGetQueueCharge(buf, &incoming_charge);
    switch (awqAdmit(&ls->write_queue, lineGetBufferPool(l), &buf))
    {
    case kAwqOverflow:
        logQueueOverflow(ls, incoming_bytes, charge_known, incoming_charge);
        tcpconnectorInitiateClose(t, l);
        return;
    case kAwqQueuedPause:
        tunnelPrevDownStreamPause(t, l);
        return;
    case kAwqQueued:
    case kAwqConsumed:
        return;
    case kAwqWriteNow:
        break;
    }

    const awq_write_result_t result = tcpAdapterWrite(ls->io, &ls->write_queue, buf);
    if (UNLIKELY(result == kAwqWriteFailed))
        return;
    localidletableKeepIdleItemForAtleast(tcpconnectorGetLineIdleTable(ts, l), ls->idle_handle, kReadWriteTimeoutMs);
    if (result == kAwqWriteBlocked)
    {
        const bool notify = awqTakePause(&ls->write_queue);
        wioSetCallBackWrite(ls->io, tcpconnectorOnWriteComplete);
        if (notify)
            tunnelPrevDownStreamPause(t, l);
    }
}
