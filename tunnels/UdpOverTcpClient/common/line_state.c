#include "structure.h"

#include "loggers/network_logger.h"

void udpovertcpclientLinestateInitialize(udpovertcpclient_lstate_t *ls, buffer_pool_t *pool, bool splice_output)
{
    spliceframereaderInit(&ls->input, pool, kHeaderSize, 0, kReadChargeLimit, splice_output);
    ls->size_drop_log       = (log_rate_limiter_t) {0};
    ls->last_rejected_bytes = 0;
}

void udpovertcpclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard                         reason;
    udpovertcpclient_lstate_t      *ls     = lineGetState(l, t);
    const log_rate_limiter_report_t report = logRateLimiterFlush(&ls->size_drop_log);
    if (report.should_log)
        LOGW("UdpOverTcpClient: dropped datagrams with unsupported payload size at line close "
             "(drops=%" PRIu64 ", total_drops=%" PRIu64 ", last_payload_bytes=%zu, max_payload_bytes=%u)",
             report.events,
             report.total,
             ls->last_rejected_bytes,
             (unsigned) kMaxAllowedUDPPacketLength);
    spliceframereaderDestroy(&ls->input);
    lineZeroState(ls, sizeof(*ls));
}

void udpovertcpclientLogSizeDrop(udpovertcpclient_lstate_t *ls, size_t length)
{
    ls->last_rejected_bytes = length;
    /* One datagram callback per packet can otherwise flood logs on an oversized producer. */
    const log_rate_limiter_report_t report = logRateLimiterRecordImmediate(&ls->size_drop_log, 5000);
    if (report.should_log)
        LOGW("UdpOverTcpClient: dropping datagrams: unsupported payload size "
             "(drops=%" PRIu64 ", total_drops=%" PRIu64 ", last_payload_bytes=%zu, max_payload_bytes=%u)",
             report.events,
             report.total,
             length,
             (unsigned) kMaxAllowedUDPPacketLength);
}
