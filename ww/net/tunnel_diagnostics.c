#include "tunnel.h"

#include "loggers/network_logger.h"
#include "node_builder/config_policy.h"
#include "objects/node.h"
#include "tunnel_dispatch_internal.h"

void dispatchReportPacketQueues(const worker_t *worker)
{
    for (unsigned up = 0; up < 2; ++up)
    {
        const packet_queue_stats_t *stats = &worker->dispatch.packet_queues[up];
        assert(! stats->count && ! stats->charge);
        if ((stats->peak_count || stats->drops) && getNetworkLogger())
            loggerPrint(getNetworkLogger(),
                        LOG_LEVEL_INFO,
                        "Packet dispatch worker=%u direction=%s peak_packets=%zu peak_charge_bytes=%zu "
                        "dropped_packets=%" PRIu64,
                        (unsigned) worker->wid,
                        up ? "upstream" : "downstream",
                        stats->peak_count,
                        stats->peak_charge,
                        stats->drops);
    }
}

void dispatchRecordFailure(line_t *line, tunnel_t *source, line_failure_t cause, line_failure_direction_t direction,
                           int error)
{
    assert(lineIsOnCurrentWorker(line) && lineIsAlive(line) && ! line->is_packet_line);
    assert(cause > kLineFailureNone && cause < kLineFailureCount);
    if (line->failure.cause != kLineFailureNone)
        return;
    const line_direction_t *up = &line->directions[true], *down = &line->directions[false];
    line->failure = (line_failure_info_t) {
        .cause           = cause,
        .slot            = source ? source->chain_index : UINT16_MAX,
        .direction       = direction,
        .error           = error,
        .queued_bytes    = up->queued.bytes + down->queued.bytes,
        .retained_charge = up->data.charge + down->data.charge,
    };
}

static const char *failureName(line_failure_t cause)
{
    static const char *const names[] = {
        [kLineFailureNone]           = "none",
        [kLineFailureUnspecified]    = "unspecified",
        [kLineFailureDns]            = "dns",
        [kLineFailureSetup]          = "setup",
        [kLineFailureConnect]        = "connect",
        [kLineFailureConnectTimeout] = "connect-timeout",
        [kLineFailureTransport]      = "transport",
        [kLineFailureIdleTimeout]    = "idle-timeout",
        [kLineFailureProtocol]       = "protocol",
        [kLineFailurePolicy]         = "policy",
        [kLineFailureDelivery]       = "delivery",
        [kLineFailureCapacity]       = "capacity",
        [kLineFailureCloseDeadline]  = "close-deadline",
        [kLineFailureMisuse]         = "misuse",
        [kLineFailureShutdown]       = "shutdown",
    };
    static_assert(sizeof(names) / sizeof(*names) == kLineFailureCount, "Name each line failure");
    return names[cause];
}

/* After the last participant and lifetime hold leave, the outcome is
 * final. Count once, even when several independent owners requested Abort.
 * The logger can allocate or block, so keep it out of cancellation. */
void dispatchCountFailure(worker_t *worker, const line_t *line)
{
    const line_failure_info_t *info   = &line->failure;
    line_failure_bucket_t     *bucket = &worker->dispatch.failures[info->cause];
    if (line->aborting && bucket->aborts != UINT64_MAX)
        ++bucket->aborts;
    const log_rate_limiter_report_t report =
        logRateLimiterRecordImmediateAt(&bucket->rate, 1000, wloopNowMonotonicMS(worker->loop));
    if (! report.should_log || ! dispatchAdmitsNormal(worker) || ! getNetworkLogger())
        return;

    const char *source = "dispatcher";
    if (info->slot != UINT16_MAX)
    {
        const node_t *node = line->creator->chain->tunnels.tuns[info->slot]->node;
        source = configPolicyDiagnostic(node && node->name ? node->name : node && node->type ? node->type : "internal");
    }
    const size_t length = min(stringLength(source), sizeof(bucket->source) - 1);
    memoryCopy(bucket->source, source, length);
    bucket->source[length]           = '\0';
    bucket->sample                   = *info;
    worker->dispatch.report_failures = true;
    dispatchRequestBoundary(worker);
}

/* The outer worker boundary has finished settling the Abort queue. */
void dispatchReportFailures(worker_t *worker)
{
    worker->dispatch.report_failures = false;
    for (unsigned i = 1; i < kLineFailureCount; ++i)
    {
        line_failure_bucket_t    *bucket = &worker->dispatch.failures[i];
        const line_failure_info_t info   = bucket->sample;
        if (info.cause == kLineFailureNone)
            continue;
        bucket->sample.cause  = kLineFailureNone;
        const char *direction = info.direction == kLineFailureUpload     ? "upstream"
                                : info.direction == kLineFailureDownload ? "downstream"
                                                                         : "none";
        const bool  aborted   = info.abort_cause != kLineFailureNone;
        loggerPrint(getNetworkLogger(),
                    aborted && info.abort_cause != kLineFailureShutdown ? LOG_LEVEL_WARN : LOG_LEVEL_DEBUG,
                    "Line %s worker=%u source=%s slot=%d cause=%s abort=%s direction=%s error=%d "
                    "queued_bytes=%zu retained_charge=%zu total=%" PRIu64 " aborted=%" PRIu64,
                    aborted ? "aborted" : "closed",
                    (unsigned) worker->wid,
                    bucket->source,
                    info.slot == UINT16_MAX ? -1 : (int) info.slot,
                    failureName(info.cause),
                    failureName(info.abort_cause),
                    direction,
                    info.error,
                    info.queued_bytes,
                    info.retained_charge,
                    bucket->rate.total,
                    bucket->aborts);
    }
}

static const char *lineTransportName(const address_context_t *destination, char *mixed, size_t capacity)
{
    if (destination->proto_icmp || destination->proto_packet)
    {
        snprintf(mixed,
                 capacity,
                 "%s%s%s%s%s",
                 destination->proto_tcp ? "TCP+" : "",
                 destination->proto_udp ? "UDP+" : "",
                 destination->proto_icmp ? "ICMP" : "",
                 destination->proto_icmp && destination->proto_packet ? "+" : "",
                 destination->proto_packet ? "packet" : "");
        return mixed;
    }
    if (destination->proto_tcp && destination->proto_udp)
        return addresscontextDestinationIsPinned(destination)
                   ? "both TCP and UDP (pinned destination requires exactly one)"
                   : "both TCP and UDP";
    if (destination->proto_tcp)
        return "TCP";
    if (destination->proto_udp)
        return "UDP";
    return "no transport";
}

void tunnelLogTransportRequirement(tunnel_t *t, const address_context_t *destination, const char *requirement)
{
    if (! atomicLogRateLimiterShouldLog(&t->transport_refusal_log, 1000))
        return;
    const node_t *node = t->node;
    const char   *type = node != NULL && node->type != NULL ? node->type : "Tunnel";
    const char   *name = node != NULL && node->name != NULL ? node->name : "<internal>";
    char          mixed[32];
    LOGW("%s '%s' refused line: requires %s, line specifies %s",
         configPolicyDiagnostic(type),
         configPolicyDiagnostic(name),
         requirement,
         lineTransportName(destination, mixed, sizeof(mixed)));
}

void tunnelLogTransportRefusal(tunnel_t *t, const address_context_t *destination, uint8_t allowed)
{
    assert(allowed != 0 && (allowed & ~kAddressContextTransportBoth) == 0);
    const char *requirement = allowed == kAddressContextTransportTcp   ? "TCP"
                              : allowed == kAddressContextTransportUdp ? "UDP"
                                                                       : "TCP or UDP";
    tunnelLogTransportRequirement(t, destination, requirement);
}
