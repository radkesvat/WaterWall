/* The first logger header selects the log for this file. */
#include "loggers/network_logger.h"

#include "loggers/log_rate_limiter.h"
#include "node_builder/config_policy.h"
#include "objects/node.h"
#include "tunnel_dispatch_internal.h"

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

/* One line per second and worker. A flood ends many connections. */
static bool dropIsReported(const line_t *line, log_rate_limiter_report_t *report)
{
    worker_t *worker = dispatchWorker(line);
    if (line->aborting || ! lineIsAlive(line) || ! dispatchAdmitsNormal(worker))
        return false;
    *report = logRateLimiterRecordImmediate(&worker->dispatch.drops, 1000);
    return report->should_log;
}

static const char *nodeName(const tunnel_t *t)
{
    const node_t *node = t->node;
    return configPolicyDiagnostic(node != NULL && node->name != NULL ? node->name : "<internal>");
}

/* No tunnel sees why WW ends its line, so WW reports it. Without a reason,
 * the charge tells whether a limit or the owner of the budget refused it. */
void dispatchRefuseInput(line_t *line, const tunnel_t *at, bool upstream, size_t charge, const char *reason)
{
    log_rate_limiter_report_t report;
    if (dropIsReported(line, &report))
    {
        const line_direction_t *dir    = &line->directions[upstream];
        const size_t            held   = dir->data.charge;
        const size_t            used   = bufferbudgetGetUsage(dir->budget).charge;
        const size_t            shared = bufferbudgetGetLimits(dir->budget).charge;
        const size_t            limit  = min(dir->ceiling, shared);
        if (! reason)
            reason = charge <= limit - held && charge <= shared - used ? kOwnerRefusal : kLimitRefusal;
        LOGW("Dispatch: dropping a connection: %s (node=%s, direction=%s, new_bytes=%zu, held_bytes=%zu, "
             "line_limit_bytes=%zu, budget_used_bytes=%zu, budget_limit_bytes=%zu, waiting_events=%u, dropped=%llu, "
             "total_dropped=%llu, worker=%u)",
             reason,
             nodeName(at),
             upstream ? "upstream" : "downstream",
             charge,
             held,
             limit,
             used,
             shared,
             (unsigned) line->backlog_count,
             (unsigned long long) report.events,
             (unsigned long long) report.total,
             (unsigned) lineGetWID(line));
    }
    dispatchAbort(line);
}

void dispatchExpireClose(line_t *line)
{
    log_rate_limiter_report_t report;
    if (dropIsReported(line, &report))
        LOGW("Dispatch: dropping a connection: line-close-timeout-ms passed before it could finish (created_by=%s, "
             "dropped=%llu, total_dropped=%llu, worker=%u)",
             nodeName(line->creator),
             (unsigned long long) report.events,
             (unsigned long long) report.total,
             (unsigned) lineGetWID(line));
    dispatchAbort(line);
}
