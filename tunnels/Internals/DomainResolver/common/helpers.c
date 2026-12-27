#include "structure.h"

#include "loggers/dns_logger.h"
#include "loggers/network_logger.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"

static const char *domainresolverCopyDomainForLog(const address_context_t *dest_ctx, char domain[256])
{
    if (! addresscontextIsDomain(dest_ctx))
    {
        return "<unknown>";
    }

    stringCopyN(domain, dest_ctx->domain, 256);
    return domain;
}

void domainresolverUpdateSourcePressure(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls     = lineGetState(l, t);
    assert(! ls->stream);
    const bool               paused = ls->pending_source_hold || ls->next_paused;
    if (ls->source_paused == paused)
        return;
    // Ownership, received permission and emitted state are all authoritative
    // before a source callback can admit nested input or finish the line.
    ls->source_paused = paused;
    if (paused)
        tunnelPrevDownstreamPause(t, l);
    else
        tunnelPrevDownstreamResume(t, l);
}

void domainresolverPrepareDatagrams(tunnel_t *resolver, line_t *line, address_context_t *initial_destination,
                                    bool capture_routes)
{
    domainresolver_lstate_t *ls      = lineGetState(line, resolver);
    ls->initial_datagram_destination = initial_destination;
    ls->capture_datagram_routes      = capture_routes;
}

const domainresolver_datagram_route_t *domainresolverCurrentDatagramRoute(tunnel_t *resolver, line_t *line)
{
    const domainresolver_lstate_t *ls = lineGetState(line, resolver);
    return ls->current_route;
}

static size_t datagramRouteCharge(const address_context_t *source, const address_context_t *destination)
{
    return sizeof(domainresolver_datagram_route_t) + addresscontextSnapshotNameBytes(source) +
           addresscontextSnapshotNameBytes(destination);
}

static domainresolver_datagram_route_t popDatagramRoute(domainresolver_lstate_t *ls)
{
    domainresolver_datagram_route_t route = domainresolver_route_queue_t_pull_front(&ls->routes);
    bufferbudgetReleaseCharge(&ls->pending_budget, datagramRouteCharge(&route.source, &route.destination));
    return route;
}

static void destroyDatagramRoute(domainresolver_datagram_route_t *route)
{
    addresscontextReset(&route->source);
    addresscontextReset(&route->destination);
}

void domainresolverDestroyPendingRoutes(domainresolver_lstate_t *ls)
{
    while (! domainresolver_route_queue_t_is_empty(&ls->routes))
    {
        domainresolver_datagram_route_t route = popDatagramRoute(ls);
        destroyDatagramRoute(&route);
    }
    domainresolver_route_queue_t_drop(&ls->routes);
}

/* Each pending write starts an independent traversal. Same-direction
 * input can still overflow the resolver while the connector borrows
 * this detached route. A direct DNS completion can also run Finish. */
static bool deliverPending(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls)
{
    sbuf_t *buf = bufferqueuePopFront(&ls->pending);
    const bool                      routed = ls->capture_datagram_routes;
    domainresolver_datagram_route_t route;
    if (routed)
    {
        route             = popDatagramRoute(ls);
        ls->current_route = &route;
    }
    tunnelNextUpstreamPayload(t, l, buf);
    const bool open = lineCanStartWork(l, t) && ls->phase == kDomainResolverPhaseOpen;
    if (routed)
    {
        if (open)
            ls->current_route = NULL;
        destroyDatagramRoute(&route);
    }
    return open;
}

static void openResolvedPath(tunnel_t *t, line_t *l);
static bool submitLookup(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls);

static void replayPending(void *userdata)
{
    domainresolver_replay_t             *replay = userdata;
    tunnel_t                            *t      = replay->resolver;
    line_t                              *l      = replay->line;
    const domainresolver_replay_action_t action = replay->action;
    domainresolver_lstate_t             *ls     = lineGetState(l, t);
    assert(ls->replay == replay);
    ls->replay = NULL;
    memoryFree(replay);
    /* Only the writable decision has already admitted this slot. A loop
     * wake can outlive the deadline while startup input holds Finish. */
    if (action == kDomainResolverAwaitReceiver || tunnelDispatchAdmitCallback(l, t))
    {
        /* A loop wake owns no line reference. A same-direction admission
         * failure can retire this slot during an independent replay. */
        lineRef(l);
        if (action == kDomainResolverSubmitLookup)
        {
            if (! submitLookup(t, l, ls))
                domainresolverCloseLine(t, l);
        }
        else if (action == kDomainResolverOpenResolved)
            openResolvedPath(t, l);
        else
            domainresolverDrainPending(t, l, true);
        lineUnref(l);
    }
}

static bool scheduleReplay(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls, domainresolver_replay_action_t action)
{
    assert(ls->replay == NULL);
    domainresolver_replay_t *replay = memoryAllocateZero(sizeof(*replay));
    replay->resolver                = t;
    replay->line                    = l;
    replay->action                  = action;
    ls->replay                      = replay;
    if (action == kDomainResolverAwaitReceiver
            ? tunnelDecide(t, l, true, kTunnelDecisionWritable, false, &replay->receiver, replayPending, replay)
            : wloopDefer(getWorkerLoop(lineGetWID(l)), &replay->wake, replayPending, replay))
        return true;
    domainresolverCloseLine(t, l);
    return false;
}

/* A DNS completion can arrive before an earlier worker turn drains. If
 * Init queues, switching to transparent forwarding would destroy its prepared settings.
 * Stay in Resolving with the FIFO intact until Init can run inline. */
static void openResolvedPath(tunnel_t *t, line_t *l)
{
    if (! tunnelDispatchCanStartBatch(l))
    {
        discard scheduleReplay(t, l, lineGetState(l, t), kDomainResolverOpenResolved);
        return;
    }
    domainresolverOpenPath(t, l, true);
}

static void openResolvedStream(void *userdata)
{
    tunnel_startup_t *startup = userdata;
    tunnel_t         *t       = startup->owner;
    line_t           *line    = startup->line;
    // A clean EOF can leave accepted uploads ahead of Finish. With no
    // such input, the closing source no longer needs a connection.
    if (tunnelCanSend(t, line, false) || tunnelReceiverPayloadPending(t, line, true))
        domainresolverOpenPath(t, line, true);
}

static void releaseResolvedStream(void *userdata)
{
    tunnel_startup_t *startup = userdata;
    if (! tunnelStartupOpen(startup, true))
        domainresolverCloseLine(startup->owner, startup->line);
}

void domainresolverDrainPending(tunnel_t *t, line_t *l, bool independent)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    assert(! ls->stream);
    if (ls->phase != kDomainResolverPhaseOpen || ls->init_dispatching || ls->draining || ls->replay != NULL)
    {
        domainresolverUpdateSourcePressure(t, l);
        return;
    }
    ls->draining = true;
    unsigned entries = 0;
    size_t   bytes   = 0;
    while (ls->pending_source_hold)
    {
        const bool empty = bufferqueueGetEntryCount(&ls->pending) == 0;
        if (! empty && ls->next_paused)
            break;
        /* The connector borrows the detached route only during delivery. */
        if (! empty && ! l->is_packet_line && tunnelNeighborPayloadBlocked(t, l, true))
        {
            if (! scheduleReplay(t, l, ls, kDomainResolverAwaitReceiver))
                return;
            break;
        }

        /* A worker yield can leave the last write's Pause queued. Wait
         * for feedback before both the next write and the final release. */
        if (! tunnelDispatchCanStartBatch(l) || (! empty && (entries == 64 || bytes >= kTunnelPayloadHandoffBytes)))
        {
            if (! scheduleReplay(t, l, ls, kDomainResolverReplayWrites))
                return;
            break;
        }
        if (empty)
        {
            ls->pending_source_hold = false;
            break;
        }
        ++entries;
        bytes += sbufGetLength(bufferqueueFront(&ls->pending));
        if (! deliverPending(t, l, ls))
            return;
    }
    ls->draining = false;
    domainresolverUpdateSourcePressure(t, l);
    /* At an independent root, Resume can close the line or trigger a
     * second drain that already made the resolver transparent. */
    if (independent && ! lineCanStartWork(l, t))
        return;
    if (ls->phase == kDomainResolverPhaseOpen && ! ls->init_dispatching && ! ls->draining &&
        ! ls->pending_source_hold && bufferqueueGetEntryCount(&ls->pending) == 0 &&
        ! tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l))
    {
        /* Next consumed its prepare state during Init. Only matched
         * neighbour permissions remain. Later callbacks can pass directly. */
        assert(ls->source_paused == ls->next_paused && ls->read_pause_sent == ls->prev_paused);
        tunnelMakeTransparent(t, l);
    }
}

void domainresolverOpenPath(tunnel_t *t, line_t *l, bool independent)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    /* Init owns its flow frame. A DNS completion or replay wake holds
     * the allocation but can lose the resolver slot on each handoff. */
    ls->phase            = kDomainResolverPhaseOpen;
    ls->init_dispatching = true;
    if (ls->capture_datagram_routes)
        tunnelSnapshotPayloadRoute(t, l, NULL);
    tunnelNextUpstreamInit(t, l);
    if ((independent && ! lineCanStartWork(l, t)) || ls->phase != kDomainResolverPhaseOpen)
        return;

    ls->init_dispatching = false;
    if (! l->is_packet_line && ! tunnelCanSend(t, l, false))
        ls->prev_paused = false;
    if (ls->prev_paused && ! ls->read_pause_sent)
    {
        ls->read_pause_sent = true;
        tunnelNextUpstreamPause(t, l);
        if (independent && ! lineCanStartWork(l, t))
            return;
    }

    if (! ls->stream)
    {
        domainresolverDrainPending(t, l, independent);
        return;
    }

    if (ls->startup.owner == NULL)
    {
        // Without a lookup the next Init ran inline. Dispatch forwards
        // any queued uploads and replies through this same slot.
        tunnelMakeTransparent(t, l);
        return;
    }
    // A queued Init still borrows the prepared connector settings.
    // Keep the DNS gate until Init returns, even with no upload.
    if (! tunnelNeighborIsAttached(t, l, true))
    {
        if (tunnelCanSend(t, l, true) &&
            ! tunnelDecide(
                t, l, true, kTunnelDecisionInit, false, &ls->startup.release, releaseResolvedStream, &ls->startup))
            domainresolverCloseLine(t, l);
        return;
    }
    releaseResolvedStream(&ls->startup);
}

static void domainresolverLogResolved(const char *domain, const address_context_t *dest_ctx)
{
    if (! loggerCheckWriteLevel(getDnsLogger(), (log_level_e) LOG_LEVEL_DEBUG))
    {
        return;
    }

    sockaddr_u resolved_addr = addresscontextToSockAddr(dest_ctx);
    char       ip[SOCKADDR_STRLEN];
    loggerPrint(
        getDnsLogger(), LOG_LEVEL_DEBUG, "DomainResolver: %s resolved to %s", domain, SOCKADDR_STR(&resolved_addr, ip));
}

static enum domain_strategy domainresolverStrategyForLine(const domainresolver_tstate_t *ts,
                                                          const address_context_t       *dest_ctx)
{
    return ts->use_line_strategy ? dest_ctx->domain_strategy : ts->strategy;
}

static void domainresolverOnDnsResolved(tunnel_t *t, line_t *l, void *userdata, int status, const char *error,
                                        const dns_resolved_addr_t *addrs, size_t naddrs)
{
    discard userdata;

    domainresolver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kDomainResolverPhaseResolving)
    {
        return;
    }

    domainresolver_tstate_t *ts       = tunnelGetState(t);
    address_context_t       *live_destination = lineGetDestinationAddressContext(l);
    address_context_t       *dest_ctx =
        ls->initial_datagram_destination != NULL ? ls->initial_datagram_destination : live_destination;
    char                     domain_buf[256];
    const char              *domain = domainresolverCopyDomainForLog(dest_ctx, domain_buf);

    if (status != ARES_SUCCESS || naddrs == 0)
    {
        loggerPrint(getDnsLogger(),
                    LOG_LEVEL_ERROR,
                    "DomainResolver: async dns resolve failed for %s: %s",
                    domain,
                    error != NULL ? error : ares_strerror(status));
        domainresolverCloseLine(t, l);
        return;
    }

    const dns_resolved_addr_t *selected =
        dnsstrategySelectResolvedAddress(addrs, naddrs, domainresolverStrategyForLine(ts, dest_ctx));
    if (UNLIKELY(! dnsstrategyApplyResolvedAddress(dest_ctx, selected)))
    {
        loggerPrint(getDnsLogger(),
                    LOG_LEVEL_ERROR,
                    "DomainResolver: async dns resolve returned no usable address for %s",
                    domain);
        domainresolverCloseLine(t, l);
        return;
    }

    if (ls->initial_datagram_destination != NULL)
    {
        /* Keep the verified name as well as its IP for the connector's initial
         * binding and cache. The application may already be addressing another peer. */
        dest_ctx->type_ip = kCCTypeDomain;
        if (addresscontextIsDomain(live_destination) && ! live_destination->domain_resolved &&
            live_destination->port == dest_ctx->port &&
            live_destination->domain_strategy == dest_ctx->domain_strategy &&
            addresscontextGetTransportOffer(live_destination) == addresscontextGetTransportOffer(dest_ctx) &&
            addresscontextDestinationIsPinned(live_destination) == addresscontextDestinationIsPinned(dest_ctx) &&
            addresscontextIsResolverDns(live_destination) == addresscontextIsResolverDns(dest_ctx) &&
            stringAsciiCaseEquals(live_destination->domain, dest_ctx->domain))
            discard dnsstrategyApplyResolvedAddress(live_destination, selected);
    }
    domainresolverLogResolved(domain, dest_ctx);
    if (ls->stream)
    {
        // Leave the DNS callback before entering another tunnel. A cache
        // hit can arrive inside the original Init.
        if (! tunnelDecide(
                t, l, true, kTunnelDecisionReady, false, &ls->startup.release, openResolvedStream, &ls->startup))
            domainresolverCloseLine(t, l);
        return;
    }
    openResolvedPath(t, l);
}

bool domainresolverStartResolveIfNeeded(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls, bool *started_out)
{
    domainresolver_tstate_t *ts       = tunnelGetState(t);
    address_context_t       *dest_ctx = lineGetDestinationAddressContext(l);

    *started_out = false;

    if (! ts->resolve)
        return true;

    if (addresscontextIsIpType(dest_ctx) || addresscontextIsDomainResolved(dest_ctx))
    {
        return true;
    }

    if (ts->allow_missing_destination && ! addresscontextIsDomain(dest_ctx))
    {
        return true;
    }

    if (UNLIKELY(! addresscontextIsDomain(dest_ctx)))
    {
        loggerPrint(getDnsLogger(), LOG_LEVEL_ERROR, "DomainResolver: destination address is not a resolvable domain");
        return false;
    }

    addresscontextSetDomainStrategy(dest_ctx, domainresolverStrategyForLine(ts, dest_ctx));
    if (ls->initial_datagram_destination != NULL)
        addresscontextSetDomainStrategy(ls->initial_datagram_destination, dest_ctx->domain_strategy);

    ls->phase                               = kDomainResolverPhaseResolving;
    *started_out                            = true;
    if (ls->stream)
        tunnelStartupHold(&ls->startup, t, l);
    const domainresolver_tstate_t *provider = ts->provider != NULL ? tunnelGetState(ts->provider) : ts;
    if (provider->mode != kDomainResolverModeNative)
    {
        /* c-ares can open and close a DNS line during submission. Give its
         * creator an independent worker turn, including on a private head. */
        discard scheduleReplay(t, l, ls, kDomainResolverSubmitLookup);
        return true;
    }
    return submitLookup(t, l, ls);
}

static bool submitLookup(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls)
{
    const domainresolver_tstate_t *ts = tunnelGetState(t);
    const address_context_t *dest_ctx = ls->initial_datagram_destination != NULL ? ls->initial_datagram_destination
                                                                                 : lineGetDestinationAddressContext(l);
    const char              *domain   = dest_ctx->domain;
    const uint8_t            offer    = addresscontextGetTransportOffer(dest_ctx);
    const int                socktype = offer == kAddressContextTransportTcp   ? SOCK_STREAM
                                        : offer == kAddressContextTransportUdp ? SOCK_DGRAM
                                                                               : 0;

    if (ts->verbose)
    {
        loggerPrint(getDnsLogger(), LOG_LEVEL_DEBUG, "DomainResolver: resolving %s", domain);
    }

    int rc = domainresolverResolveWithStrategy(t,
                                               l,
                                               domain,
                                               NULL,
                                               socktype,
                                               domainresolverStrategyForLine(ts, dest_ctx),
                                               domainresolverOnDnsResolved,
                                               t,
                                               NULL);
    if (UNLIKELY(rc != ARES_SUCCESS))
    {
        ls->phase = kDomainResolverPhaseIdle;
        loggerPrint(getDnsLogger(),
                    LOG_LEVEL_ERROR,
                    "DomainResolver: failed to start async dns resolve for %s: %s",
                    domain,
                    ares_strerror(rc));
        return false;
    }

    return true;
}

static void domainresolverLogPendingRefusal(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls, const sbuf_t *buf,
                                            size_t route_charge)
{
    assert(lineIsOnCurrentWorker(l));
    domainresolver_tstate_t *ts  = tunnelGetState(t);
    const wid_t              wid = lineGetWID(l);
    assert(ts->pending_logs != NULL && wid < getWorkersCount());
    const buffer_budget_cost_t used    = bufferbudgetGetUsage(&ls->pending_budget);
    const buffer_budget_cost_t limits  = bufferbudgetGetLimits(&ls->pending_budget);
    const size_t               length  = sbufGetLength(buf);
    const size_t               charge  = sbufGetQueueCharge(buf);
    unsigned                   reason  = kDomainResolverLogPendingAdmission;
    const char                *name    = "application-queue-admission";
    size_t                     current = used.bytes, incoming = length, limit = limits.bytes;
    if (length > limits.bytes - used.bytes)
    {
        reason = kDomainResolverLogPendingBytes;
        name   = "application-payload-bytes";
    }
    else if (charge <= SIZE_MAX - route_charge && charge + route_charge > limits.charge - used.charge)
    {
        reason   = kDomainResolverLogPendingCharge;
        name     = "application-buffer-charge";
        current  = used.charge;
        incoming = charge + route_charge;
        limit    = limits.charge;
    }
    const log_rate_limiter_report_t report =
        logRateLimiterRecordImmediate(&ts->pending_logs[wid].limits[reason], kDomainResolverLimitLogIntervalMs);
    if (! report.should_log)
        return;

    const address_context_t *dest = lineGetDestinationAddressContext(l);
    char                     address[SOCKADDR_STRLEN];
    const char              *destination = "unavailable";
    if (addresscontextIsDomain(dest))
        destination = dest->domain;
    else if (addresscontextCanConvertToSockAddr(dest))
    {
        const sockaddr_u peer = addresscontextToSockAddr(dest);
        destination           = SOCKADDR_STR(&peer, address);
    }
    const uint8_t offer = addresscontextGetTransportOffer(dest);
    loggerPrint(getDnsLogger(),
                LOG_LEVEL_ERROR,
                "DomainResolver: node=%s worker=%u destination=%s port=%u transport=%s reason=%s "
                "used=%zu incoming=%zu limit=%zu action=closing-application-path suppressed=%llu",
                t->node->name != NULL ? t->node->name : "<unnamed>",
                (unsigned) wid,
                destination,
                (unsigned) dest->port,
                offer == kAddressContextTransportTcp    ? "tcp"
                : offer == kAddressContextTransportUdp  ? "udp"
                : offer == kAddressContextTransportBoth ? "tcp/udp"
                                                        : "unknown",
                name,
                current,
                incoming,
                limit,
                (unsigned long long) (report.events - 1));
}

void domainresolverQueuePayload(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls, sbuf_t *buf)
{
    const address_context_t   *source      = lineGetSourceAddressContext(l);
    const address_context_t   *destination = lineGetDestinationAddressContext(l);
    const buffer_budget_cost_t route_cost  = {
         .charge = ls->capture_datagram_routes ? datagramRouteCharge(source, destination) : 0,
    };
    bool route_admitted = ! ls->capture_datagram_routes || bufferbudgetTryAcquire(&ls->pending_budget, route_cost);
    if (route_admitted && bufferqueueTryPushBack(&ls->pending, &buf))
    {
        if (ls->capture_datagram_routes)
        {
            domainresolver_datagram_route_t route = {
                .source      = addresscontextSnapshot(source),
                .destination = addresscontextSnapshot(destination),
            };
            domainresolver_route_queue_t_push_back(&ls->routes, route);
        }
        ls->pending_source_hold = true;
        domainresolverDrainPending(t, l, false);
        return;
    }
    if (route_admitted && ls->capture_datagram_routes)
        bufferbudgetRelease(&ls->pending_budget, route_cost);
    domainresolverLogPendingRefusal(t, l, ls, buf, route_cost.charge);
    lineReuseBuffer(l, buf);
    domainresolverCloseLine(t, l);
}

/* The dispatcher only visits neighbors whose Init was delivered. */
void domainresolverCloseLine(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    if (l->is_packet_line)
    {
        const bool notify_next = ls->phase == kDomainResolverPhaseOpen;
        domainresolverLinestateDestroy(t, l);
        if (notify_next)
            tunnelNextUpstreamFinish(t, l);
        tunnelPrevDownstreamFinish(t, l);
        return;
    }
    tunnelCloseFrom(t, l);
}
