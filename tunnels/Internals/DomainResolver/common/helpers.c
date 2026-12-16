#include "structure.h"

#include "loggers/dns_logger.h"
#include "loggers/network_logger.h"

static const char *domainresolverCopyDomainForLog(const address_context_t *dest_ctx, char domain[256])
{
    if (! addresscontextIsDomain(dest_ctx))
    {
        return "<unknown>";
    }

    stringCopyN(domain, dest_ctx->domain, 256);
    return domain;
}

bool domainresolverUpdateSourcePressure(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls     = lineGetState(l, t);
    if (ls->phase == kDomainResolverPhaseClosing)
        return true;
    const bool               paused = ls->pending_source_hold || ls->next_paused;
    if (ls->source_paused == paused)
        return true;
    // Ownership, received permission and emitted state are all authoritative
    // before a source callback can admit nested input or finish the line.
    ls->source_paused = paused;
    if (paused)
        tunnelPrevDownStreamPause(t, l);
    else
        tunnelPrevDownStreamResume(t, l);
    return lineCanStartWork(l, t);
}

void domainresolverCaptureDatagramRoutes(tunnel_t *resolver, line_t *line, address_context_t *initial_destination)
{
    domainresolver_lstate_t *ls      = lineGetState(line, resolver);
    ls->initial_datagram_destination = initial_destination;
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
    bufferbudgetRelease(&ls->pending_budget,
                        (buffer_budget_cost_t) {.charge = datagramRouteCharge(&route.source, &route.destination)});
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

static void deliverPending(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls)
{
    sbuf_t *buf = bufferqueuePopFront(&ls->pending);
    if (ls->initial_datagram_destination == NULL)
    {
        tunnelNextUpStreamPayload(t, l, buf);
        return;
    }

    /* Detach the snapshot before calling out. A nested input queues its own
     * live context, and a nested Finish can discard the rest of the FIFO. */
    domainresolver_datagram_route_t route = popDatagramRoute(ls);
    ls->current_route                     = &route;
    tunnelNextUpStreamPayload(t, l, buf);
    if (lineCanStartWork(l, t) && ls->phase == kDomainResolverPhaseOpen)
        ls->current_route = NULL;
    destroyDatagramRoute(&route);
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
    /* A Pause can arrive here even after the last buffer was handed off. */
    if (lineCanStartWork(l, t))
    {
        /* Unlike the flow and DNS callbacks, this loop wake owns no line
         * reference. The first write may run Finish before it returns. */
        lineRef(l);
        if (action == kDomainResolverSubmitLookup)
        {
            if (! submitLookup(t, l, ls))
                domainresolverCloseLine(t, l);
        }
        else if (action == kDomainResolverOpenResolved)
            openResolvedPath(t, l);
        else
            discard domainresolverDrainPending(t, l);
        lineUnref(l);
    }
}

static void scheduleReplay(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls, domainresolver_replay_action_t action)
{
    assert(ls->replay == NULL);
    domainresolver_replay_t *replay = memoryAllocateZero(sizeof(*replay));
    replay->resolver                = t;
    replay->line                    = l;
    replay->action                  = action;
    ls->replay                      = replay;
    if (! wloopDefer(getWorkerLoop(lineGetWID(l)), &replay->wake, replayPending, replay))
        domainresolverCloseLine(t, l);
}

/* A DNS completion can arrive before an earlier worker turn drains. If
 * Init queues, switching to transparent forwarding would destroy its prepared settings.
 * Stay in Resolving with the FIFO intact until Init can run inline. */
static void openResolvedPath(tunnel_t *t, line_t *l)
{
    if (! tunnelDispatchCanStartBatch(l))
    {
        scheduleReplay(t, l, lineGetState(l, t), kDomainResolverOpenResolved);
        return;
    }
    domainresolverOpenPath(t, l);
}

bool domainresolverDrainPending(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kDomainResolverPhaseOpen || ls->init_dispatching || ls->draining || ls->replay != NULL)
        return true;
    ls->draining = true;
    while (lineCanStartWork(l, t) && ls->phase == kDomainResolverPhaseOpen && ls->pending_source_hold)
    {
        const bool empty = bufferqueueGetEntryCount(&ls->pending) == 0;
        if (! empty && ls->next_paused)
            break;

        /* A worker yield can leave the last write's Pause queued. Wait
         * for feedback before both the next write and the final release. */
        if (! tunnelDispatchCanStartBatch(l))
        {
            scheduleReplay(t, l, ls, kDomainResolverReplayWrites);
            break;
        }
        if (empty)
        {
            ls->pending_source_hold = false;
            break;
        }
        deliverPending(t, l, ls);
    }
    bool alive = lineCanStartWork(l, t);
    if (alive && ls->phase == kDomainResolverPhaseOpen)
    {
        ls->draining = false;
        alive        = domainresolverUpdateSourcePressure(t, l);
        if (alive && ls->phase == kDomainResolverPhaseOpen && ! ls->init_dispatching && ! ls->draining &&
            ! ls->pending_source_hold && bufferqueueGetEntryCount(&ls->pending) == 0 &&
            ! tunnelchainIsWorkerPacketLine(tunnelGetChain(t), l))
        {
            /* Next consumed its prepare state during Init. Only matched
             * neighbour permissions remain; later callbacks can pass directly. */
            assert(ls->source_paused == ls->next_paused && ls->read_pause_sent == ls->prev_paused);
            tunnelMakeTransparent(t, l, domainresolverLinestateDestroy);
            return false;
        }
    }
    return alive;
}

void domainresolverOpenPath(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    /* Init, the DNS completion or the replay wake holds the line. */
    ls->phase            = kDomainResolverPhaseOpen;
    ls->init_dispatching = true;
    tunnelNextUpStreamInit(t, l);
    bool alive = lineCanStartWork(l, t);
    if (alive && ls->phase == kDomainResolverPhaseOpen)
    {
        ls->init_dispatching = false;
        if (ls->prev_paused && ! ls->read_pause_sent)
        {
            ls->read_pause_sent = true;
            tunnelNextUpStreamPause(t, l);
            alive = lineCanStartWork(l, t);
        }
        if (alive)
            discard domainresolverDrainPending(t, l);
    }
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
    if (! lineCanStartWork(l, t) || ls->phase != kDomainResolverPhaseResolving)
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
            stringAsciiCaseEquals(live_destination->domain, dest_ctx->domain))
            discard dnsstrategyApplyResolvedAddress(live_destination, selected);
    }
    domainresolverLogResolved(domain, dest_ctx);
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
    {
        addresscontextReset(ls->initial_datagram_destination);
        *ls->initial_datagram_destination = addresscontextSnapshot(dest_ctx);
    }

    ls->phase                               = kDomainResolverPhaseResolving;
    *started_out                            = true;
    const domainresolver_tstate_t *provider = ts->provider != NULL ? tunnelGetState(ts->provider) : ts;
    if (provider->mode != kDomainResolverModeNative)
    {
        /* c-ares can open and close a DNS line during submission. Give its
         * creator an independent worker turn, including on a private head. */
        scheduleReplay(t, l, ls, kDomainResolverSubmitLookup);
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

    int rc = domainresolverTunnelResolve(t, l, domain, NULL, socktype, domainresolverOnDnsResolved, t, NULL);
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
    const buffer_budget_cost_t used         = bufferbudgetGetUsage(&ls->pending_budget);
    const buffer_budget_cost_t limits       = bufferbudgetGetLimits(&ls->pending_budget);
    const size_t               length       = sbufGetLength(buf);
    size_t                     charge       = 0;
    const bool                 charge_valid = sbufTryGetQueueCharge(buf, &charge) && charge <= SIZE_MAX - route_charge;
    if (charge_valid)
        charge += route_charge;
    unsigned                   reason       = kDomainResolverLogPendingAdmission;
    const char                *name         = "application-queue-admission";
    size_t                     current = used.bytes, incoming = length, limit = limits.bytes;
    if (length > limits.bytes - used.bytes)
    {
        reason = kDomainResolverLogPendingBytes;
        name   = "application-payload-bytes";
    }
    else if (charge_valid && charge > limits.charge - used.charge)
    {
        reason   = kDomainResolverLogPendingCharge;
        name     = "application-buffer-charge";
        current  = used.charge;
        incoming = charge;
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

bool domainresolverQueuePayload(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls, sbuf_t *buf)
{
    const address_context_t   *source      = lineGetSourceAddressContext(l);
    const address_context_t   *destination = lineGetDestinationAddressContext(l);
    const buffer_budget_cost_t route_cost  = {
         .charge = ls->initial_datagram_destination != NULL ? datagramRouteCharge(source, destination) : 0,
    };
    bool route_admitted =
        ls->initial_datagram_destination == NULL || bufferbudgetTryAcquire(&ls->pending_budget, route_cost);
    if (route_admitted && bufferqueueTryPushBack(&ls->pending, &buf))
    {
        if (ls->initial_datagram_destination != NULL)
        {
            domainresolver_datagram_route_t route = {
                .source      = addresscontextSnapshot(source),
                .destination = addresscontextSnapshot(destination),
            };
            domainresolver_route_queue_t_push_back(&ls->routes, route);
        }
        ls->pending_source_hold = true;
        return domainresolverUpdateSourcePressure(t, l);
    }
    if (route_admitted && ls->initial_datagram_destination != NULL)
        bufferbudgetRelease(&ls->pending_budget, route_cost);
    domainresolverLogPendingRefusal(t, l, ls, buf, route_cost.charge);
    lineReuseBuffer(l, buf);
    domainresolverCloseLine(t, l);
    return false;
}

/* The dispatcher only visits neighbors whose Init was delivered. */
void domainresolverCloseLine(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    assert(ls->phase != kDomainResolverPhaseClosing);
    if (l->is_packet_line)
    {
        const bool notify_next = ls->phase == kDomainResolverPhaseOpen;
        domainresolverLinestateDestroy(t, l);
        if (notify_next)
            tunnelNextUpStreamFinish(t, l);
        tunnelPrevDownStreamFinish(t, l);
        return;
    }
    tunnelCloseFrom(t, l, domainresolverLinestateDestroy);
}
