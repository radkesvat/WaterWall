#include "structure.h"

#include "loggers/dns_logger.h"
#include "loggers/network_logger.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

static const char *domainresolverCopyDomainForLog(const address_context_t *dest_ctx, char domain[256])
{
    if (! addresscontextIsDomain(dest_ctx))
    {
        return "<unknown>";
    }

    stringCopyN(domain, dest_ctx->domain, 256);
    return domain;
}

void domainresolverUpdatePacketPressure(tunnel_t *t, line_t *l)
{
    assert(l->is_packet_line);
    domainresolver_lstate_t *ls     = lineGetState(l, t);
    const bool               paused = ls->pending_source_hold || ls->packet_write_paused;
    if (ls->packet_source_paused == paused)
        return;

    // Packet callbacks use their own pressure levels and never enter WW's normal-line gate.
    ls->packet_source_paused = paused;
    if (paused)
        tunnelPacketPrevDownstreamPause(t, l);
    else
        tunnelPacketPrevDownstreamResume(t, l);
}

void domainresolverPrepareEndpoints(tunnel_t *resolver, line_t *line, address_context_t *endpoints, uint32_t count)
{
    domainresolver_lstate_t *ls = lineGetState(line, resolver);
    assert(endpoints && count && ls->endpoints == NULL);
    if (ls->dns_transport)
    {
        // The shared DNS entry invokes prepare directly on its numeric pin.
        // Leave the transport association alone. Its own cleanup owns user state.
        assert(count == 1 && addresscontextCanConvertToSockAddr(endpoints));
        return;
    }
    ls->endpoints      = endpoints;
    ls->endpoint_count = count;
}

static void openPath(tunnel_t *t, line_t *l, bool independent);
static void openResolvedPath(tunnel_t *t, line_t *l);
static void submitLookup(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls);
static void advanceEndpoints(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls, bool independent);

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
    // A loop wake can outlive the deadline while startup input holds Finish.
    if (tunnelDispatchAdmitCallback(l, t))
    {
        /* A loop wake owns no line reference. A same-direction admission
         * failure can retire this slot during an independent replay. */
        lineRef(l);
        if (action == kDomainResolverSubmitLookup)
        {
            if (ls->endpoints)
                advanceEndpoints(t, l, ls, true);
            else
                submitLookup(t, l, ls);
        }
        else if (action == kDomainResolverOpenResolved)
            openResolvedPath(t, l);
        else
            domainresolverDrainPending(t, l);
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
    openPath(t, l, true);
}

void domainresolverProgress(tunnel_t *t, line_t *line)
{
    domainresolver_lstate_t *ls = lineGetState(line, t);
    if (ls->dns_transport)
    {
        domainresolverTransportWritable(t, line);
        return;
    }
    // A queued connector Init must finish borrowing the prepared settings.
    if (tunnelNotified(t, line, true, kNotifyInit))
    {
        tunnelStartupOpen(t, line, true);
        return;
    }
    // A clean EOF can leave accepted uploads ahead of Finish. With no
    // such input, the closing source no longer needs a connection.
    if (tunnelCanSend(t, line, false) || tunnelReceiverPayloadPending(t, line, true))
        openPath(t, line, true);
}

void domainresolverDrainPending(tunnel_t *t, line_t *l)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    assert(! ls->stream);
    if (ls->phase != kDomainResolverPhaseOpen || ls->init_dispatching || ls->draining || ls->replay != NULL)
    {
        if (l->is_packet_line)
            domainresolverUpdatePacketPressure(t, l);
        return;
    }

    unsigned entries = 0;
    size_t   bytes   = 0;
    while (ls->pending_source_hold)
    {
        const bool empty = bufferqueueGetEntryCount(&ls->pending) == 0;
        if (! empty && l->is_packet_line && ls->packet_write_paused)
            break;
        // Preserve the whole datagram until the first consumer can take it.
        if (! empty && ! l->is_packet_line)
        {
            // A direct registration can run the writer before returning.
            const tunnel_progress_t progress = tunnelWriteUpstream(t, l);
            if (progress == kTunnelFlowWaiting)
                return;
            if (progress == kTunnelFlowStopped)
            {
                // A sealed egress already has a Finish that cancels this FIFO.
                if (lineCanStartWork(l, t) && ! tunnelOutputSealed(t, l, true))
                    domainresolverCloseLine(t, l);
                return;
            }
        }

        /* Keep the FIFO cursor and its hold across a worker yield. */
        if (! tunnelDispatchCanStartBatch(l) || (! empty && (entries == 64 || bytes >= kTunnelPayloadHandoffBytes)))
        {
            scheduleReplay(t, l, ls, kDomainResolverReplayWrites);
            return;
        }
        if (empty)
        {
            ls->pending_source_hold = false;
            if (l->is_packet_line)
                break;
            tunnelReleaseInputThen(t, l, true, tunnelMakeTransparent);
            return;
        }
        ++entries;
        bytes += sbufGetLength(bufferqueueFront(&ls->pending));
        ls->draining = true;
        tunnelNextUpstreamPayload(t, l, bufferqueuePopFront(&ls->pending));
        if (! lineCanStartWork(l, t) || ls->phase != kDomainResolverPhaseOpen)
            return;
        ls->draining = false;
    }
    domainresolverUpdatePacketPressure(t, l);
}

static void openPath(tunnel_t *t, line_t *l, bool independent)
{
    domainresolver_lstate_t *ls = lineGetState(l, t);
    /* Init owns its flow frame. A DNS completion or replay wake holds
     * the allocation but can lose the resolver slot on each handoff. */
    ls->phase            = kDomainResolverPhaseOpen;
    ls->init_dispatching = true;
    tunnelNextUpstreamInit(t, l);
    if ((independent && ! lineCanStartWork(l, t)) || ls->phase != kDomainResolverPhaseOpen)
        return;

    ls->init_dispatching = false;
    if (l->is_packet_line && ls->packet_read_paused && ! ls->packet_read_pause_sent)
    {
        ls->packet_read_pause_sent = true;
        tunnelPacketNextUpstreamPause(t, l);
        if (independent && ! lineCanStartWork(l, t))
            return;
    }

    if (! ls->stream)
    {
        if (! l->is_packet_line && ! ls->pending_source_hold)
            tunnelMakeTransparent(t, l);
        else
            domainresolverDrainPending(t, l);
        return;
    }

    if (! tunnelInputHeld(t, l, true))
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
        if (tunnelCanSend(t, l, true) && ! tunnelNotifyInit(t, l, true, false))
            domainresolverCloseLine(t, l);
        return;
    }
    tunnelStartupOpen(t, l, true);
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

static address_context_t *lookupTarget(line_t *line, domainresolver_lstate_t *ls)
{
    if (! ls->endpoints)
        return lineGetDestinationAddressContext(line);
    assert(ls->endpoint_index < ls->endpoint_count);
    return &ls->endpoints[ls->endpoint_index];
}

static void domainresolverOnDnsResolved(tunnel_t *t, line_t *l, void *userdata, int status, const char *error,
                                        const dns_resolved_addr_t *addrs, size_t naddrs)
{
    discard userdata;

    domainresolver_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kDomainResolverPhaseResolving)
        return;

    address_context_t         *dest_ctx = lookupTarget(l, ls);
    char                       domain_buf[256];
    const char                *domain = domainresolverCopyDomainForLog(dest_ctx, domain_buf);
    const dns_resolved_addr_t *selected =
        status == ARES_SUCCESS ? dnsstrategySelectResolvedAddress(addrs, naddrs, dest_ctx->domain_strategy) : NULL;
    const bool resolved = dnsstrategyApplyResolvedAddress(dest_ctx, selected);
    if (resolved)
        domainresolverLogResolved(domain, dest_ctx);
    else if (status != ARES_SUCCESS)
        loggerPrint(getDnsLogger(),
                    LOG_LEVEL_ERROR,
                    "DomainResolver: async dns resolve failed for %s: %s",
                    domain,
                    error != NULL ? error : ares_strerror(status));
    else
        loggerPrint(getDnsLogger(),
                    LOG_LEVEL_ERROR,
                    "DomainResolver: async dns resolve returned no usable address for %s",
                    domain);

    if (ls->endpoints)
    {
        /* Cache hits can complete inside submission. Consume the answer now,
         * then continue on the owner loop, never recursively inside c-ares. */
        ls->has_usable_endpoint |= domainresolverEndpointUsable(dest_ctx);
        ++ls->endpoint_index;
        scheduleReplay(t, l, ls, kDomainResolverSubmitLookup);
        return;
    }
    if (! resolved)
    {
        domainresolverCloseLine(t, l);
        return;
    }
    if (ls->stream)
    {
        // Leave the DNS callback before entering another tunnel. A cache
        // hit can arrive inside the original Init.
        if (! tunnelRequestTurn(t, l, true, false))
            domainresolverCloseLine(t, l);
        return;
    }
    openResolvedPath(t, l);
}

static void submitLookup(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls)
{
    const domainresolver_tstate_t *ts       = tunnelGetState(t);
    const address_context_t       *dest_ctx = lookupTarget(l, ls);
    const char                    *domain   = dest_ctx->domain;
    const uint8_t                  offer    = addresscontextGetTransportOffer(dest_ctx);
    const int                      socktype = ls->endpoints || offer == kAddressContextTransportUdp ? SOCK_DGRAM
                                              : offer == kAddressContextTransportTcp                ? SOCK_STREAM
                                                                                                    : 0;
    if (ts->verbose)
        loggerPrint(getDnsLogger(), LOG_LEVEL_DEBUG, "DomainResolver: resolving %s", domain);

    int rc = domainresolverResolveWithStrategy(
        t, l, domain, NULL, socktype, dest_ctx->domain_strategy, domainresolverOnDnsResolved, t, NULL);
    if (rc == ARES_SUCCESS)
        return;
    /* A refused provider or continuation cannot authorize a partial setup.
     * A bad individual name only excludes that candidate. */
    if (ls->endpoints && (rc == ARES_EBADNAME || rc == ARES_EFORMERR))
    {
        domainresolverOnDnsResolved(t, l, NULL, rc, NULL, NULL, 0);
        return;
    }
    loggerPrint(getDnsLogger(),
                LOG_LEVEL_ERROR,
                "DomainResolver: failed to start async dns resolve for %s: %s",
                domain,
                ares_strerror(rc));
    domainresolverCloseLine(t, l);
}

static const domainresolver_tstate_t *lookupProvider(const domainresolver_tstate_t *ts)
{
    return ts->provider != NULL ? tunnelGetState(ts->provider) : ts;
}

static void advanceEndpoints(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls, bool independent)
{
    const domainresolver_tstate_t *ts       = tunnelGetState(t);
    const domainresolver_tstate_t *provider = lookupProvider(ts);
    const bool                     custom   = provider->mode != kDomainResolverModeNative;
    if (independent && custom && provider->dns_worker_closed[lineGetWID(l)])
    {
        domainresolverCloseLine(t, l);
        return;
    }

    /* Scan a bounded batch of numeric or unusable entries. A single
     * unresolved entry suspends the cursor until its line-bound result. */
    unsigned examined = 0;
    for (; ls->endpoint_index < ls->endpoint_count; ++ls->endpoint_index)
    {
        if (++examined > 64)
        {
            scheduleReplay(t, l, ls, kDomainResolverSubmitLookup);
            return;
        }
        const address_context_t *endpoint = &ls->endpoints[ls->endpoint_index];
        if (! addresscontextHasPort(endpoint))
            continue;
        if (addresscontextCanConvertToSockAddr(endpoint))
        {
            ls->has_usable_endpoint |= domainresolverEndpointUsable(endpoint);
            continue;
        }
        if (! ts->resolve || ! provider->resolve || ! addresscontextIsDomain(endpoint))
            continue;
        if (custom && ! independent)
            scheduleReplay(t, l, ls, kDomainResolverSubmitLookup);
        else
            submitLookup(t, l, ls);
        return;
    }

    if (! ls->has_usable_endpoint)
        domainresolverCloseLine(t, l);
    else if (independent)
        openResolvedPath(t, l);
    else
        openPath(t, l, false);
}

void domainresolverStart(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls)
{
    if (ls->endpoints)
    {
        ls->phase = kDomainResolverPhaseResolving;
        advanceEndpoints(t, l, ls, false);
        return;
    }

    domainresolver_tstate_t *ts       = tunnelGetState(t);
    address_context_t       *dest_ctx = lineGetDestinationAddressContext(l);
    if (! ts->resolve || addresscontextIsIpType(dest_ctx) || addresscontextIsDomainResolved(dest_ctx) ||
        (ts->allow_missing_destination && ! addresscontextIsDomain(dest_ctx)))
    {
        openPath(t, l, false);
        return;
    }
    if (UNLIKELY(! addresscontextIsDomain(dest_ctx)))
    {
        loggerPrint(getDnsLogger(), LOG_LEVEL_ERROR, "DomainResolver: destination address is not a resolvable domain");
        domainresolverCloseLine(t, l);
        return;
    }

    if (! ts->use_line_strategy)
        addresscontextSetDomainStrategy(dest_ctx, ts->strategy);
    ls->phase = kDomainResolverPhaseResolving;
    if (ls->stream)
        tunnelStartupHold(t, l);
    if (lookupProvider(ts)->mode != kDomainResolverModeNative)
    {
        /* c-ares can open and close a DNS line during submission. Give its
         * creator an independent worker turn, including on a private head. */
        scheduleReplay(t, l, ls, kDomainResolverSubmitLookup);
        return;
    }
    submitLookup(t, l, ls);
}

static void domainresolverLogPendingRefusal(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls, const sbuf_t *buf)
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
    else if (charge > limits.charge - used.charge)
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

void domainresolverQueuePayload(tunnel_t *t, line_t *l, domainresolver_lstate_t *ls, sbuf_t *buf)
{
    if (bufferqueueTryPushBack(&ls->pending, &buf))
    {
        if (! ls->pending_source_hold)
        {
            ls->pending_source_hold = true;
            // Keep admitting in-flight datagrams into this bounded FIFO
            // since a gate would change their Finish order.
            if (! l->is_packet_line)
                tunnelHoldPressure(t, l, true);
        }
        domainresolverDrainPending(t, l);
        return;
    }
    domainresolverLogPendingRefusal(t, l, ls, buf);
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
