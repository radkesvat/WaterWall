/*
 * Covers: domainresolver flow.
 * Cases: runGreeting, runBudget, runPressure, run, runPacketReplayStop, runOpeningFailures
 * CTest: waterwall.domainresolver_flow_unit
 */
#include "DomainResolver/structure.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/worker_shutdown.h"
#include "loggers/dns_logger.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

/* The prepare hook selects framing on this side. The next Init can repurpose
 * the same line's destination for its own carrier. */
typedef struct resolver_framing_case_s
{
    const char *name;
    uint8_t     source_protocol;
    uint8_t     prepared_protocol;
    uint8_t     carrier_protocol;
    bool        packet_line;
    unsigned    expected_bytes;
    bool        flexible_offer;
} resolver_framing_case_t;

static const resolver_framing_case_t *finish_framing;
static tunnel_t                      *resolver;
static LineDnsResolveFn               dns_callback;
static line_t                        *dns_line;
static tunnel_t                      *dns_tunnel;
static void                          *dns_userdata;
static bool                           synchronous_answer;
static bool                           finish_in_init, inject_after_first;
static char                           wire[8];
static size_t                         wire_length;
static unsigned                       established_count, init_count, source_pause_count;
static unsigned                       pressure_action;
enum
{
    kRefusedReplay = 10,
    kDelayedPause,
    kInputBeforeFeedback,
    kFinishBeforeFeedback,
    kFeedbackWithoutPause,
    kLoopFeedback,
};
static bool     pressure_only, pause_on_init, packet_source_paused;
static bool     use_prepare_state;
static unsigned prepare_destroy_count;
static unsigned next_finish_count;
static bool     close_during_final_handoff;
static char     limit_log[1024];
static unsigned limit_log_count;
static int      limit_log_level;

static void captureLimitLog(int level, const char *text, int length)
{
    twfRequire(length > 0 && (size_t) length < sizeof(limit_log),
               "application limit diagnostic exceeds fixture storage");
    memoryCopy(limit_log, text, (size_t) length);
    limit_log[length] = '\0';
    twfRequire(dns_line != NULL && lineIsAlive(dns_line), "application limit diagnostic followed line destruction");
    limit_log_level = level;
    ++limit_log_count;
}

static bool prepareLine(tunnel_t *t, tunnel_t *owner, line_t *l, void *state)
{
    twfRequire(t == resolver && owner == t->next && state == domainresolverTunnelGetUserLineState(t, l),
               "prepare hook received the wrong line or owner");
    domainresolver_tstate_t *ts = tunnelGetState(t);
    memorySet(state, 0x5A, ts->user_lstate_size);
    if (finish_framing != NULL && ! finish_framing->flexible_offer)
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), finish_framing->prepared_protocol);
    return true;
}

static bool prepareAcrossYield(tunnel_t *t, tunnel_t *owner, line_t *l, void *state)
{
    if (! prepareLine(t, owner, l, state))
        return false;
    /* Queued Est events leave the resolver's next Init behind a worker yield. */
    for (unsigned i = 0; i < kTunnelDispatchQuantum + 2; ++i)
        tunnelPrevDownstreamEst(t, l);
    return true;
}

static void destroyPreparedLine(tunnel_t *t, tunnel_t *owner, line_t *l, void *state)
{
    twfRequire(t == resolver && owner == t->next && state == domainresolverTunnelGetUserLineState(t, l),
               "prepare destructor received the wrong line or owner");
    domainresolver_tstate_t *ts = tunnelGetState(t);
    for (uint32_t i = 0; i < ts->user_lstate_size; ++i)
        twfRequire(((uint8_t *) state)[i] == 0x5A, "prepare state or its padding was cleared before destruction");
    ++prepare_destroy_count;
}

static void requireTransparent(line_t *l)
{
    twfRequire(tunnelIsTransparentForLine(resolver, l) && lineTunnelIsAttached(l, resolver) &&
                   ! lineCanStartWork(l, resolver),
               "settled resolver must forward without admitting more protocol work");
    twfRequireLineStateZeroed(l, resolver, "transparent resolver retained line or embedded prepare state");
}

static void closeInitiator(line_t *l)
{
    tunnelCloseFrom(resolver->prev, l);
}
static tunnel_chain_t *applicationChain(bool packet)
{
    tunnel_t *path[] = {resolver->prev, resolver, resolver->next};
    return twfChainCreate(path, ARRAY_SIZE(path), packet);
}

static void answerLookup(void)
{
    dns_resolved_addr_t answer = {.family = AF_INET, .addrlen = sizeof(struct sockaddr_in)};
    struct sockaddr_in *addr   = (struct sockaddr_in *) &answer.addr;
    addr->sin_family           = AF_INET;
    addr->sin_addr.s_addr      = htonl(INADDR_LOOPBACK);
    lineDeliverDnsResult(dns_line, dns_tunnel, dns_callback, dns_userdata, ARES_SUCCESS, &answer, 1);
    lineUnref(dns_line);
}

int __wrap_lineResolveDomainServiceAsync(line_t *line, const char *domain, const char *service, int socktype,
                                         LineDnsResolveFn callback, tunnel_t *t, void *userdata);
int __wrap_lineResolveDomainServiceAsync(line_t *line, const char *domain, const char *service, int socktype,
                                         LineDnsResolveFn callback, tunnel_t *t, void *userdata)
{
    discard domain;
    discard service;
    discard socktype;
    dns_callback = callback;
    dns_line     = line;
    dns_tunnel   = t;
    dns_userdata = userdata;
    lineRef(line);
    if (synchronous_answer)
        answerLookup();
    return ARES_SUCCESS;
}

int __wrap_lineResolveDomainOnResolverFamilyAsync(line_t *line, dns_resolver_t *channel, const char *domain,
                                                  const char *service, int socktype, int family,
                                                  LineDnsResolveFn callback, tunnel_t *t, void *userdata);
int __wrap_lineResolveDomainOnResolverFamilyAsync(line_t *line, dns_resolver_t *channel, const char *domain,
                                                  const char *service, int socktype, int family,
                                                  LineDnsResolveFn callback, tunnel_t *t, void *userdata)
{
    twfRequire(channel == NULL && family == AF_INET, "native only-ipv4 lookup requested another family");
    return __wrap_lineResolveDomainServiceAsync(line, domain, service, socktype, callback, t, userdata);
}

static sbuf_t *payload(line_t *l, char c)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = (uint8_t) c;
    return buf;
}
static void submit(line_t *l, char c)
{
    tunnelNextUpstreamPayload(resolver->prev, l, payload(l, c));
}
static void pauseConsumer(line_t *l)
{
    if (l->is_packet_line)
        tunnelPacketDownstreamPause(resolver, l);
    else
        tunnelHoldPressure(resolver->next, l, true);
}

static void pauseSource(line_t *l)
{
    if (l->is_packet_line)
        tunnelPacketNextUpstreamPause(resolver->prev, l);
    else
        tunnelHoldPressure(resolver->prev, l, false);
}

static void packetPause(tunnel_t *t, line_t *l)
{
    twfRequire(l->is_packet_line, "unexpected packet pressure");
    if (t == resolver->prev)
    {
        twfRequire(! packet_source_paused, "duplicate packet source hold");
        packet_source_paused = true;
    }
    else
        ++source_pause_count;
}

static void resumeConsumer(line_t *l)
{
    tunnelReleaseUpstreamInput(resolver->next, l);
}
static void resumeAndReplay(line_t *l)
{
    twfRequire(tunnelReceiverPayloadPending(resolver, l, true) && ! tunnelDispatchHasRunnableEntries(l),
               "resolver did not keep blocked uploads out of the runnable queue");
    resumeConsumer(l);
}

static void finishReadyStream(void *userdata)
{
    line_t *l = userdata;
    resumeConsumer(l);
    twfRequire(! wire_length && tunnelConsumerPaused(resolver->prev, l, true),
               "resolver drained inside the signaling callback");
    closeInitiator(l);
}

static void settleDispatch(wloop_t *loop)
{
    for (unsigned i = 0; wloopDeferPending(&getCurrentWorker()->dispatch.wake); ++i)
        twfRequire(i < 512 && wloopProcessEvents(loop, 0) >= 0, "DNS dispatch did not settle");
}
static void noop(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}
static void ownerFinish(tunnel_t *t, line_t *l)
{
    twfRequire(lineIsAlive(l) && lineTunnelIsAttached(l, t), "source Finish arrived outside terminal traversal");
    twfRequire(! lineCanStartWork(l, resolver), "resolver admitted work during Finish");
}

static void sourceAlreadyFinished(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    twfRequire(false, "final DNS handoff reflected Finish to the retired source");
}

static void finishConsumer(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l->is_packet_line || ! lineCanStartWork(l, resolver), "resolver admitted new work during onward Finish");
    ++next_finish_count;
}
static void onEst(tunnel_t *t, line_t *l)
{
    if (! init_count)
        return;
    if (! l->is_packet_line && finish_framing != NULL)
    {
        const bool stream = finish_framing->prepared_protocol == IP_PROTO_TCP;
        twfRequire((inputStream(tunnelInput(t, l, false)) != NULL) == stream,
                   "resolver lost the prepare hook's incoming transport when the carrier changed");
    }
    ++established_count;
    if (pressure_only)
        return;
    const size_t before = wire_length;
    submit(l, 'B');
    twfRequire(wire_length == before, "Est response reentered the egress before the source unwound");
    pauseSource(l);
    pauseConsumer(l);
}
static void onInit(tunnel_t *t, line_t *l)
{
    ++init_count;
    if (pause_on_init)
        pauseConsumer(l);
    twfRequire(lineCanStartWork(l, resolver), "resolver cleared its state before next Init returned");
    if (use_prepare_state)
        twfRequire(prepare_destroy_count == 0 && *(uint8_t *) domainresolverTunnelGetUserLineState(resolver, l) == 0x5A,
                   "next Init lost its prepared state");
    if (finish_in_init)
    {
        tunnelCloseFrom(t, l);
        twfRequire(lineCanStartWork(l, resolver) && ! lineTunnelIsAttached(l, t),
                   "next close reentered the resolver before Init unwound");
        return;
    }
    if (finish_framing != NULL && finish_framing->flexible_offer)
        twfRequire(addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) == kAddressContextTransportBoth,
                   "an observing resolver narrowed the destination offer");
    if (finish_framing != NULL && finish_framing->carrier_protocol != 0)
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), finish_framing->carrier_protocol);
    tunnelPrevDownstreamEst(t, l);
    twfRequire(established_count == 0, "Est reentered the source during next Init");
    if (use_prepare_state && lineIsAlive(l))
        twfRequire(prepare_destroy_count == 0, "resolver retired prepare state during next Init reentry");
}
static input_result_t onPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(sbufGetLength(buf) == 1 && wire_length < sizeof(wire), "resolver changed payload boundary");
    wire[wire_length++] = *(const char *) sbufGetRawPtr(buf);
    lineReuseBuffer(l, buf);
    if (close_during_final_handoff)
    {
        close_during_final_handoff = false;
        tunnelCloseFrom(t, l);
        return kInputReady;
    }
    if (pressure_only && pressure_action == 7)
    {
        pressure_action = 0;
        tunnelCloseFrom(t, l);
        return kInputReady;
    }
    if (pressure_only && pressure_action >= kDelayedPause && wire_length == 1)
    {
        /* Let the first replay wake run before the last event. Repeated
         * Est consumes worker turns without changing pressure. */
        for (unsigned i = 0; i < 2 * kTunnelDispatchQuantum; ++i)
            tunnelPrevDownstreamEst(t, l);
        if (pressure_action == kFeedbackWithoutPause)
            tunnelPrevDownstreamEst(t, l);
        else
            tunnelHoldPressure(t, l, true);
    }
    if (inject_after_first)
    {
        inject_after_first = false;
        // Inject a separate upload directly at the occupied resolver.
        tunnelUpstreamPayload(resolver, l, payload(l, 'C'));
        pauseConsumer(l);
    }
    return kInputReady;
}

enum resolver_finish_case
{
    kResolverKeepOpen,
    kResolverFinalDelivery,
    kResolverDestinationCloses,
    kResolverPausedFinish,
    kResolverBackloggedInit,
    kResolverCanceledInit,
    kResolverFinishWithUpload,
    kResolverResetWithUpload,
};

static void stopResolver(line_t *packet, unsigned expected_cleanups)
{
    worker_t                     *worker  = getCurrentWorker();
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    twfBeginWorkerQuiesce(worker);
    resolver->onWorkerQuiesce(resolver, worker->wid, context);
    twfDrainWorkerDispatch(worker);
    resolver->onWorkerStop(resolver, worker->wid, context);
    twfRequire(lineIsAlive(packet) && prepare_destroy_count == expected_cleanups,
               "resolver Stop missed or repeated packet preparation cleanup");
    twfRequireLineStateZeroed(packet, resolver, "resolver Stop left packet state in the worker line");
}

static void runPacketReplayStop(bool fire)
{
    twfSetCase(fire ? "packet DNS replay completes before Stop" : "Stop owns canceled packet DNS replay and input");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 32);
    node_t node    = {.type = (char *) "DomainResolver"};
    resolver       = domainresolverTunnelCreate(&node);
    tunnel_t *prev = tunnelCreate(NULL, 0, 0), *next = tunnelCreate(NULL, 0, 0);
    twfRequire(resolver && prev && next, "could not create packet DNS fixture");
    tunnelBind(prev, resolver);
    tunnelBind(resolver, next);
    prev->fnPacketPauseD = packetPause;
    next->fnInitU        = noop;
    domainresolverTunnelSetPrepareHook(resolver, next, 33, prepareLine, destroyPreparedLine);
    tunnel_chain_t    *chain  = applicationChain(true);
    line_t            *packet = chain->packet_lines[0];
    address_context_t *dest   = lineGetDestinationAddressContext(packet);
    addresscontextDomainSet(dest, "resolver.invalid", 16);
    addresscontextSetPort(dest, 80);
    prepare_destroy_count = 0;
    packet_source_paused  = false;
    // A native cache hit during packet Init defers opening the egress.
    synchronous_answer = true;
    tunnelNextUpstreamInit(prev, packet);
    synchronous_answer                = false;
    const domainresolver_lstate_t *ls = lineGetState(packet, resolver);
    twfRequire(ls->replay && wloopDeferPending(&ls->replay->packet_wake),
               "packet cache hit did not defer the egress Init");
    if (fire)
    {
        discard wloopProcessEvents(env.loop, 0);
        twfRequire(! ls->replay && ls->phase == kDomainResolverPhaseOpen, "packet replay did not settle");
    }
    else
    {
        submit(packet, 'A');
        twfRequire(packet_source_paused && bufferqueueGetEntryCount(&ls->pending) == 1,
                   "packet replay lost the pending datagram before Stop");
    }
    stopResolver(packet, 1);
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    domainresolverTunnelDestroy(resolver, wwLifecycleStartupRollback());
    twfWorkerEnvTeardown(&env);
}

static void run(bool close_now, bool literal, enum resolver_finish_case mode, const resolver_framing_case_t *framing)
{
    finish_framing = framing;
    twfSetCase(framing == NULL ? "DomainResolver preserves DNS FIFO across Init/Est/Pause reentry" : framing->name);
    const bool delayed = mode >= kResolverBackloggedInit;
    if (delayed)
        twfSetCase(mode == kResolverCanceledInit ? "source Finish cancels delayed resolver Init"
                                                 : "delayed resolver Init retains prepared settings");
    const bool       packet_line = framing != NULL && framing->packet_line;
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 32);
    node_t node = {.type = (char *) "DomainResolver"};
    resolver    = domainresolverTunnelCreate(&node);
    twfRequire(resolver != NULL, "failed to create resolver");
    tunnel_t *prev = tunnelCreate(NULL, 0, 0), *next = tunnelCreate(NULL, 0, 0);
    tunnelBind(prev, resolver);
    tunnelBind(resolver, next);
    next->fnInitU    = onInit;
    prev->fnPayloadD = next->fnPayloadU = onPayload;
    prev->fnEstD                        = onEst;
    prev->fnPacketPauseD = next->fnPacketPauseU = packetPause;
    prev->fnFinishD                             = ownerFinish;
    next->fnFinishU                             = mode == kResolverKeepOpen ? noop : finishConsumer;
    domainresolver_tstate_t *ts                 = tunnelGetState(resolver);
    ts->strategy                                = kDsOnlyIpV4;
    use_prepare_state                           = true;
    prepare_destroy_count                       = 0;
    domainresolverTunnelSetPrepareHook(
        resolver, next, 33, delayed ? prepareAcrossYield : prepareLine, destroyPreparedLine);
    /* Normal application paths and the persistent packet line use the
     * same indexed chain. Only the chain releases the worker packet line. */
    tunnel_chain_t *chain = applicationChain(true);
    line_t         *line  = packet_line ? chain->packet_lines[0] : twfObservedLine(prev);
    twfRequire(tunnelchainIsWorkerPacketLine(chain, line) == packet_line,
               "application and worker packet line identities overlap");
    address_context_t *dest = lineGetDestinationAddressContext(line);
    if (literal)
        addresscontextSetIpAddress(dest, "127.0.0.1");
    else
        addresscontextDomainSet(dest, "resolver.invalid", 16);
    addresscontextSetPort(dest, 80);
    if (framing == NULL)
        addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
    else
    {
        addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), framing->source_protocol);
        if (framing->flexible_offer || framing->prepared_protocol == IP_PROTO_TCP ||
            framing->prepared_protocol == IP_PROTO_UDP)
            addresscontextSetTransportOffer(dest, kAddressContextTransportBoth);
    }
    pressure_only        = delayed;
    pressure_action      = 0;
    pause_on_init        = ! delayed && ! close_now && ! literal;
    packet_source_paused = false;

    finish_in_init     = close_now;
    inject_after_first = false;
    init_count = established_count = wire_length = source_pause_count = 0;
    dns_callback                                                      = NULL;
    tunnelNextUpstreamInit(prev, line);
    if (! literal)
    {
        twfRequire(init_count == 0 && dns_callback != NULL, "DNS wait reached adjacent Init");
        twfRequire(lineCanStartWork(line, resolver), "resolver cleared its state before DNS completed");
        if (delayed)
        {
            twfRequire(lineRunnableEventCount(line) == 2, "DNS result needs an outstanding dispatch turn");
            if (mode >= kResolverFinishWithUpload)
            {
                submit(line, 'x');
                prev->fnFinishD   = sourceAlreadyFinished;
                next_finish_count = 0;
            }
            if (mode == kResolverResetWithUpload)
                tunnelFailLine(prev, line);
            else if (mode != kResolverBackloggedInit)
                closeInitiator(line);
        }
        else
        {
            submit(line, 'A');
            pauseSource(line);
            if (! packet_line)
                twfRequire(tunnelConsumerPaused(prev, line, true), "DNS did not hold upload before egress Init");
        }
        answerLookup();
        if (delayed)
        {
            if (mode == kResolverBackloggedInit || mode == kResolverFinishWithUpload)
                twfRequire(prepare_destroy_count == 0 && init_count == (mode == kResolverFinishWithUpload) &&
                               lineCanStartWork(line, resolver),
                           "DNS completion cleared the prepared settings before consumption");
            if (mode == kResolverBackloggedInit)
                twfRequire(tunnelCanSend(resolver, line, true) && ! tunnelNeighborIsAttached(resolver, line, true) &&
                               tunnelInputHeld(resolver, line, true),
                           "DNS must submit Init behind earlier events and hold the gate through delivery");
            discard wloopProcessEvents(env.loop, 0);
            if (mode == kResolverFinishWithUpload)
                twfRequire(init_count == 1 && ! established_count && wire_length == 1 && wire[0] == 'x' &&
                               next_finish_count == 1 && ! lineIsAlive(line) && ! line->aborting,
                           "clean source EOF failed to preserve the dial and final upload");
            else if (mode == kResolverBackloggedInit)
            {
                twfRequire(init_count == 1 && established_count == 1, "delayed Init did not complete");
                requireTransparent(line);
                closeInitiator(line);
            }
            else
                twfRequire(init_count == 0 && ! lineIsAlive(line), "source Finish allowed a delayed Init");
            twfRequire(twfLineRefCount(line) == 1, "delayed Init retained a line reference");
            goto teardown;
        }
    }
    if (! close_now)
    {
        twfRequire(init_count == 1 && established_count == 1, "resolver did not forward Est after Init");
        twfRequire(packet_line ? packet_source_paused && source_pause_count == 1
                               : tunnelConsumerPaused(prev, line, true) && tunnelConsumerPaused(next, line, false),
                   "upload and download holds did not reach their respective producers");
        if (literal)
        {
            // With no DNS backlog, the resolver becomes transparent before Est.
            // The source's admitted reply B crosses the advisory hold.
            requireTransparent(line);
            twfRequire(wire_length == 1 && wire[0] == 'B', "literal Est output was lost or reordered");
        }
        else
            twfRequire(wire_length == 0 && lineCanStartWork(line, resolver) && prepare_destroy_count == 0,
                       "resolver retired or drained its paused startup backlog");
        if (mode != kResolverKeepOpen)
        {
            const bool     next_closes    = mode == kResolverDestinationCloses;
            const unsigned expected_bytes = framing != NULL ? framing->expected_bytes : next_closes ? 1U : 2U;
            next_finish_count             = 0;
            close_during_final_handoff    = next_closes;
            prev->fnFinishD               = sourceAlreadyFinished;
            if (packet_line)
                tunnelNextUpstreamFinish(prev, line);
            else if (mode == kResolverPausedFinish)
            {
                closeInitiator(line);
                twfRequire(lineIsAlive(line) && ! lineRunnableEventCount(line) && line->backlog_count == 3 &&
                               tunnelReceiverPayloadPending(resolver, line, true) && ! wire_length &&
                               ! next_finish_count,
                           "Finish lost a held suffix or passed a paused resolver");
                resumeConsumer(line);
            }
            else if (expected_bytes)
                wloopInvokeNormalCallback(env.loop, finishReadyStream, line);
            else
                closeInitiator(line);
            twfRequireEqualU32((uint32_t) wire_length, expected_bytes, "source Finish lost accepted DNS FIFO bytes");
            twfRequire(memoryEqual(wire, "AB", wire_length) && next_finish_count == (next_closes ? 0U : 1U),
                       "source Finish changed final DNS callback order");
            twfRequire(packet_line ? packet_source_paused : ! lineTunnelIsAttached(line, prev),
                       "final DNS handoff reattached a retired source");
            goto teardown;
        }
        inject_after_first = ! literal;
        if (! literal)
        {
            resumeAndReplay(line);
            twfRequire(wire_length == 1 && wire[0] == 'A' && tunnelConsumerPaused(prev, line, true) &&
                           tunnelReceiverPayloadPending(resolver, line, true),
                       "a renewed hold did not park later uploads during replay");
            resumeConsumer(line);
            twfRequire(wire_length == 3 && memoryEqual(wire, "ABC", 3), "DNS FIFO changed after release");
        }
        else
            resumeConsumer(line);
        twfRequire(! tunnelConsumerPaused(prev, line, true), "completed FIFO failed to release source pressure");
        requireTransparent(line);
        twfRequire(prepare_destroy_count == 1, "resolver failed to destroy prepare state exactly once");
        pressure_only        = true;
        unsigned ests_before = established_count;
        tunnelPrevDownstreamEst(next, line);
        tunnelPrevDownstreamEst(next, line);
        twfRequire(established_count == ests_before + 2, "transparent resolver suppressed repeated Est");
        size_t bytes_before = wire_length;
        submit(line, 'D');
        tunnelPrevDownstreamPayload(next, line, payload(line, 'E'));
        twfRequire(wire_length == bytes_before + 2 && wire[bytes_before] == 'D' && wire[bytes_before + 1] == 'E',
                   "transparent resolver lost bidirectional payload");
        pauseConsumer(line);
        resumeConsumer(line);
        twfRequire(! tunnelConsumerPaused(prev, line, true), "transparent resolver lost pressure release");
        requireTransparent(line);
        closeInitiator(line);
    }
teardown:
    twfRequire(lineIsAlive(line) == packet_line, "DNS close did not preserve exact line ownership");
    if (! packet_line)
        twfRequire(! lineTunnelIsAttached(line, resolver) && ! tunnelIsTransparentForLine(resolver, line) &&
                       lineRunnableEventCount(line) == 0 && twfLineRefCount(line) == 1,
                   "resolver retained forwarding state or references after Finish");
    finish_framing = NULL;
    twfRequire(prepare_destroy_count == 1, "Finish repeated or skipped prepare-state destruction");
    use_prepare_state = false;
    if (! packet_line)
        twfReleaseObservedLine(line);
    if (! close_now && literal)
    {
        line_t *packet = chain->packet_lines[0];
        addresscontextSetIpAddress(lineGetDestinationAddressContext(packet), "127.0.0.1");
        addresscontextSetPort(lineGetDestinationAddressContext(packet), 80);
        next->fnInitU = noop;
        tunnelNextUpstreamInit(prev, packet);
        twfRequire(lineIsAlive(packet) && tunnelIsEnabledForLine(resolver, packet) && prepare_destroy_count == 1,
                   "resolver bypassed or destroyed the chain's actual packet line");
    }
    // The packet slot may also be untouched or already cleaned by Finish.
    stopResolver(chain->packet_lines[0], ! close_now && literal ? 2 : 1);
    twfChainDestroy(chain);
    twfRequireNoLeakedBuffers();
    tunnelDestroy(next);
    tunnelDestroy(prev);
    domainresolverTunnelDestroy(resolver, wwLifecycleStartupRollback());
    twfWorkerEnvTeardown(&env);
}

static void checkDelayedFeedback(wloop_t *loop, line_t *line, unsigned action)
{
    const bool paused = action != kFeedbackWithoutPause;
    twfRequire(wire_length == 1 && wire[0] == 'A' && lineRunnableEventCount(line) &&
                   tunnelConsumerPaused(resolver->prev, line, true) == paused,
               "unrelated Est backlog hid the current consumer state");
    requireTransparent(line);
    if (action == kInputBeforeFeedback)
        submit(line, 'B');
    else if (action == kFinishBeforeFeedback)
        closeInitiator(line);
    settleDispatch(loop);
    if (action == kFinishBeforeFeedback)
    {
        twfRequire(! lineIsAlive(line) && lineRunnableEventCount(line) == 0,
                   "source Finish did not retire the transparent resolver");
        return;
    }
    if (action == kInputBeforeFeedback)
        twfRequire(wire_length == 2 && wire[1] == 'B', "the transparent resolver lost admitted input");
    if (paused)
        resumeConsumer(line);
    twfRequire(! tunnelConsumerPaused(resolver->prev, line, true), "consumer release did not reach the source");
}

static void resolveFromLoop(void *userdata)
{
    lineDeliverDnsResult(dns_line, dns_tunnel, dns_callback, dns_userdata, ARES_SUCCESS, userdata, 1);
    twfRequire(! init_count && ! established_count && tunnelNotifyPending(resolver, dns_line, true, kNotifyTurn) &&
                   tunnelReceiverPayloadPending(resolver, dns_line, true) &&
                   tunnelConsumerPaused(resolver->prev, dns_line, true) && ! wire_length,
               "resolved Init or replay ran inside the answering callback");
}

static void startPressure(void *userdata)
{
    line_t *line = userdata;
    tunnelNextUpstreamInit(resolver->prev, line);
    submit(line, 'A');
    twfRequire(tunnelConsumerPaused(resolver->prev, line, true) && ! wire_length,
               "the DNS gate was not observable during the initiating callback");
    if (pressure_action == 1)
        submit(line, 'B');
    else if (pressure_action == 2)
        closeInitiator(line);
    else if (pressure_action == 3)
    {
        tunnelHoldPressure(resolver->prev, line, false);
        tunnelReleaseDownstreamInput(resolver->prev, line);
        twfRequire(tunnelConsumerPaused(resolver->prev, line, true),
                   "changing read pressure cleared the DNS upload hold");
        submit(line, 'B');
    }
}

static void runPressure(unsigned action)
{
    twfSetCase("DomainResolver holds initiating source through DNS and FIFO callback reentry");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 32);
    node_t node = {.type = (char *) "DomainResolver"};
    resolver    = domainresolverTunnelCreate(&node);
    twfRequire(resolver != NULL, "failed to create resolver");
    tunnel_t *prev = tunnelCreate(NULL, 0, 0), *next = tunnelCreate(NULL, 0, 0);
    tunnelBind(prev, resolver);
    tunnelBind(resolver, next);
    next->fnInitU    = onInit;
    prev->fnPayloadD = next->fnPayloadU                              = onPayload;
    prev->fnEstD                                                     = onEst;
    prev->fnFinishD                                                  = ownerFinish;
    next->fnFinishU                                                  = noop;
    ((domainresolver_tstate_t *) tunnelGetState(resolver))->strategy = kDsOnlyIpV4;
    tunnel_chain_t    *chain                                         = applicationChain(false);
    line_t            *line                                          = twfObservedLine(prev);
    address_context_t *dest                                          = lineGetDestinationAddressContext(line);
    addresscontextDomainSet(dest, "resolver.invalid", 16);
    addresscontextSetPort(dest, 80);
    addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);

    pressure_only   = true;
    pressure_action = action;
    finish_in_init = inject_after_first = pause_on_init = false;
    init_count = established_count = wire_length = source_pause_count = 0;
    pause_on_init                                                     = action == 2 || action == 4;
    wloopInvokeNormalCallback(env.loop, startPressure, line);
    twfRequire(! wire_length, "DNS input reached the transport too early");
    if (lineIsAlive(line))
    {
        twfRequire(tunnelInputHeld(resolver, line, true) && ! tunnelConsumerPaused(resolver, line, false),
                   "DNS hold was stored as received read permission");
        if (action == 8)
        {
            // Tiny inputs remain bounded by allocation charge, including buffer overhead.
            sbuf_t      *sample      = payload(line, 'x');
            const size_t max_buffers = kLinePayloadLimit / (sbufGetQueueCharge(sample) + tunnelQueuedEventSize());
            lineReuseBuffer(line, sample);
            unsigned     admitted    = 1;
            while (lineIsAlive(line) && admitted <= max_buffers)
            {
                submit(line, 'x');
                ++admitted;
            }
            settleDispatch(env.loop);
            twfRequire(admitted == max_buffers + 1 && ! lineIsAlive(line) && ! tunnelPayloadPending(line, true),
                       "DNS charge overflow survived or resumed source");
        }
        else
        {
            dns_resolved_addr_t answer = {.family = AF_INET, .addrlen = sizeof(struct sockaddr_in)};
            struct sockaddr_in *addr   = (struct sockaddr_in *) &answer.addr;
            addr->sin_family           = AF_INET;
            addr->sin_addr.s_addr      = htonl(INADDR_LOOPBACK);
            if (action == kRefusedReplay)
                wloopBeginQuiesce(env.loop);
            if (action == kLoopFeedback)
            {
                wloop_deferred_t wake = {0};
                twfRequire(wloopDefer(env.loop, &wake, resolveFromLoop, &answer) &&
                               wloopProcessEvents(env.loop, 0) >= 0 && established_count &&
                               tunnelConsumerPaused(prev, line, true) && wire_length == 1,
                           "DNS reply did not settle Est before replay");
            }
            else
                lineDeliverDnsResult(dns_line, dns_tunnel, dns_callback, dns_userdata, ARES_SUCCESS, &answer, 1);
            if (action == kRefusedReplay)
            {
                twfRequire(! init_count && ! wire_length, "DNS entered a quiescing worker");
                tunnelDispatchQuiesce(getCurrentWorker());
                wloopQuiesceNormalWork(env.loop);
                tunnelDispatchDrain(getCurrentWorker());
                twfRequire(! lineIsAlive(line) && ! init_count && ! wire_length,
                           "refused DNS decision leaked the line or resumed the source");
            }
            else if (action >= kDelayedPause)
                checkDelayedFeedback(env.loop, line, action);
            else if (action == 2)
            {
                twfRequire(lineIsAlive(line) && ! wire_length && tunnelReceiverPayloadPending(resolver, line, true),
                           "source EOF during lookup bypassed a held connector");
                resumeConsumer(line);
                twfRequire(! lineIsAlive(line) && ! line->aborting && init_count == 1 && ! established_count &&
                               wire_length == 1 && wire[0] == 'A',
                           "source EOF during lookup lost the accepted upload or reflected a reply");
            }
            else if (action == 7)
                twfRequire(! lineIsAlive(line), "consumer close left line alive");
            else
            {
                if (action == 4)
                {
                    twfRequire(! wire_length && tunnelConsumerPaused(prev, line, true),
                               "an Init hold leaked an upload");
                    resumeConsumer(line);
                }
                twfRequire(! tunnelConsumerPaused(prev, line, true), "DNS hold survived replay");
                requireTransparent(line);
                if (action == 5)
                {
                    submit(line, 'C');
                    pauseConsumer(line);
                }
                if (action == 9)
                    resumeConsumer(line);
                const char *expected = action == 1 || action == 3 ? "AB" : action == 5 ? "AC" : "A";
                twfRequire(wire_length == strlen(expected) && memoryEqual(wire, expected, wire_length),
                           "source pressure reentry reordered bytes");
                twfRequire(init_count == 1 && established_count == 1 &&
                               tunnelConsumerPaused(prev, line, true) == (action == 5),
                           "pressure stopped DNS/Est or failed final source release");
                if (action == 6)
                {
                    closeInitiator(line);
                    twfRequire(! lineIsAlive(line), "close after DNS release left line alive");
                }
            }
        }
    }
    lineUnref(dns_line); // Mock DNS service releases its delivery reference, even after close.
    if (lineIsAlive(line))
        closeInitiator(line);
    twfRequireLineStateZeroed(line, resolver, "DNS pressure close left line state");
    twfReleaseObservedLine(line);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    domainresolverTunnelDestroy(resolver, wwLifecycleStartupRollback());
    twfWorkerEnvTeardown(&env);
}

static void greetSource(tunnel_t *t, line_t *l)
{
    tunnelPrevDownstreamPayload(t, l, payload(l, 'G'));
    twfRequire(! twfTrace(t)->len, "greeting interrupted Init");
}

static void greetWithBusyUpload(tunnel_t *t, line_t *l)
{
    // Force an independent upload to the occupied resolver by its resolved entry.
    tunnelUpstreamPayload(resolver, l, payload(l, 'x'));
    greetSource(t, l);
}

static void startCompanion(void *userdata)
{
    line_t   *line  = userdata;
    tunnel_t *owner = line->creator;
    tunnelNextUpstreamInit(owner, line);
    tunnelNextUpstreamPayload(owner, line, payload(line, 'x'));
    twfRequire(! lineTunnelIsAttached(line, resolver) && tunnelReceiverPayloadPending(resolver, line, true),
               "companion upload must wait behind the resolver's Init");
}

enum greeting_case
{
    kGreetingOnly,
    kBusyUpload,
    kCompanionUpload,
};

static void runGreeting(uint8_t protocol, enum greeting_case mode)
{
    twfSetCase(protocol == IP_PROTO_TCP ? "TCP numeric startup without DNS pressure"
                                        : "UDP numeric startup without DNS pressure");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 32);
    node_t node = {.type = (char *) "DomainResolver"};
    resolver    = domainresolverTunnelCreate(&node);
    twfRequire(resolver != NULL, "failed to create resolver");
    uint8_t     bytes[2] = {0};
    twf_trace_t trace    = {.capture = bytes, .capture_capacity = sizeof(bytes)};
    tunnel_t   *prev = twfCreatePrevTunnel(&trace), *next = twfCreateNextTunnel(&trace);
    tunnelBind(prev, resolver);
    tunnelBind(resolver, next);
    next->fnInitU         = mode == kBusyUpload ? greetWithBusyUpload : greetSource;
    tunnel_chain_t *chain = applicationChain(false);
    line_t         *line  = twfObservedLine(prev);
    twfRequire(
        addresscontextSetIpAddressPortProtocol(lineGetDestinationAddressContext(line), "127.0.0.1", 80, protocol),
        "invalid literal destination");
    if (mode == kCompanionUpload)
    {
        // A producer on another line can submit Init and its first upload together.
        line_t                *trigger = twfObservedLine(prev);
        tunnel_drain_t         wake    = {0};
        twfRequire(tunnelRetainDrain(prev, trigger, &wake) && tunnelRunDrain(&wake, startCompanion, line),
                   "failed to start companion");
        closeInitiator(trigger);
        twfReleaseObservedLine(trigger);
    }
    else
        tunnelNextUpstreamInit(prev, line);
    twfRequireEqualText(
        trace.seq, mode == kGreetingOnly ? "p" : "Pp", "numeric startup reordered data or generated source pressure");
    twfRequire(trace.prev_payload_bytes == 1 && trace.next_payload_bytes == (unsigned) (mode != kGreetingOnly) &&
                   (mode == kGreetingOnly ? bytes[0] == 'G' : bytes[0] == 'x' && bytes[1] == 'G'),
               "resolver changed the upload or greeting");
    requireTransparent(line);
    closeInitiator(line);
    twfReleaseObservedLine(line);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    domainresolverTunnelDestroy(resolver, wwLifecycleStartupRollback());
    twfWorkerEnvTeardown(&env);
}

static size_t   budget_wire_bytes;
static unsigned budget_next_finishes, budget_replies;

static input_result_t onBudgetReply(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    twfRequire(sbufGetLength(buf) == 1 && ((const char *) sbufGetRawPtr(buf))[0] == 'R',
               "DNS Init changed downstream reply");
    ++budget_replies;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void onBudgetInit(tunnel_t *t, line_t *l)
{
    onInit(t, l);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'R'));
    twfRequire(budget_replies == 0, "DNS reply reentered the source during next Init");
}

static input_result_t onBudgetPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    discard        t;
    const uint8_t *bytes = sbufGetRawPtr(buf);
    for (uint32_t i = 0; i < sbufGetLength(buf); ++i)
        twfRequire(bytes[i] == 0xA5, "DNS backlog changed large payload bytes");
    budget_wire_bytes += sbufGetLength(buf);
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void onBudgetFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++budget_next_finishes;
}

static bool startup_overflow;

static sbuf_t *budgetUpload(size_t reserve)
{
    const size_t   limit    = kLinePayloadLimit;
    const uint32_t length = 2U << 20;
    const size_t   overhead = sizeof(sbuf_t) + kSbufAllocationAlignment + tunnelQueuedEventSize();
    const size_t   capacity = (limit - reserve - overhead) / kCpuLineCacheSize * kCpuLineCacheSize;
    sbuf_t        *buf      = twfTrackAcquired(sbufCreate(capacity));
    sbufSetLength(buf, length);
    memorySet(sbufGetMutablePtr(buf), 0xA5, length);
    const size_t total = sbufGetQueueCharge(buf) + tunnelQueuedEventSize() + reserve;
    twfRequire(total <= limit && limit - total < kCpuLineCacheSize, "fixture did not fill the shared budget");
    return buf;
}

static void fillBudgetInInit(tunnel_t *t, line_t *line)
{
    ++init_count;
    // The full Payload allowance must still leave room for a queued Est.
    tunnelUpstreamPayload(resolver, line, budgetUpload(0));
    twfRequire(lineCanStartWork(line, resolver) && budget_wire_bytes == 0 && lineRunnableEventCount(line) == 1,
               "resolver failed to queue input during Init");
    tunnelPrevDownstreamEst(t, line);
    twfRequire(lineCanStartWork(line, resolver) && lineRunnableEventCount(line) == 2 &&
                   lineQueuedCost(line, false).charge == 0,
               "queued Est consumed Payload allowance during Init");
    if (startup_overflow)
    {
        sbuf_t *empty = twfTrackAcquired(sbufCreate(8192));
        sbufSetLength(empty, 0);
        tunnelUpstreamPayload(resolver, line, empty);
        twfRequire(! lineCanStartWork(line, resolver), "full dispatcher accepted another queued allocation");
    }
}

static void runBudget(bool overflow, bool resolve_first, bool literal)
{
    twfSetCase("DomainResolver shares the Payload limit with replies and reserves room for Est");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 32);
    node_t node = {.type = (char *) "DomainResolver"};
    resolver    = domainresolverTunnelCreate(&node);
    twfRequire(resolver != NULL, "failed to create resolver");
    twfRequire(resolver->fnInitD == tunnelDefaultDownstreamInit && resolver->fnEstU == tunnelDefaultUpstreamEst,
               "resolver must inherit rejection of unsupported lifecycle directions");
    tunnel_t *prev = tunnelCreate(NULL, 0, 0), *next = tunnelCreate(NULL, 0, 0);
    tunnelBind(prev, resolver);
    tunnelBind(resolver, next);
    prev->fnEstD                                                     = onEst;
    prev->fnPayloadD                                                 = onBudgetReply;
    prev->fnFinishD                                                  = ownerFinish;
    next->fnInitU                                                    = literal ? fillBudgetInInit : onBudgetInit;
    next->fnPayloadU                                                 = onBudgetPayload;
    next->fnFinishU                                                  = onBudgetFinish;
    ((domainresolver_tstate_t *) tunnelGetState(resolver))->strategy = kDsOnlyIpV4;
    tunnel_chain_t    *chain                                         = applicationChain(false);
    line_t            *line                                          = twfObservedLine(prev);
    address_context_t *dest                                          = lineGetDestinationAddressContext(line);
    if (literal)
        addresscontextSetIpAddress(dest, "127.0.0.1");
    else
        addresscontextDomainSet(dest, "resolver.invalid", 16);
    addresscontextSetPort(dest, 80);
    addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
    finish_in_init = inject_after_first = pause_on_init = false;
    pressure_only                                       = true;
    pressure_action = init_count = established_count = 0;
    budget_wire_bytes = budget_next_finishes = budget_replies = 0;
    startup_overflow                                          = overflow;
    tunnelNextUpstreamInit(prev, line);

    const size_t limit = 2U * 1024U * 1024U;
    if (literal)
    {
        settleDispatch(env.loop);
        twfRequire(init_count == 1 && (overflow || ! tunnelConsumerPaused(prev, line, true)),
                   "numeric startup lost Init or generated pressure");
        if (overflow)
            twfRequire(line->aborting && ! lineIsAlive(line) && ! budget_next_finishes && ! budget_wire_bytes,
                       "synchronous overflow delivered input or sent Finish");
        else
        {
            twfRequire(budget_wire_bytes == limit && established_count == 1, "numeric startup lost upload or Est");
            requireTransparent(line);
            closeInitiator(line);
        }
        twfRequire(! lineRunnableEventCount(line), "resolver retained queued input");
        goto teardown;
    }
    sbuf_t      *sample     = payload(line, 'R');
    const size_t reply_cost = tunnelQueuedEventSize() + sbufGetQueueCharge(sample);
    lineReuseBuffer(line, sample);
    sbuf_t      *upload = budgetUpload(resolve_first ? reply_cost : 0);
    const size_t length = sbufGetLength(upload);
    tunnelNextUpstreamPayload(prev, line, upload);
    twfRequire(lineIsAlive(line), "valid payload above 1 MiB was refused");
    twfRequire(tunnelReceiverPayloadPending(resolver, line, true) && ! tunnelDispatchHasRunnableEntries(line),
               "DNS upload lost dispatcher ownership or polled before resolution");

    if (resolve_first)
    {
        pause_on_init              = true;
        dns_resolved_addr_t answer = {.family = AF_INET, .addrlen = sizeof(struct sockaddr_in)};
        struct sockaddr_in *addr   = (struct sockaddr_in *) &answer.addr;
        addr->sin_family           = AF_INET;
        addr->sin_addr.s_addr      = htonl(INADDR_LOOPBACK);
        lineDeliverDnsResult(dns_line, dns_tunnel, dns_callback, dns_userdata, ARES_SUCCESS, &answer, 1);
        twfRequire(init_count == 1 && established_count == 1 && budget_replies == 1 && budget_wire_bytes == 0,
                   "DNS completion drained through Pause or deferred Est/downstream reply");
    }
    if (overflow)
    {
        sbuf_t *empty = twfTrackAcquired(sbufCreate(8192));
        sbufSetLength(empty, 0);
        tunnelNextUpstreamPayload(prev, line, empty);
        twfRequire(! lineIsAlive(line), "empty buffer escaped allocation-charge limit");
        twfRequire(line->aborting && ! budget_next_finishes, "overflow finished the next side gracefully");
    }
    else
    {
        resumeAndReplay(line);
        settleDispatch(env.loop);
        twfRequire(budget_wire_bytes == length && ! tunnelConsumerPaused(prev, line, true),
                   "large DNS backlog did not drain and release source pressure");
        requireTransparent(line);
        closeInitiator(line);
    }
    lineUnref(dns_line); // Mock delivery reference also settles after pre-resolution overflow.
teardown:
    twfRequireLineStateZeroed(line, resolver, "budget close left resolver state");
    twfReleaseObservedLine(line);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    domainresolverTunnelDestroy(resolver, wwLifecycleStartupRollback());
    twfWorkerEnvTeardown(&env);
}

static line_failure_t opening_failure;
static unsigned       answer_finishes;

static void answerInit(tunnel_t *self, line_t *line)
{
    tunnelSetOpenFailureRole(self, line, kOpenFailureAnswer);
    tunnelNextUpstreamInit(self, line);
}

static void answerFinish(tunnel_t *self, line_t *line)
{
    opening_failure = tunnelOpenFailure(self, line);
    ++answer_finishes;
}

static void rejectSetup(tunnel_t *self, line_t *line)
{
    ++init_count;
    twfRequire(tunnelTryRejectOpen(self, line, kLineFailureSetup, 0), "resolver blocked inline setup rejection");
}

static void runOpeningFailures(void)
{
    twfSetCase("TCP application DNS failures and rejection during the next Init");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 32);
    node_t node     = {.type = (char *) "DomainResolver"};
    resolver        = domainresolverTunnelCreate(&node);
    tunnel_t *owner = tunnelCreate(NULL, 0, 0), *answer = tunnelCreate(NULL, 0, 0), *next = tunnelCreate(NULL, 0, 0);
    twfRequire(owner && answer && resolver && next, "failed to create opening failure fixture");
    tunnelBind(owner, answer);
    tunnelBind(answer, resolver);
    tunnelBind(resolver, next);
    owner->fnFinishD            = ownerFinish;
    answer->fnInitU             = answerInit;
    answer->fnFinishD           = answerFinish;
    next->fnInitU               = rejectSetup;
    domainresolver_tstate_t *ts = tunnelGetState(resolver);
    ts->strategy                = kDsOnlyIpV4;
    tunnel_t       *path[]      = {owner, answer, resolver, next};
    tunnel_chain_t *chain       = twfChainCreate(path, ARRAY_SIZE(path), false);
    const struct
    {
        int            status;
        line_failure_t expected;
    } cases[] = {{ARES_ENOTFOUND, kLineFailureDns},
                 {ARES_ENODATA, kLineFailureDns},
                 {ARES_ESERVFAIL, kLineFailureDns},
                 {ARES_EREFUSED, kLineFailureDns},
                 {ARES_ENOTIMP, kLineFailureDns},
                 {ARES_ETIMEOUT, kLineFailureDns},
                 {ARES_EFORMERR, kLineFailureNone},
                 {ARES_ENOTINITIALIZED, kLineFailureNone},
                 {ARES_SUCCESS, kLineFailureSetup}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        line_t            *line = twfObservedLine(owner);
        address_context_t *dest = lineGetDestinationAddressContext(line);
        addresscontextDomainSet(dest, "resolver.invalid", 16);
        addresscontextSetPort(dest, 80);
        addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
        init_count = answer_finishes = 0;
        dns_callback                 = NULL;
        tunnelNextUpstreamInit(owner, line);
        twfRequire(dns_callback && dns_line == line && ! init_count, "application did not wait for DNS");
        submit(line, 'x');
        twfRequire(tunnelReceiverPayloadPending(resolver, line, true), "DNS hold failed to park the upload");
        if (cases[i].status == ARES_SUCCESS)
            answerLookup();
        else
        {
            lineDeliverDnsResult(dns_line, dns_tunnel, dns_callback, dns_userdata, cases[i].status, NULL, 0);
            lineUnref(dns_line);
        }
        settleDispatch(env.loop);
        twfRequire(init_count == (unsigned) (cases[i].status == ARES_SUCCESS) && answer_finishes == 1 &&
                       opening_failure == cases[i].expected && ! line->aborting,
                   "wrong opening cause or unexpected connector Init after DNS");
        twfReleaseObservedLine(line);
    }
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(answer);
    tunnelDestroy(owner);
    domainresolverTunnelDestroy(resolver, wwLifecycleStartupRollback());
    twfWorkerEnvTeardown(&env);
}

static void runLimitLogging(void)
{
    twfSetCase("application DNS limits report distinct causes and aggregate across closed lines");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 32);
    logger_t *logger = createDnsLogger(NULL, false);
    twfRequire(logger != NULL, "failed to create application limit logger");
    loggerSetLevel(logger, LOG_LEVEL_WARN);
    loggerSetHandler(logger, captureLimitLog);
    limit_log_count = 0;
    node_t node     = {.type = (char *) "DomainResolver", .name = (char *) "dns-app-limit-test"};
    resolver        = domainresolverTunnelCreate(&node);
    tunnel_t *prev = tunnelCreate(NULL, 0, 0), *next = tunnelCreate(NULL, 0, 0);
    twfRequire(resolver != NULL && prev != NULL && next != NULL, "failed to create application limit fixture");
    tunnelBind(prev, resolver);
    tunnelBind(resolver, next);
    prev->fnFinishD                  = ownerFinish;
    domainresolver_tstate_t *ts      = tunnelGetState(resolver);
    ts->strategy                     = kDsOnlyIpV4;
    tunnel_chain_t *chain            = applicationChain(false);
    for (unsigned attempt = 0; attempt < 5; ++attempt)
    {
        /* Same reason on distinct owned application lines shares one limiter;
         * a different reason must still report immediately in that window. */
        const bool bytes = attempt < 2 || attempt == 4;
        if (attempt == 4)
            ts->pending_logs[0].limits[kDomainResolverLogPendingBytes].window_started_ms -= 5000;
        line_t            *line = twfObservedLine(prev);
        address_context_t *dest = lineGetDestinationAddressContext(line);
        addresscontextDomainSet(dest, "limit.invalid", 13);
        addresscontextSetPort(dest, 443);
        // Datagram-capable paths retain the resolver's own first-input pressure and diagnostics.
        addresscontextSetTransportOffer(dest, kAddressContextTransportBoth);
        tunnelNextUpstreamInit(prev, line);
        sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(line), kDomainResolverMaxPendingBytes + 1U, 32);
        sbufSetLength(buf, bytes ? kDomainResolverMaxPendingBytes + 1U : 0);
        tunnelNextUpstreamPayload(prev, line, buf);
        twfRequire(! lineIsAlive(line), "application retention refusal failed to close its owned source line");
        const unsigned expected = attempt < 2 ? 1 : attempt < 4 ? 2 : 3;
        twfRequire(limit_log_count == expected, "application limit logs did not aggregate by instance and reason");
        if (attempt == 0 || attempt == 2 || attempt == 4)
        {
            twfRequire(
                limit_log_level == LOG_LEVEL_ERROR && strstr(limit_log, "node=dns-app-limit-test") != NULL &&
                    strstr(limit_log, "worker=0") != NULL && strstr(limit_log, "destination=limit.invalid") != NULL &&
                    strstr(limit_log, "port=443") != NULL && strstr(limit_log, "transport=tcp/udp") != NULL &&
                    strstr(limit_log,
                           bytes ? "reason=application-payload-bytes" : "reason=application-buffer-charge") != NULL &&
                    strstr(limit_log, "used=0") != NULL && strstr(limit_log, "incoming=") != NULL &&
                    strstr(limit_log, "limit=2097152") != NULL &&
                    strstr(limit_log, "action=closing-application-path") != NULL &&
                    strstr(limit_log, attempt == 4 ? "suppressed=1" : "suppressed=0") != NULL,
                "application limit diagnostic lost severity, cause, endpoint, action or suppression count");
        }
        lineUnref(dns_line);
        twfRequireLineStateZeroed(line, resolver, "application limit logging retained destroyed line state");
        twfReleaseObservedLine(line);
    }
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    domainresolverTunnelDestroy(resolver, wwLifecycleStartupRollback());
    dnsloggerDestroy();
    twfWorkerEnvTeardown(&env);
}

int main(void)
{
    for (enum greeting_case mode = kGreetingOnly; mode <= kCompanionUpload; ++mode)
    {
        runGreeting(IP_PROTO_TCP, mode);
        runGreeting(IP_PROTO_UDP, mode);
    }
    run(false, false, kResolverBackloggedInit, NULL);
    run(false, false, kResolverCanceledInit, NULL);
    run(false, false, kResolverFinishWithUpload, NULL);
    run(false, false, kResolverResetWithUpload, NULL);
    runBudget(false, true, false);
    runBudget(true, false, false);
    runBudget(true, true, false);
    runBudget(false, false, true);
    runBudget(true, false, true);
    for (unsigned action = 0; action <= kLoopFeedback; ++action)
        runPressure(action);
    for (unsigned close_now = 0; close_now < 2; ++close_now)
        for (unsigned literal = 0; literal < 2; ++literal)
            run(close_now, literal, kResolverKeepOpen, NULL);
    run(false, false, kResolverDestinationCloses, NULL);
    const resolver_framing_case_t framing[] = {
        /* Source, prepared destination, later carrier tag, packet-line identity, delivered bytes, flexible offer. */
        {"unset destination", 0, 0, 0, false, 0, false},
        {"prepared TCP stream", 0, IP_PROTO_TCP, 0, false, 2, false},
        {"prepared UDP datagrams", 0, IP_PROTO_UDP, 0, false, 0, false},
        {"UDP input framed as a stream before resolver", IP_PROTO_UDP, IP_PROTO_TCP, IP_PROTO_UDP, false, 2, false},
        {"TCP input decoded into datagrams before resolver", IP_PROTO_TCP, IP_PROTO_UDP, IP_PROTO_TCP, false, 0, false},
        {"source-only UDP", IP_PROTO_UDP, 0, 0, false, 0, false},
        {"unsupported destination with TCP source", IP_PROTO_TCP, IP_PROTO_ICMP, 0, false, 0, false},
        {"worker packet line with TCP metadata", 0, IP_PROTO_TCP, 0, true, 0, false},
        {"flexible destination survives resolution", IP_PROTO_TCP, 0, IP_PROTO_UDP, false, 0, true},
    };
    for (size_t i = 0; i < ARRAY_SIZE(framing); ++i)
        run(false, false, kResolverFinalDelivery, &framing[i]);
    const resolver_framing_case_t paused = {
        "paused TCP stream waits for Resume after Finish", 0, IP_PROTO_TCP, 0, false, 2, false};
    run(false, false, kResolverPausedFinish, &paused);
    runPacketReplayStop(false);
    runPacketReplayStop(true);
    runOpeningFailures();
    runLimitLogging();
    return 0;
}
