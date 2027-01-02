/*
 * Covers: c-ares virtual socket transport, with real owner-worker pools and a
 * fake egress using the same directional flow helpers as a connector. Checks
 * TCP writes before Est, copied/short writes,
 * independent receive/send pressure, input bounds, stale handles, Finish,
 * default UDP/TCP connection reuse, explicit idle retirement, dedicated DNS
 * heads and DNS replies deferred until the enclosing c-ares call or Finish returns.
 * CTest: waterwall.domainresolver_transport_unit
 */
#include "DomainResolver/structure.h"
#include "fixtures/controlled_clock.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "fixtures/worker_shutdown.h"
#include "loggers/dns_logger.h"
#include "net/node_layer_solver.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

/* Exercise the private socket boundary without exposing test-only runtime APIs. */
#include "../../../../tunnels/Internals/DomainResolver/common/transport.c"

static tunnel_t *resolver;
static line_t   *observed_line;
static sbuf_t   *retained_write;
static unsigned  inits, writes, finishes, results, cancellations;
static unsigned  preparations, preparation_cleanups;
static bool      preparation_refuses, park_next_write;
static bool      init_establishes, init_finishes, init_aborts, init_pauses, answer_queries, submitting;
static bool      answer_ipv6, inject_empty_tcp;
static unsigned  a_questions, aaaa_questions;
static char      limit_log[1024];
static unsigned  limit_log_count;
static int       limit_log_level;

static void captureLimitLog(int level, const char *text, int length)
{
    twfRequire(length > 0 && (size_t) length < sizeof(limit_log), "transport limit diagnostic exceeds fixture storage");
    memoryCopy(limit_log, text, (size_t) length);
    limit_log[length] = '\0';
    if (strstr(limit_log, "action=closing-dns-transport") != NULL)
        twfRequire(observed_line != NULL && lineIsAlive(observed_line),
                   "transport limit diagnostic followed line destruction");
    limit_log_level = level;
    ++limit_log_count;
}

static void requireLimitLog(unsigned count, int level, const char *reason, const char *action, bool peer_known)
{
    char expected_reason[96], expected_action[96];
    snprintf(expected_reason, sizeof(expected_reason), "reason=%s", reason);
    snprintf(expected_action, sizeof(expected_action), "action=%s", action);
    twfRequire(limit_log_count == count && limit_log_level == level &&
                   strstr(limit_log, "node=dns-transport-limit-test") != NULL &&
                   strstr(limit_log, "worker=0") != NULL && strstr(limit_log, expected_reason) != NULL &&
                   strstr(limit_log, expected_action) != NULL && strstr(limit_log, "used=") != NULL &&
                   strstr(limit_log, "incoming=") != NULL && strstr(limit_log, "limit=") != NULL &&
                   strstr(limit_log, "suppressed=0") != NULL &&
                   (! peer_known ||
                    (strstr(limit_log, "peer=127.0.0.53:53") != NULL && strstr(limit_log, "transport=") != NULL)),
               "transport limit diagnostic lost severity, cause, endpoint, action or counters");
}

static void unexpectedNestedCallback(void *userdata)
{
    discard userdata;
    twfRequire(false, "an independent callback interrupted DNS transport preparation");
}

static bool prepareOwned(tunnel_t *helper, tunnel_t *owner, line_t *line, void *storage)
{
    discard                  owner;
    domainresolver_lstate_t *ls = lineGetState(line, helper);
    twfRequire(ls->dns_transport != NULL, "owned preparation lost exact transport association");
    twfRequire(tunnelRunCallback(line->creator, line, unexpectedNestedCallback, NULL) == kTunnelCallbackBusy,
               "DNS preparation did not occupy the creator slot");
    twfRequire(storage != NULL && ((uint8_t *) storage)[0] == 0, "owned preparation storage was not initialized");
    address_context_t *target = lineGetDestinationAddressContext(line);
    twfRequire(addresscontextDestinationIsPinned(target) && addresscontextIsResolverDns(target) && target->port == 53 &&
                   addresscontextIsIpType(target),
               "owned preparation lost authoritative target");
    if (target->proto_udp)
    {
        domainresolverPrepareEndpoints(helper, line, target, 1);
        twfRequire(ls->dns_transport && ! ls->endpoints, "DNS pin started application endpoint preparation");
    }
    ((uint8_t *) storage)[0] = 0x5a;
    ++preparations;
    return ! preparation_refuses;
}

static void destroyOwnedPreparation(tunnel_t *helper, tunnel_t *owner, line_t *line, void *storage)
{
    discard helper;
    discard owner;
    discard line;
    twfRequire(((uint8_t *) storage)[0] == 0x5a, "owned preparation storage was overwritten before cleanup");
    ++preparation_cleanups;
}

// These isolated consumers bypass ordinary application Init. Prepare
// the same user storage that the registered resolver cleanup will release.
static line_t *createWaiter(void)
{
    line_t *line = lineCreateForTunnel(resolver, 0);
    domainresolverLinestateInitialize(resolver, lineGetState(line, resolver));
    *(uint8_t *) domainresolverTunnelGetUserLineState(resolver, line) = 0x5a;
    return line;
}

static void observeInit(tunnel_t *next, line_t *line)
{
    tunnel_chain_t *chain = tunnelGetChain(resolver);
    twfRequire(chain->finalized && tunnelGetChain(next) == chain && tunnelGetChain(next->prev) == chain &&
                   line->pools == tunnelchainGetLinePools(chain) && line->creator == next->prev,
               "DNS creator, pool and egress must share the finalized chain");
    twfRequire(lineTunnelIsAttached(line, next->prev) && lineTunnelIsAttached(line, next),
               "DNS owner and egress must participate before the egress Init callback");
    twfRequire(lineTunnelIsAttached(line, resolver) == (next->prev == resolver),
               "the application resolver joined the dedicated DNS path");
    const domainresolver_lstate_t *ls         = lineGetState(line, resolver);
    const domainresolver_socket_t *connection = ls->dns_transport;
    twfRequire(connection != NULL && connection->line == line,
               "DNS socket was not associated with its resolver slot before Init");
    twfRequire(observed_line == NULL, "previous owned line was not released by fixture");
    ++inits;
    observed_line = line;
    lineRef(line);
    twfRequire(addresscontextIsResolverDns(lineGetDestinationAddressContext(line)), "DNS marker missing at Init");
    address_context_t *target = lineGetDestinationAddressContext(line);
    twfRequire(addresscontextDestinationIsPinned(target) && target->port == 53 && addresscontextIsIpType(target),
               "generated DNS endpoint was not pinned before outward Init");
    /* The fixture is the terminal peer consumer, like UdpConnector or the
     * logical target selection in a proxy client. */
    addresscontextSetDestinationPinned(target, false);
    twfRequire(linePrefersOrdinaryReadDownstream(line), "DNS endpoint did not request ordinary bytes");
    if (init_aborts)
    {
        tunnelFailLine(next, line);
        return;
    }
    if (init_finishes)
    {
        tunnelCloseFrom(next, line);
        twfRequire(lineCanStartWork(line, next->prev) && ! lineTunnelIsAttached(line, next),
                   "egress close reentered DNS owner during Init");
        return;
    }
    if (init_establishes)
        tunnelPrevDownstreamEst(next, line);
    if (init_pauses)
        tunnelHoldPressure(next, line, true);
}

static void observeFinish(tunnel_t *next, line_t *line)
{
    twfRequire(lineIsAlive(line) && ! lineTunnelIsAttached(line, next->prev) && lineTunnelIsAttached(line, next),
               "DNS owner failed to retire before egress Finish");
    twfRequireLineStateZeroed(line, resolver, "DNS owner notified egress before clearing its slot");
    ++finishes;
}

static sbuf_t *makeInput(line_t *line, size_t length, int fill)
{
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(line), length, 32);
    sbufSetLength(buf, length);
    memorySet(sbufGetMutablePtr(buf), fill, length);
    return buf;
}

static void answerQuery(tunnel_t *next, line_t *line, const uint8_t *query, size_t query_length, bool tcp)
{
    size_t end = 12;
    twfRequire(query_length > 16, "short DNS query");
    while (end < query_length && query[end] != 0)
        end += (size_t) query[end] + 1;
    end += 5;
    twfRequire(end <= query_length, "invalid DNS question");
    const bool   ipv4          = query[end - 4] == 0 && query[end - 3] == 1;
    twfRequire(ipv4 || (query[end - 4] == 0 && query[end - 3] == 28), "unexpected DNS question type");
    if (ipv4)
        ++a_questions;
    else
        ++aaaa_questions;
    const size_t answer_length = end + (ipv4 ? 16 : answer_ipv6 ? 28 : 0);
    const size_t prefix        = tcp ? 2 : 0;
    sbuf_t      *answer        = makeInput(line, prefix + answer_length, 0);
    uint8_t     *wire          = sbufGetMutablePtr(answer);
    if (tcp)
    {
        wire[0] = (uint8_t) (answer_length >> 8);
        wire[1] = (uint8_t) answer_length;
        wire += prefix;
    }
    memoryCopy(wire, query, end);
    wire[2] = 0x81;
    wire[3] = 0x80;
    wire[6] = 0;
    wire[7] = ipv4 || answer_ipv6 ? 1 : 0;
    wire[8] = wire[9] = wire[10] = wire[11] = 0;
    if (ipv4)
    {
        const uint8_t record[] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 42};
        memoryCopy(wire + end, record, sizeof(record));
    }
    else if (answer_ipv6)
    {
        const uint8_t record[] = {0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, 0x20, 0x01,
                                  0x0d, 0xb8, 0, 0,  0, 0, 0, 0, 0, 0,  0, 0,  0,    42};
        memoryCopy(wire + end, record, sizeof(record));
    }
    if (tcp && inject_empty_tcp)
        tunnelPrevDownstreamPayload(next, line, makeInput(line, 0, 0));
    tunnelPrevDownstreamPayload(next, line, answer);
    if (tcp && inject_empty_tcp)
        tunnelPrevDownstreamPayload(next, line, makeInput(line, 0, 0));
}

static input_result_t observeWrite(tunnel_t *next, line_t *line, input_t *input)
{
    if (park_next_write)
    {
        park_next_write         = false;
        twf_payload_gate_t gate = {0};
        return twfParkCurrentWrite(&gate, next, line, true, input);
    }
    sbuf_t *buf = inputTake(input);
    ++writes;
    if (! answer_queries)
    {
        twfRequire(retained_write == NULL, "fixture retained two writes");
        retained_write = buf;
        return kInputReady;
    }
    const uint8_t *query     = sbufGetRawPtr(buf);
    size_t         remaining = sbufGetLength(buf);
    if (lineGetDestinationAddressContext(line)->proto_tcp)
    {
        // These short fixture questions fit within a transport write chunk;
        // c-ares may combine multiple length-prefixed questions in one write.
        while (remaining != 0)
        {
            twfRequire(remaining >= 2, "short TCP DNS length prefix");
            size_t length = ((size_t) query[0] << 8) | query[1];
            twfRequire(length <= remaining - 2, "incomplete fixture TCP DNS query");
            answerQuery(next, line, query + 2, length, true);
            query += length + 2;
            remaining -= length + 2;
        }
    }
    else
        answerQuery(next, line, query, remaining, false);
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void installEgress(tunnel_t *next)
{
    next->fnInitU    = observeInit;
    next->fnPayloadU = observeWrite;
    next->fnFinishU  = observeFinish;
}

static void resolved(void *userdata, int status, const char *error, const dns_resolved_addr_t *addrs, size_t count)
{
    discard userdata;
    discard error;
    twfRequire(! submitting, "synchronous line response reentered the enclosing c-ares call");
    twfRequire(status == ARES_SUCCESS && count == 1 && addrs[0].family == AF_INET, "fake DNS answer was not resolved");
    const struct sockaddr_in *address = (const struct sockaddr_in *) &addrs[0].addr;
    twfRequire(ntohl(address->sin_addr.s_addr) == 0x7f00002aU, "DNS answer changed");
    ++results;
}

static void releaseObserved(void)
{
    twfRequire(observed_line != NULL && ! lineIsAlive(observed_line), "owned DNS line survived close");
    twfRequireLineStateZeroed(observed_line, resolver, "DNS close left resolver state behind");
    twfRequire(twfLineRefCount(observed_line) == 1, "DNS close leaked a line reference");
    twfReleaseObservedLine(observed_line);
    observed_line = NULL;
}

static void resolveWaiter(tunnel_t *owner, line_t *line, void *userdata, int status, const char *error,
                          const dns_resolved_addr_t *addrs, size_t count)
{
    twfRequire(owner == resolver && line == userdata && lineIsAlive(line) && line != observed_line,
               "DNS completion reached the wrong application line");
    resolved(NULL, status, error, addrs, count);
}

static void testTransportFinishWithWaiters(tunnel_t *next, const asyncdns_options_t *options)
{
    twfSetCase(next->prev == resolver ? "DNS transport Finish unwinds before shared waiter completion"
                                      : "dedicated DNS head retires before shared waiter completion");
    domainresolver_transport_t *transport = domainresolverTransportCreate(resolver, next, 0, options);
    twfRequire(transport != NULL, "failed to create shared waiter channel");
    line_t *retired  = createWaiter();
    line_t *survivor = createWaiter();
    lineRef(retired);
    const unsigned before_results  = results;
    const unsigned before_finishes = finishes;
    twfRequire(lineResolveDomainOnResolverFamilyAsync(retired,
                                                      &transport->resolver,
                                                      "retired-waiter.test",
                                                      NULL,
                                                      SOCK_STREAM,
                                                      AF_INET,
                                                      resolveWaiter,
                                                      resolver,
                                                      retired) == ARES_SUCCESS &&
                   lineResolveDomainOnResolverFamilyAsync(survivor,
                                                          &transport->resolver,
                                                          "live-waiter.test",
                                                          NULL,
                                                          SOCK_STREAM,
                                                          AF_INET,
                                                          resolveWaiter,
                                                          resolver,
                                                          survivor) == ARES_SUCCESS,
               "failed to submit application waiters on one channel");
    /* Finish must race two accepted answers. Init feedback can already
     * have released the first query. Service only the writable edge here,
     * leaving both replies for the subsequent read-ready pass. */
    domainresolver_socket_t *socket = transport->sockets;
    twfRequire(socket && dnsTransportCanWrite(socket), "shared DNS channel did not request another write");
    const ares_fd_events_t writable = {.fd = socket->handle, .events = ARES_FD_EVENT_WRITE};
    socket->write_blocked           = false;
    discard ares_process_fds(transport->resolver.channel, &writable, 1, ARES_PROCESS_FLAG_NONE);
    twfRequire(observed_line != NULL && transport->socket_count == 1 &&
                   ares_queue_active_queries(transport->resolver.channel) == 2 &&
                   bufferqueueGetEntryCount(&transport->sockets->input) == 2 && results == before_results,
               "fixture did not leave two live queries with admitted answers on one DNS line");

    /* The source owns the first application line. Its request reference must
     * settle independently of both the owned DNS line and the live waiter. */
    tunnelCloseFrom(resolver, retired);
    tunnelCloseFrom(next, observed_line);
    twfRequire(! lineIsAlive(observed_line) && lineIsAlive(survivor) && results == before_results &&
                   finishes == before_finishes && twfLineRefCount(retired) == 2,
               "DNS Finish reflected, deferred owner death or dispatched a waiter inline");
    wloop_t *loop = getWorkerLoop(0);
    for (unsigned i = 0; i < 8 && results == before_results; ++i)
        twfRequire(wloopProcessEvents(loop, 5) >= 0, "DNS waiter event-loop dispatch failed");
    twfRequire(results == before_results + 1 && twfLineRefCount(retired) == 1 && twfLineRefCount(survivor) == 1,
               "later DNS processing lost the live waiter or retained request references");

    lineUnref(retired);
    tunnelCloseFrom(resolver, survivor);
    domainresolverTransportDestroy(transport);
    releaseObserved();
    twfRequire(finishes == before_finishes, "DNS channel stop repeated Finish after transport detachment");
}

static domainresolver_transport_t *queued_transport;

/* A provider call inside Est queues the query. Only a fresh turn can
 * open its virtual socket and discover the egress's Init-time pressure. */
static void testQueuedFeedback(tunnel_t *owner, line_t *line)
{
    owner->fnEstD = domainresolverTunnelDownstreamEst;
    const domainresolver_query_t query = {.domain   = "resume.test",
                                          .socktype = SOCK_STREAM,
                                          .family   = AF_UNSPEC,
                                          .on_line  = resolveWaiter,
                                          .tunnel   = owner,
                                          .userdata = line};
    twfRequire(domainresolverTransportResolve(queued_transport, line, &query) == ARES_SUCCESS,
               "queued UDP lookup submission failed");
    twfRequire(queued_transport->pending_query_charge && ! queued_transport->sockets && ! observed_line,
               "queued UDP lookup entered c-ares before the submitting Est returned");
}

static void testUdpResume(tunnel_t *next, const asyncdns_options_t *options, bool queued)
{
    twfSetCase(queued ? "deferred c-ares UDP lookup observes Init pressure"
                      : "c-ares UDP writes resume before the retry deadline");
    domainresolver_transport_t *transport = domainresolverTransportCreate(resolver, next, 0, options);
    twfRequire(transport != NULL, "failed to create paused UDP channel");
    const unsigned initial_writes  = writes;
    const unsigned initial_results = results;
    line_t        *companion       = NULL;
    init_pauses                    = true;
    submitting                     = true;
    if (queued)
    {
        companion         = createWaiter();
        queued_transport  = transport;
        resolver->fnEstD  = testQueuedFeedback;
        tunnelDownstreamEst(resolver, companion);
        queued_transport = NULL;
        twfRequire(! observed_line && twfLineRefCount(companion) == 2,
                   "deferred query lost its waiter or ran at the Est boundary");
        twfRequire(wloopProcessEvents(transport->resolver.loop, 0) >= 0, "queued DNS lookup failed");
        domainresolver_socket_t *socket = transport->sockets;
        twfRequire(! transport->pending_query_charge && socket && socket->line == observed_line && observed_line &&
                       observed_line != companion && lineTunnelIsAttached(observed_line, next) &&
                       tunnelConsumerPaused(transport->creator, observed_line, true) && ! dnsTransportCanWrite(socket),
                   "queued lookup skipped DNS Init or its pressure feedback");
    }
    else
        twfRequire(asyncdnsResolve(&transport->resolver, "resume.test", NULL, SOCK_STREAM, resolved, NULL) ==
                       ARES_SUCCESS,
                   "paused UDP lookup submission failed");
    submitting  = false;
    init_pauses = false;
    twfRequire(observed_line != NULL && writes == initial_writes, "UDP query escaped an Init-time Pause");
    dnsTransportProcess(transport);
    twfRequire(writes == initial_writes && results == initial_results, "paused UDP processing made progress");
    tunnelReleaseUpstreamInput(next, observed_line);
    // Real c-ares buffers the blocked datagrams. No timeout, new request or direct
    // socket-send call is allowed to rescue them after the producer resumes.
    for (unsigned i = 0; i < 8 && results == initial_results; ++i)
        twfRequire(wloopProcessEvents(transport->resolver.loop, 5) >= 0, "UDP DNS event-loop dispatch failed");
    twfRequire(writes > initial_writes && results == initial_results + 1,
               "UDP Resume left c-ares output waiting for a DNS timeout or another request");
    const unsigned completed_writes = writes;
    dnsTransportProcess(transport);
    twfRequire(writes == completed_writes && results == initial_results + 1,
               "completed UDP output was sent again after Resume");
    if (companion)
    {
        twfRequire(twfLineRefCount(companion) == 1, "completed UDP lookup retained its waiter");
        tunnelCloseFrom(resolver, companion);
    }
    domainresolverTransportQuiesce(transport);
    releaseObserved();
    domainresolverTransportDestroy(transport);
}

static void testEarlyTcpQuery(tunnel_t *next, const asyncdns_options_t *options, bool pause_on_init)
{
    twfSetCase(next->prev != resolver ? "dedicated DNS head routes TCP Pause, Resume, replies and Est"
               : pause_on_init        ? "c-ares TCP sends on Resume before Est"
                                      : "c-ares TCP resolves before Est");
    asyncdns_options_t tcp_options        = *options;
    tcp_options.flags_set                 = true;
    tcp_options.flags                     = ARES_FLAG_USEVC | ARES_FLAG_STAYOPEN;
    domainresolver_transport_t *transport = domainresolverTransportCreate(resolver, next, 0, &tcp_options);
    twfRequire(transport != NULL, "failed to create early TCP channel");
    const unsigned initial_writes  = writes;
    const unsigned initial_results = results;
    init_establishes               = false;
    init_pauses                    = pause_on_init;
    submitting                     = true;
    twfRequire(asyncdnsResolve(&transport->resolver, "early-tcp.test", NULL, SOCK_STREAM, resolved, NULL) ==
                   ARES_SUCCESS,
               "early TCP lookup submission failed");
    submitting  = false;
    init_pauses = false;
    twfRequire(observed_line != NULL && lineGetDestinationAddressContext(observed_line)->proto_tcp &&
                   writes == initial_writes && results == initial_results,
               "early TCP query did not defer writing to the event loop");
    if (pause_on_init)
    {
        dnsTransportProcess(transport);
        twfRequire(writes == initial_writes && results == initial_results, "TCP query escaped an Init-time Pause");
        tunnelReleaseUpstreamInput(next, observed_line);
    }
    for (unsigned i = 0; i < 8 && results == initial_results; ++i)
        twfRequire(wloopProcessEvents(transport->resolver.loop, 5) >= 0, "TCP DNS event-loop dispatch failed");
    twfRequire(writes > initial_writes && results == initial_results + 1, "TCP DNS query waited for Est");

    const unsigned completed_writes = writes;
    tunnelPrevDownstreamEst(next, observed_line);
    tunnelPrevDownstreamEst(next, observed_line);
    dnsTransportProcess(transport);
    twfRequire(transport->sockets->transport_established && writes == completed_writes &&
                   results == initial_results + 1,
               "late or repeated Est was lost or resent TCP DNS");
    domainresolverTransportQuiesce(transport);
    releaseObserved();
    domainresolverTransportDestroy(transport);
    init_establishes = true;
}

static void testWakeDeadline(tunnel_t *next, const asyncdns_options_t *options)
{
    twfSetCase("custom DNS readiness preserves its first deadline");
    domainresolver_transport_t *transport = domainresolverTransportCreate(resolver, next, 0, options);
    twfRequire(transport != NULL, "failed to create readiness channel");
    const unsigned initial_results = results;
    twfRequire(asyncdnsResolve(&transport->resolver, "deadline-first.test", NULL, SOCK_STREAM, resolved, NULL) ==
                   ARES_SUCCESS,
               "first readiness lookup failed");
    dns_resolver_t *dns  = &transport->resolver;
    wloop_t        *loop = dns->loop;
    twfRequire(dns->timer != NULL && dns->transport_pending, "DNS input did not schedule processing");
    const uint64_t original_now = loop->cur_hrtime;
    const uint64_t original_due = dns->timer->next_timeout;
    // Model successive sub-millisecond input notifications without sleeps. An
    // already-armed deadline must survive both wakes and lookup-time refreshes.
    for (unsigned i = 0; i < 10; ++i)
    {
        loop->cur_hrtime += 500;
        asyncdnsWakeTransport(dns);
        twfRequire(dns->timer->next_timeout == original_due, "another readiness wake postponed DNS processing");
    }
    twfRequire(asyncdnsResolve(dns, "deadline-second.test", NULL, SOCK_STREAM, resolved, NULL) == ARES_SUCCESS,
               "second readiness lookup failed");
    twfRequire(dns->timer->next_timeout == original_due, "lookup-time refresh postponed pending DNS processing");
    loop->cur_hrtime = original_now;
    for (unsigned i = 0; i < 8 && results != initial_results + 2; ++i)
        twfRequire(wloopProcessEvents(loop, 5) >= 0, "DNS readiness event-loop dispatch failed");
    twfRequire(results == initial_results + 2, "queued DNS answers did not complete through the timer");
    domainresolverTransportQuiesce(transport);
    releaseObserved();
    domainresolverTransportDestroy(transport);
}

static void cancelled(void *userdata, int status, const char *error, const dns_resolved_addr_t *addrs, size_t count)
{
    discard userdata;
    discard error;
    twfRequire(asyncdnsStatusIsShutdown(status) && addrs == NULL && count == 0,
               "pending TCP lookup was not cancelled during quiescence");
    ++cancellations;
}

static void testPendingTcpQuiesce(tunnel_t *next, const asyncdns_options_t *options)
{
    twfSetCase("quiescence drains a c-ares-owned pending TCP connection");
    asyncdns_options_t tcp_options        = *options;
    tcp_options.flags_set                 = true;
    tcp_options.flags                     = ARES_FLAG_USEVC;
    domainresolver_transport_t *transport = domainresolverTransportCreate(resolver, next, 0, &tcp_options);
    twfRequire(transport != NULL, "failed to create pending TCP channel");
    const unsigned initial_writes        = writes;
    const unsigned initial_finishes      = finishes;
    const unsigned initial_cancellations = cancellations;
    init_establishes                     = false;
    twfRequire(asyncdnsResolve(&transport->resolver, "pending-tcp.test", NULL, SOCK_STREAM, cancelled, NULL) ==
                   ARES_SUCCESS,
               "pending TCP lookup submission failed");
    twfRequire(observed_line != NULL && transport->socket_count == 1 && transport->sockets->tcp &&
                   ares_queue_active_queries(transport->resolver.channel) != 0 && writes == initial_writes,
               "fixture did not leave a real DNS TCP query pending");
    domainresolverTransportQuiesce(transport);
    twfRequire(cancellations == initial_cancellations + 1 && finishes == initial_finishes + 1 &&
                   transport->sockets == NULL && transport->resolver.channel == NULL &&
                   transport->resolver.timer == NULL,
               "pending TCP quiescence did not settle its query, socket, timer and line once");
    releaseObserved();
    domainresolverTransportDestroy(transport);
    twfRequire(cancellations == initial_cancellations + 1 && finishes == initial_finishes + 1,
               "destroy repeated pending TCP settlement");
    init_establishes = true;
}

static line_t *close_companion;
static bool    queue_peer_finish;

static void closeFromCompanion(tunnel_t *owner, line_t *line);

static input_result_t queueBeforeClose(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    resolver->fnEstD = closeFromCompanion;
    tunnelDownstreamEst(resolver, close_companion);
    twfRequire(lineCanStartWork(line, resolver), "companion close ran inside the DNS callback");
    tunnelPrevDownstreamEst(next, line);
    tunnelPrevDownstreamPayload(next, line, makeInput(line, 1, 'X'));
    tunnelPrevDownstreamPayload(next, line, makeInput(line, 1, 'Y'));
    if (queue_peer_finish)
        tunnelCloseFrom(next, line);
    return kInputReady;
}

/* The handle is closed immediately. Input and possibly a peer Finish
 * already in the worker FIFO will reach the slot before local cleanup. */
static void closeFromCompanion(tunnel_t *owner, line_t *line)
{
    owner->fnEstD = domainresolverTunnelDownstreamEst;
    twfRequire(line == close_companion, "close used the wrong companion");
    domainresolver_socket_t *socket = dnsTransportLine(owner, observed_line);
    twfRequire(dnsTransportClose(socket->handle, socket->transport) == 0, "companion virtual close failed");
    twfRequire(! lineCanStartWork(observed_line, owner) && lineTunnelIsAttached(observed_line, owner) &&
                   *(uint8_t *) domainresolverTunnelGetUserLineState(owner, observed_line) == 0x5a,
               "queued close destroyed preparation early or left admission open");
}

static void testOwnedPreparation(tunnel_t *next, const asyncdns_options_t *options)
{
    twfSetCase("shared entries prepare and clean owned UDP/TCP lines without helper Init");
    domainresolver_tstate_t *ts = tunnelGetState(resolver);
    ts->shared_entry = ts->dns_egress     = next;
    domainresolver_transport_t *transport = domainresolverTransportCreate(resolver, next, 0, options);
    twfRequire(transport != NULL, "owned preparation transport construction failed");
    sockaddr_u peer          = {0};
    peer.sin.sin_family      = AF_INET;
    peer.sin.sin_port        = htons(53);
    peer.sin.sin_addr.s_addr = htonl(0x7f000035U);
    for (unsigned tcp = 0; tcp < 2; ++tcp)
    {
        for (unsigned synchronous_finish = 0; synchronous_finish < 2; ++synchronous_finish)
        {
            init_finishes                  = synchronous_finish != 0;
            const unsigned prepared_before = preparations;
            const unsigned cleanup_before  = preparation_cleanups;
            ares_socket_t  socket          = dnsTransportOpen(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0, transport);
            int            result          = dnsTransportConnect(socket, &peer.sa, sizeof(peer.sin), 0, transport);
            twfRequire((synchronous_finish ? result == -1 : result == 0) && preparations == prepared_before + 1,
                       "owned preparation failed or ran more than once");
            dnsTransportClose(socket, transport);
            releaseObserved();
            twfRequire(preparation_cleanups == cleanup_before + 1, "owned line cleanup did not run exactly once");
        }
    }
    // c-ares calls connect inside an operation. Neither Abort nor an ordinary
    // reverse Finish can clean up the creator before connect returns.
    for (unsigned abort_init = 0; abort_init < 2; ++abort_init)
    {
        twfSetCase(abort_init ? "DNS egress aborts Init inside c-ares" : "DNS egress closes during Init inside c-ares");
        init_aborts                   = abort_init != 0;
        init_finishes                 = ! init_aborts;
        const unsigned prior_cleanups = preparation_cleanups;
        ares_socket_t  handle         = dnsTransportOpen(AF_INET, SOCK_DGRAM, 0, transport);
        wloopEnterOperation();
        twfRequire(dnsTransportConnect(handle, &peer.sa, sizeof(peer.sin), 0, transport) == -1 && errno == ECONNREFUSED,
                   "connect accepted an egress that closed during Init");
        twfRequire(observed_line && transport->sockets->line == observed_line &&
                       observed_line->aborting == init_aborts && preparation_cleanups == prior_cleanups,
                   "connect changed the close mode or ran cleanup inside c-ares");
        wloopLeaveOperation(transport->resolver.loop);
        twfRequire(! transport->sockets->line && dnsTransportClose(handle, transport) == 0 &&
                       preparation_cleanups == prior_cleanups + 1,
                   "failed DNS Init did not settle the socket and preparation exactly once");
        releaseObserved();
    }
    init_finishes = init_aborts = false;
    close_companion             = createWaiter();
    next->fnPayloadU = queueBeforeClose;
    for (unsigned peer_finish = 0; peer_finish < 2; ++peer_finish)
    {
        twfSetCase(peer_finish ? "DNS peer Finish precedes queued virtual close"
                               : "DNS input precedes queued virtual close");
        queue_peer_finish             = peer_finish != 0;
        const unsigned prior_cleanups = preparation_cleanups;
        const unsigned prior_finishes = finishes;
        ares_socket_t  handle         = dnsTransportOpen(AF_INET, SOCK_DGRAM, 0, transport);
        twfRequire(dnsTransportConnect(handle, &peer.sa, sizeof(peer.sin), 0, transport) == 0,
                   "shared DNS socket failed to connect for queued close");
        tunnelNextUpstreamPayload(resolver, observed_line, makeInput(observed_line, 1, 'X'));
        twfRequire(transport->sockets == NULL && preparation_cleanups == prior_cleanups + 1 &&
                       finishes == prior_finishes + (queue_peer_finish ? 0U : 1U),
                   "queued virtual close failed to settle exactly once");
        releaseObserved();
    }

    next->fnPayloadU = observeWrite;
    resolver->fnEstD = domainresolverTunnelDownstreamEst;
    tunnelCloseFrom(resolver, close_companion);
    close_companion = NULL;

    preparation_refuses           = true;
    const unsigned cleanup_before = preparation_cleanups;
    ares_socket_t  refused        = dnsTransportOpen(AF_INET, SOCK_DGRAM, 0, transport);
    twfRequire(dnsTransportConnect(refused, &peer.sa, sizeof(peer.sin), 0, transport) == -1 &&
                   transport->sockets->line == NULL && observed_line == NULL,
               "failed preparation entered owner Init or left owned line alive");
    dnsTransportClose(refused, transport);
    twfRequire(preparation_cleanups == cleanup_before + 1, "failed owned preparation did not settle storage");
    preparation_refuses = false;
    domainresolverTransportDestroy(transport);
    ts->shared_entry = ts->dns_egress = NULL;
}

static void resolveUncached(domainresolver_transport_t *transport, const char *name)
{
    const unsigned initial_results = results;
    const unsigned initial_writes  = writes;
    submitting                     = true;
    twfRequire(asyncdnsResolve(&transport->resolver, name, NULL, SOCK_STREAM, resolved, NULL) == ARES_SUCCESS,
               "connection reuse lookup submission failed");
    submitting = false;
    for (unsigned i = 0; i < 8 && results == initial_results; ++i)
        dnsTransportProcess(transport);
    twfRequire(results == initial_results + 1 && writes > initial_writes,
               "uncached query did not exchange DNS data and complete");
    twfRequire(ares_queue_active_queries(transport->resolver.channel) == 0,
               "connection reuse check ran while a query was still active");
}

static void testConnectionReuse(tunnel_t *next, const asyncdns_options_t *options, bool tcp, bool stay_open)
{
    twfSetCase(stay_open ? (tcp ? "default TCP DNS connection reuse" : "default UDP DNS connection reuse")
                         : (tcp ? "explicit TCP DNS idle retirement" : "explicit UDP DNS idle retirement"));
    asyncdns_options_t configured = *options;
    if (! stay_open)
    {
        configured.flags_set = true;
        configured.flags     = ARES_FLAG_EDNS;
    }
    if (tcp)
    {
        configured.flags_set = true;
        configured.flags |= ARES_FLAG_USEVC;
    }
    domainresolver_transport_t *transport = domainresolverTransportCreate(resolver, next, 0, &configured);
    twfRequire(transport != NULL, "connection reuse transport construction failed");
    const unsigned initial_inits    = inits;
    const unsigned initial_finishes = finishes;
    resolveUncached(transport, "reuse-first.test");
    twfRequire(inits == initial_inits + 1 && observed_line != NULL &&
                   lineGetDestinationAddressContext(observed_line)->proto_tcp == tcp,
               "first lookup did not use the intended DNS transport");
    if (stay_open)
    {
        line_t *first_line = observed_line;
        twfRequire(lineIsAlive(first_line) && transport->socket_count == 1 && finishes == initial_finishes,
                   "default DNS connection closed when its first lookup became idle");
        const ares_socket_t first_handle = transport->sockets->handle;
        resolveUncached(transport, "reuse-second.test");
        twfRequire(observed_line == first_line && lineIsAlive(first_line) && inits == initial_inits + 1 &&
                       transport->socket_count == 1 && transport->sockets->handle == first_handle &&
                       finishes == initial_finishes,
                   "sequential uncached lookup did not reuse the idle DNS connection");
        domainresolverTransportQuiesce(transport);
        twfRequire(finishes == initial_finishes + 1, "quiescence did not close the reused DNS line once");
        releaseObserved();
    }
    else
    {
        twfRequire(transport->socket_count == 0 && finishes == initial_finishes + 1,
                   "explicit flags without stay-open retained an idle DNS connection");
        releaseObserved();
        resolveUncached(transport, "reuse-second.test");
        twfRequire(inits == initial_inits + 2 && transport->socket_count == 0 && finishes == initial_finishes + 2,
                   "explicit idle retirement did not open and close a fresh connection for the next lookup");
        releaseObserved();
        domainresolverTransportQuiesce(transport);
    }
    twfRequire(transport->sockets == NULL && transport->resolver.channel == NULL && transport->resolver.timer == NULL,
               "DNS connection lifetime test left channel, socket or timer state after quiescence");
    const unsigned quiesced_finishes = finishes;
    domainresolverTransportDestroy(transport);
    twfRequire(finishes == quiesced_finishes, "destroy repeated idle DNS connection cleanup");
}

static void testNativeChannelFlags(const asyncdns_options_t *options)
{
    twfSetCase("native DNS honors default stay-open and explicit flag replacement");
    for (unsigned explicit_flags = 0; explicit_flags < 2; ++explicit_flags)
    {
        asyncdns_options_t configured = *options;
        if (explicit_flags)
        {
            configured.flags_set = true;
            configured.flags     = ARES_FLAG_EDNS;
        }
        dns_resolver_t native;
        twfRequire(asyncdnsInit(&native, getWorkerLoop(0), &configured) == ARES_SUCCESS,
                   "native channel flag check failed to initialize");
        struct ares_options saved = {0};
        int                 mask  = 0;
        twfRequire(ares_save_options(native.channel, &saved, &mask) == ARES_SUCCESS,
                   "native channel effective flags could not be read");
        twfRequire((saved.flags & ARES_FLAG_EDNS) != 0 && ((saved.flags & ARES_FLAG_STAYOPEN) != 0) == ! explicit_flags,
                   "native channel changed default EDNS/stay-open or ignored explicit flag replacement");
        ares_destroy_options(&saved);
        asyncdnsCleanup(&native);
    }
}

typedef struct family_result_s
{
    int      family;
    unsigned callbacks;
} family_result_t;

static void familyLineResolved(tunnel_t *t, line_t *line, void *userdata, int status, const char *error,
                               const dns_resolved_addr_t *addrs, size_t count)
{
    discard t;
    discard error;
    twfRequire(lineIsAlive(line), "family lookup completed on a dead application line");
    family_result_t *result = userdata;
    twfRequire(status == ARES_SUCCESS && count == (result->family == AF_UNSPEC ? 2U : 1U),
               "family-constrained lookup returned the wrong result count");
    for (size_t i = 0; i < count; ++i)
        twfRequire(result->family == AF_UNSPEC || addrs[i].family == result->family,
                   "family-constrained lookup returned another family");
    ++result->callbacks;
}

static void testQueryFamilies(tunnel_t *next, const asyncdns_options_t *options)
{
    twfSetCase("effective DNS strategies query only required address families");
    const enum domain_strategy    strategies[] = {kDsInvalid, kDsPreferIpV4, kDsPreferIpV6, kDsOnlyIpV4, kDsOnlyIpV6};
    domainresolver_tstate_t      *ts           = tunnelGetState(resolver);
    const domainresolver_tstate_t saved        = *ts;
    node_t                        helper_node  = {.type = (char *) "DomainResolver"};
    tunnel_t                     *helper       = domainresolverTunnelCreate(&helper_node);
    twfRequire(helper != NULL, "family strategy helper creation failed");
    domainresolverTunnelSetProvider(helper, resolver);
    domainresolverTunnelUseLineStrategy(helper, true);
    domainresolver_transport_t *workers[1] = {NULL};
    ts->dns_workers                        = workers;
    ts->dns_workers_count                  = 1;
    ts->dns_egress                         = next;
    answer_ipv6                            = true;
    for (unsigned mode = kDomainResolverModeDirect; mode <= kDomainResolverModeChain; ++mode)
    {
        ts->mode = (domainresolver_mode_t) mode;
        for (unsigned strategy_index = 0; strategy_index < ARRAY_SIZE(strategies); ++strategy_index)
        {
            const enum domain_strategy strategy = strategies[strategy_index];
            const int family = strategy == kDsOnlyIpV4 ? AF_INET : strategy == kDsOnlyIpV6 ? AF_INET6 : AF_UNSPEC;
            for (unsigned api = 0; api < 3; ++api)
            {
                workers[0] = domainresolverTransportCreate(resolver, next, 0, options);
                twfRequire(workers[0] != NULL, "family channel creation failed");
                line_t         *line     = createWaiter();
                family_result_t result   = {.family = family};
                const unsigned  before_a = a_questions, before_aaaa = aaaa_questions;
                ts->use_line_strategy = false;
                ts->strategy          = api == 0 ? strategy : (family == AF_INET ? kDsOnlyIpV6 : kDsOnlyIpV4);
                addresscontextSetDomainStrategy(lineGetDestinationAddressContext(line),
                                                api == 1 ? strategy : ts->strategy);
                int status = api == 2 ? domainresolverResolveWithStrategy(resolver,
                                                                          line,
                                                                          "family.test",
                                                                          NULL,
                                                                          SOCK_DGRAM,
                                                                          strategy,
                                                                          familyLineResolved,
                                                                          resolver,
                                                                          &result)
                                      : domainresolverTunnelResolve(api == 1 ? helper : resolver,
                                                                    line,
                                                                    "family.test",
                                                                    NULL,
                                                                    SOCK_STREAM,
                                                                    familyLineResolved,
                                                                    resolver,
                                                                    &result);
                twfRequire(status == ARES_SUCCESS, "family lookup submission failed");
                for (unsigned i = 0; i < 8 && result.callbacks == 0; ++i)
                    dnsTransportProcess(workers[0]);
                twfRequire(result.callbacks == 1 && a_questions - before_a == (family == AF_INET6 ? 0U : 1U) &&
                               aaaa_questions - before_aaaa == (family == AF_INET ? 0U : 1U),
                           "effective family did not control A/AAAA query emission");
                domainresolverTransportDestroy(workers[0]);
                workers[0] = NULL;
                releaseObserved();
                tunnelCloseFrom(resolver, line);
            }
        }
    }
    answer_ipv6 = false;
    *ts         = saved;
    domainresolverTunnelDestroy(helper, wwLifecycleStartupRollback());
}

static void testLimitLogging(tunnel_t *next, const asyncdns_options_t *options)
{
    twfSetCase("DNS transport limit diagnostics identify refusal and aggregate across sockets");
    logger_t *logger = createDnsLogger(NULL, false);
    twfRequire(logger != NULL, "failed to create transport limit logger");
    loggerSetLevel(logger, LOG_LEVEL_WARN);
    loggerSetHandler(logger, captureLimitLog);
    limit_log_count                       = 0;
    node_t *node                          = tunnelGetNode(resolver);
    char   *saved_name                    = node->name;
    node->name                            = (char *) "dns-transport-limit-test";
    domainresolver_transport_t *transport = domainresolverTransportCreate(resolver, next, 0, options);
    twfRequire(transport != NULL, "failed to create logging transport");
    ares_socket_t handles[kDnsTransportMaxSockets];
    for (unsigned i = 0; i < ARRAY_SIZE(handles); ++i)
    {
        handles[i] = dnsTransportOpen(AF_INET, SOCK_DGRAM, 0, transport);
        twfRequire(handles[i] != ARES_SOCKET_BAD, "socket capacity refused before its advertised limit");
    }
    twfRequire(dnsTransportOpen(AF_INET, SOCK_DGRAM, 0, transport) == ARES_SOCKET_BAD && errno == ENOBUFS,
               "socket capacity did not refuse the next socket");
    requireLimitLog(1, LOG_LEVEL_WARN, "socket-count", "refusing-dns-socket", false);
    twfRequire(strstr(limit_log, "limit=128") != NULL, "socket count diagnostic omitted its bound");
    twfRequire(dnsTransportOpen(AF_INET, SOCK_DGRAM, 0, transport) == ARES_SOCKET_BAD && limit_log_count == 1,
               "repeated socket refusal flooded the logger");
    for (unsigned i = 0; i < ARRAY_SIZE(handles); ++i)
        twfRequire(dnsTransportClose(handles[i], transport) == 0, "unconnected fixture socket cleanup failed");
    const uint32_t saved_handle = transport->next_handle;
    transport->next_handle      = INT_MAX;
    twfRequire(dnsTransportOpen(AF_INET, SOCK_DGRAM, 0, transport) == ARES_SOCKET_BAD,
               "handle exhaustion was accepted");
    requireLimitLog(2, LOG_LEVEL_WARN, "socket-id", "refusing-dns-socket", false);
    transport->next_handle = saved_handle;

    sockaddr_u peer          = {0};
    peer.sin.sin_family      = AF_INET;
    peer.sin.sin_port        = htons(53);
    peer.sin.sin_addr.s_addr = htonl(0x7f000035U);
    ares_socket_t handle     = dnsTransportOpen(AF_INET, SOCK_DGRAM, 0, transport);
    twfRequire(dnsTransportConnect(handle, &peer.sa, sizeof(peer.sin), 0, transport) == 0,
               "log fixture UDP connect failed");
    char datagram[kDnsTransportMaxDatagram + 1] = {0};
    twfRequire(dnsTransportSend(handle, datagram, sizeof(datagram), 0, NULL, 0, transport) == -1 &&
                   lineIsAlive(observed_line),
               "oversized DNS send was accepted or closed its line");
    requireLimitLog(3, LOG_LEVEL_WARN, "send-datagram-size", "rejecting-dns-send", true);
    twfRequire(strstr(limit_log, "incoming=65536") != NULL && strstr(limit_log, "limit=65535") != NULL,
               "datagram send diagnostic omitted actual size or limit");
    tunnelPrevDownstreamPayload(next, observed_line, makeInput(observed_line, sizeof(datagram), 0));
    twfRequire(! lineIsAlive(observed_line), "oversized DNS receive left the transport alive");
    requireLimitLog(4, LOG_LEVEL_ERROR, "receive-datagram-size", "closing-dns-transport", true);
    dnsTransportClose(handle, transport);
    releaseObserved();

    for (unsigned attempt = 0; attempt < 3; ++attempt)
    {
        if (attempt == 2)
            transport->limit_logs[kDnsTransportLogInputEntries].window_started_ms -= 5000;
        handle = dnsTransportOpen(AF_INET, SOCK_DGRAM, 0, transport);
        twfRequire(dnsTransportConnect(handle, &peer.sa, sizeof(peer.sin), 0, transport) == 0,
                   "entry-limit logging fixture connect failed");
        for (unsigned i = 0; i <= kDnsTransportMaxInputEntries; ++i)
            tunnelPrevDownstreamPayload(next, observed_line, makeInput(observed_line, 0, 0));
        twfRequire(! lineIsAlive(observed_line) && limit_log_count == (attempt < 2 ? 5U : 6U),
                   "entry limit logs did not aggregate across distinct DNS lines");
        if (attempt == 0)
            requireLimitLog(5, LOG_LEVEL_ERROR, "input-entries", "closing-dns-transport", true);
        if (attempt == 2)
            twfRequire(strstr(limit_log, "reason=input-entries") != NULL && strstr(limit_log, "suppressed=1") != NULL,
                       "entry-limit summary lost the suppressed event");
        dnsTransportClose(handle, transport);
        releaseObserved();
    }

    const char *reasons[] = {"input-bytes", "input-buffer-charge", "worker-input-bytes", "worker-input-buffer-charge"};
    for (unsigned reason = 0; reason < ARRAY_SIZE(reasons); ++reason)
    {
        handle = dnsTransportOpen(AF_INET, SOCK_STREAM, 0, transport);
        twfRequire(dnsTransportConnect(handle, &peer.sa, sizeof(peer.sin), 0, transport) == 0,
                   "budget-limit logging fixture connect failed");
        /* Model independently retained worker input with a real reservation,
         * then release it after this socket's admission failure settles. */
        buffer_budget_cost_t reservation = reason == 2   ? (buffer_budget_cost_t) {kDnsTransportWorkerBytes, 0}
                                           : reason == 3 ? (buffer_budget_cost_t) {0, kDnsTransportWorkerCharge}
                                                         : (buffer_budget_cost_t) {0};
        twfRequire(bufferbudgetTryAcquire(&transport->input_budget, reservation), "worker budget reservation failed");
        size_t  capacity = reason == 0   ? kDnsTransportMaxInputBytes + 1U
                           : reason == 1 ? kDnsTransportMaxInputCharge + 1U
                                         : 1U;
        sbuf_t *buf      = makeInput(observed_line, capacity, 0);
        if (reason != 0)
            sbufSetLength(buf, 1);
        tunnelPrevDownstreamPayload(next, observed_line, buf);
        twfRequire(! lineIsAlive(observed_line), "transport budget overflow survived diagnostic reporting");
        requireLimitLog(7U + reason, LOG_LEVEL_ERROR, reasons[reason], "closing-dns-transport", true);
        bufferbudgetRelease(&transport->input_budget, reservation);
        dnsTransportClose(handle, transport);
        releaseObserved();
    }
    domainresolverTransportDestroy(transport);
    node->name = saved_name;
    dnsloggerDestroy();
}

static void checkResolvedApplication(tunnel_t *t, line_t *line)
{
    twfRequire(lineTunnelIsAttached(line, t) && addresscontextIsDomainResolved(lineGetDestinationAddressContext(line)),
               "application lifecycle ran before its DNS response");
}

static unsigned nested_backlog;
static bool     reject_nested;

static void ignoreNotification(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static void nestedResult(tunnel_t *application, line_t *line, void *userdata, int status, const char *error,
                         const dns_resolved_addr_t *addrs, size_t count)
{
    twfRequire(lineCanStartWork(line, application) && ! tunnelDispatchCanStartRoot(line),
               "nested DNS result ran outside a live participant's frame");
    if (reject_nested)
    {
        twfRequire(status == ARES_EFORMERR && ! addrs && ! count, "deferred submission lost its refusal");
        ++results;
        return;
    }
    resolved(userdata, status, error, addrs, count);
    const struct sockaddr_in *address = (const struct sockaddr_in *) &addrs[0].addr;
    twfRequire(ntohs(address->sin_port) == 5300, "deferred lookup lost its service");
}

static input_result_t nestedLookup(tunnel_t *application, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    for (unsigned i = 0; i < nested_backlog; ++i)
        tunnelPrevDownstreamEst(application, line);

    char name[]    = "nested.test";
    char service[] = "5300";
    twfRequire(domainresolverTunnelResolve(
                   resolver, line, name, service, SOCK_DGRAM, nestedResult, application, NULL) == ARES_SUCCESS,
               "line-bound lookup was refused in a consumer callback");
    name[0] = service[0]                  = '\0';
    domainresolver_tstate_t    *ts        = tunnelGetState(resolver);
    domainresolver_transport_t *transport = ts->dns_workers[0];
    twfRequire(transport->sockets == NULL && transport->pending_query_charge != 0,
               "consumer callback opened a private DNS line inline");
    if (nested_backlog > kTunnelDispatchQuantum)
    {
        const size_t saved     = transport->pending_query_charge;
        char        *oversized = memoryAllocate(kDnsTransportMaxQueryCharge);
        memorySet(oversized, 'x', kDnsTransportMaxQueryCharge - 1);
        oversized[kDnsTransportMaxQueryCharge - 1] = '\0';
        twfRequire(domainresolverTunnelResolve(
                       resolver, line, oversized, NULL, SOCK_DGRAM, nestedResult, application, NULL) == ARES_EREFUSED &&
                       transport->pending_query_charge == saved,
                   "lookup exceeded the provider's submission budget");
        memoryFree(oversized);
    }
    return kInputReady;
}

static void testNestedLookup(tunnel_t *source, tunnel_t *application)
{
    domainresolver_tstate_t *ts = tunnelGetState(resolver);
    application->fnInitU = application->fnFinishU = ignoreNotification;
    application->fnPayloadU                    = nestedLookup;
    for (unsigned mode = 0; mode < 5; ++mode)
    {
        const bool retire = mode == 2;
        const bool cancel = mode == 4;
        reject_nested     = mode == 3;
        nested_backlog    = mode < 2 ? kTunnelDispatchQuantum + mode : 0;
        twfSetCase(cancel          ? "quiesce before deferred DNS submission"
                   : retire        ? "retire before deferred DNS submission"
                   : reject_nested ? "deferred DNS submission refuses a malformed name"
                   : mode == 0     ? "consumer lookup at a dispatch turn boundary"
                                   : "consumer lookup across a dispatch yield");
        const unsigned initial_results       = results;
        line_t        *line                  = twfObservedLine(source);
        twfRequire(addresscontextSetIpAddressPortProtocol(
                       lineGetDestinationAddressContext(line), "127.0.0.1", 53, IP_PROTO_UDP),
                   "failed to prepare consumer destination");
        tunnelNextUpstreamInit(source, line);
        twfRequire(tunnelIsTransparentForLine(resolver, line), "consumer did not enter the application path");
        tunnelNextUpstreamPayload(source, line, makeInput(line, 1, 1));
        if (retire)
            tunnelCloseFrom(source, line);
        domainresolver_transport_t *transport = ts->dns_workers[0];
        if (cancel)
        {
            // A standalone transport can close while the worker still admits callbacks.
            domainresolverTransportQuiesce(transport);
            twfRequire(domainresolverTunnelResolve(
                           resolver, line, "late.test", NULL, SOCK_DGRAM, nestedResult, application, NULL) ==
                           ARES_ECANCELLED,
                       "closed transport accepted a lookup on a live worker");
        }
        if (reject_nested)
        {
            // Inject a malformed name after queue admission to exercise the
            // provider's own error callback without entering c-ares.
            dns_pending_query_t *pending = list_first_entry(&transport->pending_queries, dns_pending_query_t, entry);
            pending->names[0]            = '\0';
        }
        for (unsigned i = 0; i < 96 && ! cancel &&
                             (transport->pending_query_charge || (! retire && results == initial_results) ||
                              lineRunnableEventCount(line) != 0);
             ++i)
            discard wloopProcessEvents(getWorkerLoop(0), 5);
        twfRequire(results == initial_results + (! retire && ! cancel) && transport->pending_query_charge == 0 &&
                       list_empty(&transport->pending_queries),
                   "provider lost a result, invoked a stale callback or retained a pending query");
        if (! retire)
            tunnelCloseFrom(source, line);
        domainresolverTransportDestroy(transport);
        ts->dns_workers[0] = NULL;
        if (! cancel && ! retire && ! reject_nested)
            releaseObserved();
        else
            twfRequire(! observed_line, "canceled consumer lookup opened a DNS line");
        twfRequire(! lineIsAlive(line) && twfLineRefCount(line) == 1, "consumer lookup leaked a line reference");
        twfReleaseObservedLine(line);
    }
}

static void expireBeforeLookup(void *userdata)
{
    line_t *line = userdata;
    twfRequire(lineHasCloseDeadline(line) && lineCanStartWork(line, resolver) && linePayloadParked(line, true),
               "expected a lookup with Finish waiting behind startup input");
    // The loop has already processed its timers for this turn.
    twfSetTimeMS(twfCloseDeadlineMS(line));
}

static void testCustomLookupTurn(tunnel_t *application, const asyncdns_options_t *options)
{
    /* A provider can own pending submissions without opening a DNS socket
     * or touching the private branch until the submitting slot is admitted. */
    domainresolver_tstate_t      *ts        = tunnelGetState(resolver);
    const domainresolver_tstate_t saved     = *ts;
    domainresolver_transport_t  **workers   = ts->dns_workers;
    ts->strategy                            = kDsOnlyIpV4;
    ts->prepare                             = NULL;
    ts->user_lstate_destroy                 = NULL;
    application->fnInitU = application->fnFinishU = checkResolvedApplication;
    tunnel_t *source                           = resolver->prev;
    twfRequire(source != NULL && tunnelGetChain(source) == tunnelGetChain(application),
               "application source was not indexed on the DNS chain");

    for (unsigned mode = 0; mode < 4; ++mode)
    {
        const bool cancel  = mode == 0;
        const bool tcp     = mode == 2;
        const bool expired = mode == 3;
        twfSetCase(cancel    ? "source Finish cancels an unsubmitted DNS lookup"
                   : expired ? "a late lookup wake cannot create a private DNS channel"
                   : tcp     ? "private TCP DNS starts after application Init"
                             : "private UDP DNS starts after application Init");
        ts->dns_options = *options;
        if (tcp)
            ts->dns_options.flags |= ARES_FLAG_USEVC;
        line_t            *line        = twfObservedLine(source);
        address_context_t *destination = lineGetDestinationAddressContext(line);
        addresscontextDomainSet(destination, "lookup.test", 11);
        addresscontextSetPort(destination, 443);
        addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
        const unsigned before   = writes;
        init_establishes        = false;
        init_pauses             = true;
        wloop_deferred_t expire = {0};
        if (expired)
            twfRequire(wloopDefer(getWorkerLoop(0), &expire, expireBeforeLookup, line), "cannot queue clock change");
        tunnelNextUpstreamInit(source, line);
        twfRequire(workers[0] && workers[0]->pending_query_charge && ! workers[0]->sockets && ! observed_line &&
                       lineCanStartWork(line, resolver),
                   "custom DNS did not wait for a fresh turn after application Init");
        if (expired)
            tunnelNextUpstreamPayload(source, line, makeInput(line, 1, 'X'));
        if (cancel || expired)
            tunnelCloseFrom(source, line);
        discard wloopProcessEvents(getWorkerLoop(0), 0);
        twfSetTimeMS(0);
        init_pauses = false;
        if (cancel || expired)
            twfRequire(! workers[0]->pending_query_charge && list_empty(&workers[0]->pending_queries) &&
                           ! workers[0]->sockets && ! observed_line && writes == before && line->aborting == expired,
                       "an expired or canceled query survived, opened a DNS socket or missed Abort");
        else
        {
            twfRequire(workers[0] != NULL && observed_line != NULL && observed_line != line &&
                           workers[0]->sockets->tcp == tcp &&
                           tunnelConsumerPaused(workers[0]->creator, observed_line, true) && writes == before &&
                           ! lineTunnelIsAttached(line, application),
                       "private DNS missed Init-time pressure or admitted the application too early");
            tunnelReleaseUpstreamInput(ts->dns_egress, observed_line);
            for (unsigned i = 0; i < 8 && ! lineTunnelIsAttached(line, application); ++i)
                discard wloopProcessEvents(getWorkerLoop(0), 5);
            twfRequire(writes > before && lineCanStartWork(line, application) &&
                           tunnelIsTransparentForLine(resolver, line),
                       "private DNS did not open the borrowed path after Resume");
            tunnelCloseFrom(source, line);
        }
        domainresolverTransportDestroy(workers[0]);
        workers[0] = NULL;
        if (! cancel && ! expired)
            releaseObserved();
        twfRequire(! lineIsAlive(line) && twfLineRefCount(line) == 1, "application cleanup leaked a lookup reference");
        twfReleaseObservedLine(line);
    }
    init_establishes = true;
    ts->dns_options  = *options;
    testNestedLookup(source, application);
    installEgress(application);
    *ts = saved;
}

static bool describeApplication(tunnel_t *application, topology_t *graph)
{
    return domainresolverDescribeEmbedded(graph, resolver, application, NULL);
}

static void testDedicatedHead(tunnel_t *application, const asyncdns_options_t *options)
{
    twfSetCase("dedicated DNS branch has its own creator and keeps socket state in the resolver slot");
    /* Assemble this topology separately. The shared entry has already
     * drained, and no finalized pool may grow a private branch. */
    node_t    source_node = {.type                  = (char *) "FixtureSource",
                             .flags                 = kNodeFlagChainHead,
                             .layer_group           = kNodeLayer4,
                             .layer_group_next_node = kNodeLayer4,
                             .layer_group_prev_node = kNodeLayerNone};
    tunnel_t *source      = tunnelCreate(&source_node, 0, 0);
    twfRequire(source != NULL, "failed to create lookup source");
    source->fnEstD = ignoreNotification;
    // The shared fixture retired both instances. Reassemble them with the
    // application declaring its resolver and a separate controlled DNS transport.
    resolver->next              = NULL;
    application->prev           = NULL;
    application->onDescribe     = describeApplication;
    application->node->instance = application;
    application->node->name     = (char *) "application";
    source_node.instance        = source;
    source_node.name            = (char *) "source";
    source_node.next            = application->node->name;
    source_node.hash_name       = calcHashBytes(source_node.name, stringLength(source_node.name));
    source_node.hash_next       = application->node->hash_name =
        calcHashBytes(source_node.next, stringLength(source_node.next));
    domainresolver_tstate_t *ts = tunnelGetState(resolver);
    ts->mode                    = kDomainResolverModeDirect;
    twfRequire(domainresolverCreateDnsHead(resolver), "failed to create the DNS branch head");
    ts->dns_connector_node      = (node_t) {.type                  = stringDuplicate("FixtureDnsEgress"),
                                            .flags                 = kNodeFlagChainEnd,
                                            .layer_group           = kNodeLayer4,
                                            .layer_group_prev_node = kNodeLayer4,
                                            .layer_group_next_node = kNodeLayerNone};
    ts->dns_connector_node.instance = tunnelCreate(&ts->dns_connector_node, 0, 0);
    twfRequire(ts->dns_connector_node.instance != NULL, "failed to create the DNS branch egress");
    installEgress(ts->dns_connector_node.instance);
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tunnel_t       *roots[] = {application, source};
    tunnel_chain_t *chains[ARRAY_SIZE(roots)];
    size_t          count = 0;
    twfRequire(topologyBuild(roots, ARRAY_SIZE(roots), 1, chains, &count) && count == 1,
               "DNS branch graph assembly failed");
    tunnel_chain_t *chain = chains[0];
    twfRequire(ts->dns_egress == ts->dns_connector_node.instance &&
                   ts->dns_egress->prev == ts->dns_head_node.instance && source->next == resolver &&
                   resolver->next == application,
               "private DNS branch replaced the application path");
    twfRequire(chain == tunnelGetChain(resolver) && chain->tunnels.len == 5,
               "DNS head and egress were not inserted into the application chain");
    twfRequire(chain->layer_solution_ready, "DNS branch failed layer validation");
    twfRequire(chain->sum_line_state_size == resolver->lstate_size,
               "fixture DNS branch unexpectedly requires additional storage");
    twfRequire(tunnelchainFinalize(chain), "DNS branch failed finalization");
    const ww_startup_result_t result = wwStartupContextEnd(&startup);
    twfRequire(chain->finalized && wwStartupSucceeded(result), "DNS branch failed startup");
    testEarlyTcpQuery(ts->dns_egress, options, true);
    testTransportFinishWithWaiters(ts->dns_egress, options);
    ts->dns_workers_count = 1;
    ts->dns_workers       = memoryCalloc(ts->dns_workers_count, sizeof(*ts->dns_workers));
    ts->dns_options       = *options;
    testCustomLookupTurn(application, options);

    twfSetCase("worker quiescence bars a late connection on an open virtual handle");
    line_t                     *waiter    = twfObservedLine(source);
    domainresolver_transport_t *transport = domainresolverGetTransportForLine(resolver, waiter);
    twfRequire(transport != NULL, "failed to create final private channel");
    ares_socket_t handle     = dnsTransportOpen(AF_INET, SOCK_DGRAM, 0, transport);
    sockaddr_u    peer       = {0};
    peer.sin.sin_family      = AF_INET;
    peer.sin.sin_port        = htons(53);
    peer.sin.sin_addr.s_addr = htonl(0x7f000035U);
    twfBeginWorkerQuiesce(getCurrentWorker());
    twfRequire(
        handle != ARES_SOCKET_BAD && dnsTransportConnect(handle, &peer.sa, sizeof(peer.sin), 0, transport) == -1 &&
            errno == ECONNREFUSED && ! observed_line && ! transport->sockets->line && transport->sockets->refs == 1,
        "late connect opened a private DNS line or left its socket retained");
    twfRequire(dnsTransportClose(handle, transport) == 0, "could not close rejected virtual handle");
    domainresolverTunnelOnWorkerQuiesce(resolver, 0);
    twfDrainWorkerDispatch(getCurrentWorker());
    domainresolverTunnelOnWorkerStop(resolver, 0);
    // The source can still own a line when the provider's Stop hook has finished.
    twfRequire(
        lineCanStartWork(waiter, source) &&
            domainresolverTunnelResolve(resolver, waiter, "late.test", NULL, SOCK_DGRAM, nestedResult, source, NULL) ==
                ARES_ENOTINITIALIZED &&
            ts->dns_workers[0] == NULL,
        "late lookup recreated the provider's channel after worker Stop");
    tunnelCloseFrom(source, waiter);
    twfReleaseObservedLine(waiter);
    twfChainDestroy(chain);
    resolver->prev = NULL;
    tunnelDestroy(source);
}

/* c-ares offers a write from an independent turn. The egress becomes
 * blocked during the handoff and parks that single write. */
static void parkWrite(domainresolver_transport_t *transport, ares_socket_t handle, char byte)
{
    park_next_write = true;
    twfRequire(dnsTransportSend(handle, &byte, 1, 0, NULL, 0, transport) == 1 && ! park_next_write &&
                   ! retained_write && tunnelPayloadPending(observed_line, true),
               "egress failed to park the first virtual socket write");
}

static void testTransportClosingDeadline(domainresolver_transport_t *transport, tunnel_t *next, const sockaddr_u *peer)
{
    twfSetCase("a blocked virtual socket write observes its own transport deadline");
    ares_socket_t handle = dnsTransportOpen(AF_INET, SOCK_STREAM, 0, transport);
    twfRequire(handle != ARES_SOCKET_BAD &&
                   dnsTransportConnect(handle, &peer->sa, sizeof(peer->sin), 0, transport) == -1 &&
                   errno == EINPROGRESS,
               "deadline fixture could not open a virtual TCP socket");
    tunnelPrevDownstreamEst(next, observed_line);
    const unsigned before = writes;
    parkWrite(transport, handle, 'A');
    tunnelCloseAfterInput(next, observed_line, true);
    const uint64_t deadline = twfCloseDeadlineMS(observed_line);
    twfRequire(deadline && linePayloadParked(observed_line, true) &&
                   lineCanStartWork(observed_line, transport->creator),
               "expected pending EOF behind a parked write");
    twfSetTimeMS(deadline - 1);
    twfRequire(dnsTransportSend(handle, "B", 1, 0, NULL, 0, transport) == -1 && errno == EWOULDBLOCK &&
                   ! observed_line->aborting,
               "blocked write failed before the deadline");
    wloopEnterOperation();
    twfSetTimeMS(deadline);
    twfRequire(dnsTransportSend(handle, "B", 1, 0, NULL, 0, transport) == -1 && errno == ECONNREFUSED &&
                   observed_line->aborting,
               "expired virtual socket requested another retry");
    twfSetTimeMS(0);
    wloopLeaveOperation(transport->resolver.loop);
    twfRequire(writes == before && dnsTransportClose(handle, transport) == 0,
               "expired socket delivered a parked write or lost its handle");
    releaseObserved();
}

int main(int argc, char **argv)
{
    const char *selected = argc == 2 ? argv[1] : NULL;
    twfRequire(argc <= 2 && (selected == NULL || strcmp(selected, "udp-resume") == 0 ||
                             strcmp(selected, "wake-deadline") == 0 || strcmp(selected, "pending-tcp") == 0 ||
                             strcmp(selected, "connection-reuse") == 0 || strcmp(selected, "early-tcp") == 0),
               "unknown transport test case");
    twfSetCase("DomainResolver virtual socket semantics and callback deferral");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 65536, 32);
    twfRequire(ares_library_init(ARES_LIB_INIT_ALL) == ARES_SUCCESS, "c-ares library init failed");
    node_t node        = nodeDomainResolverGet();
    resolver           = domainresolverTunnelCreate(&node);
    node_t    app_node = {.type                  = (char *) "FixtureApplication",
                          .flags                 = kNodeFlagChainEnd,
                          .layer_group           = kNodeLayer4,
                          .layer_group_prev_node = kNodeLayer4,
                          .layer_group_next_node = kNodeLayerNone};
    tunnel_t *next     = tunnelCreate(&app_node, 0, 0);
    twfRequire(resolver != NULL && next != NULL, "failed to create fixture tunnels");
    tunnelBind(resolver, next);
    installEgress(next);
    domainresolverTunnelSetPrepareHook(resolver, next, 32, prepareOwned, destroyOwnedPreparation);
    tunnel_t          *shared[] = {resolver, next};
    tunnel_chain_t    *chain    = twfChainCreate(shared, ARRAY_SIZE(shared), false);
    asyncdns_options_t options;
    asyncdnsOptionsSetDefaults(&options);
    options.servers_csv                   = (char *) "127.0.0.53:53";
    options.lookups                       = (char *) "b";
    domainresolver_transport_t *transport = domainresolverTransportCreate(resolver, next, 0, &options);
    twfRequire(transport != NULL, "failed to create custom channel");
    sockaddr_u peer          = {0};
    peer.sin.sin_family      = AF_INET;
    peer.sin.sin_port        = htons(53);
    peer.sin.sin_addr.s_addr = htonl(0x7f000035U);

    ares_socket_t handle = dnsTransportOpen(AF_INET, SOCK_STREAM, 0, transport);
    twfRequire(handle != ARES_SOCKET_BAD, "virtual TCP socket creation failed");
    twfRequire(dnsTransportConnect(handle, &peer.sa, sizeof(peer.sin), 0, transport) == -1 && errno == EINPROGRESS,
               "virtual TCP connect reported establishment before Est");
    char data[20000];
    memorySet(data, 'A', sizeof(data));
    tunnelPrevDownstreamPayload(next, observed_line, makeInput(observed_line, 0, 0));
    char empty_probe;
    twfRequire(dnsTransportReceive(handle, &empty_probe, 1, 0, NULL, NULL, transport) == -1 && errno == EWOULDBLOCK &&
                   bufferqueueGetEntryCount(&dnsTransportSocket(transport, handle)->input) == 0,
               "empty TCP payload became EOF or retained an input entry");
    twfRequire(dnsTransportSend(handle, data, sizeof(data), 0, NULL, 0, transport) == kDnsTransportTcpWriteChunk &&
                   writes == 1,
               "pre-Est TCP write did not preserve bounded chunking");
    data[0] = 'B';
    twfRequire(sbufGetRawPtr(retained_write)[0] == 'A', "adapter retained borrowed c-ares write memory");
    lineReuseBuffer(observed_line, retained_write);
    retained_write = NULL;
    parkWrite(transport, handle, data[0]);
    twfRequire(dnsTransportSend(handle, data + 1, 1, 0, NULL, 0, transport) == -1 && errno == EWOULDBLOCK &&
                   ! dnsTransportCanWrite(transport->sockets),
               "queued virtual socket write did not retain the later suffix with c-ares");
    tunnelReleaseUpstreamInput(next, observed_line);
    twfRequire(dnsTransportCanWrite(transport->sockets) && retained_write && sbufGetRawPtr(retained_write)[0] == 'B',
               "settled virtual socket write did not restore readiness");
    lineReuseBuffer(observed_line, retained_write);
    retained_write = NULL;
    tunnelHoldPressure(next, observed_line, true);
    twfRequire(dnsTransportSend(handle, data, 1, 0, NULL, 0, transport) == -1 && errno == EWOULDBLOCK,
               "received Pause did not stop writes");
    tunnelPrevDownstreamPayload(next, observed_line, makeInput(observed_line, kDnsTransportReadHigh, 'Q'));
    twfRequire(tunnelConsumerPaused(next, observed_line, false), "bounded input failed to pause the DNS receiver");
    tunnelPrevDownstreamPayload(next, observed_line, makeInput(observed_line, kDnsTransportReadHigh, 'R'));
    twfRequire(tunnelReceiverPayloadPending(resolver, observed_line, false) &&
                   bufferqueueGetEntryCount(&transport->sockets->input) == 1 && ! lineRunnableEventCount(observed_line),
               "late DNS input bypassed the receive gate");
    char received[kDnsTransportReadHigh];
    twfRequire(dnsTransportReceive(handle, received, sizeof(received), 0, NULL, NULL, transport) == sizeof(received) &&
                   received[0] == 'Q' && tunnelConsumerPaused(next, observed_line, false) &&
                   tunnelInputHeld(resolver, observed_line, false),
               "replay repeated Pause or resumed the producer before draining");
    twfRequire(dnsTransportReceive(handle, received, sizeof(received), 0, NULL, NULL, transport) == sizeof(received) &&
                   received[0] == 'R' && ! tunnelConsumerPaused(next, observed_line, false) &&
                   ! tunnelInputHeld(resolver, observed_line, false),
               "input drain failed to release receiver pressure");
    twfRequire(dnsTransportSend(handle, data, 1, 0, NULL, 0, transport) == -1,
               "local receive Resume released independently received send Pause");
    tunnelReleaseUpstreamInput(next, observed_line);
    twfRequire(dnsTransportSend(handle, data, 1, 0, NULL, 0, transport) == 1, "send Resume did not restore capacity");
    lineReuseBuffer(observed_line, retained_write);
    retained_write          = NULL;
    sockaddr_u wrong_peer   = peer;
    wrong_peer.sin.sin_port = htons(54);
    twfRequire(dnsTransportSend(handle, data, 1, 0, &wrong_peer.sa, sizeof(wrong_peer.sin), transport) == -1,
               "send accepted an unrelated DNS peer port");
    tunnelPrevDownstreamPayload(next, observed_line, makeInput(observed_line, 3, 'X'));
    tunnelPrevDownstreamPayload(next, observed_line, makeInput(observed_line, 3, 'Y'));
    const buffer_queue_t *queue  = &dnsTransportSocket(transport, handle)->input;
    const sbuf_t         *first  = bufferqueueFront(queue);
    const size_t          charge = bufferqueueGetCharge(queue);
    twfRequire(dnsTransportReceive(handle, received, 0, 0, NULL, NULL, transport) == 0 &&
                   bufferqueueFront(queue) == first && bufferqueueGetLength(queue) == 6,
               "a zero-length TCP read consumed input");
    twfRequire(dnsTransportReceive(handle, received, 2, 0, NULL, NULL, transport) == 2 && received[0] == 'X',
               "partial TCP receive lost bytes");
    twfRequire(bufferqueueFront(queue) == first && bufferqueueGetLength(queue) == 4 &&
                   bufferqueueGetCharge(queue) == charge && transport->input_budget.used.charge == charge &&
                   transport->input_budget.used.bytes == 4,
               "partial TCP receive released or replaced the queued allocation");
    twfRequire(dnsTransportReceive(handle, received, 8, 0, NULL, NULL, transport) == 1 && received[0] == 'X',
               "TCP receive reordered a partial suffix");
    twfRequire(dnsTransportReceive(handle, received, 8, 0, NULL, NULL, transport) == 3 && received[0] == 'Y',
               "TCP receive lost the next entry");
    tunnelPrevDownstreamEst(next, observed_line);
    tunnelCloseFrom(next, observed_line);
    twfRequire(dnsTransportReceive(handle, received, 8, 0, NULL, NULL, transport) == 0,
               "TCP Finish did not become EOF");
    releaseObserved();
    twfRequire(dnsTransportClose(handle, transport) == 0 && finishes == 0, "received Finish reflected toward sender");

    ares_socket_t refused = dnsTransportOpen(AF_INET, SOCK_STREAM, 0, transport);
    twfRequire(refused != ARES_SOCKET_BAD &&
                   dnsTransportConnect(refused, &peer.sa, sizeof(peer.sin), 0, transport) == -1 && errno == EINPROGRESS,
               "refusal fixture did not start a live pending TCP connection");
    tunnelCloseFrom(next, observed_line);
    twfRequire(dnsTransportReceive(refused, received, 8, 0, NULL, NULL, transport) == -1 && errno == ECONNREFUSED,
               "TCP Finish before Est did not report connection refusal");
    releaseObserved();
    twfRequire(dnsTransportClose(refused, transport) == 0 && finishes == 0, "pre-Est Finish reflected toward sender");

    init_finishes        = true;
    ares_socket_t closed = dnsTransportOpen(AF_INET, SOCK_STREAM, 0, transport);
    twfRequire(closed != refused && dnsTransportConnect(closed, &peer.sa, sizeof(peer.sin), 0, transport) == -1 &&
                   errno == ECONNREFUSED,
               "synchronous Finish during Init did not refuse the TCP connection");
    releaseObserved();
    dnsTransportClose(closed, transport);
    init_finishes = false;

    ares_socket_t bounded = dnsTransportOpen(AF_INET, SOCK_DGRAM, 0, transport);
    twfRequire(dnsTransportConnect(bounded, &peer.sa, sizeof(peer.sin), 0, transport) == 0, "UDP connect failed");
    dnsTransportState(transport, closed, 1, 1);
    twfRequire(! dnsTransportSocket(transport, bounded)->write_interest, "stale readiness affected a new handle");
    tunnelPrevDownstreamPayload(next, observed_line, makeInput(observed_line, 3, 'Z'));
    twfRequire(dnsTransportReceive(bounded, received, 2, 0, NULL, NULL, transport) == 2 && received[0] == 'Z' &&
                   ! bufferqueueGetEntryCount(&dnsTransportSocket(transport, bounded)->input),
               "a short UDP read retained a suffix");
    bufferbudgetAssertEmpty(&transport->input_budget);
    for (unsigned i = 0; i <= kDnsTransportMaxInputEntries; ++i)
        tunnelPrevDownstreamPayload(next, observed_line, makeInput(observed_line, 0, 0));
    twfRequire(! lineIsAlive(observed_line), "input entry overflow failed to close owned DNS line");
    releaseObserved();
    dnsTransportClose(bounded, transport);
    twfRequire(finishes == 1, "overflow did not notify next exactly once");
    testTransportClosingDeadline(transport, next, &peer);

    twfSetCase("synchronous virtual DNS replies wait for transport processing");
    answer_queries   = true;
    init_establishes = true;
    submitting       = true;
    const unsigned writes_before_query = writes;
    twfRequire(asyncdnsResolve(&transport->resolver, "fixture.test", NULL, SOCK_STREAM, resolved, NULL) == ARES_SUCCESS,
               "real c-ares lookup submission failed");
    submitting = false;
    twfRequire(results == 0 && transport->resolver.watches == NULL && writes == writes_before_query &&
                   transport->resolver.transport_pending && transport->sockets->transport_established,
               "c-ares submission bypassed Init feedback or lost the virtual write wake");
    dnsTransportProcess(transport);
    twfRequire(results == 0 && writes > writes_before_query && transport->resolver.transport_pending,
               "write readiness delivered an answer early or lost the next read wake");
    dnsTransportProcess(transport);
    twfRequire(results == 1, "timer-deferred synchronous DNS answers did not complete");
    const unsigned writes_before_cache = writes;
    twfRequire(asyncdnsResolve(&transport->resolver, "fixture.test", NULL, SOCK_STREAM, resolved, NULL) ==
                       ARES_SUCCESS &&
                   results == 2 && writes == writes_before_cache,
               "synchronous cache completion opened another transport or failed to settle");
    domainresolverTransportQuiesce(transport);
    releaseObserved();
    domainresolverTransportDestroy(transport);
    if (selected == NULL)
        testTransportFinishWithWaiters(next, &options);
    if (selected == NULL || strcmp(selected, "udp-resume") == 0)
    {
        testUdpResume(next, &options, false);
        testUdpResume(next, &options, true);
    }
    if (selected == NULL || strcmp(selected, "early-tcp") == 0)
    {
        testEarlyTcpQuery(next, &options, false);
        testEarlyTcpQuery(next, &options, true);
    }
    if (selected == NULL || strcmp(selected, "wake-deadline") == 0)
        testWakeDeadline(next, &options);
    if (selected == NULL || strcmp(selected, "pending-tcp") == 0)
        testPendingTcpQuiesce(next, &options);
    testOwnedPreparation(next, &options);
    if (selected == NULL || strcmp(selected, "connection-reuse") == 0)
    {
        for (unsigned tcp = 0; tcp < 2; ++tcp)
            for (unsigned stay_open = 0; stay_open < 2; ++stay_open)
            {
                inject_empty_tcp = tcp != 0;
                testConnectionReuse(next, &options, tcp != 0, stay_open != 0);
            }
        inject_empty_tcp = false;
        testNativeChannelFlags(&options);
    }
    testQueryFamilies(next, &options);
    testLimitLogging(next, &options);
    twfChainDestroy(chain);
    if (selected == NULL)
        testDedicatedHead(next, &options);
    tunnelDestroy(next);
    domainresolverTunnelDestroy(resolver, wwLifecycleStartupRollback());
    memoryFree(node.type);
    ares_library_cleanup();
    twfWorkerEnvTeardown(&env);
    return 0;
}
