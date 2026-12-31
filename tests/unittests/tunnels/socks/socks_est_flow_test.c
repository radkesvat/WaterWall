/*
 * Covers: socks est flow; the explicit inputs, callbacks and expected results below define this suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: pendingBoundary, run, borrowedFinish, udpCombinedCompanionPressure,
 * udpControlGreetingFinishReentry
 * Checks: Combined TCP producer pressure, combined UDP companion pressure, ready output through Pause,
 * handshake/FIFO ordering, TCP retirement after setup, UDP boundary pressure, greeting reentry teardown,
 * client application FIFO limits and callback-driven closure.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.socks5client_est_flow_unit; waterwall.socks5server_est_flow_unit
 */
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/payload_gate.h"
#include "fixtures/protocols/flow_probe.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"
#ifdef SOCKS_EST_SERVER
#include "Socks5Server/internal.h"
#include "socks5server_lines.h"
#define socksCreate twfSocks5Server
#define socksTstate socks5server_tstate_t
#define socksLstate socks5server_lstate_t
#else
#include "Socks5Client/internal.h"
#include "fixtures/protocols/proxy_deadline.h"
#include "socks5client_lines.h"
#define socksCreate twfSocks5Client
#define socksTstate socks5client_tstate_t
#define socksLstate socks5client_lstate_t
#endif

static tunnel_t *node, *prev, *next;
static twf_flow_probe_t source_probe, read_probe[2];
static line_t   *application, *transport;
static char      upstream[32], downstream[32];
static size_t    up_len, down_len;
static unsigned  est_count, greeting_count, command_count, reply_count, read_pause_count, read_resume_count;
static unsigned  source_pauses, source_resumes;
static unsigned  next_finishes, source_finishes;
static bool      close_in_est, pause_in_est, reenter_data, udp_case;
#ifndef SOCKS_EST_SERVER
static bool    close_in_relay_pause, close_in_source_pause, reenter_source_pause, complete_in_source_pause;
static bool    transport_pause_first, transport_resume_first;
static line_t  *closing_control, *udp_control, *udp_relay;
static bool     close_udp_from_application, close_udp_from_control;
static unsigned udp_control_finishes, udp_relay_finishes;
static char     greeting_seq[32];
static size_t   greeting_seq_len;
#endif

static void repeatedSignals(bool negotiating);

static void createTunnels(void)
{
    node = socksCreate();
    prev = tunnelCreate(NULL, 0, 0);
    next = tunnelCreate(NULL, 0, 0);
    twfRequire(node && prev && next, "SOCKS fixture tunnel allocation failed");
    tunnelBind(prev, node);
    tunnelBind(node, next);
}

static tunnel_chain_t *startChain(void)
{
    tunnel_t       *path[] = {prev, node, next};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);
    application            = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(application), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(application), IP_PROTO_TCP);
    return chain;
}

static sbuf_t *bytes(line_t *l, const void *data, uint32_t len)
{
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(l), len, 300);
    sbufSetLength(buf, len);
    if (len)
        sbufWriteLarge(buf, data, len);
    return buf;
}

static void noop(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}
static void ownerFinish(tunnel_t *t, line_t *l)
{
    discard t;
    ++source_finishes;
    twfRequire(lineIsAlive(l), "retired owner received Finish");
}
static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    ++next_finishes;
    if (! tunnelIsEnabledForLine(node, l))
        twfRequireLineStateZeroed(l, node, "Finish revived retired SOCKS state");
}
#ifndef SOCKS_EST_SERVER
static void finishUdpSibling(tunnel_t *t, line_t *l)
{
    nextFinish(t, l);
    twfRequire(l == transport, "closing UDP association notified the wrong transport");
    if (close_udp_from_control)
    {
        twfRequire(! lineIsAlive(closing_control), "UDP relay Finish preceded logical death of the exact control line");
    }
    else
    {
        tunnelCloseFrom(t, closing_control);
        twfRequire(! lineCanStartWork(closing_control, t) && lineIsAlive(closing_control),
                   "control loss nested inside relay Finish");
        twfRequire(! lineIsAlive(application), "owner remained attached during independent control loss");
    }
}
#endif
static void readPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++read_pause_count;
#ifndef SOCKS_EST_SERVER
    if (close_in_relay_pause && lineGetDestinationAddressContext(l)->proto_udp)
        tunnelCloseFrom(t, l);
#endif
}

static void readResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++read_resume_count;
}

static void sourcePause(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == application, "source Pause escaped on an internal SOCKS line");
    ++source_pauses;
#ifndef SOCKS_EST_SERVER
    if (source_pauses != 1)
        return;
    twfRequire(tunnelIsEnabledForLine(node, l), "SOCKS retired before publishing its protocol hold");
    socksLstate *ls = lineGetState(l, node);
    twfRequire(udp_case ? tunnelConsumerPaused(prev, application, true) : tunnelInputHeld(node, l, true),
               "source stopped before the protocol applied its hold");
    if (close_in_source_pause)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    if (complete_in_source_pause)
    {
        tunnelDownstreamEst(node, transport);
        const uint8_t method[] = {5, 0};
        tunnelDownstreamPayload(node, transport, bytes(transport, method, sizeof(method)));
        const uint8_t response[] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 80};
        tunnelDownstreamPayload(node, transport, bytes(transport, response, sizeof(response)));
        twfRequire(lineCanStartWork(l, node) && tunnelConsumerPaused(prev, l, true) && ! source_resumes,
                   "nested negotiation released the source before final-write feedback");
        return;
    }
    if (reenter_source_pause)
    {
        twfRequire(udp_case ? bufferqueueGetEntryCount(&ls->pending_up) == 1
                            : tunnelReceiverPayloadPending(node, l, true),
                   "source Pause preceded older input admission");
        tunnelUpstreamPayload(node, l, bytes(l, "D", 1));
        tunnelReleaseInput(next, transport, true);
        twfRequire(source_resumes == 0, "transport Resume released the local protocol hold");
    }
#endif
}
static void sourceResume(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == application, "source Resume escaped on an internal SOCKS line");
    if (! tunnelCanSend(t, l, true))
    {
        twfRequire(! lineCanStartWork(l, node), "a live SOCKS source resumed across a sealed edge");
        return; // Local withdrawal of a departed transport's hold.
    }
#ifndef SOCKS_EST_SERVER
    socksLstate *ls = lineGetState(l, node);
    if (udp_case)
        twfRequire(! tunnelConsumerPaused(prev, application, true) && ! socks5clientTransportsPaused(ls) &&
                       ! tunnelWakePending(&ls->wake) && bufferqueueGetEntryCount(&ls->pending_up) == 0 &&
                       ls->phase == kSocks5ClientPhaseEstablished,
                   "source resumed before protocol backlog/transport hold cleared");
    else
        twfRequire(! tunnelReceiverPayloadPending(node, l, true) && ! tunnelInputHeld(node, l, true) &&
                       ! tunnelInputReleasing(node, l, true),
                   "source resumed before the last startup upload settled");
#endif
    ++source_resumes;
}

static input_result_t upstreamData(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t        *buf = inputTake(incoming);
    discard        t;
    const uint8_t *p      = sbufGetRawPtr(buf);
    uint32_t       length = sbufGetLength(buf);
#ifndef SOCKS_EST_SERVER
    if (length >= 3 && p[0] == 5)
    {
        if (length <= 4)
            ++greeting_count;
        else
            ++command_count;
        lineReuseBuffer(l, buf);
        return kInputReady;
    }
    if (udp_case)
    {
        twfRequire(length == 11, "UDP application payload lost SOCKS wrapping");
        p += 10;
        length = 1;
    }
#endif
    twfRequire(up_len + length <= sizeof(upstream), "upstream capture overflow");
    memoryCopy(upstream + up_len, p, length);
    up_len += length;
    lineReuseBuffer(l, buf);
    if (reenter_data)
    {
        reenter_data = false;
        twfRequire(tunnelIsEnabledForLine(node, application), "SOCKS retired inside its FIFO drain");
        /* Earlier application work may reach the input before a hold
         * returns to the producer. UDP still accepts in-flight traffic. */
        if (! udp_case)
            tunnelHoldUpstreamInput(t, l);
        tunnelUpstreamPayload(node, application, bytes(application, "C", 1));
        if (udp_case)
            tunnelHoldPressure(next, l, true);
        twfRequire(tunnelIsEnabledForLine(node, application), "nested FIFO input retired an active drain");
    }
    return kInputReady;
}

static input_result_t downstreamData(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    discard        t;
    const uint32_t length = sbufGetLength(buf);
    const uint8_t *p      = sbufGetRawPtr(buf);
#ifdef SOCKS_EST_SERVER
    if (length >= 2 && p[0] == 5)
    {
        twfRequire(lineIsAlive(l), "SOCKS reply reached a retired source");
        if (length == 10)
        {
            twfRequire(est_count == 0 && down_len == 0, "SOCKS reply followed queued backend output");
            ++reply_count;
        }
        lineReuseBuffer(l, buf);
        return kInputReady;
    }
    twfRequire(reply_count == 1, "backend body preceded command reply");
#endif
    twfRequire(down_len + length <= sizeof(downstream), "downstream capture overflow");
    memoryCopy(downstream + down_len, p, length);
    down_len += length;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void established(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == application, "Est escaped on an internal line");
    ++est_count;
    if (est_count != 1)
        return;
#ifdef SOCKS_EST_SERVER
    twfRequire(tunnelIsTransparentForLine(node, l), "backend Est interrupted CONNECT replay");
#else
    twfRequire(tunnelIsEnabledForLine(node, l), "SOCKS client retired before negotiation");
#endif
    if (close_in_est)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    if (pause_in_est)
        tunnelHoldPressure(prev, application, false);
    tunnelUpstreamPayload(node, application, bytes(application, "B", 1));
}

static void initializeNext(tunnel_t *t, line_t *l)
{
    twfProbeFlow(&read_probe[lineGetDestinationAddressContext(l)->proto_udp], t, l, false, readPause, readResume);
    discard t;
    transport = l;
#ifdef SOCKS_EST_SERVER
    // A backend can submit bytes and Est during Init. The owner sees them after replay.
    tunnelDownstreamPayload(node, l, bytes(l, "D", 1));
    tunnelDownstreamEst(node, l);
    if (lineIsAlive(l))
    {
        twfRequire(reply_count == 0 && down_len == 0, "CONNECT reply or backend body escaped next Init");
        twfRequire(tunnelIsEnabledForLine(node, l), "SOCKS server retired inside next Init");
        tunnelHoldPressure(t, l, true);
        tunnelHoldPressure(t, l, true);
        tunnelReleaseInput(t, l, true);
        tunnelReleaseInput(t, l, true);
        twfRequire(source_pauses == 0 && source_resumes == 0, "feedback interrupted Init");
    }
#else
    if (lineGetDestinationAddressContext(l)->proto_udp)
        tunnelDownstreamEst(node, l);
#endif
}

static void repeatedSignals(bool negotiating)
{
    tunnelHoldPressure(next, application, true);
    tunnelHoldPressure(next, application, true);
    twfRequire(tunnelConsumerPaused(prev, application, true), "TCP upload pressure did not reach the source");
    tunnelReleaseInput(next, application, true);
    tunnelReleaseInput(next, application, true);
    twfRequire(tunnelConsumerPaused(prev, application, true) == negotiating,
               "duplicate releases changed the negotiation hold");
    tunnelHoldPressure(prev, application, false);
    tunnelHoldPressure(prev, application, false);
    twfRequire(tunnelConsumerPaused(next, application, false) == ! negotiating,
               "TCP read pressure blocked negotiation or failed to reach the ready transport");
    tunnelReleaseInput(prev, application, false);
    tunnelReleaseInput(prev, application, false);
    twfRequire(! tunnelConsumerPaused(next, application, false), "TCP read pressure survived release");
}

static void transparentTraffic(void)
{
    twfRequire(tunnelIsTransparentForLine(node, application), "settled TCP SOCKS setup did not retire");
    twfRequireLineStateZeroed(application, node, "retired SOCKS retained protocol state");
    size_t previous_up = up_len, previous_down = down_len;
    tunnelUpstreamPayload(node, application, bytes(application, "Q", 1));
    tunnelDownstreamPayload(node, application, bytes(application, "R", 1));
    twfRequire(up_len == previous_up + 1 && upstream[previous_up] == 'Q' && down_len == previous_down + 1 &&
                   downstream[previous_down] == 'R',
               "retired SOCKS changed subsequent payload delivery");
    twfRequireLineStateZeroed(application, node, "subsequent payload revived retired SOCKS state");
}

#ifndef SOCKS_EST_SERVER
static void finishPendingNegotiation(void)
{
    twfRequire(lineIsAlive(application) && lineHasCloseDeadline(application) && ! next_finishes &&
                   tunnelReceiverPayloadPending(node, application, true),
               "source close discarded the startup upload or missed its deadline");
    const uint8_t method[]   = {5, 0};
    const uint8_t accepted[] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 80};
    tunnelPrevDownstreamPayload(next, application, bytes(application, method, sizeof(method)));
    tunnelReleaseInput(next, application, true);
    tunnelPrevDownstreamPayload(next, application, bytes(application, accepted, sizeof(accepted)));
    twfRequire(! lineIsAlive(application) && up_len == 1 && upstream[0] == 'A' && ! source_resumes &&
                   next_finishes == 1,
               "source Finish overtook the upload or restarted the source");
}

/* The source has already admitted A when the startup Pause arrives. */
static void startTcpWithInput(void *userdata)
{
    discard userdata;
    tunnelUpstreamInit(node, application);
    twfProbeFlow(&source_probe, prev, application, true, sourcePause, sourceResume);
    if (transport_pause_first)
        tunnelHoldPressure(next, transport, true);
    tunnelUpstreamPayload(node, application, bytes(application, "A", 1));
    twfRequire(greeting_count == 1 && est_count == 0 && ! source_pauses && ! up_len,
               "TCP greeting did not start after Init or feedback interrupted the source");
}
#endif

static void run(bool close_now, bool udp)
{
    twfSetCase("SOCKS TCP combines protocol and transport holds while ready FIFO and UDP mapping progress");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 300);
    createTunnels();
    prev->fnEstD     = established;
    prev->fnFinishD  = ownerFinish;
    prev->fnPayloadD = downstreamData;
    source_pauses = source_resumes = next_finishes = source_finishes = 0;
    next->fnInitU = initializeNext;
    next->fnFinishU                                                  = nextFinish;
    next->fnPayloadU                                                 = upstreamData;
    tunnel_chain_t *chain                                            = startChain();
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(application), IP_PROTO_TCP);
    up_len = down_len = est_count = greeting_count = command_count = reply_count                    = read_pause_count =
        read_resume_count                                                                           = 0;
    close_in_est                                                                                    = close_now;
    pause_in_est                                                                                    = true;
    reenter_data                                                                                    = false;
    udp_case                                                                                        = udp;
    socksTstate *ts = tunnelGetState(node);
#ifdef SOCKS_EST_SERVER
    ts->no_auth       = true;
    ts->allow_connect = true;
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(application), IP_PROTO_TCP);
    tunnelUpstreamInit(node, application);
    twfProbeFlow(&source_probe, prev, application, true, sourcePause, sourceResume);
    const uint8_t method[] = {5, 1, 0};
    tunnelUpstreamPayload(node, application, bytes(application, method, sizeof(method)));
    twfRequire(tunnelIsEnabledForLine(node, application), "SOCKS server retired before CONNECT request");
    const uint8_t request[] = {5, 1, 0, 1, 127, 0, 0, 1, 0, 80, 'A'};
    tunnelUpstreamPayload(node, application, bytes(application, request, sizeof(request)));
    if (! close_now)
    {
        twfRequire(est_count == 1 && reply_count == 1 && down_len == 1 && downstream[0] == 'D',
                   "advisory Pause withheld command reply or backend body");
        twfRequire(up_len == 2 && memoryEqual(upstream, "AB", 2), "Init/Est reentry overtook original request tail");
        tunnelDownstreamEst(node, application);
        twfRequire(est_count == 2 && reply_count == 1 && down_len == 1, "repeated Est changed SOCKS reply/body work");
        transparentTraffic();
        repeatedSignals(false);
    }
#else
    ts->target_addr_source = ts->target_port_source = kDvsConstant;
    ts->protocol                                    = udp ? kSocks5ClientProtocolUdp : kSocks5ClientProtocolTcp;
    // Force the first queued datagram to exercise close/reentry from source Pause.
    ts->udp_startup_datagrams = 1;
    ts->udp_startup_bytes     = 65536;
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(application), udp ? IP_PROTO_UDP : IP_PROTO_TCP);
    ip_addr_t ip;
    twfRequire(ipaddr_aton("127.0.0.1", &ip), "fixture address");
    addresscontextSetIpPort(&ts->target_addr, &ip, 80);
    if (udp)
    {
        tunnelUpstreamInit(node, application);
        twfProbeFlow(&source_probe, prev, application, true, sourcePause, sourceResume);
        twfRequire(greeting_count == 1 && est_count == 0, "UDP greeting did not start after Init without Est");
        tunnelUpstreamPayload(node, application, bytes(application, "A", 1));
    }
    else
        wloopInvokeNormalCallback(env.loop, startTcpWithInput, NULL);
    line_t *control = transport;
    if (close_in_source_pause)
    {
        if (! udp)
            finishPendingNegotiation();
        twfRequire(! lineIsAlive(application) && source_pauses == 1 && est_count == 0,
                   "source Pause close did not settle exact association");
        goto client_done;
    }
    if (complete_in_source_pause)
    {
        discard wloopProcessEvents(env.loop, 0);
        twfRequire(up_len == 2 && memoryEqual(upstream, "AB", 2) && source_pauses == 1 && source_resumes == 1 &&
                       greeting_count == 1 && command_count == 1,
                   "nested setup lost queued input or protocol hold release");
        transparentTraffic();
        repeatedSignals(false);
        goto client_done;
    }
    twfRequire(source_pauses == 1 && source_resumes == 0, "protocol wait lost its combined source pressure");
    twfRequire(up_len == 0 && greeting_count == 1, "application escaped before negotiation");
    if (! udp)
        tunnelHoldPressure(next, control, true);
    tunnelDownstreamEst(node, control);
    if (close_now && ! udp)
        finishPendingNegotiation();
    if (! close_now)
    {
        twfRequire(est_count == 1 && greeting_count == 1 && up_len == 0, "transport Est waited for handshake");
        tunnelDownstreamEst(node, control);
        twfRequire(est_count == (udp ? 1U : 2U) && greeting_count == 1,
                   "repeated Est lost exact-line notification mapping or repeated greeting");
        const uint8_t method[] = {5, 0};
        tunnelDownstreamPayload(node, control, bytes(control, method, sizeof(method)));
        twfRequire(tunnelIsEnabledForLine(node, application), "SOCKS client retired before command reply");
        twfRequire(command_count == 1 && ! read_pause_count && ! read_resume_count,
                   "application Pause stopped reads before the command reply");
        if (! udp && transport_resume_first)
            repeatedSignals(true);
        if (! transport_resume_first)
            tunnelHoldPressure(next, control, true);
        const uint8_t response[] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 80};
        reenter_data             = ! udp && ! transport_resume_first;
        tunnelDownstreamPayload(node, control, bytes(control, response, sizeof(response)));
        twfRequire(read_pause_count == (transport_resume_first ? 0U : 1U) && ! read_resume_count,
                   "command acceptance lost a saved read hold or applied a canceled one");
        if (close_in_relay_pause)
        {
            twfRequire(! lineIsAlive(application), "relay Pause Finish did not close the association");
            goto client_done;
        }
        if (udp)
        {
            twfRequire(tunnelIsEnabledForLine(node, application) && tunnelIsEnabledForLine(node, control) &&
                           tunnelIsEnabledForLine(node, transport),
                       "SOCKS UDP boundary retired protocol state");
            twfRequire(up_len == 0 && est_count == 1, "UDP protocol completion ignored owned transport pressure");
            reenter_data = true;
            tunnelReleaseInput(next, control, true);
            discard wloopProcessEvents(env.loop, 0);
            twfRequire(up_len == 1 && upstream[0] == 'A', "UDP drain ignored nested Pause");
            tunnelReleaseInput(next, transport, true);
        }
        else if (! transport_resume_first)
        {
            twfRequire(source_pauses == 1 && source_resumes == 0 && ! up_len &&
                           tunnelReceiverPayloadPending(node, application, true),
                       "local FIFO release cleared transport Pause or retired its tracking");
            tunnelReleaseInput(next, control, true);
            twfRequire(up_len == 1 && upstream[0] == 'A' && ! source_resumes &&
                           tunnelReceiverPayloadPending(node, application, true),
                       "TCP replay crossed the writer gate set by A");
            tunnelReleaseUpstreamInput(next, control);
        }
        discard wloopProcessEvents(env.loop, 0);
        twfRequire(up_len == (transport_resume_first ? 2U
                              : reenter_source_pause ? 4U
                                                     : 3U) &&
                       memoryEqual(upstream,
                                   transport_resume_first ? "AB"
                                   : reenter_source_pause ? "ADBC"
                                                          : "ABC",
                                   up_len),
                   "nested application input overtook FIFO");
        twfRequire(source_pauses == 1 && source_resumes == 1,
                   "protocol and transport holds did not release the source exactly once");
        if (! udp)
        {
            transparentTraffic();
            repeatedSignals(false);
        }
    }
client_done:
    addresscontextReset(&ts->target_addr);
    if (close_udp_from_application || close_udp_from_control)
    {
        twfRequire(udp && lineIsAlive(application), "UDP regression requires an established association");
        closing_control = control;
        next->fnFinishU = finishUdpSibling;
        lineRef(transport);
        lineRef(closing_control);
        if (close_udp_from_control)
        {
            tunnelCloseFrom(next, closing_control);
            twfRequire(! lineIsAlive(application) && source_finishes == 1,
                       "control Finish did not notify the application owner exactly once");
        }
        else
        {
            tunnelCloseFrom(prev, application);
            twfRequire(source_finishes == 0, "UDP association reflected Finish to its source");
        }
        twfRequire(! lineIsAlive(transport) && ! lineIsAlive(closing_control) && next_finishes == 1,
                   "UDP association leaked or notified an owned transport more than once");
        twfReleaseObservedLine(closing_control);
        twfReleaseObservedLine(transport);
        closing_control = NULL;
    }
#endif
    if (lineIsAlive(application))
    {
        tunnelCloseFrom(prev, application);
        if (! udp)
            twfRequire(next_finishes == 1, "TCP Finish did not reach the next tunnel exactly once");
    }
    twfRequire(! lineIsAlive(application), "Est callback close left line alive");
    twfReleaseObservedLine(application);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    tunnelDestroy(node);
    twfWorkerEnvTeardown(&env);
}

static input_result_t discardPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

#ifndef SOCKS_EST_SERVER
static void waitForNegotiation(tunnel_t *t, line_t *l)
{
    socksLstate *ls = lineGetState(l, t);
    socks5clientLinestateInitialize(ls,
                                    t,
                                    l,
                                    lineGetDestinationAddressContext(l)->proto_udp ? kSocks5ClientLineKindUdpApplication
                                                                                   : kSocks5ClientLineKindDirect);
    if (ls->kind == kSocks5ClientLineKindDirect)
        tunnelStartupHold(t, l);
    else
        socks5clientStartUdpAssociation(t, l, ls);
}

static void pendingBoundary(bool entries)
{
    twfSetCase("SOCKS pending queue accepts equality and settles one-over refusal");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 300);
    createTunnels();
    prev->fnFinishD = ownerFinish;
    prev->fnPayloadD = discardPayload;
    next->fnPayloadU = discardPayload;
    next->fnFinishU = next->fnInitU = noop;
    node->fnInitU                = waitForNegotiation;
    tunnel_chain_t *chain        = startChain();
    socksLstate *ls = lineGetState(application, node);
    if (entries)
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(application), IP_PROTO_UDP);
    // Empty UDP is valid and must consume charge even though its byte cost is zero.
    socksTstate *ts           = tunnelGetState(node);
    ts->udp_startup_bytes     = 65536;
    ts->udp_startup_datagrams = 64;
    tunnelNextUpstreamInit(prev, application);
    const size_t count     = entries ? 1 : 64;
    const size_t overhead  = sizeof(sbuf_t) + kSbufAllocationAlignment + 64 + (entries ? 0 : tunnelQueuedEventSize());
    const size_t limit     = entries ? kSocks5ClientMaxPendingCharge : kLinePayloadLimit;
    size_t       remaining = limit - count * overhead;
    for (size_t i = 0; i < count; ++i)
    {
        const size_t capacity = (remaining / (count - i)) & ~(size_t) kCpuLineCacheSizeMin1;
        remaining -= capacity;
        sbuf_t *buf = twfTrackAcquired(sbufCreateWithPadding(capacity, 64));
        sbufSetLength(buf, entries ? 0 : 1);
        tunnelUpstreamPayload(node, application, buf);
    }
    twfRequire(! remaining && (entries ? bufferqueueGetCharge(&ls->pending_up)
                                       : lineQueuedCost(application, true).charge) == limit,
               "pending boundary omitted retained storage");
    twfRequire(lineIsAlive(application), "SOCKS refused exact pending boundary");
    if (entries)
        twfRequire(tunnelConsumerPaused(prev, application, true) && bufferqueueGetEntryCount(&ls->pending_up) == 1 &&
                       ! bufferqueueGetLength(&ls->pending_up),
                   "an empty UDP allocation did not apply storage pressure");
    else
        twfRequire(tunnelReceiverPayloadPending(node, application, true), "CONNECT upload escaped negotiation");
    tunnelUpstreamPayload(node, application, bytes(application, "X", 1));
    twfRequire(! lineIsAlive(application), "SOCKS overflow left borrowed owner alive");
    twfRequireLineStateZeroed(application, node, "SOCKS overflow left protocol state alive");
    twfReleaseObservedLine(application);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    tunnelDestroy(node);
    twfWorkerEnvTeardown(&env);
}
#endif

static unsigned borrowed_finishes, borrowed_payloads;

static void finishBorrowed(tunnel_t *t, line_t *l)
{
    twfRequire(borrowed_finishes++ == 0, "SOCKS dispatched after borrowed state was destroyed");
    tunnelCloseFrom(t, l);
    twfRequire(lineIsAlive(l) && ! lineCanStartWork(l, t), "close interrupted the endpoint callback");
}

static input_result_t finishBorrowedPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    ++borrowed_payloads;
    lineReuseBuffer(l, buf);
    finishBorrowed(t, l);
    return kInputReady;
}

typedef enum borrowed_finish_point_e
{
    kBorrowedEst,
    kBorrowedHandshake,
    kBorrowedUpstream,
    kBorrowedDownstream,
#ifdef SOCKS_EST_SERVER
    kBorrowedInit,
    kBorrowedCommandReply,
#else
    kBorrowedNextInit,
    kBorrowedGreeting,
    kBorrowedPause,
    kBorrowedResume,
#endif
    kBorrowedFinishPointCount
} borrowed_finish_point_t;

static void enqueueReplies(tunnel_t *t, line_t *line)
{
    tunnelPrevDownstreamPayload(t, line, bytes(line, "A", 1));
    tunnelPrevDownstreamPayload(t, line, bytes(line, "B", 1));
}

#ifdef SOCKS_EST_SERVER
static void duringInit(tunnel_t *t, line_t *line)
{
    discard t;
    tunnelNextUpstreamPayload(prev, line, bytes(line, "B", 1));
}
#endif

/* A peer closes its own slot. Any second admitted payload for that peer
 * is recycled. The observer retains the allocation through actual Finish. */
static void borrowedFinish(borrowed_finish_point_t point)
{
    twfSetCase("SOCKS queued input settles without reviving a retired receiver");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 300);
    createTunnels();
    prev->fnEstD                                    = noop;
    prev->fnFinishD                                 = ownerFinish;
    prev->fnPayloadD                                = discardPayload;
    next->fnInitU                                   = noop;
    next->fnFinishU                = nextFinish;
    next->fnPayloadU               = discardPayload;
    borrowed_finishes = borrowed_payloads = next_finishes = source_finishes = 0;
    tunnel_chain_t *chain                                                   = startChain();
    socksTstate    *ts                                                      = tunnelGetState(node);
    bool            next_closed                                             = point == kBorrowedUpstream;
#ifdef SOCKS_EST_SERVER
    ts->no_auth = ts->allow_connect = true;
    tunnelNextUpstreamInit(prev, application);
    if (point == kBorrowedHandshake)
        prev->fnPayloadD = finishBorrowedPayload;
    const uint8_t method[] = {5, 1, 0};
    tunnelNextUpstreamPayload(prev, application, bytes(application, method, sizeof(method)));
    if (point != kBorrowedHandshake)
    {
        if (point == kBorrowedInit)
        {
            tunnelHoldPressure(prev, application, false);
            next->fnInitU = finishBorrowed;
            next_closed   = true;
        }
        if (point == kBorrowedCommandReply)
            prev->fnPayloadD = finishBorrowedPayload;
        if (point == kBorrowedUpstream)
        {
            next->fnInitU    = duringInit;
            next->fnPayloadU = finishBorrowedPayload;
        }
        const uint8_t request[] = {5, 1, 0, 1, 127, 0, 0, 1, 0, 80, 'A'};
        tunnelNextUpstreamPayload(prev, application, bytes(application, request, sizeof(request)));
    }
#else
    ts->target_addr_source = ts->target_port_source = kDvsConstant;
    ts->protocol                                    = kSocks5ClientProtocolTcp;
    addresscontextSetIpAddressPort(&ts->target_addr, "127.0.0.1", 80);
    if (point == kBorrowedNextInit || point == kBorrowedGreeting)
    {
        next_closed = true;
        if (point == kBorrowedNextInit)
            next->fnInitU = finishBorrowed;
        next->fnPayloadU = finishBorrowedPayload;
    }
    tunnelNextUpstreamInit(prev, application);
    if (point == kBorrowedPause)
        twfProbeFlow(&source_probe, prev, application, true, finishBorrowed, NULL);
    if (point == kBorrowedHandshake)
    {
        next_closed      = true;
        next->fnPayloadU = finishBorrowedPayload;
    }
    if (point == kBorrowedUpstream || point == kBorrowedResume)
    {
        tunnelNextUpstreamPayload(prev, application, bytes(application, "A", 1));
        if (point == kBorrowedUpstream)
            tunnelNextUpstreamPayload(prev, application, bytes(application, "B", 1));
    }
    if (lineIsAlive(application) && point != kBorrowedEst)
    {
        const uint8_t method[] = {5, 0};
        tunnelPrevDownstreamPayload(next, application, bytes(application, method, sizeof(method)));
        if (point == kBorrowedUpstream)
            next->fnPayloadU = finishBorrowedPayload;
        if (point == kBorrowedResume)
            twfProbeFlow(&source_probe, prev, application, true, NULL, finishBorrowed);
        if (lineIsAlive(application))
        {
            const uint8_t response[] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 80};
            tunnelPrevDownstreamPayload(next, application, bytes(application, response, sizeof(response)));
            if (point == kBorrowedResume)
                twfRequire(borrowed_finishes == 1 && ! tunnelPayloadPending(application, true),
                           "source Resume did not follow the final upload");
            discard wloopProcessEvents(env.loop, 0);
        }
    }
    addresscontextReset(&ts->target_addr);
#endif
    if (point == kBorrowedEst)
    {
        prev->fnEstD = finishBorrowed;
        tunnelPrevDownstreamEst(next, application);
    }
    if (point == kBorrowedDownstream)
    {
        twfProbeFlow(&read_probe[0], next, application, false, enqueueReplies, NULL);
        prev->fnPayloadD = finishBorrowedPayload;
        tunnelHoldPressure(prev, application, false);
    }
    twfRequire(! lineIsAlive(application) && borrowed_finishes == 1 && borrowed_payloads <= 1,
               "SOCKS sent more callbacks after the receiver retired");
    twfRequireLineStateZeroed(application, node, "SOCKS continuation revived destroyed state");
    unsigned expected_finish = ! next_closed;
#ifdef SOCKS_EST_SERVER
    if (point == kBorrowedHandshake)
        expected_finish = 0;
#else
    if (point == kBorrowedNextInit || point == kBorrowedGreeting)
        twfRequire(borrowed_payloads == (point == kBorrowedGreeting), "Init refusal did not stop the greeting");
#endif
    twfRequire(next_finishes == expected_finish && source_finishes == next_closed,
               "Finish escaped to an uninitialized or retired peer");
    twfReleaseObservedLine(application);
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    tunnelDestroy(node);
    twfWorkerEnvTeardown(&env);
}

#ifndef SOCKS_EST_SERVER
static void recordSimpleEst(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == application, "Est escaped on an internal line");
    ++est_count;
}

static void recordUdpCompanionFinish(tunnel_t *t, line_t *l)
{
    nextFinish(t, l);
    if (l == udp_control)
        ++udp_control_finishes;
    else if (l == udp_relay)
        ++udp_relay_finishes;
    else
        twfRequire(false, "unexpected companion line received Finish");
}

static void initWithoutEst(tunnel_t *t, line_t *l)
{
    twfProbeFlow(&read_probe[lineGetDestinationAddressContext(l)->proto_udp], t, l, false, readPause, readResume);
    discard t;
    transport = l;
    twfRequire(up_len == 0, "queued packet escaped before relay Init returned");
}

/* One read already belongs to the application. It observes a companion
 * hold before the companion's pressure decision is allowed to enter. */
static void transientCompanionHold(void *arg)
{
    line_t *companion = arg;
    tunnelHoldPressure(next, companion, true);
    tunnelNextUpstreamPayload(prev, application, bytes(application, "E", 1));
    const socksLstate *app = lineGetState(application, node);
    twfRequire(bufferqueueGetEntryCount(&app->pending_up) == 1 && tunnelConsumerPaused(prev, application, true),
               "late application input did not retain the datagram behind the sampled hold");
    tunnelReleaseInput(next, companion, true);
}

static void blockRelayReplay(wloop_t *loop, line_t *relay, size_t count)
{
    const socksLstate *app    = lineGetState(application, node);
    const size_t       charge = bufferqueueGetCharge(&app->pending_up);
    tunnelHoldUpstreamInput(next, relay);
    discard wloopProcessEvents(loop, 0);
    twfRequire(bufferqueueGetEntryCount(&app->pending_up) == count &&
                   bufferqueueGetCharge(&app->pending_up) == charge && ! tunnelPayloadPending(relay, true) &&
                   tunnelConsumerPaused(prev, application, true) &&
                   tunnelNotifyPending(node, relay, true, kNotifyPressure) && ! tunnelWakePending(&app->wake),
               "a relay hold moved a private datagram out of the application FIFO or lost its wake");
}

static void udpCombinedCompanionPressure(bool by_bytes)
{
    twfSetCase("SOCKS5 UDP combines control and relay pressure until both holds clear");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 300);
    createTunnels();
    prev->fnEstD     = recordSimpleEst;
    prev->fnFinishD  = ownerFinish;
    prev->fnPayloadD = downstreamData;
    next->fnInitU    = initWithoutEst;
    next->fnFinishU  = recordUdpCompanionFinish;
    next->fnPayloadU = upstreamData;

    tunnel_chain_t *chain = startChain();
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(application), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(application), IP_PROTO_UDP);

    up_len = down_len = est_count = greeting_count = command_count = reply_count = read_pause_count =
        read_resume_count = source_pauses = source_resumes = next_finishes = source_finishes = 0;
    udp_control_finishes = udp_relay_finishes = 0;
    close_in_est = pause_in_est = reenter_data = close_in_relay_pause = close_in_source_pause = false;
    reenter_source_pause = complete_in_source_pause = transport_pause_first = transport_resume_first = false;
    close_udp_from_application = close_udp_from_control = false;
    udp_case                                            = true;
    transport = udp_control = udp_relay = NULL;

    socksTstate *ts        = tunnelGetState(node);
    ts->target_addr_source = ts->target_port_source = kDvsConstant;
    ts->protocol                                    = kSocks5ClientProtocolUdp;
    ts->udp_startup_bytes                           = by_bytes ? 3 : 65536;
    ts->udp_startup_datagrams                       = by_bytes ? 64 : 3;
    ip_addr_t ip;
    twfRequire(ipaddr_aton("127.0.0.1", &ip), "fixture address");
    addresscontextSetIpPort(&ts->target_addr, &ip, 80);

    tunnelUpstreamInit(node, application);
    twfProbeFlow(&source_probe, prev, application, true, sourcePause, sourceResume);
    udp_control = transport;
    twfRequire(udp_control != NULL && greeting_count == 1, "UDP control did not initialize and greet");
    tunnelDownstreamEst(node, udp_control);
    twfRequire(est_count == 1, "UDP control Est did not reach application");
    tunnelUpstreamPayload(node, application, bytes(application, "A", 1));
    tunnelUpstreamPayload(node, application, bytes(application, "B", 1));
    twfRequire(source_pauses == 0 && up_len == 0, "short UDP startup burst paused or escaped negotiation");
    tunnelUpstreamPayload(node, application, bytes(application, "C", 1));
    twfRequire(source_pauses == 1 && source_resumes == 0 && up_len == 0, "UDP startup watermark was ignored");
    tunnelReleaseInput(next, udp_control, true);
    twfRequire(source_resumes == 0, "control Resume cleared the UDP startup hold");
    const uint8_t method[] = {5, 0};
    tunnelDownstreamPayload(node, udp_control, bytes(udp_control, method, sizeof(method)));
    twfRequire(command_count == 1, "UDP ASSOCIATE request was not sent");
    const uint8_t response[] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 80};
    tunnelDownstreamPayload(node, udp_control, bytes(udp_control, response, sizeof(response)));
    udp_relay = transport;
    twfRequire(udp_relay != NULL && udp_relay != udp_control, "UDP relay companion was not created");
    if (by_bytes)
    {
        blockRelayReplay(env.loop, udp_relay, 3);
        tunnelHoldPressure(next, udp_control, true);
        tunnelReleaseUpstreamInput(next, udp_relay);
        twfRequire(! up_len && ! source_resumes, "the relay gate bypassed a newer control hold");
        tunnelReleaseInput(next, udp_control, true);
    }
    discard wloopProcessEvents(env.loop, 0);

    socksLstate *app_ls = lineGetState(application, node);
    twfRequire(lineIsAlive(application) && lineIsAlive(udp_control) && lineIsAlive(udp_relay),
               "UDP association did not stay active");
    twfRequire(app_ls->phase == kSocks5ClientPhaseEstablished && ! tunnelConsumerPaused(prev, application, true) &&
                   ! socks5clientTransportsPaused(app_ls) && ! tunnelWakePending(&app_ls->wake) &&
                   bufferqueueGetEntryCount(&app_ls->pending_up) == 0 &&
                   ! tunnelConsumerPaused(node, udp_control, true) && ! tunnelConsumerPaused(node, udp_relay, true),
               "UDP association did not start with clear pressure and local holds");
    twfRequire(source_pauses == 1 && source_resumes == 1 && up_len == 3 && memoryEqual(upstream, "ABC", 3),
               "UDP startup failed to drain in order without relay Est");
    tunnelDownstreamEst(node, udp_relay);
    tunnelDownstreamEst(node, udp_relay);
    twfRequire(up_len == 3 && est_count == 1, "late relay Est replayed setup or data");

    for (unsigned order = 0; order < 2; ++order)
    {
        line_t        *first          = order == 0 ? udp_control : udp_relay;
        line_t        *second         = order == 0 ? udp_relay : udp_control;
        const unsigned pauses_before  = source_pauses;
        const unsigned resumes_before = source_resumes;

        tunnelHoldPressure(next, first, true);
        twfRequire(source_pauses == pauses_before + 1 && source_resumes == resumes_before &&
                       socks5clientTransportsPaused(app_ls) && tunnelConsumerPaused(prev, application, true),
                   "pausing first UDP companion did not pause application");

        tunnelUpstreamPayload(node, application, bytes(application, "D", 1));
        twfRequire(up_len == 3 + order && bufferqueueGetEntryCount(&app_ls->pending_up) == 1,
                   "late UDP input bypassed pressure on an empty FIFO");
        tunnelHoldPressure(next, second, true);
        twfRequire(source_pauses == pauses_before + 1 && source_resumes == resumes_before &&
                       socks5clientTransportsPaused(app_ls) && tunnelConsumerPaused(prev, application, true),
                   "pausing second UDP companion emitted spurious pressure or cleared hold");

        tunnelReleaseInput(next, first, true);
        twfRequire(source_resumes == resumes_before && socks5clientTransportsPaused(app_ls) &&
                       tunnelConsumerPaused(prev, application, true),
                   "resuming one UDP companion released application while the other hold remained");

        twfRequire(up_len == 3 + order, "releasing the first hold drained a paused UDP relay");
        tunnelReleaseInput(next, second, true);
        discard wloopProcessEvents(env.loop, 0);
        twfRequire(up_len == 4 + order && upstream[3 + order] == 'D', "last release failed to drain UDP input");
        twfRequire(source_resumes == resumes_before + 1 && ! socks5clientTransportsPaused(app_ls) &&
                       ! tunnelConsumerPaused(prev, application, true),
                   "resuming second UDP companion did not resume application after both holds cleared");
    }
    for (unsigned order = 0; order < 2; ++order)
    {
        wloopInvokeNormalCallback(env.loop, transientCompanionHold, order ? udp_control : udp_relay);
        discard wloopProcessEvents(env.loop, 0);
        twfRequire(up_len == 6 + order && upstream[5 + order] == 'E' &&
                       ! bufferqueueGetEntryCount(&app_ls->pending_up) &&
                       ! tunnelConsumerPaused(prev, application, true),
                   "a companion release before the decision ran stranded the datagram or source hold");
    }
    twfRequire(read_pause_count == 0 && read_resume_count == 0, "companion downstream pressure leaked upstream");
    twfRequireEqualU32(next_finishes, 0, "companion received unexpected Finish before close");
    twfRequireEqualU32(udp_control_finishes, 0, "control companion finished before close");
    twfRequireEqualU32(udp_relay_finishes, 0, "relay companion finished before close");

    twf_payload_gate_t gate = {0};
    if (by_bytes)
    {
        wloopInvokeNormalCallback(env.loop, transientCompanionHold, udp_relay);
        blockRelayReplay(env.loop, udp_relay, 1);
    }
    else
    {
        // An admitted live datagram still uses the normal direct handoff.
        const size_t before = up_len;
        wloopEnterOperation();
        tunnelNextUpstreamPayload(prev, application, bytes(application, "L", 1));
        twfRequire(up_len == before && tunnelPayloadPending(udp_relay, true) &&
                       ! bufferqueueGetEntryCount(&app_ls->pending_up),
                   "the live datagram moved into the private replay queue");
        // A second datagram arriving while L is parked must stay charged
        // to the application until that exact relay handoff completes.
        tunnelNextUpstreamPayload(prev, application, bytes(application, "M", 1));
        twfParkPayload(&gate, next, udp_relay, true);
        wloopLeaveOperation(env.loop);
        discard wloopProcessEvents(env.loop, 0);
        twfRequire(up_len == before && lineQueuedPayloadCount(udp_relay, true) == 1 &&
                       bufferqueueGetEntryCount(&app_ls->pending_up) == 1 &&
                       bufferqueueGetCharge(&app_ls->pending_up) && tunnelConsumerPaused(prev, application, true) &&
                       tunnelNotifyPending(node, udp_relay, true, kNotifyCapacity) &&
                       ! tunnelWakePending(&app_ls->wake),
                   "the next datagram bypassed a parked live handoff or lost its capacity wake");
        twfReleasePayload(&gate);
        twfRequire(up_len == before + 2 && memoryEqual(upstream + before, "LM", 2) &&
                       ! bufferqueueGetCharge(&app_ls->pending_up) && ! tunnelConsumerPaused(prev, application, true),
                   "the relay lost an admitted datagram or retained the private hold");
    }
    addresscontextReset(&ts->target_addr);
    lineRef(udp_control);
    lineRef(udp_relay);
    tunnelCloseFrom(prev, application);
    twfRequireEqualU32(udp_control_finishes, 1, "UDP association close did not settle control companion once");
    twfRequireEqualU32(udp_relay_finishes, 1, "UDP association close did not settle relay companion once");
    twfRequire(! lineIsAlive(udp_control) && ! lineIsAlive(udp_relay) && next_finishes == 2,
               "UDP association close did not settle both companions");
    twfReleaseObservedLine(udp_control);
    twfReleaseObservedLine(udp_relay);
    twfReleaseObservedLine(application);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    tunnelDestroy(node);
    twfWorkerEnvTeardown(&env);
}

static unsigned final_burst;

static input_result_t finalWritePressure(tunnel_t *t, line_t *l, input_t *input)
{
    discard upstreamData(t, l, input);
    if (up_len == 0)
        return kInputReady;
    for (unsigned i = 0; i < final_burst; ++i)
        tunnelPrevDownstreamEst(t, l);
    tunnelHoldPressure(t, l, true);
    return kInputReady;
}

typedef enum
{
    kFeedbackDeliver,
    kFeedbackQuiesce,
    kFeedbackRelayGone,
    kFeedbackExpire,
    kFeedbackExpireControl
} feedback_action_t;

static void testFinalFeedback(bool udp, unsigned count, feedback_action_t action)
{
    twfSetCase("SOCKS independent release waits for final-write feedback across worker yield");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 300);
    createTunnels();
    prev->fnEstD          = recordSimpleEst;
    prev->fnFinishD       = ownerFinish;
    next->fnInitU         = initWithoutEst;
    next->fnPayloadU      = finalWritePressure;
    next->fnFinishU       = nextFinish;
    tunnel_chain_t *chain = startChain();
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(application), udp ? IP_PROTO_UDP : IP_PROTO_TCP);
    up_len = source_pauses = source_resumes = source_finishes = next_finishes = 0;
    reenter_data = reenter_source_pause = close_in_source_pause = complete_in_source_pause = false;
    udp_case                                                                               = udp;
    final_burst                                                                            = count;
    socksTstate *ts                                                                        = tunnelGetState(node);
    ts->target_addr_source = ts->target_port_source = kDvsConstant;
    ts->protocol                                    = udp ? kSocks5ClientProtocolUdp : kSocks5ClientProtocolTcp;
    ts->udp_startup_datagrams                       = 1;
    ts->udp_startup_bytes                           = 65536;
    addresscontextSetIpAddressPort(&ts->target_addr, "127.0.0.1", 80);
    tunnelNextUpstreamInit(prev, application);
    twfProbeFlow(&source_probe, prev, application, true, sourcePause, sourceResume);
    tunnelNextUpstreamPayload(prev, application, bytes(application, "A", 1));
    const uint8_t method[] = {5, 0};
    tunnelPrevDownstreamPayload(next, transport, bytes(transport, method, sizeof(method)));
    const uint8_t response[] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 80};
    tunnelPrevDownstreamPayload(next, transport, bytes(transport, response, sizeof(response)));
    if (action == kFeedbackRelayGone)
    {
        twfSetCase("a blocked SOCKS5 relay closes before startup replay");
        blockRelayReplay(env.loop, transport, 1);
        tunnelCloseFrom(next, transport);
        twfRequire(! up_len && ! source_resumes && ! lineIsAlive(application),
                   "loss of the parked relay delivered a datagram or retained the application");
    }
    else if (action == kFeedbackExpire)
    {
        twfSetCase("expired SOCKS5 application cannot replay a queued UDP datagram");
        twfSetTimeMS(twfRealTimeMS());
        socksLstate *ls = lineGetState(application, node);
        twfRequire(tunnelWakePending(&ls->wake) && ! up_len, "UDP backlog escaped before its wake");
        twfExpireProxyInput(prev, node, application, true);
        twfRequire(wloopProcessEvents(env.loop, 0) >= 0 && ! up_len && ! source_resumes && ! lineIsAlive(application) &&
                       application->aborting,
                   "application wake delivered a datagram or retained the expired association");
        twfSetTimeMS(0);
    }
    else if (action == kFeedbackExpireControl)
    {
        twfSetCase("expired SOCKS5 control cannot deliver a relay reply");
        twfSetTimeMS(twfRealTimeMS());
        const socksLstate *ls = lineGetState(application, node);
        twfExpireProxyInput(next, node, ls->control_line, false);
        prev->fnPayloadD         = downstreamData;
        down_len                 = 0;
        const uint8_t datagram[] = {0, 0, 0, 1, 127, 0, 0, 1, 0, 80, 'R'};
        tunnelPrevDownstreamPayload(next, transport, bytes(transport, datagram, sizeof(datagram)));
        twfRequire(! down_len && ! up_len && ! lineIsAlive(application) && application->aborting,
                   "relay reply survived expiration of the control association");
        twfSetTimeMS(0);
    }
    else if (action == kFeedbackQuiesce)
    {
        socksLstate *ls = lineGetState(application, node);
        twfRequire(tunnelWakePending(&ls->wake) && up_len == 0, "UDP backlog escaped before its wake");
        discard wloopRequestQuiesce(env.loop);
        wloopBeginQuiesce(env.loop);
        tunnelDispatchQuiesce(&env.worker);
        wloopQuiesceNormalWork(env.loop);
        tunnelDispatchDrain(&env.worker);
        twfRequire(! tunnelWakePending(&ls->wake), "pending application wake survived quiescence");
    }
    else
    {
        for (unsigned i = 0; i < 4; ++i)
            discard wloopProcessEvents(env.loop, 0);
        twfRequire(
            source_pauses == 1 && source_resumes == 0 && up_len == 1 &&
                (udp ? tunnelConsumerPaused(node, transport, true) : tunnelIsTransparentForLine(node, application)),
            "final write released source before queued Pause settled");
        tunnelReleaseInput(next, transport, true);
        discard wloopProcessEvents(env.loop, 0);
        twfRequire(up_len == 1 && source_resumes == 1 && tunnelIsTransparentForLine(node, application) == ! udp,
                   "last Resume lost the source hold or retired the wrong role");
    }
    if (action == kFeedbackDeliver || action == kFeedbackQuiesce)
        tunnelCloseFrom(prev, application);
    const unsigned relay_closed  = action == kFeedbackRelayGone;
    const unsigned expected_next = action == kFeedbackDeliver ? 1U + udp : relay_closed;
    twfRequire(next_finishes == expected_next && source_finishes == relay_closed,
               "pending feedback leaked a transport");
    twfReleaseObservedLine(application);
    twfChainDestroy(chain);
    addresscontextReset(&ts->target_addr);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    tunnelDestroy(node);
    twfWorkerEnvTeardown(&env);
}

static void greetingUnexpectedPrev(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    twfRequire(false, "unexpected downstream flow callback during control greeting reentry");
}

static input_result_t greetingUnexpectedPrevBuf(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    lineReuseBuffer(l, buf);
    twfRequire(false, "unexpected downstream payload during control greeting reentry");
    return kInputReady;
}

static void greetingUnexpectedNext(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    twfRequire(false, "unexpected upstream flow callback during control greeting reentry");
}

static void appendGreetingEvent(char event)
{
    twfRequire(greeting_seq_len + 1 < sizeof(greeting_seq), "greeting event sequence overflow");
    greeting_seq[greeting_seq_len++] = event;
    greeting_seq[greeting_seq_len]   = '\0';
}

static void greetingRecordPrevEst(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    appendGreetingEvent('e');
    ++est_count;
}

static void greetingRecordPrevPause(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == application, "source Pause escaped on an internal line");
    appendGreetingEvent('u');
    ++source_pauses;
}

static void greetingRecordPrevResume(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == application, "source Resume escaped on an internal line");
    appendGreetingEvent('r');
    ++source_resumes;
}

static void greetingOwnerFinish(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == application, "owner Finish arrived on an unexpected line");
    appendGreetingEvent('f');
    ++source_finishes;
    twfRequire(lineIsAlive(l), "retired owner received Finish");
}

static void greetingRecordNextPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    appendGreetingEvent('U');
    ++read_pause_count;
}

static void greetingRecordNextResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    appendGreetingEvent('R');
    ++read_resume_count;
}

static void greetingRecordNextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    appendGreetingEvent('F');
    ++next_finishes;
}

static void greetingPauseControlInit(tunnel_t *t, line_t *l)
{
    twfProbeFlow(&read_probe[lineGetDestinationAddressContext(l)->proto_udp],
                 t,
                 l,
                 false,
                 greetingRecordNextPause,
                 greetingRecordNextResume);
    discard t;
    twfRequire(udp_control == NULL && ! lineGetDestinationAddressContext(l)->proto_udp,
               "unexpected line initialized during control greeting test");
    appendGreetingEvent('I');
    udp_control = l;
    lineRef(udp_control);
    tunnelHoldPressure(next, l, true);
}

static input_result_t greetingFinishOnPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    discard        t;
    const uint8_t *p      = sbufGetRawPtr(buf);
    uint32_t       length = sbufGetLength(buf);
    twfRequire(l == udp_control && length >= 3 && length <= 4 && p[0] == 5,
               "queued Init did not deliver the SOCKS5 greeting");
    appendGreetingEvent('P');
    ++greeting_count;
    lineReuseBuffer(l, buf);

    tunnelCloseFrom(t, l);
    twfRequire(lineIsAlive(udp_control) && lineIsAlive(application) && source_finishes == 0,
               "cross-line handoff interrupted greeting delivery");
    twfRequireEqualText(greeting_seq, "IP", "feedback overtook the already queued greeting");
    return kInputReady;
}

static void udpControlGreetingFinishReentry(void)
{
    twfSetCase("SOCKS5 UDP control greeting queues before Init feedback and Finish settles every line");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 300);
    createTunnels();
    prev->fnInitD    = greetingUnexpectedPrev;
    prev->fnEstD     = greetingRecordPrevEst;
    prev->fnPayloadD = greetingUnexpectedPrevBuf;
    prev->fnFinishD  = greetingOwnerFinish;
    next->fnInitU    = greetingPauseControlInit;
    next->fnEstU     = greetingUnexpectedNext;
    next->fnPayloadU = greetingFinishOnPayload;
    next->fnFinishU  = greetingRecordNextFinish;

    tunnel_chain_t *chain = startChain();
    twfProbeFlow(&source_probe, prev, application, true, greetingRecordPrevPause, greetingRecordPrevResume);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(application), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(application), IP_PROTO_UDP);

    greeting_count = est_count = source_pauses = source_resumes = source_finishes = next_finishes = 0;
    read_pause_count = read_resume_count = 0;
    greeting_seq_len                     = 0;
    greeting_seq[0]                      = '\0';
    udp_control                          = NULL;

    socksTstate *ts        = tunnelGetState(node);
    ts->target_addr_source = ts->target_port_source = kDvsConstant;
    ts->protocol                                    = kSocks5ClientProtocolUdp;
    ip_addr_t ip;
    twfRequire(ipaddr_aton("127.0.0.1", &ip), "fixture address");
    addresscontextSetIpPort(&ts->target_addr, &ip, 80);

    tunnelUpstreamInit(node, application);
    twfRequire(udp_control != NULL && greeting_count == 1 && ! source_pauses,
               "greeting lost or obsolete control-line Pause escaped");
    twfRequireEqualU32(source_finishes, 1, "greeting Finish did not settle application once");
    twfRequireEqualU32(next_finishes, 0, "greeting Finish reflected toward control sender");
    twfRequireEqualU32(source_resumes, 0, "application Resume escaped after Finish");
    twfRequireEqualText(greeting_seq, "IPf", "unexpected callback order during greeting Finish");
    twfRequire(! lineIsAlive(udp_control) && ! lineIsAlive(application), "teardown left an affected line alive");
    twfRequireLineStateZeroed(udp_control, node, "control Finish retained control line state");
    twfRequireLineStateZeroed(application, node, "control Finish retained application line state");
    twfRequireEqualU32(twfLineRefCount(udp_control), 1, "control Finish leaked a control reference");
    twfRequireEqualU32(twfLineRefCount(application), 1, "control Finish leaked an application reference");

    addresscontextReset(&ts->target_addr);
    twfReleaseObservedLine(udp_control);
    twfReleaseObservedLine(application);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    tunnelDestroy(node);
    twfWorkerEnvTeardown(&env);
}
#endif

int main(void)
{
    for (borrowed_finish_point_t point = 0; point < kBorrowedFinishPointCount; ++point)
        borrowedFinish(point);
#ifndef SOCKS_EST_SERVER
    pendingBoundary(false);
    pendingBoundary(true);
#endif
    run(false, false);
    run(true, false);
#ifndef SOCKS_EST_SERVER
    run(false, true);
    run(true, true);
    close_udp_from_application = true;
    run(false, true);
    close_udp_from_application = false;
    close_udp_from_control     = true;
    run(false, true);
    close_udp_from_control = false;
    transport_pause_first = true;
    run(false, false);
    transport_pause_first  = false;
    transport_resume_first = true;
    run(false, false);
    transport_resume_first   = false;
    complete_in_source_pause = true;
    run(false, false);
    complete_in_source_pause = false;
    reenter_source_pause = true;
    run(false, false);
    run(false, true);
    reenter_source_pause  = false;
    close_in_source_pause = true;
    run(false, false);
    run(false, true);
    close_in_source_pause = false;
    close_in_relay_pause  = true;
    run(false, true);
    udpCombinedCompanionPressure(false);
    udpCombinedCompanionPressure(true);
    udpControlGreetingFinishReentry();
    for (unsigned count = kTunnelDispatchQuantum - 1; count <= kTunnelDispatchQuantum + 1; ++count)
    {
        testFinalFeedback(false, count, kFeedbackDeliver);
        testFinalFeedback(true, count, kFeedbackDeliver);
    }
    testFinalFeedback(true, 0, kFeedbackQuiesce);
    testFinalFeedback(true, 0, kFeedbackRelayGone);
    testFinalFeedback(true, 0, kFeedbackExpire);
    testFinalFeedback(true, 0, kFeedbackExpireControl);
#endif
    return 0;
}
