/*
 * Covers: socks est flow; the explicit inputs, callbacks and expected results below define this suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: pendingBoundary, run, borrowedFinish, udpCombinedCompanionPressure,
 * udpControlGreetingFinishReentry
 * Checks: Combined TCP producer pressure, combined UDP companion pressure, ready output through Pause,
 * handshake/FIFO ordering, TCP retirement after setup, UDP boundary pressure, greeting reentry teardown,
 * pending limits and callback-driven closure.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.socks5client_est_flow_unit; waterwall.socks5server_est_flow_unit
 */
#ifdef SOCKS_EST_SERVER
#include "Socks5Server/internal.h"
#define socksInit          socks5serverTunnelUpStreamInit
#define socksFinish        socks5serverTunnelUpStreamFinish
#define socksDownFinish    socks5serverTunnelDownStreamFinish
#define socksUp            socks5serverTunnelUpStreamPayload
#define socksDown          socks5serverTunnelDownStreamPayload
#define socksEst           socks5serverTunnelDownStreamEst
#define socksPause         socks5serverTunnelDownStreamPause
#define socksResume        socks5serverTunnelDownStreamResume
#define socksReceivePause  socks5serverTunnelUpStreamPause
#define socksReceiveResume socks5serverTunnelUpStreamResume
#define socksTstate        socks5server_tstate_t
#define socksLstate        socks5server_lstate_t
#else
#include "Socks5Client/internal.h"
#define socksInit          socks5clientTunnelUpStreamInit
#define socksFinish        socks5clientTunnelUpStreamFinish
#define socksDownFinish    socks5clientTunnelDownStreamFinish
#define socksUp            socks5clientTunnelUpStreamPayload
#define socksDown          socks5clientTunnelDownStreamPayload
#define socksEst           socks5clientTunnelDownStreamEst
#define socksPause         socks5clientTunnelDownStreamPause
#define socksResume        socks5clientTunnelDownStreamResume
#define socksReceivePause  socks5clientTunnelUpStreamPause
#define socksReceiveResume socks5clientTunnelUpStreamResume
#define socksTstate        socks5client_tstate_t
#define socksLstate        socks5client_lstate_t
#endif
#include "fixtures/failure/tunnel_line_failure_harness.h"

static tunnel_t *node, *prev, *next;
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

static void repeatedSignals(void);

static void createTunnels(void)
{
    node = tunnelCreate(NULL, sizeof(socksTstate), sizeof(socksLstate));
    prev = tunnelCreate(NULL, 0, 0);
    next = tunnelCreate(NULL, 0, 0);
    twfRequire(node != NULL && prev != NULL && next != NULL, "SOCKS fixture tunnel allocation failed");
    prev->chain_index = 0;
    node->chain_index = 1;
    next->chain_index = 2;
    node->fnInitU     = socksInit;
    node->fnFinU      = socksFinish;
    node->fnFinD      = socksDownFinish;
    node->fnPayloadU  = socksUp;
    node->fnPayloadD  = socksDown;
    node->fnEstD      = socksEst;
    node->fnPauseD    = socksPause;
    node->fnResumeD   = socksResume;
    node->fnPauseU    = socksReceivePause;
    node->fnResumeU   = socksReceiveResume;
    tunnelBind(prev, node);
    tunnelBind(node, next);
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
    lineDestroy(l);
}
static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    ++next_finishes;
    if (! tunnelIsActiveForLine(node, l))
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
        tunnelPrevDownStreamFinish(t, closing_control);
        twfRequire(! lineIsAlive(closing_control), "SOCKS returned with its independently finished control alive");
        twfRequire(lineIsAlive(application), "independent control Finish reflected back toward the closing owner");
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
        tunnelDownStreamFin(node, l);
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
    twfRequire(tunnelIsActiveForLine(node, l), "SOCKS retired before publishing its protocol hold");
    socksLstate *ls = lineGetState(l, node);
    twfRequire(ls->source_pause_sent, "source Pause preceded notification publication");
    if (close_in_source_pause)
    {
        tunnelUpStreamFin(node, l);
        lineDestroy(l);
        return;
    }
    if (complete_in_source_pause)
    {
        tunnelDownStreamEst(node, transport);
        const uint8_t method[] = {5, 0};
        tunnelDownStreamPayload(node, transport, bytes(transport, method, sizeof(method)));
        const uint8_t response[] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 80};
        tunnelDownStreamPayload(node, transport, bytes(transport, response, sizeof(response)));
        twfRequire(! tunnelIsActiveForLine(node, l), "nested SOCKS setup did not retire before source Pause returned");
        twfRequireLineStateZeroed(l, node, "nested retirement left SOCKS state live");
        return;
    }
    if (reenter_source_pause)
    {
        twfRequire(bufferqueueGetEntryCount(&ls->pending_up) == 1, "source Pause preceded older input admission");
        tunnelUpStreamPayload(node, l, bytes(l, "D", 1));
        tunnelDownStreamResume(node, transport);
        twfRequire(source_resumes == 0, "transport Resume released the local protocol hold");
    }
#endif
}
static void sourceResume(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == application, "source Resume escaped on an internal SOCKS line");
#ifndef SOCKS_EST_SERVER
    socksLstate *ls = lineGetState(l, node);
    if (tunnelIsActiveForLine(node, l))
        twfRequire(! ls->source_pause_sent && ! ls->next_paused && ! ls->draining_up &&
                       bufferqueueGetEntryCount(&ls->pending_up) == 0 &&
                       (! udp_case || ls->phase == kSocks5ClientPhaseEstablished),
                   "source resumed before protocol backlog/transport hold cleared");
#endif
    ++source_resumes;
}

static void upstreamData(tunnel_t *t, line_t *l, sbuf_t *buf)
{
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
        return;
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
        twfRequire(tunnelIsActiveForLine(node, application), "SOCKS retired inside its FIFO drain");
        tunnelUpStreamPayload(node, application, bytes(application, "C", 1));
        tunnelDownStreamPause(node, l);
        twfRequire(tunnelIsActiveForLine(node, application), "nested FIFO input retired an active drain");
    }
}

static void downstreamData(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard        t;
    const uint32_t length = sbufGetLength(buf);
    const uint8_t *p      = sbufGetRawPtr(buf);
#ifdef SOCKS_EST_SERVER
    if (length >= 2 && p[0] == 5)
    {
        twfRequire(tunnelIsActiveForLine(node, l), "SOCKS server retired before protocol reply delivery");
        if (length == 10)
        {
            twfRequire(est_count == 1 && down_len == 0, "SOCKS reply order changed");
            ++reply_count;
        }
        lineReuseBuffer(l, buf);
        return;
    }
    twfRequire(reply_count == 1, "backend body preceded command reply");
#endif
    twfRequire(down_len + length <= sizeof(downstream), "downstream capture overflow");
    memoryCopy(downstream + down_len, p, length);
    down_len += length;
    lineReuseBuffer(l, buf);
}

static void established(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == application, "Est escaped on an internal line");
    ++est_count;
    if (est_count != 1)
        return;
    twfRequire(tunnelIsActiveForLine(node, l), "SOCKS retired before first transport Est");
    if (close_in_est)
    {
        tunnelUpStreamFin(node, l);
        lineDestroy(l);
        return;
    }
    if (pause_in_est)
        tunnelUpStreamPause(node, application);
    tunnelUpStreamPayload(node, application, bytes(application, "B", 1));
}

static void initializeNext(tunnel_t *t, line_t *l)
{
    discard t;
    transport = l;
#ifdef SOCKS_EST_SERVER
    // A real synchronous Init may deliver backend bytes and Est before returning.
    tunnelDownStreamPayload(node, l, bytes(l, "D", 1));
    tunnelDownStreamEst(node, l);
    if (lineIsAlive(l))
    {
        twfRequire(reply_count == 0 && down_len == 0, "CONNECT reply or backend body escaped next Init");
        twfRequire(tunnelIsActiveForLine(node, l), "SOCKS server retired inside next Init");
        repeatedSignals();
    }
#else
    if (lineGetDestinationAddressContext(l)->proto_udp)
        tunnelDownStreamEst(node, l);
#endif
}

static void repeatedSignals(void)
{
    unsigned pauses = source_pauses, resumes = source_resumes;
    unsigned expected = 2;
#ifndef SOCKS_EST_SERVER
    if (tunnelIsActiveForLine(node, application))
    {
        socksLstate *ls = lineGetState(application, node);
        if (ls->draining_up || bufferqueueGetEntryCount(&ls->pending_up) != 0)
            expected = 0;
    }
#endif
    tunnelDownStreamPause(node, application);
    tunnelDownStreamPause(node, application);
    tunnelDownStreamResume(node, application);
    tunnelDownStreamResume(node, application);
    twfRequire(source_pauses == pauses + expected && source_resumes == resumes + expected,
               "TCP downstream signals did not preserve combined producer pressure");
    pauses  = read_pause_count;
    resumes = read_resume_count;
    tunnelUpStreamPause(node, application);
    tunnelUpStreamPause(node, application);
    tunnelUpStreamResume(node, application);
    tunnelUpStreamResume(node, application);
    twfRequire(read_pause_count == pauses + 2 && read_resume_count == resumes + 2,
               "TCP upstream Pause/Resume suppressed repeated notifications");
}

static void bypassedTraffic(void)
{
    twfRequire(! tunnelIsActiveForLine(node, application), "settled TCP SOCKS setup did not retire");
    twfRequireLineStateZeroed(application, node, "retired SOCKS retained protocol state");
    size_t previous_up = up_len, previous_down = down_len;
    tunnelUpStreamPayload(node, application, bytes(application, "Q", 1));
    tunnelDownStreamPayload(node, application, bytes(application, "R", 1));
    twfRequire(up_len == previous_up + 1 && upstream[previous_up] == 'Q' && down_len == previous_down + 1 &&
                   downstream[previous_down] == 'R',
               "retired SOCKS changed subsequent payload delivery");
    twfRequireLineStateZeroed(application, node, "subsequent payload revived retired SOCKS state");
}

static void run(bool close_now, bool udp)
{
    twfSetCase("SOCKS TCP combines protocol and transport holds while ready FIFO and UDP mapping progress");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 300);
    createTunnels();
    prev->fnEstD     = established;
    prev->fnFinD     = ownerFinish;
    prev->fnPayloadD = downstreamData;
    prev->fnPauseD  = sourcePause;
    prev->fnResumeD = sourceResume;
    source_pauses = source_resumes = next_finishes = source_finishes = 0;
    next->fnInitU = initializeNext;
    next->fnFinU                                   = nextFinish;
    next->fnResumeU                                = readResume;
    next->fnPauseU                 = readPause;
    next->fnPayloadU               = upstreamData;
    tunnel_chain_t *chain          = tunnelchainCreate(1);
    chain->sum_line_state_size     = node->lstate_size;
    tunnelchainFinalize(chain);
    node->chain = chain;
    twf_line_pool_t lines;
    twfLinePoolSetup(&lines, node->lstate_size, 1);
    application = twfLinePoolCreateLine(&lines);
    lineRef(application);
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
    tunnelUpStreamInit(node, application);
    const uint8_t method[] = {5, 1, 0};
    tunnelUpStreamPayload(node, application, bytes(application, method, sizeof(method)));
    twfRequire(tunnelIsActiveForLine(node, application), "SOCKS server retired before CONNECT request");
    const uint8_t request[] = {5, 1, 0, 1, 127, 0, 0, 1, 0, 80, 'A'};
    tunnelUpStreamPayload(node, application, bytes(application, request, sizeof(request)));
    if (! close_now)
    {
        twfRequire(est_count == 1 && reply_count == 1 && down_len == 1 && downstream[0] == 'D',
                   "advisory Pause withheld command reply or backend body");
        twfRequire(up_len == 2 && memoryEqual(upstream, "AB", 2), "Init/Est reentry overtook original request tail");
        tunnelDownStreamEst(node, application);
        twfRequire(est_count == 2 && reply_count == 1 && down_len == 1, "repeated Est changed SOCKS reply/body work");
        bypassedTraffic();
        repeatedSignals();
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
    tunnelUpStreamInit(node, application);
    twfRequire(greeting_count == 1 && est_count == 0, "SOCKS greeting did not start after Init without Est");
    line_t *control = transport;
    if (transport_pause_first)
        tunnelDownStreamPause(node, control);
    tunnelUpStreamPayload(node, application, bytes(application, "A", 1));
    if (close_in_source_pause)
    {
        twfRequire(! lineIsAlive(application) && source_pauses == 1 && est_count == 0,
                   "source Pause close did not settle exact association");
        goto client_done;
    }
    if (complete_in_source_pause)
    {
        twfRequire(up_len == 2 && memoryEqual(upstream, "AB", 2) && source_pauses == 1 && source_resumes == 1 &&
                       greeting_count == 1 && command_count == 1,
                   "nested setup lost queued input or protocol hold release");
        bypassedTraffic();
        repeatedSignals();
        goto client_done;
    }
    twfRequire(source_pauses == 1 && source_resumes == 0, "protocol wait lost its combined source pressure");
    twfRequire(up_len == 0 && greeting_count == 1, "application escaped before negotiation");
    if (! udp)
        tunnelDownStreamPause(node, control);
    tunnelDownStreamEst(node, control);
    if (! close_now)
    {
        twfRequire(est_count == 1 && greeting_count == 1 && up_len == 0, "transport Est waited for handshake");
        tunnelDownStreamEst(node, control);
        twfRequire(est_count == (udp ? 1U : 2U) && greeting_count == 1,
                   "repeated Est lost exact-line notification mapping or repeated greeting");
        const uint8_t method[] = {5, 0};
        tunnelDownStreamPayload(node, control, bytes(control, method, sizeof(method)));
        twfRequire(tunnelIsActiveForLine(node, application), "SOCKS client retired before command reply");
        twfRequire(command_count == 1 && read_pause_count == (udp ? 0U : 1U),
                   "application Pause violated exact-line handshake mapping");
        if (! udp)
            repeatedSignals();
        if (! transport_resume_first)
            tunnelDownStreamPause(node, control);
        const uint8_t response[] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 80};
        reenter_data             = ! udp && ! transport_resume_first;
        tunnelDownStreamPayload(node, control, bytes(control, response, sizeof(response)));
        if (close_in_relay_pause)
        {
            twfRequire(! lineIsAlive(application), "relay Pause Finish did not close the association");
            goto client_done;
        }
        if (udp)
        {
            twfRequire(tunnelIsActiveForLine(node, application) && tunnelIsActiveForLine(node, control) &&
                           tunnelIsActiveForLine(node, transport),
                       "SOCKS UDP boundary retired protocol state");
            twfRequire(up_len == 0 && est_count == 1, "UDP protocol completion ignored owned transport pressure");
            reenter_data = true;
            tunnelDownStreamResume(node, control);
            twfRequire(up_len == 1 && upstream[0] == 'A', "UDP drain ignored nested Pause");
            tunnelDownStreamResume(node, transport);
        }
        else if (! transport_resume_first)
        {
            twfRequire(source_pauses == 1 && source_resumes == 0 && tunnelIsActiveForLine(node, application),
                       "local FIFO release cleared transport Pause or retired its tracking");
            tunnelDownStreamResume(node, control);
        }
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
            bypassedTraffic();
            repeatedSignals();
        }
    }
client_done:
    addresscontextReset(&ts->target_addr);
    if (close_udp_from_application || close_udp_from_control)
    {
        twfRequire(udp && lineIsAlive(application), "UDP regression requires an established association");
        closing_control = control;
        next->fnFinU    = finishUdpSibling;
        lineRef(transport);
        lineRef(closing_control);
        if (close_udp_from_control)
        {
            tunnelPrevDownStreamFinish(next, closing_control);
            twfRequire(! lineIsAlive(application) && source_finishes == 1,
                       "control Finish did not notify the application owner exactly once");
        }
        else
        {
            tunnelNextUpStreamFinish(prev, application);
            twfRequire(source_finishes == 0, "UDP association reflected Finish to its source");
            lineDestroy(application);
        }
        twfRequire(! lineIsAlive(transport) && ! lineIsAlive(closing_control) && next_finishes == 1,
                   "UDP association leaked or notified an owned transport more than once");
        lineUnref(closing_control);
        lineUnref(transport);
        closing_control = NULL;
    }
#endif
    if (lineIsAlive(application))
    {
        tunnelUpStreamFin(node, application);
        if (! udp)
            twfRequire(next_finishes == 1, "TCP Finish did not reach the next tunnel exactly once");
        lineDestroy(application);
    }
    twfRequire(! lineIsAlive(application), "Est callback close left line alive");
    lineUnref(application);
    twfRequireNoLeakedBuffers();
    twfLinePoolTeardown(&lines);
    tunnelchainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    tunnelDestroy(node);
    twfWorkerEnvTeardown(&env);
}

static void discardPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    lineReuseBuffer(l, buf);
}

static void pendingBoundary(bool entries)
{
    twfSetCase("SOCKS pending queue accepts equality and settles one-over refusal");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 300);
    createTunnels();
    prev->fnFinD   = ownerFinish;
    prev->fnPauseD = prev->fnResumeD = noop;
    prev->fnPayloadD                 = discardPayload;
    next->fnFinU                     = noop;
    twf_line_pool_t lines;
    twfLinePoolSetup(&lines, node->lstate_size, 1);
    application = twfLinePoolCreateLine(&lines);
    lineRef(application);
    socksLstate *ls = lineGetState(application, node);
#ifdef SOCKS_EST_SERVER
    socks5serverLinestateInitialize(ls, node, application, kSocks5ServerLineKindControlTcp);
    ls->phase                 = kSocks5ServerPhaseConnectStarting;
    ls->next_initializing = true;
    const uint32_t byte_limit = 1024U * 1024U;
#else
    socks5clientLinestateInitialize(
        ls, node, application, entries ? kSocks5ClientLineKindUdpApplication : kSocks5ClientLineKindDirect);
    // Empty UDP is valid and must consume charge even though its byte cost is zero.
    socksTstate *ts           = tunnelGetState(node);
    ts->udp_startup_bytes     = 65536;
    ts->udp_startup_datagrams = 64;
    const uint32_t byte_limit = 2U * 1024U * 1024U;
#endif
    const unsigned count = 1;
    for (unsigned i = 0; i < count; ++i)
    {
#ifdef SOCKS_EST_SERVER
        const uint32_t length = entries ? 1 : byte_limit;
#else
        const uint32_t length = entries ? 0 : byte_limit;
#endif
        sbuf_t *buf = entries ? twfTrackAcquired(sbufCreateWithPadding(8U * 1024U * 1024U - 128, 64))
                              : bufferpoolGetBestFit(env.pool, length, 300);
        sbufSetLength(buf, length);
        tunnelUpStreamPayload(node, application, buf);
    }
    twfRequire(lineIsAlive(application) && bufferqueueGetEntryCount(&ls->pending_up) == count,
               "SOCKS refused exact pending boundary");
#ifdef SOCKS_EST_SERVER
    const size_t expected_bytes = entries ? count : byte_limit;
#else
    const size_t expected_bytes = entries ? 0 : byte_limit;
    twfRequire(ls->source_pause_sent, "an oversized empty UDP allocation did not apply storage pressure");
#endif
    twfRequire(bufferqueueGetLength(&ls->pending_up) == expected_bytes, "SOCKS pending byte accounting changed");
    tunnelUpStreamPayload(node, application, bytes(application, "X", 1));
    twfRequire(! lineIsAlive(application), "SOCKS overflow left borrowed owner alive");
    twfRequireLineStateZeroed(application, node, "SOCKS overflow left protocol state alive");
    lineUnref(application);
    twfRequireNoLeakedBuffers();
    twfLinePoolTeardown(&lines);
    tunnelDestroy(next);
    tunnelDestroy(prev);
    tunnelDestroy(node);
    twfWorkerEnvTeardown(&env);
}

static unsigned borrowed_finishes, borrowed_payloads;

static void finishBorrowed(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(borrowed_finishes++ == 0, "SOCKS dispatched after borrowed state was destroyed");
    tunnelUpStreamFin(node, l);
    twfRequire(lineIsAlive(l), "borrowed SOCKS node destroyed the owner's line");
    twfRequireLineStateZeroed(l, node, "source Finish retained SOCKS state");
}

static void finishBorrowedPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    ++borrowed_payloads;
    lineReuseBuffer(l, buf);
    finishBorrowed(t, l);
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

/* The source has sent Finish, but returns to its older callback before finally
 * destroying its line. A live line must not revive the destroyed SOCKS state. */
static void borrowedFinish(borrowed_finish_point_t point)
{
    twfSetCase("SOCKS stops continuation after source Finish on a still-alive borrowed line");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 300);
    createTunnels();
    prev->fnEstD = prev->fnPauseD = prev->fnResumeD = noop;
    prev->fnFinD                                    = ownerFinish;
    prev->fnPayloadD                                = discardPayload;
    next->fnInitU = next->fnPauseU = noop;
    next->fnFinU                   = nextFinish;
    next->fnPayloadU               = discardPayload;
    borrowed_finishes = borrowed_payloads = next_finishes = 0;
    twf_line_pool_t lines;
    twfLinePoolSetup(&lines, node->lstate_size, 1);
    application = twfLinePoolCreateLine(&lines);
    lineRef(application);
    socksLstate *ls = lineGetState(application, node);
#ifdef SOCKS_EST_SERVER
    socks5serverLinestateInitialize(ls, node, application, kSocks5ServerLineKindControlTcp);
    ((socksTstate *) tunnelGetState(node))->no_auth       = true;
    ((socksTstate *) tunnelGetState(node))->allow_connect = true;
    ls->phase                                             = kSocks5ServerPhaseTcpEstablished;
    ls->next_initialized = ls->connect_reply_sent = true;
#else
    ip_addr_t ip;
    twfRequire(ipaddr_aton("127.0.0.1", &ip), "fixture address");
    if (point == kBorrowedNextInit || point == kBorrowedGreeting)
    {
        socksTstate *ts        = tunnelGetState(node);
        ts->target_addr_source = ts->target_port_source = kDvsConstant;
        ts->protocol                                    = kSocks5ClientProtocolTcp;
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(application), IP_PROTO_TCP);
        addresscontextSetIpPort(&ts->target_addr, &ip, 80);
    }
    else
    {
        socks5clientLinestateInitialize(ls, node, application, kSocks5ClientLineKindDirect);
        ls->phase = kSocks5ClientPhaseEstablished;
        addresscontextSetIpPort(&ls->target_addr, &ip, 80);
    }
#endif
    bool continued = false;
    switch (point)
    {
    case kBorrowedEst:
        prev->fnEstD = finishBorrowed;
        tunnelDownStreamEst(node, application);
        break;
    case kBorrowedHandshake:
#ifdef SOCKS_EST_SERVER
        ls->phase            = kSocks5ServerPhaseWaitMethod;
        ls->next_initialized = ls->connect_reply_sent = false;
        prev->fnPayloadD                              = finishBorrowedPayload;
        const uint8_t method[]                        = {5, 1, 0};
        bufferstreamPush(&ls->in_stream, bytes(application, method, sizeof(method)));
        continued = socks5serverControlDrainInput(node, application, ls);
#else
        ls->phase              = kSocks5ClientPhaseWaitMethod;
        next->fnPayloadU       = finishBorrowedPayload;
        const uint8_t method[] = {5, 0};
        bufferstreamPush(&ls->in_stream, bytes(application, method, sizeof(method)));
        continued = socks5clientDrainHandshakeInput(node, application, ls);
#endif
        break;
    case kBorrowedUpstream:
        next->fnPayloadU = finishBorrowedPayload;
        bufferqueuePushBack(&ls->pending_up, bytes(application, "A", 1));
        bufferqueuePushBack(&ls->pending_up, bytes(application, "B", 1));
#ifdef SOCKS_EST_SERVER
        continued = socks5serverDrainControl(node, application);
#else
        continued = socks5clientDrainPending(node, application);
#endif
        break;
    case kBorrowedDownstream:
        prev->fnPayloadD = finishBorrowedPayload;
#ifdef SOCKS_EST_SERVER
        bufferqueuePushBack(&ls->pending_down, bytes(application, "A", 1));
        bufferqueuePushBack(&ls->pending_down, bytes(application, "B", 1));
        continued = socks5serverDrainControl(node, application);
#else
        bufferstreamPush(&ls->in_stream, bytes(application, "A", 1));
        bufferqueuePushBack(&ls->pending_down, bytes(application, "B", 1));
        continued = socks5clientDrainHandshakeInput(node, application, ls);
#endif
        break;
#ifdef SOCKS_EST_SERVER
    case kBorrowedInit:
        ls->phase            = kSocks5ServerPhaseWaitRequest;
        ls->next_initialized = ls->connect_reply_sent = false;
        ls->pending_read_pause                        = true;
        next->fnInitU                                 = finishBorrowed;
        const uint8_t request[]                       = {5, 1, 0, 1, 127, 0, 0, 1, 0, 80, 'A'};
        bufferstreamPush(&ls->in_stream, bytes(application, request, sizeof(request)));
        continued = socks5serverControlDrainInput(node, application, ls);
        break;
    case kBorrowedCommandReply:
        ls->phase              = kSocks5ServerPhaseConnectStarting;
        ls->connect_reply_sent = false;
        prev->fnPayloadD       = finishBorrowedPayload;
        bufferqueuePushBack(&ls->pending_up, bytes(application, "A", 1));
        continued = socks5serverDrainControl(node, application);
        break;
#else
    case kBorrowedNextInit:
        next->fnInitU    = finishBorrowed;
        next->fnPayloadU = finishBorrowedPayload;
        tunnelUpStreamInit(node, application);
        twfRequire(borrowed_payloads == 0, "Init close allowed a SOCKS greeting");
        break;
    case kBorrowedGreeting:
        next->fnPayloadU = finishBorrowedPayload;
        tunnelUpStreamInit(node, application);
        twfRequire(borrowed_payloads == 1, "SOCKS greeting was not sent from Init");
        break;
    case kBorrowedPause:
        ls->phase      = kSocks5ClientPhaseWaitCommand;
        prev->fnPauseD = finishBorrowed;
        continued      = socks5clientQueuePayload(node, application, bytes(application, "A", 1));
        break;
    case kBorrowedResume:
        ls->source_pause_sent = true;
        prev->fnResumeD       = finishBorrowed;
        continued             = socks5clientDrainPending(node, application);
        break;
#endif
    case kBorrowedFinishPointCount:
        twfRequire(false, "invalid fixture point");
        break;
    }
    twfRequire(! continued && borrowed_finishes == 1 && borrowed_payloads <= 1,
               "SOCKS continued protocol work after borrowed-state destruction");
    twfRequire(lineIsAlive(application), "SOCKS destroyed its borrowed line");
    twfRequireLineStateZeroed(application, node, "SOCKS continuation revived destroyed state");
    twfRequire(twfLineRefCount(application) == 2, "borrowed SOCKS continuation leaked a line reference");
    unsigned expected_finish = 1;
#ifdef SOCKS_EST_SERVER
    if (point == kBorrowedHandshake)
        expected_finish = 0;
#endif
    twfRequire(next_finishes == expected_finish, "source Finish escaped to an uninitialized or duplicate peer");
    lineDestroy(application);
    lineUnref(application);
    twfRequireNoLeakedBuffers();
    twfLinePoolTeardown(&lines);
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
    discard t;
    transport = l;
    twfRequire(up_len == 0, "queued packet escaped before relay Init returned");
}

static void udpCombinedCompanionPressure(bool by_bytes)
{
    twfSetCase("SOCKS5 UDP combines control and relay pressure until both holds clear");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 300);
    createTunnels();
    prev->fnEstD     = recordSimpleEst;
    prev->fnFinD     = ownerFinish;
    prev->fnPayloadD = downstreamData;
    prev->fnPauseD   = sourcePause;
    prev->fnResumeD  = sourceResume;
    next->fnInitU    = initWithoutEst;
    next->fnFinU     = recordUdpCompanionFinish;
    next->fnResumeU  = readResume;
    next->fnPauseU   = readPause;
    next->fnPayloadU = upstreamData;

    tunnel_chain_t *chain      = tunnelchainCreate(1);
    chain->sum_line_state_size = node->lstate_size;
    tunnelchainFinalize(chain);
    node->chain = chain;
    twf_line_pool_t lines;
    twfLinePoolSetup(&lines, node->lstate_size, 1);
    application = twfLinePoolCreateLine(&lines);
    lineRef(application);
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

    tunnelUpStreamInit(node, application);
    udp_control = transport;
    twfRequire(udp_control != NULL && greeting_count == 1, "UDP control did not initialize and greet");
    tunnelDownStreamEst(node, udp_control);
    twfRequire(est_count == 1, "UDP control Est did not reach application");
    tunnelUpStreamPayload(node, application, bytes(application, "A", 1));
    tunnelUpStreamPayload(node, application, bytes(application, "B", 1));
    twfRequire(source_pauses == 0 && up_len == 0, "short UDP startup burst paused or escaped negotiation");
    tunnelUpStreamPayload(node, application, bytes(application, "C", 1));
    twfRequire(source_pauses == 1 && source_resumes == 0 && up_len == 0, "UDP startup watermark was ignored");
    tunnelDownStreamResume(node, udp_control);
    twfRequire(source_resumes == 0, "control Resume cleared the UDP startup hold");
    const uint8_t method[] = {5, 0};
    tunnelDownStreamPayload(node, udp_control, bytes(udp_control, method, sizeof(method)));
    twfRequire(command_count == 1, "UDP ASSOCIATE request was not sent");
    const uint8_t response[] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 80};
    tunnelDownStreamPayload(node, udp_control, bytes(udp_control, response, sizeof(response)));
    udp_relay = transport;
    twfRequire(udp_relay != NULL && udp_relay != udp_control, "UDP relay companion was not created");

    socksLstate *app_ls   = lineGetState(application, node);
    socksLstate *ctrl_ls  = lineGetState(udp_control, node);
    socksLstate *relay_ls = lineGetState(udp_relay, node);
    twfRequire(lineIsAlive(application) && lineIsAlive(udp_control) && lineIsAlive(udp_relay),
               "UDP association did not stay active");
    twfRequire(app_ls->phase == kSocks5ClientPhaseEstablished && ! app_ls->source_pause_sent && ! app_ls->next_paused &&
                   ! app_ls->draining_up && bufferqueueGetEntryCount(&app_ls->pending_up) == 0 &&
                   ! ctrl_ls->next_paused && ! relay_ls->next_paused,
               "UDP association did not start with clear pressure and local holds");
    twfRequire(source_pauses == 1 && source_resumes == 1 && up_len == 3 && memoryEqual(upstream, "ABC", 3),
               "UDP startup failed to drain in order without relay Est");
    tunnelDownStreamEst(node, udp_relay);
    tunnelDownStreamEst(node, udp_relay);
    twfRequire(up_len == 3 && est_count == 1, "late relay Est replayed setup or data");

    for (unsigned order = 0; order < 2; ++order)
    {
        line_t        *first          = order == 0 ? udp_control : udp_relay;
        line_t        *second         = order == 0 ? udp_relay : udp_control;
        const unsigned pauses_before  = source_pauses;
        const unsigned resumes_before = source_resumes;

        tunnelDownStreamPause(node, first);
        twfRequire(source_pauses == pauses_before + 1 && source_resumes == resumes_before && app_ls->next_paused &&
                       app_ls->source_pause_sent,
                   "pausing first UDP companion did not pause application");

        tunnelUpStreamPayload(node, application, bytes(application, "D", 1));
        twfRequire(up_len == 3 + order && bufferqueueGetEntryCount(&app_ls->pending_up) == 1,
                   "late UDP input bypassed pressure on an empty FIFO");
        tunnelDownStreamPause(node, second);
        twfRequire(source_pauses == pauses_before + 1 && source_resumes == resumes_before && app_ls->next_paused &&
                       app_ls->source_pause_sent,
                   "pausing second UDP companion emitted spurious pressure or cleared hold");

        tunnelDownStreamResume(node, first);
        twfRequire(source_resumes == resumes_before && app_ls->next_paused && app_ls->source_pause_sent,
                   "resuming one UDP companion released application while the other hold remained");

        twfRequire(up_len == 3 + order, "releasing the first hold drained a paused UDP relay");
        tunnelDownStreamResume(node, second);
        twfRequire(up_len == 4 + order && upstream[3 + order] == 'D', "last release failed to drain UDP input");
        twfRequire(source_resumes == resumes_before + 1 && ! app_ls->next_paused && ! app_ls->source_pause_sent,
                   "resuming second UDP companion did not resume application after both holds cleared");
    }
    twfRequire(read_pause_count == 0 && read_resume_count == 0, "companion downstream pressure leaked upstream");
    twfRequireEqualU32(next_finishes, 0, "companion received unexpected Finish before close");
    twfRequireEqualU32(udp_control_finishes, 0, "control companion finished before close");
    twfRequireEqualU32(udp_relay_finishes, 0, "relay companion finished before close");

    addresscontextReset(&ts->target_addr);
    lineRef(udp_control);
    lineRef(udp_relay);
    tunnelUpStreamFin(node, application);
    lineDestroy(application);
    twfRequireEqualU32(udp_control_finishes, 1, "UDP association close did not settle control companion once");
    twfRequireEqualU32(udp_relay_finishes, 1, "UDP association close did not settle relay companion once");
    twfRequire(! lineIsAlive(udp_control) && ! lineIsAlive(udp_relay) && next_finishes == 2,
               "UDP association close did not settle both companions");
    lineUnref(udp_control);
    lineUnref(udp_relay);
    lineUnref(application);
    twfRequireNoLeakedBuffers();
    twfLinePoolTeardown(&lines);
    tunnelchainDestroy(chain);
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

static void greetingUnexpectedPrevBuf(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    lineReuseBuffer(l, buf);
    twfRequire(false, "unexpected downstream payload during control greeting reentry");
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
    lineDestroy(l);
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
    discard t;
    twfRequire(udp_control == NULL && ! lineGetDestinationAddressContext(l)->proto_udp,
               "unexpected line initialized during control greeting test");
    appendGreetingEvent('I');
    udp_control = l;
    lineRef(udp_control);
    tunnelDownStreamPause(node, l);
}

static void greetingFinishOnPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard        t;
    const uint8_t *p      = sbufGetRawPtr(buf);
    uint32_t       length = sbufGetLength(buf);
    twfRequire(l == udp_control && length >= 3 && length <= 4 && p[0] == 5,
               "control Resume did not deliver the SOCKS5 greeting");
    appendGreetingEvent('P');
    ++greeting_count;
    lineReuseBuffer(l, buf);

    tunnelDownStreamFin(node, l);
    twfRequire(! lineIsAlive(udp_control), "control Finish left owned control line alive");
    twfRequire(! lineIsAlive(application), "control Finish left application line alive at owner");
    twfRequireEqualU32(source_finishes, 1, "control Finish did not close application once");
    twfRequireEqualU32(next_finishes, 0, "control Finish reflected toward next");
    twfRequireEqualText(
        greeting_seq, "IuPf", "control Finish emitted unexpected or out-of-order callbacks during greeting reentry");
}

static void udpControlGreetingFinishReentry(void)
{
    twfSetCase("SOCKS5 UDP control Resume greeting synchronous Finish settles lines without further callbacks");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 4096, 300);
    createTunnels();
    prev->fnInitD    = greetingUnexpectedPrev;
    prev->fnEstD     = greetingRecordPrevEst;
    prev->fnPayloadD = greetingUnexpectedPrevBuf;
    prev->fnPauseD   = greetingRecordPrevPause;
    prev->fnResumeD  = greetingRecordPrevResume;
    prev->fnFinD     = greetingOwnerFinish;
    next->fnInitU    = greetingPauseControlInit;
    next->fnEstU     = greetingUnexpectedNext;
    next->fnPayloadU = greetingFinishOnPayload;
    next->fnPauseU   = greetingRecordNextPause;
    next->fnResumeU  = greetingRecordNextResume;
    next->fnFinU     = greetingRecordNextFinish;

    tunnel_chain_t *chain      = tunnelchainCreate(1);
    chain->sum_line_state_size = node->lstate_size;
    tunnelchainFinalize(chain);
    node->chain = chain;
    twf_line_pool_t lines;
    twfLinePoolSetup(&lines, node->lstate_size, 1);
    application = twfLinePoolCreateLine(&lines);
    lineRef(application);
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

    tunnelUpStreamInit(node, application);
    twfRequire(udp_control != NULL && lineIsAlive(udp_control) && lineIsAlive(application),
               "paused control Init closed the association");
    twfRequire(greeting_count == 0 && source_pauses == 1 && source_resumes == 0 && source_finishes == 0 &&
                   next_finishes == 0,
               "paused control Init sent greeting or mismatched initial pressure");
    twfRequireEqualText(greeting_seq, "Iu", "paused control Init emitted an unexpected callback sequence");

    tunnelDownStreamResume(node, udp_control);

    twfRequireEqualU32(greeting_count, 1, "control Resume did not send greeting once");
    twfRequireEqualU32(source_finishes, 1, "greeting Finish did not settle application once");
    twfRequireEqualU32(next_finishes, 0, "greeting Finish reflected toward control sender");
    twfRequireEqualU32(source_resumes, 0, "original control Resume emitted application Resume after Finish");
    twfRequireEqualText(
        greeting_seq, "IuPf", "original control Resume emitted unexpected callbacks around greeting Finish");
    twfRequire(! lineIsAlive(udp_control) && ! lineIsAlive(application), "teardown left an affected line alive");
    twfRequireLineStateZeroed(udp_control, node, "control Finish retained control line state");
    twfRequireLineStateZeroed(application, node, "control Finish retained application line state");
    twfRequireEqualU32(twfLineRefCount(udp_control), 1, "control Finish leaked a control reference");
    twfRequireEqualU32(twfLineRefCount(application), 1, "control Finish leaked an application reference");

    addresscontextReset(&ts->target_addr);
    lineUnref(udp_control);
    lineUnref(application);
    twfRequireNoLeakedBuffers();
    twfLinePoolTeardown(&lines);
    tunnelchainDestroy(chain);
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
    pendingBoundary(false);
    pendingBoundary(true);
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
#endif
    return 0;
}
