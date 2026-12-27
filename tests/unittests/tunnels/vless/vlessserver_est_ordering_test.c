/*
 * Exercises nested submissions, queued replies and UDP backend crossings on managed VLESS lines.
 * Check transport notifications and FIFO ordering across Pause, Resume, backend recreation
 * and Finish, plus split UDP lengths and first response limits. The fixture uses
 * pooled lines and no network I/O. Run waterwall.vlessserver_est_ordering_unit.
 */
#include "VlessServer/internal.h"
#include "fixtures/protocols/protocol_est_ordering_fixture.h"
#include "tunnel_admission.h"

static line_t *backendLine(est_fixture_t *f)
{
    vlessserver_lstate_t *ls = lineGetState(f->line, f->node);
    return ls->udp_remote_line != NULL ? ls->udp_remote_line : f->line;
}

static void applicationInput(est_fixture_t *f, char byte)
{
    vlessserver_lstate_t *ls       = lineGetState(f->line, f->node);
    uint8_t               framed[] = {0, 1, (uint8_t) byte};
    bool                  udp      = ls->phase == kVlessServerPhaseUdp;
    tunnelUpstreamPayload(f->node, f->line, estBytes(f->line, udp ? framed : framed + 2, udp ? 3 : 1));
}

static void nestedFromEst(est_fixture_t *f, line_t *l)
{
    f->on_est = NULL; /* Inject one nested notification; continuing TCP forwards it. */
    tunnelDownstreamEst(f->node, backendLine(f));
    tunnelDownstreamPayload(f->node, backendLine(f), estBytes(l, "Y", 1));
    tunnelUpstreamPause(f->node, l);
    applicationInput(f, 'B');
}

static void nestedFromInput(est_fixture_t *f, line_t *l)
{
    f->on_up = NULL;
    applicationInput(f, 'C');
    tunnelDownstreamPayload(f->node, l, estBytes(l, "Z", 1));
}

static void initReplyThenEst(est_fixture_t *f, line_t *l)
{
    tunnelDownstreamPayload(f->node, l, estBytes(l, "X", 1));
    twfRequire(f->est_count == 0, "VlessServer synthesized Est from pre-Est reply");
    twfRequire(tunnelIsEnabledForLine(f->node, l), "VlessServer turned transparent before backend Init returned");
    tunnelDownstreamEst(f->node, l);
    if (lineIsAlive(l))
        tunnelDownstreamEst(f->node, l);
}

static void initEst(est_fixture_t *f, line_t *l)
{
    tunnelDownstreamEst(f->node, l);
}

static void backendLoss(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l);
}

static void setupVless(est_fixture_t *f, vlessserver_user_t *user)
{
    static node_t descriptor = {.type                  = (char *) "VlessServer",
                                .required_padding_left = kVlessResponseLen + kVlessUdpHeaderLen};
    estFixtureBegin(f);
    estFixtureBindNode(f, tunnelCreate(&descriptor, sizeof(vlessserver_tstate_t), sizeof(vlessserver_lstate_t)));
    /* A resolved signal lets an owner callback trigger real peer loss
     * on that endpoint's line, including an independently owned backend. */
    f->next->fnPauseD        = backendLoss;
    f->node->fnInitU         = vlessserverTunnelUpstreamInit;
    f->node->fnPayloadU      = vlessserverTunnelUpstreamPayload;
    f->node->fnFinishU       = vlessserverTunnelUpstreamFinish;
    f->node->fnPauseU        = vlessserverTunnelUpstreamPause;
    f->node->fnResumeU       = vlessserverTunnelUpstreamResume;
    f->node->fnEstD          = vlessserverTunnelDownstreamEst;
    f->node->fnPayloadD      = vlessserverTunnelDownstreamPayload;
    f->node->onLineCleanup   = vlessserverCleanup;
    f->node->fnPauseD        = vlessserverTunnelDownstreamPause;
    f->node->fnResumeD       = vlessserverTunnelDownstreamResume;
    vlessserver_tstate_t *ts = tunnelGetState(f->node);
    memoryZero(user, sizeof(*user));
    memorySet(user->uuid, 0x42, sizeof(user->uuid));
    ts->users         = user;
    ts->user_count    = 1;
    ts->allow_connect = true;
    ts->allow_udp     = true;
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f->line), IP_PROTO_TCP);
    tunnelUpstreamInit(f->node, f->line);
}

static void sendRequest(est_fixture_t *f, const vlessserver_user_t *user, bool udp)
{
    uint8_t request[29] = {0};
    memoryCopy(request + 1, user->uuid, sizeof(user->uuid));
    request[18] = udp ? 2 : 1;
    request[19] = 0x01;
    request[20] = 0xbb;
    request[21] = 1;
    request[22] = 127;
    request[25] = 1;
    request[26] = udp ? 0 : 'A';
    request[27] = 1;
    request[28] = 'A';
    tunnelUpstreamPayload(f->node, f->line, estBytes(f->line, request, udp ? 29 : 27));
}

static void closeFixture(est_fixture_t *f)
{
    tunnelCloseFrom(f->prev, f->line);
    twfRequireLineStateZeroed(f->line, f->node, "VlessServer state survives owner Finish");
    estFixtureDestroy(f);
}

static void testEarlyReplyAndEstOrdering(bool udp, bool early_reply)
{
    est_fixture_t      f;
    vlessserver_user_t user;
    setupVless(&f, &user);
    f.on_init = early_reply ? initReplyThenEst : initEst;
    f.on_est  = nestedFromEst;
    f.on_up   = nestedFromInput;
    if (early_reply)
        tunnelUpstreamPause(f.node, f.line); /* Est runs after Init has replayed this hold. */
    sendRequest(&f, &user, udp);
    twfRequire(f.est_count == (udp ? 1U : 2U + early_reply) && f.init_count == 1,
               "VlessServer suppressed repeated TCP Est or duplicated UDP association Est");
    /* C comes from the admitted initial body. B is generated by Est,
     * which reverses direction after that submission. */
    twfRequire(f.up_len == 3 && memoryCompare(f.up, "ACB", 3) == 0,
               "VlessServer nested Init/Est input overtook original input");
    twfRequire(f.pause_count == 1U + early_reply, "VlessServer lost pre-Init or Est-generated receiver pressure");
    size_t first_reply = udp ? 5 : 3;
    if (udp)
    {
        twfRequire(tunnelIsEnabledForLine(f.node, f.line), "VlessServer lost its UDP association");
        tunnelUpstreamResume(f.node, f.line);
    }
    const uint8_t  tcp_expected[] = {0, 0, 'X', 'Z', 'Y'};
    const uint8_t  udp_expected[] = {0, 0, 0, 1, 'X', 0, 1, 'Z', 0, 1, 'Y'};
    const uint8_t *expected       = udp ? udp_expected : tcp_expected;
    size_t         length         = udp ? sizeof(udp_expected) : sizeof(tcp_expected);
    uint8_t        without_early[sizeof(udp_expected)];
    if (! early_reply)
    {
        without_early[0] = 0;
        without_early[1] = 0;
        memoryCopy(without_early + 2, expected + first_reply, length - first_reply);
        length -= first_reply - 2;
        expected = without_early;
    }
    twfRequire(f.down_len == length && memoryCompare(f.down, expected, length) == 0,
               "VlessServer response header/reply FIFO changed under reentrant Est");
    twfRequire(udp ? lineCanStartWork(f.line, f.node) : tunnelIsTransparentForLine(f.node, f.line),
               "VlessServer did not retire only TCP after its response drain");
    if (! udp)
        twfRequireLineStateZeroed(f.line, f.node, "VlessServer response drain retained protocol state");
    closeFixture(&f);
}

static bool     reply_backend_paused;
static bool     queue_second_reply;
static unsigned reply_backend_resumes;

static void observeReplyPause(tunnel_t *t, line_t *l)
{
    reply_backend_paused = true;
    estPause(t, l);
}

static void observeReplyResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    reply_backend_paused = false;
    ++reply_backend_resumes;
}

static void pauseFromFirstDrainedReply(est_fixture_t *f, line_t *l)
{
    f->on_down = NULL;
    tunnelUpstreamPause(f->node, l);
}

static void queueUdpRepliesThenPause(est_fixture_t *f, line_t *l)
{
    tunnelDownstreamPayload(f->node, backendLine(f), estBytes(l, "B", 1));
    tunnelDownstreamPayload(f->node, backendLine(f), estBytes(l, "C", 1));
    pauseFromFirstDrainedReply(f, l);
}

static void testUdpResponsePausesOnReentry(void)
{
    est_fixture_t      f;
    vlessserver_user_t user;
    setupVless(&f, &user);
    sendRequest(&f, &user, true);

    f.on_down = queueUdpRepliesThenPause;
    tunnelDownstreamPayload(f.node, backendLine(&f), estBytes(f.line, "A", 1));
    const uint8_t expected[] = {0, 0, 0, 1, 'A', 0, 1, 'B', 0, 1, 'C'};
    /* B and C were submitted on the backend before the receiver's
     * opposite-direction Pause. They retain their admitted FIFO positions. */
    twfRequire(f.down_len == sizeof(expected) && memoryCompare(f.down, expected, sizeof(expected)) == 0 &&
                   f.pause_count == 1,
               "VlessServer lost admitted replies or the queued receiver Pause");
    tunnelUpstreamResume(f.node, f.line);
    twfRequire(f.down_len == sizeof(expected), "VlessServer replayed admitted replies on Resume");
    closeFixture(&f);
}

static void queuePausedReplyFromEst(est_fixture_t *f, line_t *l)
{
    f->on_est = NULL;
    tunnelUpstreamPause(f->node, l);
    tunnelDownstreamPayload(f->node, l, estBytes(l, "X", 1));
    if (queue_second_reply)
        tunnelDownstreamPayload(f->node, l, estBytes(l, "Y", 1));
}

static void replyDuringEst(est_fixture_t *f, line_t *l)
{
    f->on_est           = NULL;
    line_t      *target = backendLine(f);
    const size_t before = lineRunnableEventCount(target);
    tunnelDownstreamPayload(f->node, target, estBytes(l, "X", 1));
    const vlessserver_lstate_t *ls = lineGetState(l, f->node);
    twfRequire(lineRunnableEventCount(target) == before + 1 && f->down_len == 0 && ! ls->response_sent,
               "reply reached VlessServer before the Est receiver returned");
    tunnelDownstreamEst(f->node, target);
    tunnelUpstreamResume(f->node, l);
}

static void testReplyDuringEst(bool udp)
{
    est_fixture_t      f;
    vlessserver_user_t user;
    setupVless(&f, &user);
    sendRequest(&f, &user, udp);
    f.on_est       = replyDuringEst;
    line_t *target = backendLine(&f);
    twfRequire((target != f.line) == udp, "Est fixture selected the wrong backend line");
    tunnelDownstreamEst(f.node, target);
    const uint8_t tcp_reply[] = {0, 0, 'X'};
    const uint8_t udp_reply[] = {0, 0, 0, 1, 'X'};
    twfRequire(f.up_len == 1 && f.up[0] == 'A' && f.est_count == (udp ? 1U : 2U) &&
                   f.down_len == (udp ? sizeof(udp_reply) : sizeof(tcp_reply)) &&
                   memoryCompare(f.down, udp ? udp_reply : tcp_reply, f.down_len) == 0,
               "Est or deferred Resume lost the original tail, repeated a reply or duplicated its header");
    closeFixture(&f);
}

static void testTcpResponseDrainsThroughPause(bool second_reply)
{
    est_fixture_t      f;
    vlessserver_user_t user;
    setupVless(&f, &user);
    f.next->fnPauseU      = observeReplyPause;
    f.next->fnResumeU     = observeReplyResume;
    f.prev->fnPauseD      = observeReplyPause;
    f.prev->fnResumeD     = observeReplyResume;
    queue_second_reply    = second_reply;
    reply_backend_paused  = false;
    reply_backend_resumes = 0;
    sendRequest(&f, &user, false);
    twfRequire(tunnelIsEnabledForLine(f.node, f.line), "VlessServer turned transparent before its response header");
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelUpstreamPause(f.node, f.line);
        tunnelDownstreamPause(f.node, f.line);
    }
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelUpstreamResume(f.node, f.line);
        tunnelDownstreamResume(f.node, f.line);
    }
    twfRequire(f.pause_count == 4 && reply_backend_resumes == 4,
               "VlessServer suppressed repeated TCP Pause or Resume before handoff");
    f.on_est  = queuePausedReplyFromEst;
    f.on_down = pauseFromFirstDrainedReply;
    tunnelDownstreamEst(f.node, f.line);
    const uint8_t expected[] = {0, 0, 'X', 'Y'};
    twfRequire(f.down_len == sizeof(expected) - ! second_reply && memoryCompare(f.down, expected, f.down_len) == 0 &&
                   reply_backend_paused && reply_backend_resumes == 4,
               "VlessServer response ordering waited for Resume or overrode nested Pause");
    twfRequire(tunnelIsTransparentForLine(f.node, f.line), "VlessServer retained settled response state during Pause");
    twfRequireLineStateZeroed(f.line, f.node, "VlessServer retained state after handoff");
    tunnelUpstreamResume(f.node, f.line);
    twfRequire(! reply_backend_paused && reply_backend_resumes == 5,
               "transparent VlessServer did not forward the later receiver Resume");
    closeFixture(&f);
}

static void closeFromEst(est_fixture_t *f, line_t *l)
{
    tunnelCloseFrom(f->prev, l);
}

static void testCloseDuringEst(void)
{
    est_fixture_t      f;
    vlessserver_user_t user;
    setupVless(&f, &user);
    f.on_init = initEst;
    f.on_est  = closeFromEst;
    sendRequest(&f, &user, false);
    twfRequire(! lineIsAlive(f.line) && f.est_count == 1 && f.up_len == 1 && f.up[0] == 'A' && f.down_len == 0,
               "VlessServer emitted header/body after Est callback close");
    twfRequireLineStateZeroed(f.line, f.node, "VlessServer Est callback close retained state");
    estFixtureDestroy(&f);
}

static void finishBackendFromEst(est_fixture_t *f, line_t *l)
{
    discard l;
    tunnelDownstreamPause(f->next, backendLine(f));
}

static void retireWithInput(tunnel_t *t, line_t *line)
{
    est_fixture_t *f = estContext(t);
    tunnelPrevDownstreamPayload(t, line, estBytes(line, "X", 1));
    for (unsigned i = 0; i < 130; ++i)
        tunnelPrevDownstreamEst(t, line);
    tunnelCloseFrom(t, line);
    applicationInput(f, 'B');
}

static void testRetiringBackend(void)
{
    twfSetCase("a new frame waits for the previous fixed UDP destination to retire");
    est_fixture_t      f;
    vlessserver_user_t user;
    setupVless(&f, &user);
    f.on_init = initEst;
    sendRequest(&f, &user, true);
    line_t *old = backendLine(&f);
    lineRef(old);
    f.next->fnResumeU = retireWithInput;
    tunnelUpstreamResume(f.next, old);
    f.next->fnResumeU        = estFlow;
    vlessserver_lstate_t *ls = lineGetState(f.line, f.node);
    twfRequire(ls->waiting_for_remote && ls->udp_remote_line == old && f.init_count == 1 && f.up_len == 1 &&
                   bufferreaderLength(&ls->reader) == 3,
               "new datagram was assigned to a sealed backend");
    for (unsigned turn = 0; turn < 5 && lineRunnableEventCount(old); ++turn)
        discard wloopProcessEvents(f.env.loop, 0);
    const uint8_t expected[] = {0, 0, 0, 1, 'X'};
    twfRequire(! lineIsAlive(old) && ls->udp_remote_line != old && ! ls->waiting_for_remote && f.est_count == 1 &&
                   f.init_count == 2 && f.up_len == 2 && memoryEqual(f.up, "AB", 2) && f.down_len == sizeof(expected) &&
                   memoryEqual(f.down, expected, sizeof(expected)),
               "old reply or old Finish crossed into the replacement");
    twfReleaseObservedLine(old);
    closeFixture(&f);
}

static void testBackendFinishDuringEst(void)
{
    est_fixture_t      f;
    vlessserver_user_t user;
    setupVless(&f, &user);
    sendRequest(&f, &user, true);
    line_t *backend = backendLine(&f);
    lineRef(backend);
    f.on_est = finishBackendFromEst;
    tunnelDownstreamEst(f.node, backend);
    twfRequire(! lineIsAlive(backend) && lineIsAlive(f.line) && f.est_count == 1,
               "VlessServer backend Finish during Est did not preserve the client association");
    lineUnref(backend);
    twfRequire(lineCanStartWork(f.line, f.node), "backend Finish stranded client reply admission");
    f.on_init = initEst;
    applicationInput(&f, 'B');
    tunnelDownstreamPayload(f.node, backendLine(&f), estBytes(f.line, "X", 1));
    const uint8_t expected[] = {0, 0, 0, 1, 'X'};
    twfRequire(f.est_count == 1 && f.init_count == 2 && f.up_len == 2 && memoryCompare(f.up, "AB", 2) == 0 &&
                   f.down_len == sizeof(expected) && memoryCompare(f.down, expected, sizeof(expected)) == 0 &&
                   lineRunnableEventCount(f.line) == 0,
               "VlessServer replacement backend could not deliver replies after Est callback Finish");
    closeFixture(&f);
}

static void submitOversizedResponse(est_fixture_t *f, line_t *l, sbuf_t *buf)
{
    bool                          oversized_charge = sbufGetQueueCharge(buf) > kLineQueueLimit;
    const tunnel_payload_result_t result = tunnelSubmitPayload(f->next, l, false, buf, NULL, NULL);
    if (f->on_est)
        twfRequire(result == (oversized_charge ? kTunnelPayloadRefused : kTunnelPayloadQueued) &&
                       lineCanStartWork(l, f->node) != oversized_charge && f->down_len == 0,
                   "queued reply reached the wrong admission boundary");
    else
        twfRequire(result == kTunnelPayloadInline, "direct reply missed the protocol limit check");
}

static void overflowResponseBytes(est_fixture_t *f, line_t *l)
{
    tunnelUpstreamPause(f->node, l);
    sbuf_t *large = bufferpoolGetBestFit(lineGetBufferPool(l), kVlessServerMaxPendingBytes + 1, 16);
    sbufSetLength(large, kVlessServerMaxPendingBytes + 1);
    submitOversizedResponse(f, l, large);
}

static void overflowResponseCharge(est_fixture_t *f, line_t *l)
{
    sbuf_t *retained = twfTrackAcquired(sbufCreateWithPadding(kVlessServerMaxPendingCharge, 64));
    sbufSetLength(retained, 0);
    twfRequire(sbufGetQueueCharge(retained) > kVlessServerMaxPendingCharge, "charge fixture geometry changed");
    submitOversizedResponse(f, l, retained);
}

static void testResponseLimit(est_inject_fn inject, bool queued)
{
    twfSetCase(queued ? "oversized reply during Est reaches the applicable limit"
                      : "oversized direct reply exceeds the first response limit");
    est_fixture_t      f;
    vlessserver_user_t user;
    setupVless(&f, &user);
    f.on_init = initEst;
    f.on_est  = queued ? inject : NULL;
    sendRequest(&f, &user, false);
    if (! queued)
        inject(&f, f.line);
    if (lineRunnableEventCount(f.line))
        twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "could not settle the oversized response turn");
    /* A direct empty allocation has no stream bytes to lose. */
    const bool abort = queued || inject == overflowResponseBytes;
    twfRequire(! lineIsAlive(f.line) && f.line->aborting == abort && f.est_count == 1 && f.up_finish_count == ! abort &&
                   f.down_finish_count == ! abort && f.up_len == 1 && f.up[0] == 'A' && f.down_len == 0,
               "VlessServer response overflow lost earlier input or failed to close");
    twfRequireLineStateZeroed(f.line, f.node, "VlessServer response overflow retained state");
    estFixtureDestroy(&f);
}

static void closeOnReplayedPause(tunnel_t *t, line_t *l)
{
    est_fixture_t *f = estContext(t);
    ++f->pause_count;
    tunnelCloseFrom(t, l);
}

static void verifyStartup(est_fixture_t *f, line_t *line)
{
    const address_context_t *dest = lineGetDestinationAddressContext(line);
    twfRequire(lineHasAuthenticatedCredentials(line, NULL, "42424242-4242-4242-4242-424242424242") &&
                   dest->port == 443 && dest->proto_tcp && addresscontextIsIpv4(dest) && ! f->up_len &&
                   ! f->pause_count,
               "TCP branch entered before identity and destination were complete");
    tunnelUpstreamPause(f->node, line);
    applicationInput(f, 'B');
}

static void testCanceledStartupPressure(void)
{
    twfSetCase("a canceled pre-Init Pause is distinct from a new Pause during TCP Init");
    est_fixture_t      f;
    vlessserver_user_t user;
    setupVless(&f, &user);
    f.on_init = verifyStartup;
    tunnelNextUpstreamPause(f.prev, f.line);
    tunnelNextUpstreamResume(f.prev, f.line);
    twfRequire(! f.init_count && ! f.pause_count, "pending pressure opened a branch");
    sendRequest(&f, &user, false);
    twfRequire(f.init_count == 1 && f.pause_count == 1 && f.up_len == 2 && memoryEqual(f.up, "AB", 2),
               "late pressure canceled the original tail or repeated the saved hold");
    closeFixture(&f);
}

static void testPauseBeforeBranchInit(bool udp, bool close)
{
    est_fixture_t      f;
    vlessserver_user_t user;
    setupVless(&f, &user);
    f.on_init = initEst;
    if (close)
        f.next->fnPauseU = closeOnReplayedPause;
    tunnelUpstreamPause(f.node, f.line);
    twfRequire(f.pause_count == 0, "VlessServer sent Pause before backend Init");
    sendRequest(&f, &user, udp);
    twfRequire(f.pause_count == 1 && f.est_count == 1,
               "VlessServer did not replay stored receiver Pause after exact backend Init");
    if (close && udp)
    {
        twfRequire(lineIsAlive(f.line) && backendLine(&f) == f.line && f.up_len == 0 && f.down_len == 0,
                   "UDP backend loss before first payload stranded the owner or delivered rejected bytes");
        f.next->fnPauseU = estPause;
        applicationInput(&f, 'B');
        twfRequire(f.init_count == 2 && f.pause_count == 2 && f.est_count == 1 && f.up_len == 1 && f.up[0] == 'B',
                   "replacement UDP backend lost receiver pressure or repeated Est");
        closeFixture(&f);
    }
    else if (close)
    {
        twfRequire(! lineIsAlive(f.line) && f.up_len == 0 && f.down_len == 0,
                   "VlessServer continued initial input after replayed Pause closed the backend");
        twfRequireLineStateZeroed(f.line, f.node, "VlessServer retained state after Pause replay close");
        estFixtureDestroy(&f);
    }
    else
    {
        twfRequire(f.up_len == 1 && f.up[0] == 'A' && f.down_len == 0,
                   "VlessServer stored receiver Pause stopped admitted input or emitted an idle response");
        if (udp)
        {
            line_t *first_backend = backendLine(&f);
            lineRef(first_backend);
            tunnelCloseFrom(f.next, first_backend);
            twfRequire(! lineIsAlive(first_backend) && lineIsAlive(f.line),
                       "VlessServer backend Finish killed the client or retained its owned line");
            lineUnref(first_backend);
            applicationInput(&f, 'B');
            twfRequire(f.pause_count == 2 && f.init_count == 2 && f.est_count == 1 && f.up_len == 2 &&
                           memoryCompare(f.up, "AB", 2) == 0,
                       "VlessServer recreated backend lost Pause, input, or client Est identity");
        }
        tunnelUpstreamResume(f.node, f.line);
        twfRequire(f.down_len == 0, "VlessServer Resume emitted a standalone response header");
        tunnelDownstreamPayload(f.node, backendLine(&f), estBytes(f.line, "X", 1));
        const uint8_t expected_tcp[] = {0, 0, 'X'};
        const uint8_t expected_udp[] = {0, 0, 0, 1, 'X'};
        twfRequire(f.down_len == (udp ? sizeof(expected_udp) : sizeof(expected_tcp)) &&
                       memoryCompare(f.down, udp ? expected_udp : expected_tcp, f.down_len) == 0,
                   "VlessServer lost the first response after Resume");
        closeFixture(&f);
    }
}

static unsigned split_udp_payload_count;

static void countSplitUdpPayload(est_fixture_t *f, line_t *l)
{
    discard f;
    discard l;
    ++split_udp_payload_count;
}

static void testUdpSplitLengthPrefix(bool empty_frame)
{
    est_fixture_t      f;
    vlessserver_user_t user;
    setupVless(&f, &user);
    f.on_init = initEst;
    sendRequest(&f, &user, true);
    split_udp_payload_count = 0;
    f.on_up                 = countSplitUdpPayload;
    const uint8_t prefix[]  = {0};
    tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, prefix, sizeof(prefix)));
    vlessserver_lstate_t *ls = lineGetState(f.line, f.node);
    twfRequire(lineIsAlive(f.line) && f.up_len == 1 && split_udp_payload_count == 0 &&
                   bufferreaderLength(&ls->reader) == 1,
               "VlessServer did not retain an incomplete UDP length prefix");
    if (empty_frame)
    {
        tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, prefix, sizeof(prefix)));
        twfRequire(lineIsAlive(f.line) && f.down_finish_count == 0 && f.up_finish_count == 0 && f.up_len == 1 &&
                       split_udp_payload_count == 1,
                   "VlessServer did not deliver exactly one split empty UDP datagram");
        twfRequire(bufferreaderLength(&ls->reader) == 0 && bufferreaderHeaderLength(&ls->reader) == 0 &&
                       bufferreaderEntryCount(&ls->reader) == 0 && bufferqueueGetEntryCount(&ls->pending_up) == 0,
                   "VlessServer split empty UDP datagram retained parser input");
        applicationInput(&f, 'B');
        twfRequire(lineIsAlive(f.line) && split_udp_payload_count == 2 && f.up_len == 2 &&
                       memoryCompare(f.up, "AB", 2) == 0 && bufferreaderLength(&ls->reader) == 0 &&
                       bufferreaderHeaderLength(&ls->reader) == 0,
                   "VlessServer split empty UDP datagram disrupted later input");
        closeFixture(&f);
        return;
    }
    const uint8_t partial_body[] = {2, 'B'};
    tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, partial_body, sizeof(partial_body)));
    twfRequire(f.up_len == 1 && bufferreaderLength(&ls->reader) == 3,
               "VlessServer released a split UDP frame before its body completed");
    const uint8_t completed_batch[] = {'C', 0, 1, 'D', 0};
    tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, completed_batch, sizeof(completed_batch)));
    twfRequire(lineIsAlive(f.line) && f.up_len == 4 && memoryCompare(f.up, "ABCD", 4) == 0 &&
                   bufferreaderLength(&ls->reader) == 1,
               "VlessServer lost complete UDP records or their incomplete suffix");
    const uint8_t final_frame[] = {1, 'E'};
    tunnelUpstreamPayload(f.node, f.line, estBytes(f.line, final_frame, sizeof(final_frame)));
    twfRequire(f.up_len == 5 && memoryCompare(f.up, "ABCDE", 5) == 0 && bufferreaderLength(&ls->reader) == 0,
               "VlessServer failed to resume the retained UDP prefix");
    closeFixture(&f);
}

int main(void)
{
    testReplyDuringEst(false);
    testReplyDuringEst(true);
    testTcpResponseDrainsThroughPause(false);
    testTcpResponseDrainsThroughPause(true);
    testUdpResponsePausesOnReentry();
    testBackendFinishDuringEst();
    testRetiringBackend();
    testUdpSplitLengthPrefix(false);
    testUdpSplitLengthPrefix(true);
    testCanceledStartupPressure();
    testPauseBeforeBranchInit(false, false);
    testPauseBeforeBranchInit(true, false);
    testPauseBeforeBranchInit(false, true);
    testPauseBeforeBranchInit(true, true);
    testResponseLimit(overflowResponseBytes, true);
    testResponseLimit(overflowResponseBytes, false);
    testResponseLimit(overflowResponseCharge, true);
    testResponseLimit(overflowResponseCharge, false);
    testEarlyReplyAndEstOrdering(false, false);
    testEarlyReplyAndEstOrdering(false, true);
    testEarlyReplyAndEstOrdering(true, false);
    testEarlyReplyAndEstOrdering(true, true);
    testCloseDuringEst();
    return 0;
}
