#pragma once

/* Part of waterwall.tunnel_dispatch_unit. The inline receiver is deliberately
 * in the middle of a path with non-monotone slot indices. */
static bool      slot_upstream, self_pause, checked_ancestor;
static unsigned  slot_depth, maximum_depth;
static tunnel_t *busy;

static void submitToAncestor(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    twfRecord(&events, '(');
    if (consume(l, buf) == 'x')
    {
        if (checked_ancestor)
        {
            bool                    admitted = false;
            tunnel_t               *sender   = slot_upstream ? path[kA] : path[kE];
            tunnel_payload_result_t result =
                tunnelSubmitPayload(sender, l, slot_upstream, payload(l, 'y'), &admitted, NULL);
            twfRequire(admitted && result == kTunnelPayloadQueued, "busy selected neighbor was not admitted to FIFO");
        }
        else if (slot_upstream)
            tunnelUpstreamPayload(busy, l, payload(l, 'y'));
        else
            tunnelDownstreamPayload(busy, l, payload(l, 'y'));
    }
    twfRecord(&events, ')');
}

static void visitSlot(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    ++slot_depth;
    maximum_depth = max(slot_depth, maximum_depth);
    twfRecord(&events, '[');
    if (*(const char *) sbufGetRawPtr(buf) == 'x')
    {
        if (self_pause)
        {
            if (slot_upstream)
                tunnelUpstreamPause(t, l);
            else
                tunnelDownstreamPause(t, l);
        }
        if (slot_upstream)
        {
            tunnelNextUpstreamPayload(t, l, buf);
            tunnelNextUpstreamPayload(t, l, payload(l, 'z'));
        }
        else
        {
            tunnelPrevDownstreamPayload(t, l, buf);
            tunnelPrevDownstreamPayload(t, l, payload(l, 'z'));
        }
    }
    else
        discard consume(l, buf);
    twfRecord(&events, ']');
    --slot_depth;
}

static void caseBusyAncestor(twf_worker_env_t *env)
{
    for (unsigned mode = 0; mode < 8; ++mode)
    {
        twfSetCase("an idle relay enters twice inline while the ancestor waits for its own return");
        slot_upstream        = ! (mode & 1);
        self_pause           = (mode & 2) != 0;
        checked_ancestor     = (mode & 4) != 0;
        busy                 = slot_upstream ? path[kB] : path[kD];
        path[kB]->fnPayloadU = visitSlot;
        path[kB]->fnPauseU   = recordPause;
        path[kD]->fnPayloadD = visitSlot;
        path[kD]->fnPauseD   = recordPause;
        path[kC]->fnPayloadU = submitToAncestor;
        path[kC]->fnPayloadD = submitToAncestor;
        line_t *l            = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], l);
        events        = (twf_trace_t) {0};
        maximum_depth = 0;
        if (slot_upstream)
            tunnelNextUpstreamPayload(path[kA], l, payload(l, 'x'));
        else
            tunnelPrevDownstreamPayload(path[kE], l, payload(l, 'x'));
        twfRequireEqualText(events.seq, self_pause ? "[(x)(z)]p[y]" : "[(x)(z)][y]", "ancestor or FIFO order changed");
        twfRequire(maximum_depth == 1 && slot_depth == 0 && ! lineRunnableEventCount(l) &&
                       ! wloopDeferPending(&env->worker.dispatch.wake),
                   "ancestor nested or ordinary path yielded");
        closeHere(path[kA], l);
        checkDeath(l);
    }
    path[kB]->fnPayloadU = observeUp;
    path[kB]->fnPauseU   = tunnelDefaultUpstreamPause;
    path[kD]->fnPayloadD = payloadDown;
    path[kD]->fnPauseD   = tunnelDefaultDownstreamPause;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadD = payloadDown;
}

static unsigned replay_target, replayed;

static void resubmit(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    ++slot_depth;
    maximum_depth = max(slot_depth, maximum_depth);
    twfRequire(sbufGetLength(buf) == 1 && sbufGetRawPtr(buf)[0] == replayed, "self delivery lost FIFO order");
    // Each replay removes the last pending event. Its reference still protects the handler.
    const uint32_t refs = replayed == 0 ? 2 : 3;
    twfRequire(! lineRunnableEventCount(l) && twfLineRefCount(l) == refs, "self delivery lost its reference");
    lineReuseBuffer(l, buf);
    if (++replayed <= replay_target)
    {
        tunnelUpstreamPayload(t, l, payload(l, (char) replayed));
        twfRequire(lineRunnableEventCount(l) == 1 && twfLineRefCount(l) == refs + 1,
                   "the new queue borrowed the current delivery's reference");
    }
    --slot_depth;
}

static void caseSelfReplay(twf_worker_env_t *env)
{
    twfSetCase("one busy slot resubmits across a turn, an independent line progresses between turns");
    path[kB]->fnPayloadU    = resubmit;
    const unsigned counts[] = {63, 64, 65, 3 * kTunnelDispatchQuantum + 2};
    for (size_t i = 0; i < ARRAY_SIZE(counts); ++i)
    {
        events        = (twf_trace_t) {0};
        replay_target = counts[i];
        replayed = maximum_depth = 0;
        line_t *l                = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], l);
        tunnelNextUpstreamPayload(path[kA], l, payload(l, 0));
        unsigned turns = 1;
        while (replayed <= replay_target)
        {
            twfRequire(replayed == 1 + turns * kTunnelDispatchQuantum && lineRunnableEventCount(l) == 1 &&
                           twfLineRefCount(l) == 3 && twfWorkerRunnableCount(env) == 1 &&
                           wloopDeferPending(&env->worker.dispatch.wake),
                       "worker did not yield with exactly one queued self-delivery");
            line_t *idle = createLine(path[kA]);
            tunnelNextUpstreamInit(path[kA], idle);
            twfRequire(lineCanStartWork(idle, path[kE]), "self replay starved an idle line");
            closeHere(path[kA], idle);
            twfReleaseObservedLine(idle);
            discard wloopProcessEvents(env->loop, 0);
            ++turns;
        }
        twfRequire(replayed == replay_target + 1 && maximum_depth == 1 && ! slot_depth && twfLineRefCount(l) == 2 &&
                       ! wloopDeferPending(&env->worker.dispatch.wake) && ! lineRunnableEventCount(l),
                   "self delivery reentered the slot or left a wake");
        closeHere(path[kA], l);
        checkDeath(l);
    }
    path[kB]->fnPayloadU = observeUp;
}

static void duringInit(tunnel_t *t, line_t *l)
{
    twfRecord(&events, '[');
    attach(t, l);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelUpstreamPayload(t, l, payload(l, 'i'));
    tunnelUpstreamPause(t, l);
    tunnelUpstreamResume(t, l);
    twfRequire(lineRunnableEventCount(l) == 3, "duplicate Init queued or a control entered its Init");
    tunnelNextUpstreamInit(t, l);
    twfRecord(&events, ']');
}

static void duringEst(tunnel_t *t, line_t *l)
{
    twfRecord(&events, '[');
    tunnelDownstreamEst(t, l);
    tunnelDownstreamPause(t, l);
    tunnelDownstreamResume(t, l);
    tunnelDownstreamPayload(t, l, payload(l, 'd'));
    twfRequire(lineRunnableEventCount(l) == 4, "a control entered its downstream Est");
    twfRecord(&events, ']');
}

static void visitEst(tunnel_t *t, line_t *l)
{
    if (events.len == 0)
        duringEst(t, l);
    else
        estDown(t, l);
}

static void caseBusyLifecycle(void)
{
    twfSetCase("Init and Est both exclude Payload and controls at the same slot");
    events              = (twf_trace_t) {0};
    path[kB]->fnInitU   = duringInit;
    path[kB]->fnPauseU  = recordPause;
    path[kB]->fnResumeU = resumeDown;
    line_t *l           = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamInit(path[kA], l);
    twfRequireEqualText(events.seq, "[][i]pr", "queued work nested in Init or Init repeated");
    path[kB]->fnInitU   = initUp;
    path[kB]->fnPauseU  = tunnelDefaultUpstreamPause;
    path[kB]->fnResumeU = tunnelDefaultUpstreamResume;
    events              = (twf_trace_t) {0};
    path[kB]->fnEstD    = visitEst;
    tunnelPrevDownstreamEst(path[kC], l);
    twfRequireEqualText(events.seq, "[]eprd", "Est or reverse controls nested or changed order");
    path[kB]->fnEstD = tunnelDefaultDownstreamEst;
    closeHere(path[kA], l);
    checkDeath(l);
}

static void twoReceivers(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    const char byte  = consume(l, buf);
    const bool first = t == path[kB];
    if (byte == (first ? 'b' : 'c'))
        return;
    twfRequire(byte == (first ? 'x' : 'y'), "lost instance or replay identity");
    tunnelUpstreamPayload(t, l, payload(l, first ? 'b' : 'c'));
    if (first)
        tunnelNextUpstreamPayload(t, l, payload(l, 'y'));
    twfRequire(lineRunnableEventCount(l) == 2 && lineCanStartWork(l, t),
               "two instances did not retain both waiting inputs");
    twfRecord(&events, first ? ']' : ')');
}

static void seedBacklog(tunnel_t *t, line_t *l)
{
    tunnelNextUpstreamPayload(t, l, payload(l, 'x'));
    tunnelNextUpstreamPayload(t, l, payload(l, 'z'));
}

static void behindBacklog(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    const char byte = consume(l, buf);
    if (byte == 'x')
    {
        twfRequire(tunnelSubmitPayload(path[kA], l, true, payload(l, 'b'), NULL, NULL) == kTunnelPayloadQueued &&
                       lineRunnableEventCount(l) == 2 && lineCanStartWork(l, t),
                   "a busy submission lost its place behind earlier input");
        twfRecord(&events, ']');
    }
}

static void caseReceiverOrder(void)
{
    twfSetCase("two instances sharing a callback retain their own input on one line");
    path[kB]->fnPayloadU = path[kC]->fnPayloadU = twoReceivers;
    events                                      = (twf_trace_t) {0};
    line_t *l                                   = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'x'));
    twfRequireEqualText(events.seq, "xy)]bc", "per-slot replay order");
    closeHere(path[kA], l);
    checkDeath(l);

    twfSetCase("same-direction input waits behind an independent backlog");
    events               = (twf_trace_t) {0};
    path[kA]->fnPauseD   = seedBacklog;
    path[kB]->fnPayloadU = behindBacklog;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    l                    = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelPrevDownstreamPause(path[kB], l);
    twfRequireEqualText(events.seq, "x]zb", "independent input was rejected or overtaken");
    closeHere(path[kA], l);
    checkDeath(l);
    path[kA]->fnPauseD   = recordPause;
    path[kB]->fnPayloadU = observeUp;
}

static void waitBehindTurn(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard consume(l, buf);
    if (l == outer_line)
        for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
            tunnelPrevDownstreamPause(t, l);
    tunnelUpstreamPayload(t, l, payload(l, 'a'));
    sbuf_t *empty = payload(l, '0');
    sbufSetLength(empty, 0);
    tunnelUpstreamPayload(t, l, empty);
    tunnelUpstreamPayload(t, l, payload(l, 'b'));
    tunnelMakeTransparent(t, l, recordCleanup);
}

static void fromTransparent(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    checkTransparent(path[kB], l);
    if (! sbufGetLength(buf))
    {
        twfRecord(&events, '0');
        lineReuseBuffer(l, buf);
    }
    else if (consume(l, buf) == 'a')
        twfRequire(tunnelSubmitPayload(path[kA], l, true, payload(l, 'c'), NULL, NULL) == kTunnelPayloadQueued,
                   "transparent replay did not queue behind its siblings");
}

static void caseTransparentReplay(twf_worker_env_t *env)
{
    twfSetCase("two lines keep payloads, including empty writes, through transparent replay after a yield");
    path[kA]->fnPauseD   = countPause;
    path[kB]->fnPayloadU = waitBehindTurn;
    path[kC]->fnPayloadU = fromTransparent;
    events               = (twf_trace_t) {0};
    pause_count          = 0;
    outer_line           = createLine(path[kA]);
    other_line           = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], outer_line);
    tunnelNextUpstreamInit(path[kA], other_line);
    tunnelNextUpstreamPayload(path[kA], outer_line, payload(outer_line, 'x'));
    tunnelNextUpstreamPayload(path[kA], other_line, payload(other_line, 'y'));
    twfRequire(pause_count == kTunnelDispatchQuantum && twfWorkerRunnableCount(env) == 6 &&
                   wloopDeferPending(&env->worker.dispatch.wake),
               "lost a waiting entry or wake");
    twfRequireEqualText(events.seq, "xkyk", "a replay ran inside the opening call");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "xkyka0ba0bcc", "replay revived a protocol, lost a sibling or repeated cleanup");
    closeHere(path[kA], outer_line);
    closeHere(path[kA], other_line);
    checkDeath(outer_line);
    checkDeath(other_line);
    outer_line = other_line = NULL;
    path[kA]->fnPauseD      = recordPause;
    path[kB]->fnPayloadU    = observeUp;
    path[kC]->fnPayloadU    = tunnelDefaultUpstreamPayload;
}

static void pendingGrant(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    twfRequire(checkedInput(path[kA], l, true, buf) == kTunnelPayloadQueued && admission.marker &&
                   ! admission.commits && ! admission.settlements,
               "busy grant did not remain cancelable");
}

static line_t *grantBeforeDrain(void)
{
    admission = (admission_trace_t) {0};
    line_t *l = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    path[kB]->fnPayloadU = pendingGrant;
    tunnelNextUpstreamPayload(path[kA], l, payload(l, '!'));
    path[kB]->fnPayloadU = observeUp;
    twfRequire(lineRunnableEventCount(l) == 1, "grant did not wait for the pending wake");
    return l;
}
