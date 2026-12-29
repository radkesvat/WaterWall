#pragma once

/* Part of waterwall.tunnel_dispatch_unit. The array order deliberately
 * differs from both A/X -> B -> C and A/X -> B -> [private] -> D -> E.
 * A and X have separate source inventories. The protocol at B erases its
 * selected entry during cleanup, before the dispatcher sends local Finish. */
typedef struct
{
    tunnel_t       *a, *x, *b, *c, *prefix, *d, *e, *entry;
    tunnel_chain_t *chain;
    twf_trace_t     a_events, x_events, c_events, e_events;
    unsigned        cleanups;
} branch_fixture_t;

static branch_fixture_t branch;

static void branchCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    twfRequire((reason == kLineCleanupAbort) == l->aborting, "incorrect branch cleanup reason");
    tunnel_t **selected = lineGetState(l, t);
    twfRequire(*selected != NULL, "selected route settled twice");
    ++branch.cleanups;
    lineZeroState(selected, sizeof(*selected));
}

static void branchInit(tunnel_t *t, line_t *l)
{
    tunnel_t **selected = lineGetState(l, t);
    twfRequire(*selected == NULL, "branch Init reentered an attached slot");
    *selected = lineGetMark(l) == NULL ? t->next : branch.entry;
    twfRequire(*selected != NULL, "could not resolve callable branch");
    tunnelSelectUpstreamInit(t, l, *selected);
}

static input_result_t branchPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelUpstreamPayload(*(tunnel_t **) lineGetState(l, t), l, buf);
    return kInputReady;
}

static void branchSetup(bool with_prefix, bool merge)
{
    memoryZero(&branch, sizeof(branch));
    branch.a      = twfCreatePrevTunnel(&branch.a_events);
    branch.x      = twfCreatePrevTunnel(&branch.x_events);
    branch.c      = twfCreateNextTunnel(&branch.c_events);
    branch.e      = twfCreateNextTunnel(&branch.e_events);
    branch.b      = tunnelCreate(NULL, 0, sizeof(tunnel_t *));
    branch.d      = tunnelCreate(NULL, 0, 0);
    branch.prefix = tunnelCreate(NULL, 0, 0);
    twfRequire(branch.b && branch.d && branch.prefix, "failed to allocate branch relays");
    branch.b->fnInitU       = branchInit;
    branch.b->fnPayloadU    = branchPayload;
    branch.b->onLineCleanup = branchCleanup;

    if (merge)
        tunnelBindUp(branch.a, branch.b);
    else
        tunnelBind(branch.a, branch.b);
    tunnelBindUp(branch.x, branch.b);
    tunnelBind(branch.b, branch.c);
    branch.entry = with_prefix ? branch.prefix : branch.d;
    tunnelBindDown(branch.b, branch.entry);
    if (with_prefix)
        tunnelBind(branch.prefix, branch.d);
    tunnelBind(branch.d, branch.e);
    tunnel_t *nodes[] = {branch.d, branch.a, branch.e, branch.c, branch.b, branch.x, branch.prefix};
    branch.chain      = twfChainCreate(nodes, ARRAY_SIZE(nodes), false);
}

static void branchDestroy(void)
{
    twfChainDestroy(branch.chain);
    tunnelDestroy(branch.a);
    tunnelDestroy(branch.b);
    tunnelDestroy(branch.c);
    tunnelDestroy(branch.d);
    tunnelDestroy(branch.e);
    tunnelDestroy(branch.x);
    tunnelDestroy(branch.prefix);
}

static line_t *branchOpen(tunnel_t *owner, bool alternate)
{
    line_t *l = twfObservedLine(owner);
    if (alternate)
        lineSetMark(l, &(line_mark_t) {0});
    tunnelNextUpstreamInit(owner, l);
    twfRequire(lineTunnelIsAttached(l, branch.b) && lineTunnelIsAttached(l, branch.c) == ! alternate &&
                   lineTunnelIsAttached(l, branch.d) == alternate && lineTunnelIsAttached(l, branch.e) == alternate &&
                   lineTunnelIsAttached(l, branch.prefix) == (alternate && branch.d->prev == branch.prefix),
               "Init skipped the actual predecessor or entered an unused branch");
    twfRequire(tunnelNeighborIsAttached(branch.b, l, true) && tunnelNeighborIsAttached(branch.b, l, false) &&
                   ! tunnelNeighborIsAttached(owner, l, false),
               "terminal work must inspect the selected edge in both directions");
    return l;
}

static input_result_t queueBranchBacklog(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(l, buf);
    for (unsigned i = 0; i < kBurstCount; ++i)
        tunnelPrevDownstreamPayload(t, l, sbufCreate(0));
    return kInputReady;
}

static input_result_t branchQueueInit(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(l, buf);
    discard t;
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelDownstreamEst(branch.b, other_line);
    tunnelSelectUpstreamInit(branch.b, other_line, branch.prefix);
    tunnelNextUpstreamInit(branch.b, other_line); // Cannot supersede the pending selection.
    twfRequire(! lineTunnelIsAttached(other_line, branch.prefix), "companion Init ran inside a flow handler");
    return kInputReady;
}

/* The selected first hop may have no state or be a private predecessor.
 * The second traversal cannot enter until this sink has returned. */
static tunnel_t *route_sender;

static input_result_t revisitSelectedHop(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    twfRecord(&events, '(');
    if (consume(l, buf) == 'x')
    {
        twfRequire(! lineRunnableEventCount(l), "idle chain queued a forward");
        twfRequire(tunnelSubmitPayload(route_sender, l, true, payload(l, 'y'), NULL, NULL) == kTunnelPayloadQueued &&
                       lineRunnableEventCount(l) == 1,
                   "selected busy receiver was missed");
    }
    twfRecord(&events, ')');
    return kInputReady;
}

static void checkSelectedRevisit(tunnel_t *sender, tunnel_t *sink, line_t *l)
{
    route_sender     = sender;
    events           = (twf_trace_t) {0};
    sink->fnPayloadU = revisitSelectedHop;
    tunnelNextUpstreamPayload(sender, l, payload(l, 'x'));
    twfRequireEqualText(events.seq, "(x)(y)", "selected route lost or nested the replay");
    twfRequire(! lineRunnableEventCount(l), "short traversal needed an extra turn");
}

/* Every reverse hop needs the per-line edge. Storage order descends from
 * the creator at index 255 to the endpoint at zero. */
static void caseMaximumRoute(void)
{
    twfSetCase("a full chain of one-way edges returns to its creator");
    twf_trace_t source = {0}, sink = {0};
    tunnel_t   *nodes[kMaxChainLen];
    nodes[0] = twfCreateNextTunnel(&sink);
    for (unsigned i = 1; i < kMaxChainLen; ++i)
    {
        nodes[i] = i == kMaxChainLen - 1 ? twfCreatePrevTunnel(&source) : tunnelCreate(NULL, 0, 0);
        twfRequire(nodes[i] != NULL, "missing relay");
        tunnelBindUp(nodes[i], nodes[i - 1]);
    }
    tunnel_chain_t *chain = twfChainCreate(nodes, kMaxChainLen, false);
    tunnel_t       *owner = nodes[kMaxChainLen - 1];
    line_t         *line  = twfObservedLine(owner);
    tunnelNextUpstreamInit(owner, line);
    tunnelSelectUpstreamInit(nodes[0], line, owner); // A cycle cannot reattach even the creator.
    checkSelectedRevisit(owner, nodes[0], line);
    tunnelPrevDownstreamEst(nodes[0], line);
    tunnelCloseFrom(nodes[0], line);
    twfRequireEqualText(sink.seq, "I", "maximum path lost Init or reflected Finish");
    twfRequireEqualText(source.seq, "ef", "maximum path did not reach the exact creator");
    twfRequire(line->selected_route == NULL, "retired line retained its selected route");
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        tunnelDestroy(nodes[i]);
}

/* A selected tail can have a configured next that already belongs to
 * the line. The unchosen edge must not become a back edge after a
 * duplicate Init is rejected. Test both a creator and a merged relay. */
static void caseUnchosenBackEdge(bool merged)
{
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 0);
    twfSetCase("a rejected back edge cannot reverse Finish or loop during forced cleanup");
    twf_trace_t source = {0}, middle = {0}, sink = {0}, unused = {0};
    tunnel_t   *owner = twfCreatePrevTunnel(&source);
    tunnel_t   *b     = merged ? twfCreateNextTunnel(&middle) : owner;
    tunnel_t   *a     = twfCreateNextTunnel(&sink);
    tunnel_t   *c     = twfCreateNextTunnel(&unused);
    tunnelBind(a, b);
    tunnelBind(b, c);
    if (merged)
        tunnelBindUp(owner, b);
    tunnel_t       *nodes[] = {a, b, c, owner};
    tunnel_chain_t *chain   = twfChainCreate(nodes, merged ? 4 : 3, false);
    a->fnPayloadU           = queueBranchBacklog;
    owner->fnPayloadD       = receiveBurst;
    for (unsigned draining = 0; draining < 2; ++draining)
    {
        line_t *l = twfObservedLine(owner);
        if (merged)
            tunnelNextUpstreamInit(owner, l);
        tunnelSelectUpstreamInit(b, l, a);
        tunnelNextUpstreamInit(a, l);
        twfRequire(! tunnelNeighborIsAttached(a, l, true) && tunnelNeighborIsAttached(a, l, false),
                   "unused static successor became a second edge to a previous slot");
        if (draining)
        {
            buffer_budget_t burst;
            bindBurst(owner, l, false, &burst);
            const unsigned recycled = twfRecycleCount();
            tunnelUpstreamPayload(a, l, payload(l, 'q'));
            twfRequire(lineRunnableEventCount(l) == kBurstCount - kTunnelDispatchQuantum && ! l->aborting &&
                           burst_received == kTunnelDispatchQuantum,
                       "a large backlog aborted the selected line before shutdown");
            tunnelDispatchQuiesce(&env.worker);
            tunnelDispatchDrain(&env.worker);
            twfRequire(l->aborting && l->selected_route == NULL && ! l->backlog_count && ! burst.used.charge &&
                           burst_received == kTunnelDispatchQuantum && twfRecycleCount() == recycled + 1 + kBurstCount,
                       "forced cleanup lost the route, delivered stale input or leaked burst records");
        }
        else
            tunnelCloseFrom(a, l);
        checkRetired(owner, l);
        if (merged)
            checkRetired(b, l);
        checkRetired(a, l);
        checkFresh(c, l);
        twfReleaseObservedLine(l);
    }
    twfRequireEqualText(source.seq, "f", "creator received the wrong direction or repeated Finish");
    twfRequireEqualText(middle.seq, merged ? "II" : "", "merged relay left the chosen path");
    twfRequireEqualText(sink.seq, "II", "selected tail did not settle once");
    twfRequireEqualText(unused.seq, "", "unchosen default handled a callback");
    twfChainDestroy(chain);
    for (unsigned i = 0; i < (merged ? 4U : 3U); ++i)
        tunnelDestroy(nodes[i]);
    twfWorkerEnvTeardown(&env);
}

static void caseTransparentMerge(void)
{
    twfSetCase("a merged default relay can hand off protocol state");
    branchSetup(false, true);
    line_t *l = branchOpen(branch.x, false);
    tunnelMakeTransparent(branch.b, l);
    tunnelNextUpstreamPayload(branch.x, l, payload(l, 'a'));
    tunnelPrevDownstreamEst(branch.c, l);
    tunnelCloseFrom(branch.c, l);
    twfRequireEqualText(branch.c_events.seq, "IP", "transparent default missed forward payload");
    twfRequireEqualText(branch.x_events.seq, "ef", "transparent default lost its incoming edge");
    twfRequire(branch.cleanups == 1 && ! branch.a_events.len && ! branch.e_events.len, "merged handoff crossed lines");
    twfReleaseObservedLine(l);
    branchDestroy();
}

static void caseBranchRoutes(twf_worker_env_t *env)
{
    caseMaximumRoute();
    caseTransparentMerge();
    twfSetCase("a merge selects a private first hop and waits for its transparent frame");
    branchSetup(true, true);
    line_t *alternate = branchOpen(branch.x, true);
    tunnelMakeTransparent(branch.prefix, alternate);
    checkSelectedRevisit(branch.b, branch.e, alternate);
    tunnelCloseFrom(branch.x, alternate);
    twfRequireEqualText(branch.e_events.seq, "IF", "selected private relay lost Finish");
    twfRequire(! branch.c_events.len && ! branch.a_events.len, "selected replay used the default path");
    twfReleaseObservedLine(alternate);
    branchDestroy();
    twfSetCase("local close reaches an alternate after selector cleanup");
    branchSetup(false, false);
    line_t *line = branchOpen(branch.a, true);
    tunnelCloseFrom(branch.b, line);
    twfRequireEqualText(branch.e_events.seq, "IF", "selector retirement missed the selected branch");
    twfRequireEqualText(branch.c_events.seq, "", "selector retirement entered the unused default");
    twfRequireEqualText(branch.a_events.seq, "f", "source missed downstream Finish");
    twfReleaseObservedLine(line);
    branchDestroy();

    for (unsigned merge = 0; merge < 2; ++merge)
    {
        twfSetCase("interleaved returns use the actual merge input and private branch");
        branchSetup(true, merge != 0);
        line_t *a = branchOpen(branch.a, false);
        line_t *x = branchOpen(branch.x, true);
        twfRequire((a->selected_route != NULL) == (merge != 0) && x->selected_route != NULL &&
                       a->selected_route != x->selected_route,
                   "only lines with a branch or merge should own separate route storage");
        tunnelMakeTransparent(branch.prefix, x);
        tunnelNextUpstreamPayload(branch.a, a, payload(a, 'c'));
        tunnelNextUpstreamPayload(branch.x, x, payload(x, 'e'));
        tunnelPrevDownstreamEst(branch.e, x);
        tunnelPrevDownstreamEst(branch.c, a);
        tunnelPrevDownstreamPayload(branch.e, x, payload(x, 'x'));
        tunnelPrevDownstreamPayload(branch.c, a, payload(a, 'c'));
        tunnelCloseFrom(branch.e, x);
        twfRequireEqualText(branch.x_events.seq, "epf", "alternate reply or Finish used a different input");
        twfRequireEqualText(branch.a_events.seq, "ep", "alternate loss affected the default input");
        twfReleaseObservedLine(x);
        tunnelCloseFrom(branch.a, a);
        twfRequireEqualText(branch.e_events.seq, "IP", "alternate received reflection or default traffic");
        twfRequireEqualText(branch.c_events.seq, "IPF", "default missed input or Finish");
        twfRequire(branch.cleanups == 2, "selector cleanup was lost or repeated");
        twfReleaseObservedLine(a);

        line_t *reuse = branchOpen(branch.a, true);
#if BYPASS_GENERIC_POOL != 1
        twfRequire(reuse == a, "branch case did not exercise pool reuse");
#endif
        tunnelNextUpstreamInit(branch.b, reuse);
        twfRequire(! lineTunnelIsAttached(reuse, branch.c), "late Init switched the selected path");
        tunnelCloseFrom(branch.b, reuse);
        twfRequireEqualText(branch.e_events.seq, "IPIF", "new selection lost the private entry");
        twfReleaseObservedLine(reuse);

        twfSetCase("a pending alternate Init survives normal close and is canceled by Abort");
        branch.b->fnEstD     = countFiller;
        branch.c->fnPayloadU = branchQueueInit;
        line_t *root         = branchOpen(branch.a, false);
        for (unsigned aborting = 0; aborting < 2; ++aborting)
        {
            other_line                                        = twfObservedLine(branch.b);
            *(tunnel_t **) lineGetState(other_line, branch.b) = branch.prefix;
            tunnelNextUpstreamPayload(branch.b, root, payload(root, 'i'));
            twfRequire(lineRunnableEventCount(other_line) == 1, "selected Init did not survive the yield");
            tunnelCloseFrom(branch.b, other_line);
            checkFresh(branch.prefix, other_line);
            twfRequire(lineIsAlive(other_line) && ! lineCanStartWork(other_line, branch.b) &&
                           other_line->selected_route && other_line->pending_init == branch.prefix &&
                           twfLineRefCount(other_line) == 4 &&
                           *(tunnel_t **) lineGetState(other_line, branch.b) == branch.prefix,
                       "pending Init lost its route, preparation or creator");
            if (aborting)
                tunnelFailLine(branch.b, other_line);
            discard wloopProcessEvents(env->loop, 0);
            checkRetired(branch.b, other_line);
            if (aborting)
                checkFresh(branch.prefix, other_line);
            else
                checkRetired(branch.prefix, other_line);
            twfRequireEqualText(branch.e_events.seq, "IPIFIF", "wrong number of selected startup or close deliveries");
            twfRequire(! other_line->pending_init && ! other_line->selected_route && ! other_line->close_item,
                       "pending Init survived its owner");
            twfReleaseObservedLine(other_line);
            other_line = NULL;
        }
        tunnelCloseFrom(branch.a, root);
        twfReleaseObservedLine(root);
        branchDestroy();
    }
}

static line_t *branchBeforeDrain(line_t **active)
{
    branchSetup(true, true);
    branch.e->fnPayloadU = reflectDown;
    *active              = branchOpen(branch.x, true);
    tunnelMakeTransparent(branch.prefix, *active);
    checkTransparent(branch.prefix, *active);
    tunnelUpstreamPayload(branch.e, *active, payload(*active, 'x'));
    twfRequire(lineRunnableEventCount(*active) == 1, "active selector had no outstanding work at quiescence");
    line_t *l = branchOpen(branch.x, true);
    tunnelUpstreamPayload(branch.e, l, payload(l, 'y'));
    twfRequire(lineRunnableEventCount(l) == 1, "selected line had no outstanding work at quiescence");
    // Retire B now, leaving a gap between the creator and the remaining branch.
    tunnelCloseFrom(branch.b, l);
    checkRetired(branch.b, l);
    twfRequire(l->selected_route != NULL && lineCanStartWork(l, branch.e), "retired gap lost the selected branch");
    return l;
}

static void branchAfterDrain(line_t *l, line_t *active)
{
    twfRequireEqualText(branch.e_events.seq, "II", "drain delivered Finish past a gap");
    twfRequireEqualText(branch.c_events.seq, "", "drain traversed the default");
    twfRequireEqualText(branch.x_events.seq, "", "drain delivered Finish to a creator");
    twfRequire(branch.cleanups == 2, "drain lost or repeated local cleanup");
    line_t *lines[] = {active, l};
    for (size_t i = 0; i < ARRAY_SIZE(lines); ++i)
    {
        checkRetired(branch.x, lines[i]);
        checkRetired(branch.b, lines[i]);
        checkRetired(branch.prefix, lines[i]);
        checkRetired(branch.d, lines[i]);
        checkRetired(branch.e, lines[i]);
        checkFresh(branch.a, lines[i]);
        checkFresh(branch.c, lines[i]);
    }
    twfReleaseObservedLine(active);
    twfReleaseObservedLine(l);
    branchDestroy();
}

/* A selected fallback C drains its last batch into a gate D. The first
 * complete header reaches D after new Init admission has closed. */
static void flushSelectedInput(tunnel_t *t, line_t *l)
{
    tunnelNextUpstreamPayload(t, l, payload(l, 'h'));
    finishUp(t, l);
}

static input_result_t handOffFinalInput(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    tunnelNextUpstreamInit(t, l);
    twfRequire(! lineTunnelIsAttached(l, path[kE]), "terminal input admitted a new receiver during Stop");
    tunnelNextUpstreamPayload(t, l, buf);
    markCleanup(t, l);
    tunnelMakeTransparent(t, l);
    return kInputReady;
}

static line_t *prepareSelectedGate(void)
{
    line_t *l         = createLine(path[kA]);
    path[kD]->fnInitU = attach;
    tunnelSelectUpstreamInit(path[kA], l, path[kC]);
    path[kD]->fnInitU = initUp;
    twfRequire(lineTunnelIsAttached(l, path[kD]) && ! lineTunnelIsAttached(l, path[kE]),
               "the selected path did not stop at the input gate");
    return l;
}

static void closeSelectedGate(line_t *l)
{
    twfSetCase("a selected terminal batch cannot open the next hop after quiescence");
    events               = (twf_trace_t) {0};
    path[kC]->fnFinishU  = flushSelectedInput;
    path[kD]->fnPayloadU = handOffFinalInput;
    closeHere(path[kA], l);
    twfRequireEqualText(events.seq, "", "quiescence allowed a terminal handoff");
    twfRequire(l->selected_route == NULL, "terminal handoff retained a selected route");
    checkDeath(l);
}
