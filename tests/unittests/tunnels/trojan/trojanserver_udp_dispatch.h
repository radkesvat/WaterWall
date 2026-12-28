/*
 * Covers: Trojan UDP destination ordering, retirement, cancellation and carrier close.
 * Setup: Included by trojanserver_splice_test.c with its real parser and backend capture.
 * CTest: Shared header; see the including suite for execution.
 */
static input_result_t dropSecondDestination(tunnel_t *t, line_t *line, input_t *input)
{
    discard capture(t, line, input);
    if (line == f.remotes[1])
        tunnelCloseFrom(t, line);
    return kInputReady;
}

static void twoDestinations(void)
{
    begin(false, false, 128);
    startUdp();
    datagram(1001, "x", 1, true);
    datagram(1002, "y", 1, true);
    twfRequire(f.remote_count == 2 && f.inits == 2 && f.calls_up == 2 && f.ests == 1, "two live UDP destinations");
    f.up_len = f.calls_up = 0;
}

static void openDuringTransientHold(void *unused)
{
    discard unused;
    tunnelHoldPressure(f.prev, f.line, false);
    datagram(1003, "Z", 1, true);
    tunnelReleaseInput(f.prev, f.line, false);
}

static void testTransientReceiverHold(void)
{
    twfSetCase("a new UDP destination observes the current wire level before its pending decision");
    twoDestinations();
    wloopInvokeNormalCallback(f.env.loop, openDuringTransientHold, NULL);
    drainWorker();
    twfRequire(f.remote_count == 3 && f.calls_up == 1 && f.ports[0] == 1003 && f.up[0] == 'Z',
               "transient hold lost or duplicated the new destination's first datagram");
    for (unsigned i = 0; i < f.remote_count; ++i)
        twfRequire(! tunnelConsumerPaused(f.next, f.remotes[i], false), "wire release left a stale destination hold");
    end();
}

static void testDestinationRotation(void)
{
    twfSetCase("a blocked or lost backend cannot strand a different UDP destination");
    uint8_t  wire[64];
    uint32_t length = frame(wire, 0, 1001, "1", 1);
    length += frame(wire + length, 0, 1001, "2", 1);
    length += frame(wire + length, 0, 1002, "a", 1);
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        twoDestinations();
        line_t *x = f.remotes[0];
        if (mode == 1)
            tunnelHoldUpstreamInput(f.next, x);
        if (mode == 2)
            f.next->fnPayloadU = dropSecondDestination;
        tunnelNextUpstreamPayload(f.prev, f.line, bytes(wire, length, true, 320));
        const trojanserver_lstate_t *carrier = lineGetState(f.line, f.t);
        if (mode == 1)
        {
            twfRequire(f.calls_up == 1 && f.ports[0] == 1002 && f.up[0] == 'a' && ! carrier->pending_udp &&
                           lineQueuedPayloadCount(x, true) == 2 && ! lineRunnableEventCount(x),
                       "blocked X held Y or its own creator capacity");
            tunnelReleaseUpstreamInput(f.next, x);
        }
        drainWorker();
        twfRequire(f.calls_up == 3 && f.up_len == 3 && f.ports[mode == 1 ? 1 : 0] == 1001 &&
                       f.ports[mode == 1 ? 0 : 1] == 1002 && f.ports[2] == 1001 &&
                       memoryEqual(f.up, mode == 1 ? "a12" : "1a2", 3),
                   "rotation lost datagram boundaries or order within X");
        twfRequire(lineIsAlive(f.line) && lineIsAlive(x) && lineIsAlive(f.remotes[1]) == (mode != 2) && ! f.finishes &&
                       ! carrier->pending_udp,
                   "Y loss escaped its own destination");
        end();
    }
}

static input_result_t retireBeforeLookup(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(line, trigger);
    f.next->fnPayloadU = capture;
    tunnelPrevDownstreamPayload(t, line, bytes("old", 3, true, 320));
    tunnelPrevDownstreamEst(t, line);
    tunnelCloseFrom(t, line);
    /* The carrier runs before the old Finish reaches the creator. */
    datagram(1001, "stale", 5, true);
    datagram(1002, "Y", 1, true);
    return kInputReady;
}

static void testRetiringDestination(void)
{
    twfSetCase("sealed map entries do not accept new handoffs or replace their old datagrams");
    twoDestinations();
    line_t *x         = f.remotes[0];
    f.next->fnPayloadU = retireBeforeLookup;
    tunnelUpstreamPayload(f.next, x, bufferpoolGetSmallBuffer(lineGetBufferPool(x)));
    drainWorker();
    twfRequire(! lineIsAlive(x) && f.calls_up == 1 && f.up[0] == 'Y' && f.ports[0] == 1002 && f.remote_count == 2 &&
                   f.calls_down == 1 && f.down_len == 14 && memoryEqual(f.down + 11, "old", 3),
               "sealed destination was reused or old input reached a replacement");
    datagram(1001, "N", 1, true);
    twfRequire(f.remote_count == 3 && f.calls_up == 2 && f.ports[1] == 1001 && f.up[1] == 'N' &&
                   lineIsAlive(f.remotes[2]),
               "retired destination could not be recreated");
    end();

    twfSetCase("backend refusal releases only the departing pressure contribution");
    twoDestinations();
    x         = f.remotes[0];
    line_t *y = f.remotes[1];
    tunnelHoldPressure(f.next, x, true);
    tunnelHoldPressure(f.next, x, true);
    tunnelHoldPressure(f.next, y, true);
    const trojanserver_lstate_t *carrier = lineGetState(f.line, f.t);
    twfRequire(f.pauses == 1 && carrier->paused_remotes == 2, "pressure holds were counted twice");
    /* Refuse the next creator handoff locally on X with no free charge. */
    buffer_budget_t shared;
    bufferbudgetInit(&shared, (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = SIZE_MAX});
    twfRequire(lineTryRebindBudget(f.t, x, true, &shared, 0), "zero backend queue allowance");
    datagram(1001, "X", 1, false);
    drainWorker();
    twfRequire(! lineIsAlive(x) && x->aborting && f.branch_aborts == 1 && ! lineQueuedCost(x, true).charge &&
                   lineIsAlive(f.line) && ! carrier->pending_udp && carrier->paused_remotes == 1 && ! f.resumes &&
                   ! f.calls_up,
               "X overflow leaked a hold or closed the association");
    datagram(1002, "Y", 1, false);
    twfRequire(f.calls_up == 1 && f.up[0] == 'Y', "backend overflow stranded valid work");
    tunnelCloseFrom(f.next, y);
    drainWorker();
    twfRequire(! carrier->paused_remotes && f.resumes == 1 && lineIsAlive(f.line),
               "last backend pressure hold did not release its source exactly once");
    end();
    bufferbudgetAssertEmpty(&shared);
}

static void testCreatorCapacity(void)
{
    twfSetCase("the first creator release or cancellation wakes a carrier at its handoff cap");
    uint8_t  wire[12 * (kTrojanUdpBurst + 1)];
    uint32_t length = 0;
    for (unsigned i = 0; i < kTrojanUdpBurst; ++i)
        length += frame(wire + length, 0, 1001, "X", 1);
    length += frame(wire + length, 0, 1002, "Y", 1);
    for (unsigned cancel = 0; cancel < 2; ++cancel)
    {
        twoDestinations();
        line_t *x = f.remotes[0];
        tunnelHoldUpstreamInput(f.t, x);
        tunnelNextUpstreamPayload(f.prev, f.line, bytes(wire, length - 1, false, 320));
        const trojanserver_lstate_t *carrier = lineGetState(f.line, f.t);
        twfRequire(carrier->pending_udp == kTrojanUdpBurst && ! carrier->waiting_for_creator &&
                       ! tunnelInputAwaitingResume(f.t, f.line, true) && tunnelInputBytes(f.t, f.line, true) == 11,
                   "partial UDP body waited for creator capacity");
        tunnelNextUpstreamPayload(f.prev, f.line, bytes(wire + length - 1, 1, true, 320));
        twfRequire(carrier->pending_udp == kTrojanUdpBurst && carrier->waiting_for_creator &&
                       ! tunnelNotifyPending(f.t, f.line, true, kNotifyTurn) && ! lineRunnableEventCount(x) &&
                       tunnelInputBytes(f.t, f.line, true) == 12 && ! f.calls_up,
                   "creator cap dropped the suffix, polled or counted beyond 64");
        if (cancel)
            tunnelFailLine(f.t, x);
        else
            tunnelReleaseUpstreamInput(f.t, x);
        drainWorker();
        twfRequire(lineIsAlive(f.line) && ! carrier->pending_udp && ! carrier->waiting_for_creator &&
                       ! tunnelInputBytes(f.t, f.line, true) && f.calls_up == (cancel ? 1 : kTrojanUdpBurst + 1) &&
                       f.ports[f.calls_up - 1] == 1002 && f.up[f.up_len - 1] == 'Y',
                   "released creator capacity failed to wake the charged suffix");
        end();
    }
}

static void testParkedBackendClose(void)
{
    twfSetCase("orderly carrier close preserves forwarded datagrams while malformed input and Abort cancel them");
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        twoDestinations();
        line_t *x = f.remotes[0];
        tunnelHoldUpstreamInput(f.next, x);
        datagram(1001, "X", 1, true);
        const trojanserver_lstate_t *carrier = lineGetState(f.line, f.t);
        twfRequire(! carrier->pending_udp && lineQueuedPayloadCount(x, true) == 1 && ! f.calls_up,
                   "datagram was not parked at its receiver");
        if (! mode)
            tunnelCloseFrom(f.prev, f.line);
        else if (mode == 1)
            datagram(0, "!", 1, true);
        else
            tunnelFailLine(f.prev, f.line);
        drainWorker();
        twfRequire(! lineIsAlive(f.line) && ! lineIsAlive(f.remotes[1]) && ! f.calls_up,
                   "carrier closure did not settle independent backend work");
        if (! mode)
        {
            twfRequire(lineIsAlive(x) && f.branch_finishes == 1 && ! lineRunnableEventCount(x),
                       "orderly retirement dropped a previously assigned datagram");
            tunnelReleaseUpstreamInput(f.next, x);
            drainWorker();
            twfRequire(f.calls_up == 1 && f.up[0] == 'X' && f.branch_finishes == 2 && ! f.branch_aborts,
                       "last assigned datagram did not precede backend Finish");
        }
        else
            twfRequire(f.branch_aborts == 2 && ! f.branch_finishes && ! f.calls_up,
                       "protocol failure allowed an ordered endpoint close");
        twfRequire(! lineIsAlive(x) && f.branch_cleanups == 2 && ! lineQueuedCost(x, true).charge,
                   "backend cleanup did not release every slot and record once");
        end();
    }
}
