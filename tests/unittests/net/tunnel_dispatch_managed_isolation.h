#pragma once

// Each pending handoff has a different byte, even when it shares both
// the line and the tunnel instance with a handoff in the other direction.
typedef struct
{
    tunnel_t *owner;
    line_t   *line;
    bool      up;
    sbuf_t   *cursor;
    unsigned  calls;
} isolated_write_t;

static isolated_write_t isolated_writes[4];

static void writeIsolatedByte(tunnel_t *t, line_t *line, bool up)
{
    for (unsigned i = 0; i < 4; ++i)
    {
        isolated_write_t *job = &isolated_writes[i];
        if (job->owner != t || job->line != line || job->up != up)
            continue;
        twfRequire(! job->calls && job->cursor, "a completed cursor ran again");
        observeWriter(t, line, up);
        ++job->calls;
        sbuf_t *buf = job->cursor;
        job->cursor = NULL;
        if (up)
            tunnelNextUpstreamPayload(t, line, buf);
        else
            tunnelPrevDownstreamPayload(t, line, buf);
        return;
    }
    twfRequire(false, "a retry reached a different line, slot or direction");
}

static void writeIsolatedUpload(tunnel_t *t, line_t *line)
{
    writeIsolatedByte(t, line, true);
}

static void writeIsolatedReply(tunnel_t *t, line_t *line)
{
    writeIsolatedByte(t, line, false);
}

static void caseIsolatedWriters(twf_worker_env_t *env)
{
    twfSetCase("two lines, two directions and two upstream slots retain independent cursors");
    tunnel_t *c          = path[kC];
    tunnel_t *d          = path[kD];
    c->onRetryUpstream   = writeIsolatedUpload;
    d->onRetryUpstream   = writeIsolatedUpload;
    c->onRetryDownstream = writeIsolatedReply;
    path[kE]->fnPayloadU = receiveManagedReply;
    line_t *line         = managedLine();
    line_t *other        = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], other);
    tunnelHoldUpstreamInput(d, line);
    tunnelHoldDownstreamInput(path[kB], line);
    tunnelHoldUpstreamInput(path[kE], line);
    tunnelHoldUpstreamInput(d, other);
    isolated_writes[0] = (isolated_write_t) {c, line, true, payload(line, 'u'), 0};
    isolated_writes[1] = (isolated_write_t) {c, line, false, payload(line, 'r'), 0};
    isolated_writes[2] = (isolated_write_t) {d, line, true, payload(line, 'd'), 0};
    isolated_writes[3] = (isolated_write_t) {c, other, true, payload(other, 'x'), 0};
    for (unsigned i = 0; i < 4; ++i)
    {
        isolated_write_t *job = &isolated_writes[i];
        twfRequire(tunnelWrite(job->owner, job->line, job->up) == kTunnelFlowWaiting &&
                       tunnelRetryPending(job->owner, job->line, job->up),
                   "an isolated write failed to park at its own gate");
    }
    twfRequire(twfLineRefCount(line) == 2 && twfLineRefCount(other) == 2, "pending retries took extra line references");
    tunnelCancelUpstreamRetry(c, line);
    tunnelReleaseUpstreamInput(d, line);
    twfRequire(! events.len && ! tunnelRetryPending(c, line, true) && tunnelRetryPending(c, line, false) &&
                   tunnelRetryPending(d, line, true) && tunnelRetryPending(c, other, true) &&
                   twfLineRefCount(line) == 2 && twfLineRefCount(other) == 2,
               "cancellation crossed the line, slot or direction");
    requireParkedFlow(env);
    tunnelHoldUpstreamInput(d, line);
    twfRequire(tunnelWriteUpstream(c, line) == kTunnelFlowWaiting, "the canceled cursor could not rearm");
    tunnelReleaseDownstreamInput(path[kB], line);
    twfRequireEqualText(events.seq, "r", "opening B advanced the wrong cursor");
    tunnelReleaseUpstreamInput(path[kE], line);
    twfRequireEqualText(events.seq, "rd", "opening E bypassed the closed gate at D");
    tunnelReleaseUpstreamInput(d, line);
    twfRequireEqualText(events.seq, "rdu", "the rearmed cursor lost its own byte");
    closeHere(path[kA], line);
    twfRequire(! lineIsAlive(line) && lineCanStartWork(other, c) && tunnelRetryPending(c, other, true) &&
                   twfLineRefCount(other) == 2 && ! isolated_writes[3].calls,
               "closing the first line consumed the other line's turn");
    requireParkedFlow(env);
    tunnelReleaseUpstreamInput(d, other);
    twfRequireEqualText(events.seq, "rdux", "the second line lost its private byte");
    for (unsigned i = 0; i < 4; ++i)
        twfRequire(isolated_writes[i].calls == 1 && ! isolated_writes[i].cursor, "an isolated handoff missed its turn");
    closeHere(path[kA], other);
    managedDeath(line);
    managedDeath(other);
    c->onRetryUpstream   = observeUpstreamWriter;
    d->onRetryUpstream   = observeUpstreamWriter;
    c->onRetryDownstream = NULL;
    path[kE]->fnPayloadU = receiveGroup;
}

static void recordIsolatedRelease(tunnel_t *t, line_t *line)
{
    checkProtectedState(t, line);
    twfRequire(t == path[kC] && ! tunnelInputReleasing(t, line, true) && ! tunnelReceiverPayloadPending(t, line, true),
               "release completion ran before unlink or before input replay");
    twfRecord(&events, 'r');
}

/* Complete an earlier operation independently of the explicit input release.
 * A later arrival can then follow the default relay path. */
static input_result_t waitForIsolatedResume(tunnel_t *t, line_t *line, input_t *input)
{
    checkProtectedState(t, line);
    if (inputIsRetry(input))
    {
        twfRequire(! inputHasItem(input), "the callback retry replayed an earlier marker");
        return kInputReady;
    }
    if (! inputLength(input))
    {
        inputDrop(input);
        return kInputBlocked;
    }
    inputForward(input);
    return kInputReady;
}

static void caseWriterAndRelease(twf_worker_env_t *env)
{
    tunnel_t *c          = path[kC];
    c->onRetryUpstream   = writeOneUpload;
    c->fnPayloadU        = waitForIsolatedResume;
    path[kE]->fnPayloadU = receiveManagedReply;
    enum
    {
        kRunWriter,
        kCancelWriter,
        kSealSource
    };
    for (unsigned mode = kRunWriter; mode <= kSealSource; ++mode)
    {
        twfSetCase("a writer and a blocked input release survive independent cancellation");
        line_t         *line = managedLine();
        managed_slot_t *slot = lineGetState(line, c);
        tunnelHoldUpstreamInput(path[kD], line);
        tunnelNextUpstreamPayload(path[kB], line, queuedAllocation(64, 0));
        twfRequire(tunnelInputAwaitingResume(c, line, true), "missing callback hold");
        tunnelHoldUpstreamInput(c, line);
        tunnelNextUpstreamPayload(path[kB], line, payload(line, 'x'));
        // A private probe can be withdrawn before its first handoff.
        slot->suffix = payload(line, 'w');
        writeOneUpload(c, line);
        tunnelReleaseInputThen(c, line, true, rejectStaleRelease);
        twfRequire(tunnelInputReleasing(c, line, true) && tunnelRetryPending(c, line, true) &&
                       twfLineRefCount(line) == 3,
                   "progress and release did not retain separate turns");
        tunnelHoldUpstreamInput(c, line);
        twfRequire(! tunnelInputReleasing(c, line, true) && tunnelRetryPending(c, line, true) &&
                       twfLineRefCount(line) == 3,
                   "renewing a hold canceled the writer or left the old release behind");
        tunnelReleaseInputThen(c, line, true, recordIsolatedRelease);
        if (mode == kCancelWriter)
        {
            tunnelCancelUpstreamRetry(c, line);
            lineReuseBuffer(line, slot->suffix);
            slot->suffix = NULL;
        }
        if (mode == kSealSource)
            closeHere(path[kA], line);
        twfRequire(tunnelInputReleasing(c, line, true) == (mode != kSealSource) &&
                       tunnelRetryPending(c, line, true) == (mode != kCancelWriter),
                   "losing the source or canceling progress affected the other obligation");
        tunnelReleaseUpstreamInput(path[kD], line);
        twfRequireEqualText(events.seq, mode == kCancelWriter ? "" : "w", "the writer did not run independently");
        twfRequire(tunnelReceiverPayloadPending(c, line, true) && ! tunnelRetryPending(c, line, true) &&
                       tunnelInputReleasing(c, line, true) == (mode != kSealSource),
                   "a writer wake bypassed the replay gate or consumed the release");
        twfRequire(mode == kSealSource ? ! lineCanStartWork(line, path[kA])
                                       : tunnelConsumerPaused(path[kA], line, true),
                   "a held input released its source early or revived a departed source");
        requireParkedFlow(env);
        tunnelResumeInput(c, line, true);
        if (mode == kSealSource)
        {
            twfRequireEqualText(events.seq, "wx", "source loss canceled private output or ran a stale release");
            twfRequire(! lineIsAlive(line) && managed.cleanups == kCount, "the release revived a closed source");
        }
        else
        {
            twfRequireEqualText(events.seq, mode == kCancelWriter ? "xr" : "wxr", "release overtook input replay");
            twfRequire(! tunnelConsumerPaused(path[kA], line, true), "the surviving release missed its source");
            twfRequire(twfLineRefCount(line) == 2, "independent release retained the live line");
            closeHere(path[kA], line);
        }
        managedDeath(line);
    }
    c->fnPayloadU        = tunnelDefaultUpstreamPayload;
    c->onRetryUpstream   = observeUpstreamWriter;
    path[kE]->fnPayloadU = receiveGroup;
}

static void caseProducerAndRelease(twf_worker_env_t *env)
{
    twfSetCase("unlinking the release first preserves the producer's low-water obligation");
    tunnel_t *c          = path[kC];
    tunnel_t *d          = path[kD];
    path[kB]->fnPayloadU = receiveGroup;
    d->fnPayloadU        = receiveGroup;
    c->onRetryUpstream   = observeUpstreamProducer;
    d->onRetryUpstream   = observeUpstreamProducer;
    line_t      *line    = managedLine();
    const size_t middle  = 3000U << 10;
    twf_payload_gate_t gates[kCount];
    // D must continue reading control input while E is held. Its own
    // input hold still pauses C until the first release.
    tunnelRequireControlInput(d, line, true, true);
    twfParkPayload(&gates[kB], path[kB], line, true);
    twfParkPayload(&gates[kD], d, line, true);
    twfParkPayload(&gates[kE], path[kE], line, true);
    queueGroup(path[kA], line, true, middle - kProducerLow, 0);
    queueGroup(c, line, true, kLinePayloadLimit / 2 + (64U << 10) - middle, 0);
    queueGroup(d, line, true, kProducerLow, 0);
    tunnelHoldUpstreamInput(c, line);
    twfRequire(tunnelProduceUpstream(c, line) == kTunnelFlowWaiting &&
                   tunnelProduceUpstream(d, line) == kTunnelFlowWaiting,
               "the high-water crossing missed a producer");
    tunnelReleaseInputThen(c, line, true, recordIsolatedRelease);
    twfRequireEqualText(events.seq, "r", "the producer delayed release of empty input");
    twfRequire(! tunnelInputHeld(c, line, true), "the producer retained its own input hold");
    twfReleasePayload(&gates[kD]);
    twfRequire(! tunnelConsumerPaused(c, line, true) && ! tunnelConsumerPaused(path[kB], line, true),
               "the control reader or producer retained pressure after release");
    twfRequire(lineQueuedCost(line, true).charge == middle && ! managed.produced[true] &&
                   tunnelRetryPending(c, line, true) && tunnelRetryPending(d, line, true) && twfLineRefCount(line) == 3,
               "release erased the low-water obligation before the first dequeue");
    tunnelCancelUpstreamRetry(d, line);
    twfRequire(tunnelRetryPending(c, line, true) && ! tunnelRetryPending(d, line, true) && twfLineRefCount(line) == 3,
               "canceling a second producer removed the first pacing link");
    requireParkedFlow(env);
    twfReleasePayload(&gates[kB]);
    twfRequire(lineQueuedCost(line, true).charge == kProducerLow && managed.produced[true] == 1 &&
                   ! tunnelRetryPending(c, line, true) && twfLineRefCount(line) == 3,
               "the remaining producer failed to wake at exact low water");
    twfReleasePayload(&gates[kE]);
    tunnelRequireControlInput(d, line, true, false);
    twfRequire(managed.produced[true] == 1 && twfLineRefCount(line) == 2,
               "the canceled producer ran or retained a turn");
    closeHere(path[kA], line);
    managedDeath(line);
    c->onRetryUpstream   = observeUpstreamWriter;
    d->onRetryUpstream   = observeUpstreamWriter;
    path[kB]->fnPayloadU = tunnelDefaultUpstreamPayload;
    d->fnPayloadU        = tunnelDefaultUpstreamPayload;
}

static void caseManagedIsolation(twf_worker_env_t *env)
{
    caseIsolatedWriters(env);
    caseWriterAndRelease(env);
    caseProducerAndRelease(env);
}
