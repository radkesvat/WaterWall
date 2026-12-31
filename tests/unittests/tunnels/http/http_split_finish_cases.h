#pragma once

#include "net/tunnel_progress.h"

/* Both HTTP roles must retain exactly their own companion leg while
 * the last body, terminal chunk or transport Finish is not runnable. */
typedef enum split_result_e
{
    kReleaseSplit,
    kCloseCompanion,
    kCancelBody,
    kExpireBody,
    kCancelTerminator,
    kFailTerminator,
    kExpireTerminator,
    kDeferTransport,
    kExpireTransport,
    kLoseTransport
} split_result_t;

static struct
{
    tunnel_t      *owner, *wire;
    line_t        *first, *second, *other_first, *other_second;
    bool           upstream, body, refuse;
    unsigned       first_finishes, second_finishes, other_finishes;
    size_t         ending, other_ending;
    uint64_t       deadline, now_us;
    bool           defer_transport;
    tunnel_drain_t drain;
} split_wait;

uint64_t __real_getHRTimeUs(void);
uint64_t __wrap_getHRTimeUs(void);
uint64_t __wrap_getHRTimeUs(void)
{
    return split_wait.now_us ? split_wait.now_us : __real_getHRTimeUs();
}

/* A control submitted by the busy receiver queues first. The writer
 * submits the terminator behind it before this turn can hold delivery. */
static void splitHoldFinal(tunnel_t *wire, line_t *line)
{
    twfRequire(wire == split_wait.wire && line == split_wait.first && split_wait.body && ! split_wait.ending &&
                   tunnelReceiverPayloadPending(wire, line, split_wait.upstream),
               "the split terminator did not queue behind the control");
    tunnelHoldInput(wire, line, split_wait.upstream);
}

static input_result_t splitCaptureOutput(tunnel_t *wire, line_t *line, input_t *input)
{
    sbuf_t        *buf   = inputTake(input);
    const size_t   n     = sbufGetLength(buf);
    const uint8_t *bytes = sbufGetRawPtr(buf);
    twfRequire(wire == split_wait.wire && (line == split_wait.first || line == split_wait.other_first),
               "terminal output crossed to the companion");
    if (n >= 5 && memoryEqual(bytes, "HTTP/", 5))
        twfRequire(! split_wait.upstream, "unexpected new request while closing");
    else if (line == split_wait.first && ! split_wait.body)
    {
        twfRequire(n == 6 && memoryEqual(bytes, "1\r\nx\r\n", n), "split closing lost the last body byte");
        split_wait.body = true;
        wire->fnEstD    = splitHoldFinal;
        tunnelDownstreamEst(wire, line);
    }
    else if (line == split_wait.first && split_wait.refuse)
    {
        lineReuseBuffer(line, buf);
        tunnelFailLine(wire, line);
        return kInputReady;
    }
    else
    {
        size_t *written = line == split_wait.first ? &split_wait.ending : &split_wait.other_ending;
        twfRequire(n && n + *written <= 5 && memoryEqual(bytes, "0\r\n\r\n" + *written, n),
                   "partial or repeated split terminator");
        *written += n;
    }
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void splitCaptureFinish(tunnel_t *wire, line_t *line)
{
    twfRequire(wire == split_wait.wire, "wrong terminal transport");
    if (line == split_wait.first)
    {
        twfRequire(split_wait.ending == 5 && ! split_wait.first_finishes && ! split_wait.second_finishes,
                   "first Finish crossed the last body or terminal chunk");
        ++split_wait.first_finishes;
        if (split_wait.defer_transport)
        {
            tunnelDeferFinish(wire, line);
            twfRequire(tunnelRetainDrain(wire, line, &split_wait.drain), "terminal transport lost its drain wake");
        }
    }
    else if (line == split_wait.second)
    {
        twfRequire(split_wait.first_finishes == 1 && ! split_wait.second_finishes,
                   "companion did not wait for transport Finish");
        ++split_wait.second_finishes;
    }
    else
    {
        twfRequire(split_wait.other_ending == 5 &&
                       line == (split_wait.other_finishes ? split_wait.other_second : split_wait.other_first),
                   "unrelated pair completed out of order");
        ++split_wait.other_finishes;
    }
}

static void splitObserveClose(tunnel_t *owner, tunnel_t *wire, line_t *first, line_t *second, bool upstream)
{
    memoryZero(&split_wait, sizeof(split_wait));
    split_wait.owner    = owner;
    split_wait.wire     = wire;
    split_wait.first    = first;
    split_wait.second   = second;
    split_wait.upstream = upstream;
    split_wait.now_us   = __real_getHRTimeUs();
    if (upstream)
    {
        wire->fnPayloadU        = splitCaptureOutput;
        wire->fnFinishU         = splitCaptureFinish;
        tunnelHoldUpstreamInput(wire, first);
    }
    else
    {
        wire->fnPayloadD        = splitCaptureOutput;
        wire->fnFinishD         = splitCaptureFinish;
    }
}

/* Hold the last receive slice on the companion while the first transport
 * is also blocked. Each writer needs the opposite reader to release it. */
static void splitHoldReader(tunnel_t *consumer, line_t *main)
{
    tunnel_t *wire = split_wait.wire;
    line_t   *line = split_wait.second;
    sbuf_t   *body = bufferpoolGetBestFit(lineGetBufferPool(line), 1050000, 64);
    sbufSetLength(body, 1050000);
    memorySet(sbufGetMutablePtr(body), 'q', sbufGetLength(body));
    if (split_wait.upstream)
    {
        tunnelHoldDownstreamInput(consumer, main);
        tunnelPrevDownstreamPayload(wire, line, body);
    }
    else
    {
        tunnelHoldUpstreamInput(consumer, main);
        tunnelNextUpstreamPayload(wire, line, body);
    }
    twfRequire(tunnelConsumerPaused(wire, line, ! split_wait.upstream) &&
                   tunnelInputGated(split_wait.owner, line, ! split_wait.upstream),
               "live split reader failed to retain the body under pressure");
}

static void splitRequireWaiting(wloop_t *loop, line_t *main)
{
    httpTestSettle(loop);
    twfRequire(! tunnelConsumerPaused(split_wait.wire, split_wait.second, ! split_wait.upstream),
               "retired split reader kept the opposite writer paused");
    split_wait.deadline = twfCloseDeadlineMS(split_wait.first);
    twfRequire(! lineIsAlive(main) && split_wait.deadline && lineHasCloseDeadline(split_wait.first) &&
                   lineCanStartWork(split_wait.second, split_wait.owner) && ! lineHasCloseDeadline(split_wait.second) &&
                   ! tunnelDispatchHasRunnableEntries(split_wait.first) && ! split_wait.body &&
                   ! wloopDeferPending(&getCurrentWorker()->dispatch.wake) && ! twfComponentTimers(loop),
               "stalled split pair polled, closed its companion or lost its deadline");
}

static void splitExpire(wloop_t *loop)
{
    split_wait.now_us = split_wait.deadline * 1000 + 1001000;
    twfRequire(wloopProcessEvents(loop, 0) >= 0, "split closing sweep");
}

static void splitFlushTransport(void *unused)
{
    discard unused;
    tunnelCompleteFinish(split_wait.wire, split_wait.first);
}

static void splitResolveClose(wloop_t *loop, split_result_t result)
{
    httpTestSettle(loop);
    twfRequire(split_wait.other_finishes == 2 && ! lineIsAlive(split_wait.other_first) &&
                   ! lineIsAlive(split_wait.other_second) && ! split_wait.body && ! split_wait.first_finishes &&
                   ! split_wait.second_finishes,
               "one parked pair delayed another pair");
    twfReleaseObservedLine(split_wait.other_first);
    twfReleaseObservedLine(split_wait.other_second);

    if (result == kCancelBody)
        tunnelFailLine(split_wait.wire, split_wait.first);
    else if (result == kExpireBody)
        splitExpire(loop);
    else
    {
        split_wait.now_us += 2000000;
        if (split_wait.upstream)
            tunnelReleaseUpstreamInput(split_wait.wire, split_wait.first);
        else
            tunnelReleaseDownstreamInput(split_wait.wire, split_wait.first);
        httpTestSettle(loop);
        twfRequire(split_wait.body && tunnelInputGated(split_wait.wire, split_wait.first, split_wait.upstream) &&
                       ! split_wait.ending && ! split_wait.first_finishes && ! split_wait.second_finishes &&
                       lineCanStartWork(split_wait.second, split_wait.owner) &&
                       twfCloseDeadlineMS(split_wait.first) == split_wait.deadline &&
                       tunnelReceiverPayloadPending(split_wait.wire, split_wait.first, split_wait.upstream) &&
                       ! tunnelDispatchHasRunnableEntries(split_wait.first) &&
                       ! wloopDeferPending(&getCurrentWorker()->dispatch.wake),
                   "a parked terminal chunk lost its deadline or closed its companion");
        if (result == kCancelTerminator)
            tunnelFailLine(split_wait.wire, split_wait.first);
        else if (result == kExpireTerminator)
            splitExpire(loop);
        else if (result == kLoseTransport)
            tunnelCloseFrom(split_wait.wire, split_wait.first);
        else
        {
            if (result == kCloseCompanion)
                tunnelCloseFrom(split_wait.wire, split_wait.second);
            split_wait.refuse          = result == kFailTerminator;
            split_wait.defer_transport = result == kDeferTransport || result == kExpireTransport;
            tunnelReleaseInput(split_wait.wire, split_wait.first, split_wait.upstream);
            if (split_wait.defer_transport)
            {
                httpTestSettle(loop);
                twfRequire(split_wait.ending == 5 && split_wait.first_finishes == 1 && ! split_wait.second_finishes &&
                               tunnelFinishIsDeferred(split_wait.wire, split_wait.first) &&
                               lineCanStartWork(split_wait.second, split_wait.owner) &&
                               twfCloseDeadlineMS(split_wait.first) == split_wait.deadline,
                           "companion closed before the first transport completed its deferred flush");
                if (result == kExpireTransport)
                    splitExpire(loop);
                twfRequire(tunnelRunDrain(&split_wait.drain, splitFlushTransport, NULL) == (result == kDeferTransport),
                           "late or missing deferred transport callback");
            }
        }
    }
    httpTestSettle(loop);
    twfRequire(! lineIsAlive(split_wait.first) && ! lineIsAlive(split_wait.second) &&
                   ! lineHasCloseDeadline(split_wait.first) && ! lineHasCloseDeadline(split_wait.second) &&
                   ! lineQueuedCost(split_wait.first, split_wait.upstream).charge,
               "completed split operation retained a line, deadline or queued wire bytes");
    const bool success   = result == kReleaseSplit || result == kCloseCompanion || result == kDeferTransport;
    const bool delivered = success || result == kExpireTransport;
    twfRequire(split_wait.first_finishes == (unsigned) delivered &&
                   split_wait.second_finishes == (unsigned) (success && result != kCloseCompanion) &&
                   split_wait.ending == (delivered ? 5 : 0) && split_wait.second->aborting == ! success,
               "failed or canceled split close emitted a successful ending");
    split_wait.now_us = 0;
}
