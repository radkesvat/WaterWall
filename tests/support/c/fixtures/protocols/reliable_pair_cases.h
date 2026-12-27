#pragma once

/* The ENet and GNS pair tests each use a five-node route and two independent
 * creators in the fixture. The wire receives the client's carrier Init and,
 * on success, creates a separate datagram line toward the real server. Both
 * drivers supply fixture_t, active, setup, kDefaultSettings, openApp, teardown
 * and timers_at_start. Teardown inspects every slot and the shared line pool. */
#include "fixtures/managed_lines.h"
#include "net/tunnel_dispatch.h"
#include "wloop_internal.h"

static void caseIncompatibleOffers(void)
{
    static fixture_t fixture;
    setup(&fixture, kDefaultSettings);
    fixture.app = twfObservedLine(fixture.source);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture.app), IP_PROTO_UDP);
    tunnelNextUpstreamInit(fixture.source, fixture.app);
    twfRequire(! lineIsAlive(fixture.app) && fixture.app_finishes == 1 && fixture.transport == NULL,
               "an incompatible stream offer opened a carrier");
    fixture.carrier = twfObservedLine(fixture.wire);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture.carrier), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture.wire, fixture.carrier);
    twfRequire(! lineIsAlive(fixture.carrier) && fixture.carrier_finishes == 1 && fixture.service_line == NULL,
               "an incompatible carrier offer opened a service");
    twfRequire(twfComponentTimers(getWorkerLoop(0)) == timers_at_start, "refused Init retained a timer");
    teardown();
}

static void refuseCarrierInit(tunnel_t *wire, line_t *transport)
{
    twfRequire(wire == active->wire && lineCanStartWork(transport, active->client), "unpublished transport");
    active->transport = transport;
    lineRef(transport);
    if (active->hold_wire)
    {
        /* Leave the wire's refusal behind an entire turn of feedback. */
        for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
            tunnelPrevDownstreamEst(wire, transport);
    }
    tunnelCloseFrom(wire, transport);
    twfRequire(! lineCanStartWork(transport, wire), "refused carrier still admitted work");
    twfRequire(active->app_finishes == 0, "carrier failure interrupted the active Init");
}

static void caseCarrierInitRefusal(void)
{
    static fixture_t fixture;
    for (unsigned delayed = 0; delayed < 2; ++delayed)
    {
        setup(&fixture, kDefaultSettings);
        fixture.wire->fnInitU = refuseCarrierInit;
        fixture.hold_wire     = delayed != 0;
        openApp();
        twfRequire(fixture.transport != NULL, "missing carrier attempt");
        if (delayed)
        {
            twfRequire(wloopDeferPending(&getWorker(0)->dispatch.wake) && lineIsAlive(fixture.app),
                       "carrier Finish overtook earlier feedback");
            discard wloopProcessEvents(getWorkerLoop(0), 0);
        }
        twfRequire(! lineIsAlive(fixture.transport) && ! lineIsAlive(fixture.app) && fixture.app_finishes == 1 &&
                       fixture.transport_finishes == 0,
                   "first carrier failure lost or reflected a close");
        twfRequire(fixture.app_ests == 0 && fixture.count_packets == 0 && fixture.carrier == NULL &&
                       twfComponentTimers(getWorkerLoop(0)) == timers_at_start,
                   "startup escaped after a failed carrier");
        teardown();
    }
}

static void releaseAndRevokeCarrier(void *userdata)
{
    const bool *finish = userdata;
    tunnelPrevDownstreamResume(active->wire, active->transport);
    if (*finish)
        tunnelCloseFrom(active->wire, active->transport);
    else
        tunnelPrevDownstreamPause(active->wire, active->transport);
    twfRequire(active->app_resumes == 0 && active->app_finishes == 0,
               "carrier feedback crossed into the application during the worker callback");
}

static void caseCarrierResumeRevoked(void)
{
    static fixture_t fixture;
    for (unsigned ending = 0; ending < 2; ++ending)
    {
        openPair(&fixture, kDefaultSettings);
        tunnelPrevDownstreamPause(fixture.wire, fixture.transport);
        twfRequire(fixture.app_pauses == 1, "carrier did not hold the application");
        bool             finish = ending != 0;
        wloop_deferred_t wake   = {0};
        twfRequire(wloopDefer(getWorkerLoop(0), &wake, releaseAndRevokeCarrier, &finish),
                   "could not schedule carrier feedback");
        discard wloopProcessEvents(getWorkerLoop(0), 0);
        twfRequire(! wloopDeferPending(&wake) && fixture.app_pauses == 1 && fixture.app_resumes == 0 &&
                       fixture.app_finishes == ending,
                   "a transient carrier Resume escaped before the final hold or Finish");
        if (! finish)
        {
            tunnelPrevDownstreamResume(fixture.wire, fixture.transport);
            twfRequire(fixture.app_resumes == 1, "stable carrier Resume was lost");
        }
        teardown();
    }
}

static bool localSendHeld(void)
{
    return active->app_pauses != 0 || active->service_pauses != 0;
}

static void parkFinalUpload(unsigned side)
{
    // Keep both writes in flight before the producer sees pressure.
    wloopEnterOperation();
    sendBytes(side, 5U * kChunk);
    sendBytes(side, 37);
    twfRequire(! localSendHeld(), "pressure interrupted the application burst");
    wloopLeaveOperation(getWorkerLoop(0));
    twfRequire(pumpUntilWithin(localSendHeld, 1000), "native send backlog did not pause the application");
    twfRequire(tunnelReceiverPayloadPending(
                   side ? active->server : active->client, side ? active->service_line : active->app, ! side),
               "fixture did not park a write behind the native send gate");
}

typedef enum
{
    kNoReply,
    kReplyBeforeResume,
    kReplyAfterClose
} reply_case_t;

static void checkFinishBehindSendGate(reply_case_t scenario)
{
    static fixture_t fixture;
    for (unsigned side = 0; side < 2; ++side)
    {
        openPair(&fixture, kDefaultSettings);
        line_t   *application = side ? fixture.service_line : fixture.app;
        tunnel_t *owner       = side ? fixture.service : fixture.source;
        fixture.hold_wire     = true;
        if (scenario != kNoReply)
            sendBytes(! side, 47);
        (side ? tunnelPrevDownstreamPause : tunnelNextUpstreamPause)(owner, application);
        parkFinalUpload(side);
        twfRequire(fixture.wire_read_paused[side], "fixture did not pause ACK reads");

        // A reply can precede the ACKs needed to release the final write.
        // Only a reader that resumes still expects those 47 bytes.
        fixture.hold_wire = false;
        if (scenario == kReplyBeforeResume)
        {
            (side ? tunnelPrevDownstreamResume : tunnelNextUpstreamResume)(owner, application);
            twfRequire(pumpUntilWithin(transferDone, 3000), "a live reader lost its reply after Resume");
        }
        finishApplication(side);
        twfRequire(fixture.wire_resumes[side] == 1 && ! fixture.wire_read_paused[side],
                   "application withdrawal stranded ACKs needed to unblock Finish");
        twfRequire(pumpUntilWithin(allFinished, 5000) && fixture.received_at_finish[side] == fixture.sent[side] &&
                       fixture.received[! side] == (scenario == kReplyBeforeResume ? 47U : 0U) &&
                       fixture.wire_resumes[side] == 1 && (side ? fixture.app_finishes : fixture.service_finishes) == 1,
                   "reply crossed a closed edge or blocked the last write and Finish");
        teardown();
    }
}

static void caseFinishBehindSendGate(void)
{
    checkFinishBehindSendGate(kNoReply);
    checkFinishBehindSendGate(kReplyBeforeResume);
    checkFinishBehindSendGate(kReplyAfterClose);

    static fixture_t fixture;
    for (unsigned side = 0; side < 2; ++side)
    {
        for (unsigned abort_carrier = 0; abort_carrier < 2; ++abort_carrier)
        {
            openPair(&fixture, kDefaultSettings);
            fixture.hold_wire = true;
            parkFinalUpload(side);
            line_t *carrier     = side ? fixture.carrier : fixture.transport;
            line_t *application = side ? fixture.service_line : fixture.app;
            if (abort_carrier)
                tunnelFailLine(fixture.wire, carrier);
            else
                tunnelCloseFrom(fixture.wire, carrier);
            twfRequire(! lineIsAlive(application) && ! tunnelPayloadPending(application, ! side) &&
                           (side ? fixture.service_finishes : fixture.app_finishes) == 1,
                       "a departed carrier left its last application write parked");
            teardown();
        }
    }
}

static bool wireParked(void)
{
    return tunnelPayloadPending(active->transport, true) && ! tunnelDispatchHasRunnableEntries(active->transport);
}

static bool serviceParked(void)
{
    return tunnelPayloadPending(active->service_line, true) && ! tunnelDispatchHasRunnableEntries(active->service_line);
}

static void caseParkedService(void)
{
    static fixture_t fixture;
    openPair(&fixture, "{}");
    tunnelBlockUpstreamPayload(fixture.service, fixture.service_line);
    sendBytes(0, kChunk);
    twfRequire(pumpUntilWithin(serviceParked, 3000), "the service did not park a stream handoff");
    sendBytes(0, kChunk);
    tunnelPrevDownstreamPause(fixture.service, fixture.service_line);
    tunnelPrevDownstreamResume(fixture.service, fixture.service_line);
    twfRequire(fixture.wire_pauses[1] == 1 && fixture.wire_resumes[1] == 0 && fixture.received[0] == 0,
               "service Resume reopened carrier reads before delivery");
    tunnelUnblockUpstreamPayload(fixture.service, fixture.service_line);
    twfRequire(pumpUntilWithin(transferDone, 3000) && fixture.wire_resumes[1] == 1,
               "the blocked stream lost data or stranded carrier reads");
    teardown();
}

static void caseTerminalHandoff(void)
{
    static fixture_t fixture;
    enum
    {
        kRelease,
        kCancel,
        kAbortCarrier
    };
    for (unsigned action = kRelease; action <= kAbortCarrier; ++action)
    {
        const bool cancel = action == kCancel;
        openPair(&fixture, "{}");
        tunnelBlockUpstreamPayload(fixture.service, fixture.service_line);
        sendBytes(0, action == kAbortCarrier ? 251 : kChunk);
        twfRequire(pumpUntilWithin(serviceParked, 3000), "the service did not park a terminal handoff");
        if (action == kAbortCarrier)
        {
            /* The entire small message is already in WW. A later Pause
             * and carrier Abort must preserve this queued delivery. */
            tunnelPrevDownstreamPause(fixture.service, fixture.service_line);
            twfRequire(fixture.wire_read_paused[1], "the service did not pause carrier reads");
            tunnelFailLine(fixture.wire, fixture.carrier);
        }
        else
            tunnelCloseFrom(fixture.wire, fixture.carrier);
        twfRequire(! lineIsAlive(fixture.carrier) && lineIsAlive(fixture.service_line) && ! fixture.service_finishes &&
                       ! fixture.received[0],
                   "carrier loss overtook the WW handoff");
        if (cancel)
            tunnelFailLine(fixture.service, fixture.service_line);
        else
            tunnelUnblockUpstreamPayload(fixture.service, fixture.service_line);
        twfRequire(! lineIsAlive(fixture.service_line) && fixture.service_line->aborting == cancel &&
                       fixture.service_finishes == 1U - cancel &&
                       (cancel ? ! fixture.received[0] : fixture.received[0] > 0) &&
                       ! tunnelPayloadPending(fixture.service_line, true),
                   "terminal stream handoff did not settle once before retirement");
        if (action == kAbortCarrier)
            twfRequire(fixture.received_at_finish[0] == fixture.sent[0], "carrier Abort lost the queued handoff");
        teardown();
    }
}

static bool transferResumed(void)
{
    return transferDone() && active->app_resumes == 1;
}

static void caseParkedCarrier(void)
{
    static fixture_t fixture;
    for (unsigned finish = 0; finish < 2; ++finish)
    {
        openPair(&fixture, "{}");
        tunnelBlockUpstreamPayload(fixture.wire, fixture.transport);
        sendBytes(0, kChunk);
        twfRequire(pumpUntilWithin(wireParked, 3000), "the carrier did not park a datagram");
        tunnelPrevDownstreamPause(fixture.wire, fixture.transport);
        tunnelPrevDownstreamResume(fixture.wire, fixture.transport);
        twfRequire(fixture.app_pauses == 1 && fixture.app_resumes == 0 && fixture.received[0] == 0,
                   "carrier Resume overtook a parked datagram");
        if (finish)
        {
            tunnelCloseFrom(fixture.wire, fixture.transport);
            twfRequire(! lineIsAlive(fixture.app) && fixture.app_resumes == 0,
                       "carrier loss revived a blocked producer");
        }
        else
        {
            tunnelUnblockUpstreamPayload(fixture.wire, fixture.transport);
            twfRequire(pumpUntilWithin(transferResumed, 3000), "unblocked native output stalled");
        }
        teardown();
    }
}

/* A worker can quiesce while the coordinator is still in its last
 * admitted turn. Keep shutdown last in each runtime. */
static void caseWorkerQuiescesBeforePortClosure(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    fixture.hold_wire = true;
    sendBytes(0, kChunk);
    line_t *late = twfObservedLine(fixture.wire);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(late), kAddressContextTransportBoth);

    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    wloop_t                      *loop    = getWorkerLoop(0);
    twfRequire(twfComponentTimers(loop) == timers_at_start + 2, "expected a timer for each established session");
    twfRequire(workerInstallApplicationQuiesceRequest(getWorker(0), context) != kWorkerQuiesceRequestUnavailable,
               "worker quiescence request failed");
    wloopBeginQuiesce(loop);
    tunnelDispatchQuiesce(getWorker(0));
    fixture.client->onWorkerQuiesce(fixture.client, 0, context);
    fixture.server->onWorkerQuiesce(fixture.server, 0, context);
    twfRequire(twfComponentTimers(loop) == timers_at_start, "early worker quiescence left a session timer attached");
    workerPerformQuiesce(getWorker(0), context);
    twfRequire(lineIsAlive(fixture.transport) && lineIsAlive(fixture.service_line),
               "early worker quiescence retired an established session before drain");
    tunnelNextUpstreamInit(fixture.wire, late);
    twfRequire(addresscontextGetTransportOffer(lineGetDestinationAddressContext(late)) ==
                       kAddressContextTransportBoth &&
                   ! lineTunnelIsAttached(late, fixture.server),
               "a quiesced server worker admitted a new carrier");

    fixture.client->onQuiesceRequest(fixture.client, context);
    fixture.server->onQuiesceRequest(fixture.server, context);
    fixture.client->onQuiesceWait(fixture.client, context);
    fixture.server->onQuiesceWait(fixture.server, context);
    twfRequire(workerRequestDrain(getWorker(0)), "worker drain refused");
    workerPerformDrain(getWorker(0), context);
    tunnelCloseFrom(fixture.wire, late);
    fixture.client->onWorkerStop(fixture.client, 0, context);
    fixture.server->onWorkerStop(fixture.server, 0, context);
    requireRetired(late, fixture.server, "a late Init survived worker drain");
    twfRequire(! lineIsAlive(fixture.transport) && ! lineIsAlive(fixture.service_line) && ! lineIsAlive(fixture.app) &&
                   ! lineIsAlive(fixture.carrier),
               "a session member survived worker drain");
    twfRequire(! fixture.app_finishes && ! fixture.carrier_finishes && ! fixture.transport_finishes &&
                   ! fixture.service_finishes,
               "worker drain called a normal Finish handler");
    teardown();
}
