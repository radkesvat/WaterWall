#pragma once

/* The ENet and GNS pair tests each use a five-node route and two independent
 * creators in the fixture. The wire receives the client's carrier Init and,
 * on success, creates a separate datagram line toward the real server. Both
 * drivers supply fixture_t, active, setup, kDefaultSettings, openApp, teardown
 * and timers_at_start. Teardown inspects every slot and the shared line pool. */
#include "fixtures/managed_lines.h"
#include "net/tunnel_dispatch.h"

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
    twfRequire(wloopNTimers(getWorkerLoop(0)) == timers_at_start, "refused Init retained a timer");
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
            tunnelPrevDownstreamPause(wire, transport);
    }
    tunnelCloseFrom(wire, transport, NULL);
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
                       wloopNTimers(getWorkerLoop(0)) == timers_at_start,
                   "startup escaped after a failed carrier");
        teardown();
    }
}

static void releaseAndRevokeCarrier(void *userdata)
{
    const bool *finish = userdata;
    tunnelPrevDownstreamResume(active->wire, active->transport);
    if (*finish)
        tunnelCloseFrom(active->wire, active->transport, NULL);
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
            tunnelCloseFrom(fixture.wire, fixture.transport, NULL);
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
