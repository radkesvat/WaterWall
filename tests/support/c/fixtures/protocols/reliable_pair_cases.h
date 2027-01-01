#pragma once

/* The ENet and GNS pair tests each use a five-node route and two independent
 * creators in the fixture. The wire receives the client's carrier Init and,
 * on success, creates a separate datagram line toward the real server. Both
 * drivers supply fixture_t, active, setup, kDefaultSettings, openApp
 * and timers_at_start. Teardown inspects every slot and the shared line pool. */
#include "fixtures/managed_lines.h"
#include "fixtures/worker_shutdown.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_progress.h"
#include "wloop_internal.h"

static void requireRetired(line_t *line, tunnel_t *tunnel, const char *message)
{
    if (line == NULL)
    {
        return;
    }
    twfRequire(! lineIsAlive(line), message);
    twfRequire(! lineTunnelIsAttached(line, tunnel), "participant survived close");
    twfReleaseObservedLine(line);
}

static void destroyPair(void)
{
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    for (size_t i = 0; i < active->count_packets; ++i)
    {
        bufferpoolReuseBuffer(getWorkerBufferPool(0), active->queue[i].buffer);
    }
    requireRetired(active->app, active->client, "the application line survived cleanup");
    requireRetired(active->transport, active->client, "the client's owned carrier survived cleanup");
    requireRetired(active->service_line, active->server, "the server's owned service line survived cleanup");
    requireRetired(active->carrier, active->server, "the borrowed carrier survived its owner's cleanup");
    /* Destroying the last GNS tunnel stops the library and its thread. */
    twfChainDestroy(active->chain);
    tunnel_t *tunnels[] = {active->source, active->client, active->wire, active->server, active->service};
    for (unsigned i = 0; i < ARRAY_SIZE(tunnels); ++i)
    {
        tunnels[i]->onDestroy(tunnels[i], context);
    }
    for (unsigned i = 0; i < ARRAY_SIZE(active->nodes); ++i)
    {
        cJSON_Delete(active->nodes[i].node_settings_json);
        memoryFree(active->nodes[i].type);
    }
    active = NULL;
}

static void requestPairStop(void)
{
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    active->client->onQuiesceRequest(active->client, context);
    active->server->onQuiesceRequest(active->server, context);
}

static void waitForPairProducers(void)
{
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    active->client->onQuiesceWait(active->client, context);
    active->server->onQuiesceWait(active->server, context);
}

/* Ordinary cases share a running loop. Close the fixture's own lines and
 * abort any detached drain at the wire before releasing the endpoints. */
static void teardown(void)
{
    requestPairStop();
    if (active->app && lineIsAlive(active->app))
    {
        tunnelCloseFrom(active->source, active->app);
        twfRequire(! lineCanStartWork(active->app, active->source), "owner admitted work after close");
    }
    if (active->carrier && lineIsAlive(active->carrier))
    {
        tunnelCloseFrom(active->wire, active->carrier);
        twfRequire(! lineIsAlive(active->carrier), "owner close did not retire both participants");
    }
    if (active->transport && lineIsAlive(active->transport))
        tunnelFailLine(active->wire, active->transport);
    waitForPairProducers();
    destroyPair();
    // A queued GNS port wake must see the detached port.
    discard wloopProcessEvents(getWorkerLoop(0), 0);
}

/* Our pair is outside NodeManager's inventory. Run its hooks after
 * closing dispatch, while its raw service timers are still observable. */
static void quiescePairWorker(void)
{
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    worker_t                     *worker  = getWorker(0);
    twfRequire(workerInstallApplicationQuiesceRequest(worker, context) != kWorkerQuiesceRequestUnavailable,
               "worker quiescence request failed");
    twfBeginWorkerQuiesce(worker);
    twfRequire(list_empty(&worker->loop->deferred), "dispatcher retained a protocol continuation");
    active->client->onWorkerQuiesce(active->client, 0, context);
    active->server->onWorkerQuiesce(active->server, 0, context);
    twfRequire(twfComponentTimers(worker->loop) == timers_at_start, "quiescence left a session timer attached");
    workerPerformQuiesce(worker, context);
}

static void drainPairWorker(void)
{
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    waitForPairProducers();
    twfRequire(workerRequestDrain(getWorker(0)), "worker drain refused");
    workerPerformDrain(getWorker(0), context);
    active->client->onWorkerStop(active->client, 0, context);
    active->server->onWorkerStop(active->server, 0, context);
    twfRequire(! active->app_finishes && ! active->carrier_finishes && ! active->transport_finishes &&
                   ! active->service_finishes,
               "worker drain called a normal Finish handler");
}

static void stopHandshake(void)
{
    const size_t packets = active->count_packets;
    twfRequire(twfComponentTimers(getWorkerLoop(0)) == timers_at_start + 2, "missing handshake timers");
    requestPairStop();
    quiescePairWorker();
    twfRequire(lineIsAlive(active->transport) && lineIsAlive(active->carrier),
               "quiescence retired a handshake before drain");
    drainPairWorker();
    twfRequire(! active->service_inits && active->count_packets == packets, "shutdown advanced a pending handshake");
    destroyPair();
}

static void caseClosedEndpointAdmission(void)
{
    static fixture_t fixture;
    setup(&fixture, kDefaultSettings);
    requestPairStop();
    openApp();
    twfRequire(! lineIsAlive(fixture.app) && fixture.app_finishes == 1 && ! fixture.transport,
               "closed client admission opened a carrier");
    fixture.carrier = twfObservedLine(fixture.wire);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture.carrier), IP_PROTO_UDP);
    tunnelNextUpstreamInit(fixture.wire, fixture.carrier);
    twfRequire(! lineIsAlive(fixture.carrier) && fixture.carrier_finishes == 1 && ! fixture.service_line,
               "closed server admission admitted a carrier");
    waitForPairProducers();
    destroyPair();
}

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
    tunnelReleaseUpstreamInput(active->wire, active->transport);
    if (*finish)
        tunnelCloseFrom(active->wire, active->transport);
    else
        tunnelHoldPressure(active->wire, active->transport, true);
    twfRequire(active->app_resumes == 0 && active->app_finishes == 0,
               "carrier feedback crossed into the application during the worker callback");
}

static void caseCarrierResumeRevoked(void)
{
    static fixture_t fixture;
    for (unsigned ending = 0; ending < 2; ++ending)
    {
        openPair(&fixture, kDefaultSettings);
        tunnelHoldPressure(fixture.wire, fixture.transport, true);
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
            twfExerciseLinkedRelease(fixture.wire, fixture.transport, true);
            twfRequire(fixture.app_resumes == 1 && ! tunnelConsumerPaused(fixture.source, fixture.app, true),
                       "renewal during a linked release stranded the application producer");
            tunnelHoldPressure(fixture.source, fixture.app, false);
            twfRequire(! fixture.wire_read_paused[0], "the application stopped ACK input");
            twfExerciseLinkedRelease(fixture.source, fixture.app, false);
            twfRequire(! fixture.wire_pauses[0] && ! fixture.wire_resumes[0], "reader changes reached the carrier");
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

static bool finalClientUploadReceived(void)
{
    return active->received[0] == active->sent[0];
}

static bool finalServiceUploadReceived(void)
{
    return active->received[1] == active->sent[1];
}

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
        tunnelHoldPressure(owner, application, side);
        parkFinalUpload(side);
        twfRequire(! fixture.wire_read_paused[side], "the reader stopped ACK input");

        // A reply can precede the ACKs needed to release the final write.
        // Only a reader that resumes still expects those 47 bytes.
        fixture.hold_wire = false;
        if (scenario == kReplyBeforeResume)
        {
            // The second write needs the first write's ACKs to reopen the send gate.
            twfRequire(pumpUntilWithin(side ? finalServiceUploadReceived : finalClientUploadReceived, 1500) &&
                           ! fixture.received[! side],
                       "the reply escaped its hold or stalled the opposite upload");
            (side ? tunnelReleaseUpstreamInput : tunnelReleaseDownstreamInput)(owner, application);
            twfRequire(pumpUntilWithin(transferDone, 3000), "a live reader lost its reply after Resume");
        }
        finishApplication(side);
        twfRequire(! fixture.wire_pauses[side] && ! fixture.wire_read_paused[side],
                   "application withdrawal stranded ACKs needed to unblock Finish");
        twfRequire(pumpUntilWithin(allFinished, 5000) && fixture.received_at_finish[side] == fixture.sent[side] &&
                       fixture.received[! side] == (scenario == kReplyBeforeResume ? 47U : 0U) &&
                       ! fixture.wire_resumes[side] && (side ? fixture.app_finishes : fixture.service_finishes) == 1,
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

static void deferServiceFinish(tunnel_t *service, line_t *line)
{
    serviceFinish(service, line);
    tunnelDeferFinish(service, line);
}

static void completeServiceWrite(void *userdata)
{
    tunnelCompleteFinish(active->service, userdata);
}

static input_result_t parkServiceWrite(tunnel_t *service, line_t *line, input_t *input)
{
    service->fnPayloadU = servicePayload;
    return twfParkCurrentWrite(&active->write_gate, service, line, true, input);
}

static void caseParkedService(void)
{
    static fixture_t fixture;
    openPair(&fixture, "{}");
    fixture.service->fnPayloadU = parkServiceWrite;
    sendBytes(0, kChunk);
    twfRequire(pumpUntilWithin(serviceParked, 3000), "the service did not park a stream handoff");
    sendBytes(0, kChunk);
    twfReholdBeforeReplay(&fixture.write_gate);
    twfRequire(! fixture.wire_pauses[1] && ! fixture.wire_resumes[1] && fixture.received[0] == 0,
               "a parked service held the carrier or delivered early");
    sendBytes(1, kChunk);
    twfRequire(pumpUntilWithin(finalServiceUploadReceived, 1500) && serviceParked() && ! fixture.received[0],
               "a parked delivery blocked reverse traffic");
    twfReleasePayload(&fixture.write_gate);
    twfRequire(pumpUntilWithin(transferDone, 3000) && ! fixture.wire_resumes[1],
               "the blocked stream lost data or stranded carrier reads");
    teardown();

    // Read EOF seals the adapter while it still owes one write. The
    // final service upload still needs ACKs before that write drains.
    for (unsigned resumed = 0; resumed < 2; ++resumed)
    {
        openPair(&fixture, kDefaultSettings);
        line_t        *line  = fixture.service_line;
        tunnel_drain_t write = {0};
        fixture.service->fnPayloadU = parkServiceWrite;
        twfRequire(tunnelRetainDrain(fixture.service, line, &write), "could not retain service write");
        sendBytes(0, 47);
        twfRequire(pumpUntilWithin(serviceParked, 3000), "the service did not park a reply");
        fixture.hold_wire = true;
        if (resumed)
        {
            twfReholdBeforeReplay(&fixture.write_gate);
            sendBytes(1, 37); // The adapter write alone delays Finish.
        }
        else
            parkFinalUpload(1);
        twfRequire(! fixture.wire_read_paused[1], "the live service stopped ACK input");
        tunnelCloseAfterInput(fixture.service, line, true);
        twfRequire(! fixture.wire_resumes[1] && ! fixture.wire_read_paused[1],
                   "the departing service kept ACKs behind its earlier write");
        fixture.hold_wire = false;
        twfRequire(pumpUntilWithin(finalServiceUploadReceived, 3000) && serviceParked() && ! fixture.received[0],
                   "the final upload stalled or the adapter lost its earlier write");
        twfRequire(tunnelRunDrain(&write, twfReleaseSessionWrite, &fixture.write_gate),
                   "the service lost its adapter write");
        twfRequire(pumpUntilWithin(allFinished, 5000) && transferDone() && fixture.received_at_finish[0] == 47 &&
                       fixture.service_finishes == 1 && fixture.app_finishes == 1 && ! fixture.wire_resumes[1],
                   "the service lost an accepted write, skipped Finish or interrupted ACKs");
        teardown();
    }

    // The adapter has accepted the write. Only its private socket drain
    // delays Finish, so neither direction has a pending Payload in WW.
    openPair(&fixture, kDefaultSettings);
    line_t        *line        = fixture.service_line;
    tunnel_drain_t write       = {0};
    fixture.service->fnFinishU = deferServiceFinish;
    sendBytes(0, 47);
    twfRequire(pumpUntilWithin(transferDone, 3000), "the service did not accept the reply");
    twfRequire(tunnelRetainDrain(fixture.service, line, &write), "could not retain service drain");
    tunnelHoldInput(fixture.service, line, true);
    twfRequire(! fixture.wire_read_paused[1], "the service paused carrier reads");
    fixture.hold_wire = true;
    sendBytes(1, 37);
    tunnelCloseAfterInput(fixture.service, line, true);
    twfRequire(tunnelFinishIsDeferred(fixture.service, line) && ! tunnelPayloadPending(line, true) &&
                   ! tunnelPayloadPending(line, false),
               "only the service socket drain should delay Finish");
    twfRequire(tunnelRunDrain(&write, completeServiceWrite, line), "service lost its socket drain");
    twfRequire(! fixture.wire_resumes[1] && ! fixture.wire_read_paused[1], "service EOF interrupted ACK input");
    fixture.hold_wire = false;
    twfRequire(pumpUntilWithin(allFinished, 5000) && transferDone() && fixture.app_finishes == 1 &&
                   fixture.service_finishes == 1 && ! fixture.wire_resumes[1],
               "service drain lost the last upload or repeated Finish");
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
        fixture.service->fnPayloadU = parkServiceWrite;
        sendBytes(0, action == kAbortCarrier ? 251 : kChunk);
        twfRequire(pumpUntilWithin(serviceParked, 3000), "the service did not park a terminal handoff");
        if (action == kAbortCarrier)
        {
            /* The entire small message is already in WW. Carrier
             * Abort must preserve this queued delivery. */
            twfRequire(! fixture.wire_read_paused[1], "the service paused carrier reads");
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
            twfReleasePayload(&fixture.write_gate);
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
        twfParkPayload(&fixture.write_gate, fixture.wire, fixture.transport, true);
        sendBytes(0, kChunk);
        twfRequire(pumpUntilWithin(wireParked, 3000), "the carrier did not park a datagram");
        twfReholdBeforeReplay(&fixture.write_gate);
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
            twfReleasePayload(&fixture.write_gate);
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

    wloop_t *loop = getWorkerLoop(0);
    twfRequire(twfComponentTimers(loop) == timers_at_start + 2, "expected a timer for each established session");
    quiescePairWorker();
    twfRequire(lineIsAlive(fixture.transport) && lineIsAlive(fixture.service_line),
               "early worker quiescence retired an established session before drain");
    tunnelNextUpstreamInit(fixture.wire, late);
    twfRequire(addresscontextGetTransportOffer(lineGetDestinationAddressContext(late)) ==
                       kAddressContextTransportBoth &&
                   ! lineTunnelIsAttached(late, fixture.server),
               "a quiesced server worker admitted a new carrier");

    requestPairStop();
    drainPairWorker();
    tunnelCloseFrom(fixture.wire, late);
    requireRetired(late, fixture.server, "a late Init survived worker drain");
    twfRequire(! lineIsAlive(fixture.transport) && ! lineIsAlive(fixture.service_line) && ! lineIsAlive(fixture.app) &&
                   ! lineIsAlive(fixture.carrier),
               "a session member survived worker drain");
    destroyPair();
}
