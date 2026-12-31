#pragma once

#include "wwapi.h"

#include "net/tunnel_dispatch.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"
#include "session_output_result.h"

/* Staged datagrams and decoded records belong to the native session until
 * handoff. The two outputs can block independently. A KCP server carrier
 * can serve several sessions and has only one slot for their notifications. */
typedef struct session_output_s
{
    tunnel_wake_t    continuation;
    tunnel_t        *owner;
    line_t          *carrier; // Stable through native termination, even after the application detaches.
    bool             client, shared_carrier;
    bool             release_producer;
    bool             waiting_wire, waiting_plain;
} session_output_t;

enum
{
    kSessionOutputQuantum = 64
};

/* The client borrows the application line from prev, the server the carrier.
 * Bind Finish to the same side as Payload, including after the other side detaches. */
static inline void sessionBindFlow(tunnel_t *t, bool client, TunnelFlowRoutinePayload application_payload,
                                   TunnelFlowRoutineFinish application_finish, TunnelFlowRoutinePayload carrier_payload,
                                   TunnelFlowRoutineFinish carrier_finish)
{
    t->fnPayloadU = client ? application_payload : carrier_payload;
    t->fnFinishU  = client ? application_finish : carrier_finish;
    t->fnPayloadD = client ? carrier_payload : application_payload;
    t->fnFinishD  = client ? carrier_finish : application_finish;
}

static inline void sessionSendPayload(tunnel_t *t, line_t *line, bool upstream, sbuf_t *payload)
{
    if (upstream)
        tunnelNextUpstreamPayload(t, line, payload);
    else
        tunnelPrevDownstreamPayload(t, line, payload);
}

/* Timers and force-queued port wakes enter through the carrier. Application
 * and service callbacks already run in their own frame. Standalone engines
 * have neither line and call their own driver directly. */
static inline void sessionRunWake(const session_output_t *output, TunnelCallbackFn run, void *userdata)
{
    if (output)
        discard tunnelRunRoot(output->owner, output->carrier, run, userdata);
    else
        run(userdata);
}

static inline bool sessionAdmitDrive(tunnel_t *owner, line_t *carrier, line_t *application)
{
    return tunnelDispatchAdmitCallback(carrier, owner) &&
           (application == NULL || tunnelDispatchAdmitCallback(application, owner));
}

/* A replay or a native ACK can sample a level before its next notification.
 * Requesting pressure again moves the baseline to the level we act on. */
static inline bool sessionOutputLevel(tunnel_t *owner, line_t *line, bool upstream)
{
    if (! tunnelCanSend(owner, line, upstream))
        return false;
    const bool armed = tunnelNotifyPressure(owner, line, upstream, false);
    return armed && tunnelConsumerPaused(owner, line, upstream);
}

static inline bool sessionCarrierPaused(session_output_t *output, line_t *carrier)
{
    tunnel_t *owner = output->owner;
    // Refresh all siblings if a new service samples an unreported level.
    if (output->shared_carrier && tunnelPressureChanged(owner, carrier, false))
    {
        const bool armed = tunnelRequestTurn(owner, carrier, false, false);
        discard    armed;
    }
    return sessionOutputLevel(owner, carrier, output->client);
}

static inline void sessionLinkCarrier(session_output_t *output, line_t *carrier, line_t *application)
{
    if (sessionCarrierPaused(output, carrier))
        tunnelHoldPressure(output->owner, application, output->client);
}

static inline void sessionCancelMember(tunnel_t *owner, line_t *line)
{
    if (! line)
        return;
    const unsigned flags = kNotifyPressure | kNotifyDelivery | kNotifyTurn | kNotifyIdle | kNotifyReaderGone |
                           kNotifyInit | kNotifyWritable;
    tunnelCancelNotify(owner, line, true, flags);
    tunnelCancelNotify(owner, line, false, flags);
}

static inline void sessionOutputCancel(session_output_t *output, line_t *carrier, line_t *application)
{
    sessionCancelMember(output->owner, application);
    if (! output->shared_carrier)
        sessionCancelMember(output->owner, carrier);
    output->release_producer = false;
    output->waiting_plain = output->waiting_wire = false;
    tunnelWakeCancel(&output->continuation);
}

/* No transport can take more writes. Remove the gate's parked input before
 * requesting close. The application still receives earlier replies. */
static inline void sessionCloseDetachedApplication(tunnel_t *owner, line_t *application, bool client)
{
    lineRef(application);
    tunnelDiscardInput(owner, application, client);
    if (lineCanStartWork(application, owner))
        tunnelCloseFrom(owner, application);
    lineUnref(application);
}

/* A pending source release waits for runnable input on the source, then
 * for earlier handoffs and their replies on the destination. Never include
 * the source's parked input: it can depend on this very release. */
static inline bool sessionDeliverySettled(tunnel_t *owner, line_t *source, line_t *destination, bool upstream)
{
    bool armed;
    if (tunnelDispatchHasRunnableEntries(source))
        armed = tunnelNotifyIdle(owner, source, upstream, false);
    else if (tunnelDeliveryPending(destination, upstream))
        armed = tunnelNotifyDelivery(owner, destination, upstream, false);
    else
        return true;
    discard armed; // Stop and retirement own remaining work.
    return false;
}

/* Local pressure gates uploads. A carrier hold alone leaves in-flight
 * writes eligible. ACK input is on the other line and remains open. */
static inline void sessionUpdateProducer(session_output_t *output, line_t *carrier, line_t *application,
                                         bool local_hold)
{
    tunnel_t  *owner = output->owner;
    const bool up    = output->client;
    if (! application || ! carrier || ! lineCanStartWork(application, owner))
        return;
    output->release_producer = false;
    if (local_hold)
    {
        tunnelHoldInput(owner, application, up);
        return;
    }
    // Even after the producer seals its edge, earlier writes must drain.
    if (! tunnelCanSend(owner, application, ! up))
    {
        tunnelReleaseInput(owner, application, up);
        return;
    }
    const bool carrier_hold = sessionCarrierPaused(output, carrier);
    if (carrier_hold || tunnelInputHeld(owner, application, up))
        tunnelHoldPressure(owner, application, up);
    if (! carrier_hold)
    {
        output->release_producer = true;
        const bool armed         = tunnelRequestTurn(owner, application, up, false);
        discard    armed;
    }
}

static inline bool sessionRecheckProducer(session_output_t *output, line_t *line, line_t *carrier, line_t *application)
{
    if (! output->release_producer ||
        ! tunnelNotified(output->owner, line, output->client, kNotifyTurn | kNotifyDelivery | kNotifyIdle) ||
        ! sessionDeliverySettled(output->owner, application, carrier, output->client))
        return false;
    output->release_producer = false;
    return tunnelCanSend(output->owner, carrier, output->client) &&
           tunnelCanSend(output->owner, application, ! output->client) && ! sessionCarrierPaused(output, carrier);
}

static inline void sessionPairProgress(session_output_t *output, line_t *line, line_t *carrier, line_t *application,
                                       bool send_hold)
{
    tunnel_t      *owner = output->owner;
    const bool     up    = output->client;
    const unsigned flags = kNotifyPressure | (output->shared_carrier ? kNotifyTurn : 0);
    if (line == carrier && tunnelNotified(owner, line, up, flags))
        sessionUpdateProducer(output, carrier, application, send_hold);
    if (sessionRecheckProducer(output, line, carrier, application) && ! send_hold)
        tunnelReleaseInput(owner, application, up);
}

/* A blocked stream waits here, leaving the carrier available for ACKs.
 * A real pause also lets KCP close its receive window. A queued handoff
 * alone only postpones delivery until the dispatcher has settled it. */
static inline session_output_result_t sessionReaderOutputCheck(session_output_t *output, line_t *application, bool wire,
                                                               unsigned sent, bool terminal, void (*resume)(void *),
                                                               void *session)
{
    tunnel_t  *owner = output->owner;
    line_t    *line  = wire ? output->carrier : application;
    const bool up    = wire == output->client;
    if (! line || ! lineCanStartWork(line, owner))
        return kSessionOutputWait;
    if (! wire && tunnelStreamReaderGone(owner, line, up))
        return kSessionOutputDiscard;
    if (! tunnelCanSend(owner, line, up))
        return kSessionOutputWait;
    const bool paused = ! wire && tunnelConsumerPaused(owner, line, up);
    if (terminal)
        return paused ? kSessionOutputWait : kSessionOutputReady;

    // Sample pressure only on entry to the wait. Later datagrams must
    // not reset the baseline before the notification runs.
    if (wire ? output->waiting_wire : output->waiting_plain)
        return paused ? kSessionOutputPaused : kSessionOutputWait;
    if (paused || tunnelDeliveryPending(line, up))
    {
        if (wire)
            output->waiting_wire = true;
        else
        {
            output->waiting_plain = true;
            const bool pressure   = tunnelNotifyPressure(owner, line, up, false);
            const bool gone       = tunnelNotifyReaderGone(owner, line, up, false);
            discard    pressure;
            discard    gone;
        }
        if (paused)
            return kSessionOutputPaused;
        const bool armed = tunnelNotifyDelivery(owner, line, up, false);
        discard    armed;
        return kSessionOutputWait;
    }
    if (tunnelWakePending(&output->continuation))
        return kSessionOutputWait;
    if (sent >= kSessionOutputQuantum)
    {
        discard tunnelDefer(owner, output->carrier, &output->continuation, kTunnelWakeOrdinary, resume, session);
        return kSessionOutputWait;
    }
    return kSessionOutputReady;
}

/* Recheck each output independently. A sibling on a shared carrier may
 * already have submitted its next datagram in the same notification. */
static inline bool sessionReaderOutputReady(session_output_t *output, line_t *application)
{
    bool      ready   = false;
    tunnel_t *owner   = output->owner;
    line_t   *carrier = output->carrier;
    if (output->waiting_wire)
    {
        if (tunnelDeliveryPending(carrier, output->client))
        {
            const bool armed = tunnelNotifyDelivery(owner, carrier, output->client, false);
            discard    armed;
        }
        else
        {
            output->waiting_wire = false;
            ready                = true;
        }
    }
    const bool     up    = ! output->client;
    const unsigned flags = kNotifyPressure | kNotifyDelivery | kNotifyReaderGone;
    if (! output->waiting_plain || ! application || ! tunnelNotified(owner, application, up, flags))
        return ready;
    output->waiting_plain = false;
    tunnelCancelNotify(owner, application, up, flags);
    return true;
}

/* After carrier Finish only the carrier's protected drain may advance the
 * receive cursor. Reader departure also wakes that drain independently. */
static inline bool sessionAwaitReceive(session_output_t *output, line_t *carrier, line_t *application)
{
    tunnel_t *owner = output->owner;
    bool      up    = ! output->client;
    if (tunnelConsumerPaused(owner, application, up))
        return tunnelNotifyPressure(owner, application, up, false);
    if (tunnelDeliveryPending(application, up))
        return tunnelNotifyDelivery(owner, application, up, false);
    return tunnelRequestTurn(owner, carrier, up, true);
}

static inline bool sessionBeginReceive(session_output_t *output, line_t *carrier, line_t *application)
{
    tunnel_t *owner = output->owner;
    sessionOutputCancel(output, carrier, application);
    tunnelDeferFinish(owner, carrier);
    tunnelDiscardInput(owner, application, output->client);
    tunnelHoldInput(owner, application, output->client);
    return tunnelNotifyReaderGone(owner, application, ! output->client, false) &&
           sessionAwaitReceive(output, carrier, application);
}
