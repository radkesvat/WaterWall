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
    bool             release_producer, release_reads;
    bool             waiting_wire, waiting_plain;
} session_output_t;

enum
{
    kSessionOutputQuantum = 64
};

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
    output->release_producer = output->release_reads = false;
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

/* The reader can depart behind a parked reply while the last uploads
 * still need ACKs. Reader loss and delivery can wake either receive job. */
static inline void sessionWatchReader(session_output_t *output, line_t *application)
{
    const bool armed = tunnelNotifyReaderGone(output->owner, application, ! output->client, false);
    discard    armed;
}

static inline void sessionOutputAllowReads(session_output_t *output, line_t *application)
{
    output->release_reads = true;
    sessionWatchReader(output, application);
    const bool armed = tunnelRequestTurn(output->owner, application, ! output->client, false);
    discard    armed;
}

static inline bool sessionCanResumeCarrier(tunnel_t *owner, line_t *carrier, line_t *application, bool client)
{
    if (! carrier || ! application || ! lineCanStartWork(carrier, owner) || ! tunnelCanSend(owner, carrier, client))
        return false;
    const bool open = tunnelCanSend(owner, application, ! client);
    return lineCanStartWork(application, owner) && (open || tunnelReceiverPayloadPending(owner, application, client) ||
                                                    tunnelPayloadPending(application, ! client));
}

static inline bool sessionRecheckReads(session_output_t *output, line_t *line, line_t *carrier, line_t *application)
{
    if (! output->release_reads ||
        ! tunnelNotified(
            output->owner, line, ! output->client, kNotifyTurn | kNotifyIdle | kNotifyDelivery | kNotifyReaderGone))
        return false;
    tunnel_t  *t    = output->owner;
    const bool up   = ! output->client;
    const bool gone = tunnelStreamReaderGone(t, application, up);
    if (! gone && ! sessionDeliverySettled(t, carrier, application, up))
        return false;
    output->release_reads = false;
    if (! output->waiting_plain)
        tunnelCancelNotify(t, application, up, kNotifyReaderGone);
    return gone || ! sessionOutputLevel(t, application, up);
}

/* ENet and GNS pair one carrier with one application. KCP services
 * instead contribute individual holds to a shared carrier. */
static inline void sessionReadLevel(session_output_t *output, line_t *carrier, line_t *application, bool *read_hold)
{
    const bool up = ! output->client;
    if (sessionOutputLevel(output->owner, application, up))
    {
        output->release_reads = false;
        *read_hold            = true;
        tunnelHoldPressure(output->owner, carrier, up);
    }
    else if (*read_hold)
        sessionOutputAllowReads(output, application);
}

static inline void sessionPairProgress(session_output_t *output, line_t *line, line_t *carrier, line_t *application,
                                       bool send_hold, bool *read_hold)
{
    tunnel_t  *owner = output->owner;
    const bool up    = output->client;
    if (line == application && tunnelNotified(owner, line, ! up, kNotifyPressure))
        sessionReadLevel(output, carrier, application, read_hold);
    if (line == carrier && tunnelNotified(owner, line, up, kNotifyPressure))
        sessionUpdateProducer(output, carrier, application, send_hold);
    if (sessionRecheckProducer(output, line, carrier, application) && ! send_hold)
        tunnelReleaseInput(owner, application, up);
    if (sessionRecheckReads(output, line, carrier, application))
    {
        // A sealed application can still be draining a socket write
        // outside WW. Keep its hold for Finish to release on detach.
        const bool resume = sessionCanResumeCarrier(owner, carrier, application, up);
        if (resume || tunnelOutputSealed(owner, carrier, up))
            *read_hold = false;
        if (resume)
            tunnelReleaseInput(owner, carrier, ! up);
    }
}

/* Check after the application has admitted a complete native message.
 * KCP can hand off the first record from an admitted datagram. Its suffix
 * and all other stream queues must respect the current reader level. */
static inline session_output_result_t sessionOutputCheck(session_output_t *output, line_t *line, bool wire, bool paused,
                                                         unsigned sent, bool terminal, bool backlog,
                                                         void (*resume)(void *), void *session)
{
    if (! line || ! lineCanStartWork(line, output->owner))
        return kSessionOutputWait;
    const bool upstream = wire == output->client;
    const bool open     = tunnelCanSend(output->owner, line, upstream);
    if (! wire && lineCanStartWork(line, output->owner) && tunnelStreamReaderGone(output->owner, line, upstream))
        return kSessionOutputDiscard;
    if (! open)
        return kSessionOutputWait;
    const bool held = ! wire && backlog && tunnelConsumerPaused(output->owner, line, upstream);
    if (terminal)
        return wire || (! paused && ! held) ? kSessionOutputReady : kSessionOutputWait;
    if (! wire && (held || paused))
    {
        // The driver can observe a transient pause before its mapping runs.
        // Recheck once in case it clears without a pressure notification.
        if (! paused && ! output->waiting_plain)
        {
            const bool armed = tunnelRequestTurn(output->owner, line, upstream, false);
            discard    armed;
        }
        output->waiting_plain = true;
        sessionWatchReader(output, line);
        return kSessionOutputWait;
    }
    if ((wire ? output->waiting_wire : output->waiting_plain) || tunnelWakePending(&output->continuation))
        return kSessionOutputWait;
    if (tunnelDeliveryPending(line, upstream))
    {
        if (wire)
            output->waiting_wire = true;
        else
        {
            output->waiting_plain = true;
            sessionWatchReader(output, line);
        }
        const bool armed = tunnelNotifyDelivery(output->owner, line, upstream, false);
        discard    armed;
        return kSessionOutputWait;
    }
    if (sent >= kSessionOutputQuantum)
    {
        discard tunnelDefer(
            output->owner, output->carrier, &output->continuation, kTunnelWakeOrdinary, resume, session);
        return kSessionOutputWait;
    }
    return kSessionOutputReady;
}

/* A notification can cover both a producer release and a private suffix.
 * Recheck each output, including a sibling's new handoff on a shared wire. */
static inline bool sessionOutputReady(session_output_t *output, line_t *carrier, line_t *application, bool read_hold)
{
    bool ready = false;
    if (output->waiting_wire && carrier)
    {
        if (tunnelDeliveryPending(carrier, output->client))
        {
            const bool armed = tunnelNotifyDelivery(output->owner, carrier, output->client, false);
            discard    armed;
        }
        else
        {
            output->waiting_wire = false;
            ready                = true;
        }
    }
    if (output->waiting_plain && application)
    {
        const bool up   = ! output->client;
        const bool gone = tunnelStreamReaderGone(output->owner, application, up);
        if (! gone && tunnelDeliveryPending(application, up))
        {
            const bool armed = tunnelNotifyDelivery(output->owner, application, up, false);
            discard    armed;
        }
        else if (gone || (! read_hold && ! tunnelConsumerPaused(output->owner, application, up)))
        {
            output->waiting_plain = false;
            if (! output->release_reads)
                tunnelCancelNotify(output->owner, application, up, kNotifyReaderGone);
            ready = true;
        }
    }
    return ready;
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
