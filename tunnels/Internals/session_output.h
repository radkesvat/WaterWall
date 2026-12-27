#pragma once

#include "wwapi.h"

#include "net/tunnel_dispatch.h"
#include "session_output_result.h"

/* A native session owns its datagrams and decoded records until handoff.
 * The two destinations are independent. The worker inventory owns the wake
 * records and cancels them before releasing either session or slot. */
typedef struct session_output_s
{
    tunnel_feedback_wait_t handoff[2];
    tunnel_feedback_wait_t resume_reads;
    tunnel_feedback_wait_t reader_gone;
    wloop_deferred_t       continuation;
    tunnel_t              *owner;
    void (*run)(void *);
    void *session;
    bool  client;
    bool  consumer_wait;
} session_output_t;

enum
{
    kSessionOutputQuantum = 64
};

/* A timer or carrier ACK can wake a session while application Finish
 * waits behind a blocked write. Check both links once on entry. Before
 * service creation and after application detach only the carrier remains. */
static inline bool sessionAdmitDrive(tunnel_t *owner, line_t *carrier, line_t *application)
{
    return tunnelDispatchAdmitCallback(carrier, owner) &&
           (application == NULL || tunnelDispatchAdmitCallback(application, owner));
}

static inline void sessionOutputCancel(session_output_t *output)
{
    tunnelCancelFeedback(&output->handoff[false]);
    tunnelCancelFeedback(&output->handoff[true]);
    tunnelCancelFeedback(&output->resume_reads);
    tunnelCancelFeedback(&output->reader_gone);
    if (wloopDeferPending(&output->continuation))
        discard wloopDeferCancel(output->continuation.loop, &output->continuation);
}

/* Only after detachment. No transport can take more writes or reopen
 * the gate. Cancel its queued input without committing those handoffs.
 * The application still receives earlier replies in the other direction. */
static inline void sessionCloseDetachedApplication(tunnel_t *owner, line_t *application, bool client)
{
    // At an independent teardown root the discard can run a parked Finish.
    lineRef(application);
    tunnelDiscardInput(owner, application, client);
    if (lineCanStartWork(application, owner))
        tunnelCloseFrom(owner, application);
    lineUnref(application);
}

/* Local session backlog stops application input even if a carrier
 * signal already holds the producer. Keep the datagram reader open for
 * acknowledgements. A relayed carrier Pause alone needs no local gate. */
static inline void sessionGateProducer(tunnel_t *owner, line_t *application, bool client, bool blocked)
{
    if (! application || ! lineCanStartWork(application, owner) ||
        tunnelInputBlocked(owner, application, client) == blocked)
        return;
    if (client)
        (blocked ? tunnelBlockUpstreamPayload : tunnelUnblockUpstreamPayload)(owner, application);
    else
        (blocked ? tunnelBlockDownstreamPayload : tunnelUnblockDownstreamPayload)(owner, application);
}

static inline bool sessionOutputCanResume(session_output_t *output, line_t *carrier, line_t *application)
{
    tunnel_t *owner = output->owner;
    return carrier && application && lineCanStartWork(carrier, owner) && lineCanStartWork(application, owner) &&
           tunnelCanSend(owner, carrier, output->client) && tunnelCanSend(owner, application, ! output->client);
}

/* A departing application can leave accepted writes behind our own
 * send gate. Its local pressure withdrawal must let carrier ACKs in
 * before Finish can reach the session. With no such suffix the normal
 * detach path releases the read hold. Never restart that producer. */
static inline bool sessionCanResumeCarrier(tunnel_t *owner, line_t *carrier, line_t *application, bool client)
{
    if (! carrier || ! application || ! lineCanStartWork(carrier, owner) || ! tunnelCanSend(owner, carrier, client))
        return false;
    const bool open = tunnelCanSend(owner, application, ! client);
    return lineCanStartWork(application, owner) && (open || tunnelReceiverPayloadPending(owner, application, client));
}

static inline void sessionOutputAllowReads(session_output_t *output, line_t *carrier, line_t *application,
                                           void (*run)(void *), void *user)
{
    const bool waiting =
        tunnelAfterLinkedPayload(carrier, application, ! output->client, &output->resume_reads, run, user);
    discard waiting;
}

/* The protocol limits each record to one ordinary pool buffer. An empty
 * direction always fits one, including routing metadata for a datagram.
 * Pending work is tried again after delivery and its feedback, never by
 * polling. A terminal batch has only this call and keeps no wake. */
static inline session_output_result_t sessionOutputCheck(session_output_t *output, line_t *line, bool wire, bool paused,
                                                         unsigned sent, bool terminal)
{
    if (line == NULL || ! lineCanStartWork(line, output->owner))
        return kSessionOutputWait;
    const bool upstream = wire == output->client;
    if (! tunnelCanSend(output->owner, line, upstream))
    {
        // Finish can wait behind a final write that needs ACKs from this
        // very input. Only the sealed application edge makes DATA obsolete.
        // Expiry in tunnelCanSend revokes work instead.
        if (! wire && lineCanStartWork(line, output->owner) && tunnelOutputSealed(output->owner, line, upstream))
            return kSessionOutputDiscard;
        return kSessionOutputWait;
    }
    if (terminal)
    {
        // WW queues a terminal batch in order even when a receiver gate
        // is closed. Explicit pressure still forbids a new stream handoff.
        return wire || ! paused ? kSessionOutputReady : kSessionOutputWait;
    }
    if (! wire)
    {
        output->consumer_wait = paused;
        if (paused)
            return kSessionOutputWait;
    }
    tunnel_feedback_wait_t *handoff = &output->handoff[wire];
    if (tunnelFeedbackPending(handoff) || wloopDeferPending(&output->continuation))
        return kSessionOutputWait;
    if (tunnelDeliveryPending(line, upstream))
    {
        const bool waiting = tunnelAfterPayload(line, upstream, handoff, output->run, output->session);
        discard    waiting;
        return kSessionOutputWait;
    }
    if (sent >= kSessionOutputQuantum)
    {
        discard wloopDefer(getWorkerLoop(lineGetWID(line)), &output->continuation, output->run, output->session);
        return kSessionOutputWait;
    }
    return kSessionOutputReady;
}

static inline void sessionOutputResume(session_output_t *output, line_t *application)
{
    if (output->consumer_wait)
    {
        output->consumer_wait = false;
        const bool waiting =
            tunnelAfterPayload(application, ! output->client, &output->handoff[false], output->run, output->session);
        discard waiting;
    }
}

static inline bool sessionReleaseCarrierReads(session_output_t *output, line_t *carrier, line_t *application,
                                              bool *paused)
{
    // The carrier can seal its edge before Finish reaches the session.
    // Remember Resume for the receive drain even if reads cannot restart.
    if (tunnelOutputSealed(output->owner, carrier, output->client))
    {
        *paused = false;
        return false;
    }
    if (! sessionCanResumeCarrier(output->owner, carrier, application, output->client))
        return false;
    *paused = false;
    sessionOutputResume(output, application);
    return true;
}

/* A finished carrier cannot send or restart reads. Its deferred slot owns
 * the private receive suffix until the live application accepts it. The
 * application can close behind a parked write without ever sending Resume. */
static inline bool sessionAwaitReceive(session_output_t *output, line_t *carrier, line_t *application, bool paused,
                                       TunnelFeedbackFn run, void *user)
{
    return paused ||
           tunnelAfterLinkedPayloadFor(
               output->owner, carrier, application, ! output->client, true, &output->handoff[false], run, user);
}

static inline bool sessionBeginReceive(session_output_t *output, line_t *carrier, line_t *application, bool *paused,
                                       TunnelFeedbackFn run, void *user)
{
    tunnel_t *owner = output->owner;
    // Resume may already have arrived and be waiting for an earlier
    // handoff. Preserve its effect when canceling the carrier read wake.
    if (tunnelFeedbackPending(&output->resume_reads))
        *paused = false;
    sessionOutputCancel(output);
    tunnelDeferFinish(owner, carrier);
    tunnelDiscardInput(owner, application, output->client);
    sessionGateProducer(owner, application, output->client, true);
    return tunnelDecide(owner,
                        application,
                        ! output->client,
                        kTunnelDecisionStreamReaderGone,
                        false,
                        &output->reader_gone,
                        run,
                        user) &&
           sessionAwaitReceive(output, carrier, application, *paused, run, user);
}
