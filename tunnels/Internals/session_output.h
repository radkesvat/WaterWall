#pragma once

#include "wwapi.h"

/* A native session owns its datagrams and decoded records until handoff.
 * The two destinations are independent. The worker inventory owns the wake
 * records and cancels them before releasing either session or slot. */
typedef struct session_output_s
{
    tunnel_feedback_wait_t handoff[2];
    tunnel_feedback_wait_t resume_reads;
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

static inline void sessionOutputCancel(session_output_t *output)
{
    tunnelCancelFeedback(&output->handoff[false]);
    tunnelCancelFeedback(&output->handoff[true]);
    tunnelCancelFeedback(&output->resume_reads);
    if (wloopDeferPending(&output->continuation))
        discard wloopDeferCancel(output->continuation.loop, &output->continuation);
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
static inline bool sessionOutputReady(session_output_t *output, line_t *line, bool wire, bool paused, unsigned sent,
                                      const sbuf_t *terminal)
{
    if (line == NULL || ! lineCanStartWork(line, output->owner))
        return false;
    const bool upstream = wire == output->client;
    if (terminal != NULL)
        return ! tunnelNeighborPayloadBlocked(output->owner, line, upstream) &&
               tunnelNeighborPayloadFits(output->owner, line, upstream, terminal);
    if (! wire)
    {
        output->consumer_wait = paused;
        if (paused)
            return false;
    }
    tunnel_feedback_wait_t *handoff = &output->handoff[wire];
    if (tunnelFeedbackPending(handoff) || wloopDeferPending(&output->continuation))
        return false;
    if (tunnelDeliveryPending(line, upstream))
    {
        const bool waiting = tunnelAfterPayload(line, upstream, handoff, output->run, output->session);
        discard    waiting;
        return false;
    }
    if (sent >= kSessionOutputQuantum)
    {
        discard wloopDefer(getWorkerLoop(lineGetWID(line)), &output->continuation, output->run, output->session);
        return false;
    }
    return true;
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
