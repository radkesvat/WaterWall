#pragma once

#include "fixtures/assertions.h"
#include "net/tunnel_progress.h"
#include "wwapi.h"

/* Exercise an attached receiver's explicit hold. This pauses its producer
 * immediately. Only release while the fixture still owns a live receiver.
 * Retirement clears the hold and never calls back into fixture storage. */
typedef struct
{
    tunnel_t *receiver;
    line_t   *line;
    bool      upstream;
} twf_payload_gate_t;

static inline void twfParkPayload(twf_payload_gate_t *gate, tunnel_t *receiver, line_t *line, bool upstream)
{
    twfRequire(! line->is_packet_line && lineTunnelIsAttached(line, receiver) && tunnelIsEnabledForLine(receiver, line),
               "fixture hold requires an attached normal receiver");
    *gate = (twf_payload_gate_t) {.receiver = receiver, .line = line, .upstream = upstream};
    tunnelHoldInput(receiver, line, upstream);
}

static inline void twfReleasePayload(twf_payload_gate_t *gate)
{
    const twf_payload_gate_t held = *gate;
    twfRequire(held.line && lineTunnelIsAttached(held.line, held.receiver), "fixture receiver has no live hold");
    *gate = (twf_payload_gate_t) {0};
    tunnelReleaseInput(held.receiver, held.line, held.upstream);
}

/* A fixture writer becomes busy on the first handoff and returns the
 * whole write to its own input. Use only with a single outstanding
 * write, so requeuing it cannot let a later write pass it. */
static inline input_result_t twfParkCurrentWrite(twf_payload_gate_t *gate, tunnel_t *receiver, line_t *line, bool up,
                                                 input_t *input)
{
    twfRequire(! tunnelReceiverPayloadPending(receiver, line, up), "another write would pass the current handoff");
    twfParkPayload(gate, receiver, line, up);
    if (up)
        tunnelUpstreamPayload(receiver, line, inputTake(input));
    else
        tunnelDownstreamPayload(receiver, line, inputTake(input));
    return kInputReady;
}

typedef struct
{
    twf_payload_gate_t *gate;
    tunnel_t           *receiver;
    line_t             *line;
    bool                upstream;
    TunnelDrainFn       submit;
    void               *context;
} twf_busy_submission_t;

static inline void twfRunBusySubmission(void *userdata)
{
    const twf_busy_submission_t *job = userdata;
    job->submit(job->context);
    if (job->gate)
    {
        twfRequire(lineCanStartWork(job->line, job->receiver) &&
                       tunnelReceiverPayloadPending(job->receiver, job->line, job->upstream),
                   "busy receiver expected an in-flight handoff");
        twfParkPayload(job->gate, job->receiver, job->line, job->upstream);
    }
}

/* Run outside any traversal. The real receiver is on the callback stack,
 * so a handoff to it queues even while the sender has permission to write.
 * Optionally hold the queued input before the receiver returns. */
static inline void twfSubmitWhileBusy(twf_payload_gate_t *gate, tunnel_t *receiver, line_t *line, bool upstream,
                                      TunnelDrainFn run_submission, void *context)
{
    twf_busy_submission_t job  = {gate, receiver, line, upstream, run_submission, context};
    tunnel_drain_t        turn = {0};
    twfRequire(tunnelRetainDrain(receiver, line, &turn), "could not retain receiver turn");
    twfRequire(tunnelRunDrain(&turn, twfRunBusySubmission, &job), "busy receiver turn was not admitted");
}
