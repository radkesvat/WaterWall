#pragma once

#include "fixtures/assertions.h"
#include "wwapi.h"

/* Fixture receiver with finite capacity. The rule stays installed through
 * cancellation, so keep one gate per receiver and direction until teardown.
 * The selected line parks on actual delivery without pausing its producer.
 * If no payload reached admission, disarm before releasing the line. In
 * that case there is no parked head to cancel on retirement. */
typedef struct
{
    tunnel_payload_admission_t rule;
    tunnel_t                  *receiver;
    line_t                    *line;
    bool                       upstream;
} twf_payload_gate_t;

static inline tunnel_readiness_t twfPayloadGateUp(tunnel_t *t, line_t *line, const sbuf_t *buf,
                                                  tunnel_payload_plan_t *plan)
{
    discard                   buf;
    discard                   plan;
    const twf_payload_gate_t *gate = (const twf_payload_gate_t *) t->payloadAdmissionU;
    return gate->line == line ? kPayloadBlocked : kPayloadReady;
}

static inline tunnel_readiness_t twfPayloadGateDown(tunnel_t *t, line_t *line, const sbuf_t *buf,
                                                    tunnel_payload_plan_t *plan)
{
    discard                   buf;
    discard                   plan;
    const twf_payload_gate_t *gate = (const twf_payload_gate_t *) t->payloadAdmissionD;
    return gate->line == line ? kPayloadBlocked : kPayloadReady;
}

static inline void twfPayloadGateWait(tunnel_t *t, line_t *line, const tunnel_payload_plan_t *plan)
{
    // The test drives the capacity wake explicitly.
    discard t;
    discard line;
    discard plan;
}

static inline void twfPayloadGateCancel(const tunnel_payload_admission_t *rule, line_t *line)
{
    twf_payload_gate_t *gate = container_of(rule, twf_payload_gate_t, rule);
    // The next line on this receiver may reuse the retired line's address.
    if (gate->line == line && ! lineCanStartWork(line, gate->receiver))
        gate->line = NULL;
}

static inline void twfPayloadGateCancelUp(tunnel_t *t, line_t *line)
{
    twfPayloadGateCancel(t->payloadAdmissionU, line);
}

static inline void twfPayloadGateCancelDown(tunnel_t *t, line_t *line)
{
    twfPayloadGateCancel(t->payloadAdmissionD, line);
}

static inline void twfParkPayload(twf_payload_gate_t *gate, tunnel_t *receiver, line_t *line, bool upstream)
{
    const tunnel_payload_admission_t **slot = upstream ? &receiver->payloadAdmissionU : &receiver->payloadAdmissionD;
    twfRequire(! *slot || *slot == &gate->rule, "fixture gate would replace another admission rule");
    *gate = (twf_payload_gate_t) {.rule     = {.check  = upstream ? twfPayloadGateUp : twfPayloadGateDown,
                                               .park   = twfPayloadGateWait,
                                               .cancel = upstream ? twfPayloadGateCancelUp : twfPayloadGateCancelDown},
                                  .receiver = receiver,
                                  .line     = line,
                                  .upstream = upstream};
    *slot = &gate->rule;
}

static inline void twfReleasePayload(twf_payload_gate_t *gate)
{
    line_t *line = gate->line;
    twfRequire(line != NULL, "fixture gate was not armed");
    gate->line = NULL;
    tunnelWakePayload(gate->receiver, line, gate->upstream);
}
