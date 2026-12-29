#pragma once

#include "fixtures/assertions.h"
#include "fixtures/payload_gate.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"
#include "wloop_internal.h"

static inline void twfReleaseSessionWrite(void *gate)
{
    twfReleasePayload(gate);
}

/* A writable notification can be followed by another hold before
 * the worker replays its first write. The producer must stay paused. */
static inline void twfReholdBeforeReplay(const twf_payload_gate_t *gate)
{
    wloop_t *loop = getWorkerLoop(lineGetWID(gate->line));
    wloopEnterOperation();
    tunnelReleaseInput(gate->receiver, gate->line, gate->upstream);
    twfRequire(tunnelInputReleasing(gate->receiver, gate->line, gate->upstream), "expected a pending input replay");
    tunnelHoldInput(gate->receiver, gate->line, gate->upstream);
    wloopLeaveOperation(loop);
}

/* Stand in for a live socket reader in paired session tests. A reader
 * samples at protected boundaries and can miss transient holds. The
 * fixture chooses the reader for the exact member in twfReaderProgress. */
typedef struct twf_session_reader_s
{
    bool upstream;
    bool stopped;
    void (*update)(tunnel_t *, line_t *, bool);
} twf_session_reader_t;

static void twfReaderProgress(tunnel_t *owner, line_t *line);

static inline void twfOpenReader(twf_session_reader_t *reader, tunnel_t *owner, line_t *line, bool up,
                                 void (*update)(tunnel_t *, line_t *, bool))
{
    *reader                   = (twf_session_reader_t) {.upstream = up, .update = update};
    owner->onProtocolProgress = twfReaderProgress;
    const bool waiting        = tunnelNotifyInit(owner, line, up, false);
    discard    waiting;
}

/* Interrupt a linked release after it has seen a writable consumer. The
 * second release runs before the next level check. No later traffic can
 * rescue a missed wake. Each exercise settles within a single operation. */
static struct
{
    line_t *line;
    bool    upstream, renewed;
} twf_linked_release;

static inline bool twfLinkedTurn(tunnel_t *owner, line_t *line)
{
    const bool up = twf_linked_release.upstream;
    if (twf_linked_release.line != line || ! tunnelNotified(owner, line, up, kNotifyTurn))
        return false;
    if (twf_linked_release.renewed)
    {
        twf_linked_release.line = NULL;
        tunnelReleaseInput(owner, line, up);
    }
    else
    {
        twf_linked_release.renewed = true;
        twfRequire(tunnelRequestTurn(owner, line, up, false), "second release was refused");
        tunnelHoldPressure(owner, line, up);
    }
    return true;
}

static inline void twfCheckReader(twf_session_reader_t *reader, tunnel_t *owner, line_t *line)
{
    const bool up = reader->upstream;
    if (! tunnelNotified(owner, line, up, kNotifyInit | kNotifyPressure) || ! tunnelCanSend(owner, line, up))
        return;
    const bool stopped = tunnelConsumerPaused(owner, line, up);
    if (! tunnelNotifyPressure(owner, line, up, false))
        return;
    if (stopped != reader->stopped)
    {
        reader->stopped = stopped;
        reader->update(owner, line, stopped);
    }
}

static inline void twfExerciseLinkedRelease(tunnel_t *owner, line_t *line, bool upstream)
{
    twf_linked_release.line     = line;
    twf_linked_release.upstream = upstream;
    twf_linked_release.renewed  = false;
    owner->onProtocolProgress   = twfReaderProgress;
    wloopEnterOperation();
    tunnelReleaseInput(owner, line, upstream);
    twfRequire(tunnelRequestTurn(owner, line, upstream, false), "renewal was refused");
    wloopLeaveOperation(getWorkerLoop(lineGetWID(line)));
    twfRequire(! twf_linked_release.line, "linked release did not settle");
}
