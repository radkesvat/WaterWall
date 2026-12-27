#include "internal.h"

void trojanclientLinestateInitialize(trojanclient_lstate_t *ls, line_t *l)
{
    *ls = (trojanclient_lstate_t) {.line = l, .phase = kTrojanClientPhaseIdle};
    bufferreaderInit(&ls->reader, lineGetBufferPool(l), ls->header, sizeof(ls->header));
}

void trojanclientLinestateDestroy(trojanclient_lstate_t *ls)
{
    tunnelCancelFeedback(&ls->input_ready);
    tunnelCancelFeedback(&ls->input_hold.release);
    if (wloopDeferPending(&ls->input_wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->input_wake);
    tunnelCancelFeedback(&ls->due_wake);
    firstPayloadWindowCancel(&ls->first_payload);
    addresscontextReset(&ls->target_addr);
    bufferreaderDestroy(&ls->reader);
    lineZeroState(ls, sizeof(*ls));
}
