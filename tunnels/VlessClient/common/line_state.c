#include "internal.h"

void vlessclientLinestateInitialize(vlessclient_lstate_t *ls, line_t *l)
{
    *ls = (vlessclient_lstate_t) {.line = l, .phase = kVlessClientPhaseIdle};
    bufferreaderInit(&ls->reader, lineGetBufferPool(l), ls->header, sizeof(ls->header));
}

void vlessclientLinestateDestroy(vlessclient_lstate_t *ls)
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
