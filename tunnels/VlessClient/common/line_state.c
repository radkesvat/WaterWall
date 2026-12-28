#include "internal.h"

void vlessclientLinestateInitialize(vlessclient_lstate_t *ls, line_t *l)
{
    *ls = (vlessclient_lstate_t) {.line = l, .phase = kVlessClientPhaseIdle};
}

void vlessclientLinestateDestroy(vlessclient_lstate_t *ls)
{
    firstPayloadWindowCancel(&ls->first_payload);
    addresscontextReset(&ls->target_addr);
    lineZeroState(ls, sizeof(*ls));
}
