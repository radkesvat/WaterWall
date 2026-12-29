#include "internal.h"

void trojanclientLinestateInitialize(trojanclient_lstate_t *ls, line_t *l)
{
    *ls = (trojanclient_lstate_t) {.line = l, .phase = kTrojanClientPhaseIdle};
}

void trojanclientLinestateDestroy(trojanclient_lstate_t *ls)
{
    firstPayloadWindowCancel(&ls->first_payload);
    addresscontextReset(&ls->target_addr);
    lineZeroState(ls, sizeof(*ls));
}
