#include "internal.h"

void trojanclientLinestateDestroy(trojanclient_lstate_t *ls)
{
    firstPayloadWindowCancel(&ls->first_payload);
    addresscontextReset(&ls->target_addr);
    lineZeroState(ls, sizeof(*ls));
}
