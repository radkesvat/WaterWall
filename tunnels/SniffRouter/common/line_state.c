#include "structure.h"

void sniffrouterLinestateInitialize(sniffrouter_lstate_t *ls)
{
    *ls = (sniffrouter_lstate_t) {.route_kind = kSniffRouteUndecided};
    routerinputInit(&ls->input);
}

void sniffrouterLinestateDestroy(sniffrouter_lstate_t *ls)
{
    wtimerDeleteAndClear(&ls->sniff_timer);
    routerinputDestroy(&ls->input);
    lineZeroState(ls, sizeof(*ls));
}

void sniffrouterCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard reason;
    sniffrouterLinestateDestroy(lineGetState(l, t));
}
