#include "internal.h"

void hpsCleanupLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard        reason;
    hps_session_t *s = lineGetState(l, t);
    /* WW has revoked all waits, even if Init refused the transport
     * before installing the session's tunnel and line pointers. */
    hpsClearDirection(s, kHpsUpstream);
    hpsClearDirection(s, kHpsDownstream);
    hpClearTrailerNames(&s->trailer_names);
    lineZeroState(s, sizeof(*s));
}
