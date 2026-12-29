#include "internal.h"


void hpsCleanupLine(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard        reason;
    hps_session_t *s = lineGetState(l, t);
    hpsClearDirection(s, kHpsUpstream);
    hpsClearDirection(s, kHpsDownstream);
    lineZeroState(s, sizeof(*s));
}
