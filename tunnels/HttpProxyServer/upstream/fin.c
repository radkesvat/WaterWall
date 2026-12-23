#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_admission.h"

/* The upload pump waits for feedback from the child, so relay bytes accepted
 * in the same turn can still be held here. The child's Finish follows them.
 * A Pause only slows the producer, so it does not hold them back. */
static void submitRelaySuffix(hps_session_t *s)
{
    hps_direction_state_t *up = &s->directions[kHpsUpstream];
    if ((s->phase != kHpsRelay && s->phase != kHpsFallback) || ! s->child || s->child_initializing)
        return;
    sbuf_t **parts[] = {&up->output, &up->input, &up->deferred};
    for (unsigned i = 0; i < ARRAY_SIZE(parts); ++i)
    {
        sbuf_t *buf = *parts[i];
        if (! buf)
            continue;
        if (! tunnelPayloadFitsQueue(s->child, true, buf))
        {
            LOGW("HttpProxyServer: client closed with relay bytes that the upstream queue cannot hold");
            return;
        }
        *parts[i] = NULL;
        hpsDeliverPayload(s, kHpsUpstream, buf);
    }
}

void httpproxyserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    submitRelaySuffix(((hps_lstate_t *) lineGetState(l, t))->session);
    hpsCleanupClient(t, l);
}
