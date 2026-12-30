#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_startup.h"

static void timeout(void *context)
{
    hps_session_t *s = context;
    // A terminal callback in this same batch can start ordered close
    // before Finish reaches the proxy. Its deadline now bounds the reply.
    if (s->phase == kHpsError && s->line->close_deadline_ms)
        return;
    const hps_direction_state_t *up    = &s->directions[kHpsUpstream];
    const hps_direction_state_t *down  = &s->directions[kHpsDownstream];
    uint64_t now   = hpsNowMs(s);
    unsigned error = 0;
    if (up->header_at && now - up->header_at >= hpsSettings(s)->header_timeout)
    {
        LOGW("HttpProxyServer: rejecting request: header deadline expired (elapsed_ms=%" PRIu64 ", timeout_ms=%u)",
             now - up->header_at,
             hpsSettings(s)->header_timeout);
        error = 408;
    }
    else if (down->header_at && now - down->header_at >= hpsSettings(s)->header_timeout)
    {
        LOGW("HttpProxyServer: closing exchange: response header deadline expired (elapsed_ms=%" PRIu64
             ", timeout_ms=%u)",
             now - down->header_at,
             hpsSettings(s)->header_timeout);
        error = 504;
    }
    else if (s->connect_at && now - s->connect_at >= hpsSettings(s)->connect_timeout)
    {
        LOGW("HttpProxyServer: closing exchange: connect deadline expired (elapsed_ms=%" PRIu64 ", timeout_ms=%u)",
             now - s->connect_at,
             hpsSettings(s)->connect_timeout);
        error = 504;
    }
    else if (now - s->progress_at >= hpsSettings(s)->idle_timeout)
    {
        if (s->phase == kHpsRequest && ! tunnelInputHasItem(s->t, s->line, true))
            s->phase = kHpsClosed;
        else
        {
            LOGW("HttpProxyServer: closing exchange: idle deadline expired (elapsed_ms=%" PRIu64 ", timeout_ms=%u)",
                 now - s->progress_at,
                 hpsSettings(s)->idle_timeout);
            error = 504;
        }
    }
    if (error)
        hpsFail(s, error);
    if (error || s->phase == kHpsClosed)
        hpsSchedulePump(s);
}

void httpproxyserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }

    hps_tstate_t *ts = tunnelGetState(t);
    hps_session_t *s  = lineGetState(l, t);
    s->t              = t;
    s->line           = l;
    s->progress_at = hpsNowMs(s);
    uint32_t interval = min(1000, min(ts->header_timeout, min(ts->connect_timeout, ts->idle_timeout)));
    if (! tunnelTimerArm(t, l, &s->timer, interval, true, kTunnelWakeOrdinary, timeout, s))
        tunnelCloseFrom(t, l);
}
