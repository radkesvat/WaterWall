#include "internal.h"

void httpproxyserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    hps_lstate_t  *ls = lineGetState(l, t);
    hps_session_t *s  = ls->session;
    assert(ls->child);
    if (! s)
    {
        /* Client Finish reached this detached child through another session. */
        hpsClearLineState(l, t);
        lineDestroy(l);
        return;
    }
    hpsRetain(s);
    if (s->phase == kHpsFallback && lineHasCloseLingerReason(l, kLineCloseLingerPeerWriteShutdown))
        lineRequestCloseLinger(s->client, kLineCloseLingerPeerWriteShutdown);
    hpsCloseChild(s, true); /* The owned child is logically dead before any client-side continuation. */
    s->child_eof = true;
    if (s->phase == kHpsFallback || s->phase == kHpsRelay)
    {
        hps_direction_state_t *up = &s->directions[kHpsUpstream];
        s->upload_stopped = true;
        hpsDiscardBuffer(s, &up->input);
        hpsDiscardBuffer(s, &up->output);
        hpsDiscardBuffer(s, &up->deferred);
        hpsDiscardBuffer(s, &up->incoming);
    }
    else if (s->phase == kHpsConnect)
        hpsFail(s, 502);
    hpsPump(s);
    hpsRelease(s);
}
