#include "internal.h"

void hpsRetain(hps_session_t *s)
{
    ++s->references;
}

void hpsRelease(hps_session_t *s)
{
    if (--s->references == 0)
    {
        assert(s->phase == kHpsClosed);
        lineUnref(s->client);
        memoryZero(s->credentials, sizeof(s->credentials));
        memoryFree(s);
    }
}

void hpsDetachTimer(hps_session_t *s)
{
    tunnelCancelFeedback(&s->child_ready);
    for (unsigned d = 0; d < 2; ++d)
        tunnelCancelFeedback(&s->directions[d].writable);
    if (wloopDeferPending(&s->wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &s->wake);
    if (! s->timer)
        return;
    hps_worker_t *w = &hpsSettings(s)->workers[lineGetWID(s->client)];
    if (s->timer_prev)
        s->timer_prev->timer_next = s->timer_next;
    else
        w->timers = s->timer_next;
    if (s->timer_next)
        s->timer_next->timer_prev = s->timer_prev;
    wtimer_t *timer = s->timer;
    s->timer        = NULL;
    s->timer_prev = s->timer_next = NULL;
    weventSetUserData(timer, NULL);
    wtimerDelete(timer);
}

/* Stop using this branch before requesting cleanup. A replaced child can
 * still receive older feedback or Finish before its close is delivered. */
static void detachChild(hps_session_t *s)
{
    tunnelCancelFeedback(&s->child_ready);
    tunnelCancelFeedback(&s->directions[kHpsUpstream].writable);
    s->child_entry                            = NULL;
    s->child                                  = NULL;
    s->child_established                      = false;
    s->child_init_pending                     = false;
    s->child_initializing                     = false;
    s->connect_at                             = 0;
    s->directions[kHpsUpstream].paused        = false;
    s->directions[kHpsDownstream].read_paused = false;
}

void hpsCleanupChild(tunnel_t *t, line_t *l)
{
    hps_lstate_t  *ls = lineGetState(l, t);
    hps_session_t *s  = ls->session;
    assert(ls->child);
    if (s->child == l)
        detachChild(s);
    hps_worker_t *w = &hpsSettings(s)->workers[lineGetWID(l)];
    if (ls->prev)
        ls->prev->next = ls->next;
    else
        w->children = ls->next;
    if (ls->next)
        ls->next->prev = ls->prev;
    lineZeroState(ls, sizeof(*ls));
    hpsRelease(s);
}

void hpsCloseChild(hps_session_t *s)
{
    line_t *child = s->child;
    if (child == NULL)
        return;
    detachChild(s);
    tunnelCloseFrom(s->t, child, hpsCleanupChild);
}

void hpsCleanupClient(tunnel_t *t, line_t *l)
{
    hps_lstate_t  *ls = lineGetState(l, t);
    hps_session_t *s  = ls->session;
    assert(! ls->child);
    s->phase = kHpsClosed;
    hpsDetachTimer(s);
    hpsCloseChild(s);
    for (unsigned i = 0; i < 2; ++i)
    {
        hps_direction_state_t *dir = &s->directions[i];
        hpsDiscardBuffer(s, &dir->input);
        hpsDiscardBuffer(s, &dir->output);
        hpsDiscardBuffer(s, &dir->deferred);
        hpsDiscardBuffer(s, &dir->incoming);
        hpsClearHeader(s, i);
    }
    lineZeroState(ls, sizeof(*ls));
    hpsRelease(s);
}

void hpsClose(hps_session_t *s)
{
    if (s->phase == kHpsClosed)
        return;
    s->phase = kHpsClosed;
    /* Close admission on both sides. Client cleanup requests the sibling
     * retirement, including if a received client Finish wins this race. */
    tunnelCloseFrom(s->t, s->client, hpsCleanupClient);
}

void hpsCreateChild(hps_session_t *s, const char *username, const char *password)
{
    line_t       *l  = lineCreateForTunnel(s->t, lineGetWID(s->client));
    hps_lstate_t *ls = lineGetState(l, s->t);
    *ls              = (hps_lstate_t) {.session = s, .line = l, .child = true};
    hpsRetain(s); /* This slot keeps the session through queued retirement. */
    hps_worker_t *w  = &hpsSettings(s)->workers[lineGetWID(l)];
    ls->next         = w->children;
    if (ls->next)
        ls->next->prev = ls;
    w->children    = ls;
    s->child       = l;
    s->child_eof   = false;
    lineCopyIngressContext(l, s->client);
    address_context_t *dest = lineGetDestinationAddressContext(l);
    if (s->phase == kHpsFallback)
    {
        s->child_entry = hpsSettings(s)->fallback;
        lineMarkFallback(l);
    }
    else
    {
        s->child_entry = s->t->next;
        if (s->auth_mode == kHpsAuthLocal)
            lineAddAuthenticatedCredentials(l, username, password);
        else if (s->auth_mode == kHpsAuthTracked)
        {
            lineAddUser(l, &s->identity, username, password);
        }
        if (s->authority.literal)
            addresscontextSetIp(dest, &s->authority.ip);
        else
            addresscontextDomainSetByString(dest, s->authority.host);
        addresscontextSetPort(dest, s->authority.port);
    }
    addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
    if (s->phase == kHpsExchange)
        linePreferOrdinaryReadDownstream(l);
    /* One service turn owns both Init and the first outbound handoff.
     * The selected callable entry includes any private predecessor. */
    s->child_init_pending = true;
    s->child_initializing = true;
    hpsSchedulePump(s);
}
