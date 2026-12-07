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

void hpsClearLineState(line_t *l, tunnel_t *t)
{
    memoryZeroAligned32(lineGetState(l, t), tunnelGetCorrectAlignedLineStateSize(sizeof(hps_lstate_t)));
}

void hpsDetachTimer(hps_session_t *s)
{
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

static line_t *detachChild(hps_session_t *s)
{
    line_t *child = s->child;
    if (! child)
        return NULL;
    hps_lstate_t *ls               = lineGetState(child, s->t);
    hps_worker_t *w                = &hpsSettings(s)->workers[lineGetWID(child)];
    s->child_entry                 = NULL;
    s->child                       = NULL;
    s->child_established           = false;
    s->connect_at                  = 0;

    s->directions[kHpsUpstream].paused        = false;
    s->directions[kHpsDownstream].read_paused = false;
    if (ls->prev)
        ls->prev->next = ls->next;
    else
        w->children = ls->next;
    if (ls->next)
        ls->next->prev = ls->prev;
    *ls = (hps_lstate_t) {.child = true};
    return child;
}

static void finishDetachedChild(tunnel_t *t, line_t *child, tunnel_t *entry)
{
    lineRef(child);
    hpsClearLineState(child, t);
    if (entry)
        tunnelUpStreamFin(entry, child);
    lineDestroy(child);
    lineUnref(child);
}

void hpsCloseChild(hps_session_t *s, bool from_child)
{
    tunnel_t *entry = s->child_entry;
    line_t   *child = detachChild(s);
    if (child)
        finishDetachedChild(s->t, child, from_child ? NULL : entry);
}

void hpsClose(hps_session_t *s, bool from_client)
{
    assert(s->phase != kHpsClosed);
    s->phase = kHpsClosed;
    hpsDetachTimer(s);
    hpsClearLineState(s->client, s->t);
    tunnel_t *entry = s->child_entry;
    line_t   *child = detachChild(s);
    if (child)
        lineRef(child);
    for (unsigned i = 0; i < 2; ++i)
    {
        hps_direction_state_t *dir = &s->directions[i];
        hpsDiscardBuffer(s, &dir->input);
        hpsDiscardBuffer(s, &dir->output);
        hpsDiscardBuffer(s, &dir->deferred);
        hpsDiscardBuffer(s, &dir->incoming);
        hpsClearHeader(s, i);
    }
    /* Finish the client direction before notifying the child branch. Closing
     * the child can close another session through a shared next transport,
     * and its client-side close can in turn finish this client. */
    if (! from_client)
        tunnelPrevDownStreamFinish(s->t, s->client);
    if (child)
    {
        if (lineIsAlive(child))
            finishDetachedChild(s->t, child, entry);
        lineUnref(child);
    }
    hpsRelease(s); /* borrowed client slot's session reference */
}

void hpsCreateChild(hps_session_t *s, const char *username, const char *password)
{
    line_t       *l  = lineCreate(tunnelchainGetLinePools(tunnelGetChain(s->t)), lineGetWID(s->client));
    hps_lstate_t *ls = lineGetState(l, s->t);
    *ls              = (hps_lstate_t) {.session = s, .line = l, .child = true};
    hps_worker_t *w  = &hpsSettings(s)->workers[lineGetWID(l)];
    ls->next         = w->children;
    if (ls->next)
        ls->next->prev = ls;
    w->children    = ls;
    s->child       = l;
    s->child_eof   = false;
    s->connect_at  = hpsNowMs(s);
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
    lineRef(l);
    s->child_initializing = true;
    tunnelUpStreamInit(s->child_entry, l);
    s->child_initializing = false;
    lineUnref(l);
}
