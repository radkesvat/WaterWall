#include "internal.h"

void socks5clientTunnelstateDestroy(socks5client_tstate_t *ts)
{
    assert(ts != NULL);
    dnsPolicyDestroy(&ts->dns_policy);

    addresscontextReset(&ts->target_addr);

    if (ts->username != NULL)
    {
        memoryFree(ts->username);
        ts->username = NULL;
    }

    if (ts->password != NULL)
    {
        memorySecureZero(ts->password, ts->password_len);
        memoryFree(ts->password);
        ts->password = NULL;
    }

    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}

void socks5clientCleanup(tunnel_t *t, line_t *line)
{
    socks5clientLinestateDestroy(lineGetState(line, t));
}

/* The application has only prev, the owned control and relay only next.
 * Detach all links before the first notification. A competing received
 * Finish can take cleanup of an already detached member. */
static void detachUdpAssociation(tunnel_t *t, line_t *application, line_t *origin)
{
    socks5client_lstate_t *app       = lineGetState(application, t);
    line_t                *members[] = {app->udp_line, app->control_line, application};
    app->phase                       = kSocks5ClientPhaseClosing;
    app->udp_line = app->control_line = NULL;
    tunnelCancelFeedback(&app->relay_ready);
    if (wloopDeferPending(&app->wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &app->wake);
    for (size_t i = 0; i < ARRAY_SIZE(members); ++i)
    {
        line_t *member = members[i];
        if (member == NULL)
            continue;
        socks5client_lstate_t *ls = lineGetState(member, t);
        ls->phase                 = kSocks5ClientPhaseClosing;
        ls->application_line      = NULL;
    }
    for (size_t i = 0; i < ARRAY_SIZE(members); ++i)
    {
        line_t *member = members[i];
        if (member == NULL)
            continue;
        if (member != origin && lineCanStartWork(member, t))
            tunnelCloseFrom(t, member, socks5clientCleanup);
    }
}

void socks5clientCloseLine(tunnel_t *t, line_t *l, socks5client_close_origin_t origin)
{
    socks5client_lstate_t *ls     = lineGetState(l, t);
    const bool             direct = ls->kind == kSocks5ClientLineKindDirect;
    if (! direct && ls->phase != kSocks5ClientPhaseClosing)
    {
        const bool application = ls->kind == kSocks5ClientLineKindUdpApplication;
        assert(origin == kSocks5ClientCloseInternal || application == (origin == kSocks5ClientCloseFromPrev));
        detachUdpAssociation(t, application ? l : ls->application_line, l);
    }
    if (origin == kSocks5ClientCloseInternal)
    {
        tunnelCloseFrom(t, l, socks5clientCleanup);
        return;
    }

    socks5clientCleanup(t, l);
    if (! direct)
        return;
    if (origin == kSocks5ClientCloseFromPrev)
        tunnelNextUpstreamFinish(t, l);
    else
        tunnelPrevDownstreamFinish(t, l);
}

void socks5clientCloseLineBidirectional(tunnel_t *t, line_t *l)
{
    socks5clientCloseLine(t, l, kSocks5ClientCloseInternal);
}
