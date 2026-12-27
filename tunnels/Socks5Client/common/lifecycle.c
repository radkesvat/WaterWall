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

/* The application has only prev, the owned control and relay only next.
 * Detach all links before the first notification. A competing received
 * Finish can take cleanup of an already detached member. */
static void detachUdpAssociation(tunnel_t *t, line_t *application, line_t *origin, line_cleanup_reason_t reason)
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
        if (member == origin)
            continue;
        if (reason == kLineCleanupAbort)
            tunnelFailLine(t, member);
        else
            tunnelCloseFrom(t, member);
    }
}

void socks5clientCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    socks5client_lstate_t *ls = lineGetState(line, t);
    if (! ls->line)
        return; // A rejected target never initialized its parser.
    if (ls->kind != kSocks5ClientLineKindDirect && ls->phase != kSocks5ClientPhaseClosing)
    {
        line_t *application = ls->kind == kSocks5ClientLineKindUdpApplication ? line : ls->application_line;
        detachUdpAssociation(t, application, line, reason);
    }
    socks5clientLinestateDestroy(ls);
}
