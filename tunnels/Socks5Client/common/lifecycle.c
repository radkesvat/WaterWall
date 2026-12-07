#include "internal.h"

#include "loggers/network_logger.h"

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
        memoryZero(ts->password, ts->password_len);
        memoryFree(ts->password);
        ts->password = NULL;
    }

    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}

static void finishOwnedLine(tunnel_t *t, line_t *l, bool close_next)
{
    socks5clientLinestateDestroy(lineGetState(l, t));
    if (! close_next)
    {
        lineDestroy(l);
        return;
    }

    lineRef(l);
    tunnelNextUpStreamFinish(t, l);
    if (UNLIKELY(! lineIsAlive(l)))
    {
        LOGF("Socks5Client: next tunnel destroyed an owned UDP association line during Finish");
        abortProgramNow(1);
    }
    lineDestroy(l);
    lineUnref(l);
}

/* The application opened only prev; the owned lines opened only next. Detach
 * every member before calling out so an independent Finish on a sibling
 * settles only that sibling, without returning to the initiating close. */
static void detachUdpAssociation(tunnel_t *t, socks5client_lstate_t *application, line_t *origin, line_t *companions[2])
{
    companions[0]             = application->udp_line;
    companions[1]             = application->control_line;
    application->udp_line     = NULL;
    application->control_line = NULL;
    application->phase        = kSocks5ClientPhaseClosing;

    for (size_t i = 0; i < 2; ++i)
    {
        line_t *member = companions[i];
        if (member == NULL || member == origin)
        {
            companions[i] = NULL;
            continue;
        }
        lineRef(member);
        socks5client_lstate_t *member_ls = lineGetState(member, t);
        member_ls->application_line      = NULL;
        member_ls->phase                 = kSocks5ClientPhaseClosing;
    }
}

static void finishUdpCompanions(tunnel_t *t, line_t *companions[2])
{
    for (size_t i = 0; i < 2; ++i)
    {
        line_t *member = companions[i];
        if (member != NULL)
        {
            if (lineIsAlive(member))
                finishOwnedLine(t, member, true);
            lineUnref(member);
        }
    }
}

void socks5clientCloseLine(tunnel_t *t, line_t *l, socks5client_close_origin_t origin)
{
    socks5client_lstate_t *ls            = lineGetState(l, t);
    line_t                *companions[2] = {NULL, NULL};

    if (ls->kind == kSocks5ClientLineKindUdpApplication)
    {
        assert(origin != kSocks5ClientCloseFromNext);
        detachUdpAssociation(t, ls, l, companions);
        socks5clientLinestateDestroy(ls);
        if (origin == kSocks5ClientCloseInternal)
            tunnelPrevDownStreamFinish(t, l);
        finishUdpCompanions(t, companions);
        return;
    }

    if (ls->kind == kSocks5ClientLineKindUdpControl || ls->kind == kSocks5ClientLineKindUdpRelay)
    {
        assert(origin != kSocks5ClientCloseFromPrev);
        line_t *application = ls->application_line;
        if (application != NULL)
        {
            lineRef(application);
            detachUdpAssociation(t, lineGetState(application, t), l, companions);
        }

        finishOwnedLine(t, l, origin == kSocks5ClientCloseInternal);
        finishUdpCompanions(t, companions);
        if (application != NULL)
        {
            if (lineIsAlive(application))
            {
                socks5client_lstate_t *application_ls = lineGetState(application, t);
                if (application_ls->kind == kSocks5ClientLineKindUdpApplication)
                {
                    socks5clientLinestateDestroy(application_ls);
                    tunnelPrevDownStreamFinish(t, application);
                }
            }
            lineUnref(application);
        }
        return;
    }

    socks5clientLinestateDestroy(ls);
    if (origin == kSocks5ClientCloseFromPrev)
    {
        tunnelNextUpStreamFinish(t, l);
        return;
    }
    if (origin == kSocks5ClientCloseInternal && ! lineCallWithRef(l, tunnelNextUpStreamFinish, t))
        return;
    tunnelPrevDownStreamFinish(t, l);
}

void socks5clientCloseLineBidirectional(tunnel_t *t, line_t *l)
{
    socks5clientCloseLine(t, l, kSocks5ClientCloseInternal);
}
