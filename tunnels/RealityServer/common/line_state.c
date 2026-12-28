#include "../../Internals/paired_pressure.h"
#include "structure.h"

#include "tunnel_dispatch.h"

void realityserverLinestateInitialize(realityserver_lstate_t *ls)
{
    *ls = (realityserver_lstate_t) {.mode = kRealityServerModePending};
    realityserverTlsParserInitialize(&ls->client_hello_parser, kRealityServerTlsParserClientHello);
    realityserverTlsParserInitialize(&ls->server_hello_parser, kRealityServerTlsParserServerHello);
    realityserverTls12RecordTrackerInitialize(&ls->client_record_tracker);
    realityserverTls12RecordTrackerInitialize(&ls->server_record_tracker);
    realityserverTlsRecordBoundaryTrackerInitialize(&ls->destination_record_boundary);
}

void realityserverLinestateDestroy(realityserver_lstate_t *ls)
{
    assert(ls->peer == NULL && ls->visitor_link == NULL);
    realityserverTlsParserDestroy(&ls->client_hello_parser);
    realityserverTlsParserDestroy(&ls->server_hello_parser);
    realityserverTls12RecordTrackerDestroy(&ls->client_record_tracker);
    realityserverTls12RecordTrackerDestroy(&ls->server_record_tracker);
    realityserverTlsRecordBoundaryTrackerDestroy(&ls->destination_record_boundary);
    lineZeroState(ls, sizeof(*ls));
}

void realityserverProtocolProgress(tunnel_t *t, line_t *line)
{
    const realityserver_lstate_t *ls = lineGetState(line, t);
    // The visitor's upstream consumer holds the frontend. The frontend's
    // downstream consumer holds the visitor until the handoff cutoff.
    assert(ls->peer != NULL);
    pairedPressureProgress(t, line, ls->peer, ls->visitor_link != NULL);
    if (tunnelNotified(t, line, true, kNotifyTurn))
    {
        assert(! ls->visitor_link && ls->mode == kRealityServerModeVisitor);
        if (tunnelDispatchAdmitCallback(ls->peer, t))
            discard realityserverFlushBufferedToDestination(t, line);
    }
}

/* A protected return always arrives on the frontend. A visitor delivers
 * through its own slot, so a response accepted before handoff cannot be
 * mistaken for service plaintext after the branch has been detached. */
line_t *realityserverFrontend(tunnel_t *t, line_t *source)
{
    realityserver_lstate_t *ls = lineGetState(source, t);
    if (ls->visitor_link == NULL)
        return ls->mode == kRealityServerModeAuthorized && ! ls->terminal_closing ? source : NULL;
    line_t *front = ls->peer;
    if (front == NULL || ! tunnelDispatchAdmitCallback(front, t))
        return NULL;
    realityserver_lstate_t *frontend = lineGetState(front, t);
    assert(frontend->peer == source);
    return realityserverDownstreamIsOpen(frontend) ? front : NULL;
}

static void visitorCleanup(tunnel_t *t, line_t *visitor)
{
    realityserver_lstate_t *ls = lineGetState(visitor, t);
    assert(ls->visitor_link != NULL && ls->peer == NULL);
    *ls->visitor_link = ls->visitor_next;
    if (ls->visitor_next != NULL)
        ls->visitor_next->visitor_link = ls->visitor_link;
    lineZeroState(ls, sizeof(*ls));
}

static void detachVisitor(tunnel_t *t, line_t *frontend, line_t *visitor)
{
    realityserver_lstate_t *front = lineGetState(frontend, t);
    realityserver_lstate_t *cover = lineGetState(visitor, t);
    assert(front->peer == visitor && cover->peer == frontend);
    tunnelCancelNotify(t, frontend, true, kNotifyTurn);
    pairedPressureStop(t, frontend, visitor);
    front->peer                    = NULL;
    cover->peer                    = NULL;
    front->destination_up_finished = true;
    if (lineHasPeerWriteShutdown(visitor))
        lineMarkPeerWriteShutdown(frontend);
}

static void retireVisitor(tunnel_t *t, line_t *frontend, line_cleanup_reason_t reason)
{
    realityserver_lstate_t *front   = lineGetState(frontend, t);
    line_t                 *visitor = front->peer;
    if (visitor == NULL)
        return;
    if (lineHasPeerWriteShutdown(frontend))
        lineMarkPeerWriteShutdown(visitor);
    detachVisitor(t, frontend, visitor);
    if (reason == kLineCleanupAbort)
        tunnelFailLine(t, visitor);
    else
        tunnelCloseFrom(t, visitor);
}

void realityserverRetireVisitor(tunnel_t *t, line_t *frontend)
{
    retireVisitor(t, frontend, kLineCleanupNormal);
}

void realityserverCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    realityserver_lstate_t *ls = lineGetState(line, t);
    if (! ls->line)
        return; // Refused transport or quiescing worker before branch creation.
    if (! ls->visitor_link)
    {
        retireVisitor(t, line, reason);
        realityserverLinestateDestroy(ls);
        return;
    }
    line_t *frontend       = ls->peer;
    bool    close_frontend = false;
    if (frontend)
    {
        realityserver_lstate_t *front = lineGetState(frontend, t);
        detachVisitor(t, frontend, line);
        /* The complete cover record and ACK are already on the frontend.
         * After cutoff CONFIRM can still open the protected service. */
        close_frontend = front->mode != kRealityServerModeHandoffAwaitConfirm && lineCanStartWork(frontend, t);
    }
    visitorCleanup(t, line);
    if (close_frontend)
    {
        if (reason == kLineCleanupAbort)
            tunnelFailLine(t, frontend);
        else
            realityserverCloseLineBidirectional(t, frontend);
    }
}
