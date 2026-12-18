#include "structure.h"

void realityserverLinestateInitialize(realityserver_lstate_t *ls, buffer_pool_t *pool)
{
    *ls = (realityserver_lstate_t) {.mode = kRealityServerModePending};
    bufferstreamInitEmpty(&ls->read_stream, pool, kRealityServerMaxFramePrefixSize);
    realityserverTlsParserInitialize(&ls->client_hello_parser, kRealityServerTlsParserClientHello);
    realityserverTlsParserInitialize(&ls->server_hello_parser, kRealityServerTlsParserServerHello);
    realityserverTls12RecordTrackerInitialize(&ls->client_record_tracker);
    realityserverTls12RecordTrackerInitialize(&ls->server_record_tracker);
    realityserverTlsRecordBoundaryTrackerInitialize(&ls->destination_record_boundary);
}

void realityserverLinestateDestroy(realityserver_lstate_t *ls)
{
    assert(ls->peer == NULL && ls->visitor_link == NULL);
    if (wloopDeferPending(&ls->cover_resume))
        discard wloopDeferCancel(getWorkerLoop(lineGetWID(ls->line)), &ls->cover_resume);
    bufferstreamDestroy(&ls->read_stream);
    realityserverTlsParserDestroy(&ls->client_hello_parser);
    realityserverTlsParserDestroy(&ls->server_hello_parser);
    realityserverTls12RecordTrackerDestroy(&ls->client_record_tracker);
    realityserverTls12RecordTrackerDestroy(&ls->server_record_tracker);
    realityserverTlsRecordBoundaryTrackerDestroy(&ls->destination_record_boundary);
    lineZeroState(ls, sizeof(*ls));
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
    if (front == NULL || ! lineCanStartWork(front, t))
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
    front->peer                    = NULL;
    cover->peer                    = NULL;
    front->destination_up_finished = true;
    if (lineHasPeerWriteShutdown(visitor))
        lineMarkPeerWriteShutdown(frontend);
}

void realityserverRetireVisitor(tunnel_t *t, line_t *frontend)
{
    realityserver_lstate_t *front   = lineGetState(frontend, t);
    line_t                 *visitor = front->peer;
    if (visitor == NULL)
        return;
    if (lineHasPeerWriteShutdown(frontend))
        lineMarkPeerWriteShutdown(visitor);
    detachVisitor(t, frontend, visitor);
    tunnelCloseFrom(t, visitor, visitorCleanup);
}

void realityserverVisitorFinished(tunnel_t *t, line_t *visitor)
{
    realityserver_lstate_t *cover          = lineGetState(visitor, t);
    line_t                 *frontend       = cover->peer;
    bool                    close_frontend = false;
    if (frontend != NULL)
    {
        realityserver_lstate_t *front = lineGetState(frontend, t);
        detachVisitor(t, frontend, visitor);
        /* A complete final record and ACK already precede this notice in
         * dispatch order. CONFIRM can still open the protected service. */
        close_frontend = front->mode != kRealityServerModeHandoffAwaitConfirm && lineCanStartWork(frontend, t);
    }
    visitorCleanup(t, visitor);
    if (close_frontend)
        realityserverCloseLineBidirectional(t, frontend);
}
