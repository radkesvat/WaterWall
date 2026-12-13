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

/* Retiring the visitor must also retire its writer. A protected branch can
 * reply and finish synchronously during Init, inside the last visitor send. */
void realityserverResetDownstream(realityserver_lstate_t *ls)
{
    ls->sending_downstream           = false;
    ls->forwarding_cover             = false;
    realityserver_backlog_t *backlog = ls->backlog;
    if (backlog != NULL)
    {
        bufferqueueDestroy(&backlog->queue);
        bufferbudgetReservationRelease(&backlog->active);
        bufferbudgetAssertEmpty(&backlog->budget);
        memoryFree(backlog);
        ls->backlog = NULL;
    }
}

void realityserverLinestateDestroy(realityserver_lstate_t *ls)
{
    realityserverResetDownstream(ls);
    bufferstreamDestroy(&ls->read_stream);
    realityserverTlsParserDestroy(&ls->client_hello_parser);
    realityserverTlsParserDestroy(&ls->server_hello_parser);
    realityserverTls12RecordTrackerDestroy(&ls->client_record_tracker);
    realityserverTls12RecordTrackerDestroy(&ls->server_record_tracker);
    realityserverTlsRecordBoundaryTrackerDestroy(&ls->destination_record_boundary);
    lineZeroState(ls, sizeof(*ls));
}
