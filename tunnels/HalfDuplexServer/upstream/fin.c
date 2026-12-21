#include "structure.h"

#include "loggers/network_logger.h"

void halfduplexserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    halfduplexserver_tstate_t *ts = tunnelGetState(halfduplexserverOwner(t));
    halfduplexserver_lstate_t *ls = lineGetState(l, t);

    switch (ls->state)
    {

    case kCsUnkown: {
        if (ls->buffering)
        {
            lineReuseBuffer(l, ls->buffering);
            ls->buffering = NULL;
        }
        halfduplexserverLinestateDestroy(ls);
    }
    break;

    case kCsUploadInTable: {
        halfduplexserverDetachWaitingUpload(t, l);
    }
    break;

    case kCsDownloadInTable: {
        mutexLock(&(ts->pending_line_maps_mutex));

        hmap_cons_t_iter f_iter = hmap_cons_t_find(&(ts->download_line_map), ls->pair_id);
        bool             found  = f_iter.ref != hmap_cons_t_end(&(ts->download_line_map)).ref;
        if (! found)
        {
            LOGF("HalfDuplexServer: Thread safety is done incorrectly  [%s:%d]", __FILENAME__, __LINE__);
            abortProgramNow(1);
        }
        hmap_cons_t_erase_at(&(ts->download_line_map), f_iter);

        mutexUnlock(&(ts->pending_line_maps_mutex));
        halfduplexserverLinestateDestroy(ls);
    }
    break;

    case kCsTransportMigrated:
    case kCsTransportFinishPending:
        halfduplexserverLinestateDestroy(ls);
        break;

    case kCsDownloadDirect: {
        tunnel_t                  *owner   = halfduplexserverOwner(t);
        line_t                    *main    = ls->main_line;
        halfduplexserver_lstate_t *service = main != NULL ? lineGetState(main, owner) : NULL;
        if (service != NULL && closeDrainIsActive(&service->close_drain))
        {
            const bool release       = ls->transport_paused;
            service->download_line   = NULL;
            service->download_tunnel = NULL;
            halfduplexserverLinestateDestroy(ls);
            if (release)
                tunnelNextUpstreamResume(owner, main);
        }
        else
            halfduplexserverCloseGroup(t, main, l, NULL);
    }
    break;

    case kCsUploadDirect: {
        line_t *main = ls->main_line;
        if (main == NULL)
        {
            halfduplexserverLinestateDestroy(ls);
            break;
        }
        tunnel_t                  *owner    = halfduplexserverOwner(t);
        if (l->aborting)
        {
            halfduplexserverCloseGroup(t, main, l, NULL);
            break;
        }
        halfduplexserver_lstate_t *service  = lineGetState(main, owner);
        halfduplexserver_lstate_t *download = lineGetState(service->download_line, service->download_tunnel);
        download->upload_line               = NULL;
        download->upload_tunnel             = NULL;
        service->upload_line                = NULL;
        service->upload_tunnel              = NULL;
        service->source_paused              = false;
        // A wake waiting on this upload must move to the surviving service.
        tunnelCancelFeedback(&service->startup_feedback);
        halfduplexserverBeginServiceClose(owner, main, 0);
        halfduplexserverLinestateDestroy(ls);
        /* A service on a secondary branch has a different owning tunnel.
         * Its next owner turn also orders any outstanding Init and bytes. */
        if (owner == t && service->startup_initial == NULL &&
            bufferqueueGetEntryCount(&service->startup_pending) == 0 && ! tunnelDispatchHasRunnableEntries(main) &&
            ! tunnelPayloadPending(main, true))
            halfduplexserverCloseGroup(t, main, NULL, NULL);
        else
            halfduplexserverScheduleStartup(owner, main);
    }
    break;

    default:
        LOGF("HalfDuplexServer: Unexpected  [%s:%d]", __FILENAME__, __LINE__);
        abortProgramNow(1);
        break;
    }
}
