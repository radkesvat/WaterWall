#include "structure.h"

#include "loggers/network_logger.h"

void halfduplexserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    halfduplexserver_lstate_t *ls = lineGetState(l, t);
    switch (ls->state)
    {
    case kHalfDuplexAwaitingIntro:
        if (tunnelInputBytes(t, l, true))
            tunnelFailLine(t, l);
        return;
    case kHalfDuplexDownloadWaiting:
    case kHalfDuplexTransportMigrated:
    case kHalfDuplexTransportFinishPending:
        return;

    case kHalfDuplexUploadWaiting:
        halfduplexserverDetachWaitingUpload(t, l);
        return;

    case kHalfDuplexDownloadPaired: {
        tunnel_t                  *owner   = halfduplexserverOwner(t);
        line_t                    *main    = ls->main_line;
        halfduplexserver_lstate_t *service = lineGetState(main, owner);
        if (closeDrainIsActive(&service->close_drain))
        {
            service->download_line   = NULL;
            service->download_tunnel = NULL;
            ls->main_line            = NULL;
            tunnelReleaseDownstreamInput(owner, main);
        }
        else
        {
            const bool lost = tunnelInputHasItem(service->upload_tunnel, service->upload_line, true) ||
                              tunnelPayloadPending(main, true) ||
                              tunnelReceiverPayloadPending(service->upload_tunnel, service->upload_line, true);
            halfduplexserverCloseGroup(t, main, l, lost ? "download ended before upload" : NULL);
        }
        return;
    }

    case kHalfDuplexUploadPaired: {
        line_t                    *main    = ls->main_line;
        tunnel_t                  *owner   = halfduplexserverOwner(t);
        halfduplexserver_lstate_t *service = lineGetState(main, owner);
        if (! halfduplexserverTakeDetachedUpload(t, l, &service->detached))
            return;
        service->upload_line   = NULL;
        service->upload_tunnel = NULL;
        ls->main_line          = NULL;
        // A wake waiting on this upload must move to the surviving service.
        tunnelCancelNotify(owner, main, true, kNotifyDelivery | kNotifyWritable | kNotifyPressure);
        halfduplexserverBeginServiceClose(owner, main, tunnelFinishTimeMS(t, l) + kCloseDrainTimeoutMs);
        /* A service on a secondary branch has a different owning tunnel.
         * Its next owner turn also orders any outstanding Init and bytes. */
        if (owner == t && ! bufferqueueGetEntryCount(&service->detached) && ! tunnelDeliveryPending(main, true))
            halfduplexserverCloseGroup(t, main, NULL, NULL);
        else
            halfduplexserverScheduleStartup(owner, main);
        return;
    }

    default:
        LOGF("HalfDuplexServer: received an upstream Finish on a service line");
        abortProgramNow(1);
    }
}
