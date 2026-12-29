#include "../../Internals/paired_streams.h"
#include "structure.h"
#include "tunnel_dispatch.h"
#include "tunnel_stream.h"

void halfduplexserverRegisterService(tunnel_t *t, line_t *main)
{
    halfduplexserver_tstate_t *ts     = tunnelGetState(t);
    halfduplexserver_lstate_t *ls     = lineGetState(main, t);
    halfduplexserver_worker_t *worker = &ts->workers[lineGetWID(main)];
    ls->state                         = kCsService;
    ls->ingress_tunnel                = t;
    ls->service_link                  = &worker->services;
    ls->next_service                  = worker->services;
    if (ls->next_service != NULL)
        ls->next_service->service_link = &ls->next_service;
    worker->services = ls;
}

static void serviceChanged(halfduplexserver_lstate_t *ls);

/* Upload and service can have different owners. The service grants a
 * turn only after Init, each write and consumer feedback have settled.
 * Only the upload's protected turn may advance the live WW cursor. */
static void submitUpload(tunnel_t *ingress, line_t *upload, halfduplexserver_lstate_t *ls)
{
    if (ls->state != kCsUploadDirect)
        return;
    line_t   *main  = ls->main_line;
    tunnel_t *owner = halfduplexserverOwner(ingress);
    if (! tunnelDispatchAdmitCallback(main, owner))
        return;
    halfduplexserver_lstate_t *service = lineGetState(main, owner);
    if (tunnelDeliveryPending(main, true))
    {
        const bool waiting = tunnelNotifyDelivery(owner, main, true, false);
        discard    waiting; // Worker Stop owns this service if admission has closed.
        return;
    }
    if (pairedWaitWritable(owner, main, true))
        return;
    stream_input_t *stream  = inputStream(tunnelInput(ingress, upload, true));
    const size_t    initial = service->initial_bytes;
    size_t          count   = MIN_SIZE(initial ? initial : streamAvailable(stream), kTunnelPayloadHandoffBytes);
    sbuf_t         *piece   = streamTakeBytes(stream, count);
    if (! piece)
        return;
    if (initial)
        service->initial_bytes -= count;
    if (tunnelSubmitPayload(owner, main, true, piece, NULL, NULL) == kTunnelPayloadRefused)
    {
        halfduplexserverCloseGroup(ingress, main, NULL, "service upload refused");
        return;
    }
    const bool waiting = tunnelNotifyDelivery(owner, main, true, false);
    discard    waiting;
}

static void replayStartup(void *userdata)
{
    halfduplexserver_lstate_t *ls   = userdata;
    tunnel_t                  *t    = ls->ingress_tunnel;
    line_t                    *main = ls->main_line;
    if (ls->state != kCsService ||
        (ls->upload_line && ! tunnelDispatchAdmitCallback(ls->upload_line, ls->upload_tunnel)))
        return;
    // Only the service receives feedback from these writes. Its reverse
    // callbacks and any upload handoff wait for this owner wake to return.
    const bool draining  = closeDrainIsActive(&ls->close_drain);
    size_t     bytes     = 0;
    unsigned   remaining = 64;
    for (;;)
    {
        if (draining && closeDrainTimeRemaining(&ls->close_drain) == 0)
        {
            halfduplexserverCloseGroup(t, main, NULL, "service close drain deadline ended");
            break;
        }
        // Settle the service handoff and any pressure it returned before
        // another write or releasing the upload source.
        if (tunnelDeliveryPending(main, true))
        {
            if (draining && ! closeDrainArm(&ls->close_drain, getCurrentWorkerLoop()))
            {
                halfduplexserverCloseGroup(t, main, NULL, "service close drain timer refused");
                return;
            }
            const bool waiting = tunnelNotifyDelivery(t, main, true, false);
            discard    waiting;
            return;
        }
        if (draining ? ! bufferqueueGetEntryCount(&ls->detached)
                     : ! tunnelInputBytes(ls->upload_tunnel, ls->upload_line, true))
        {
            // Init may have submitted an upload still waiting at the
            // ingress. Its first retained delivery will wake this service.
            if (! draining && ! tunnelInputHeld(ls->upload_tunnel, ls->upload_line, true) &&
                tunnelReceiverPayloadPending(ls->upload_tunnel, ls->upload_line, true))
                return;
            ls->startup_active = false;
            if (draining)
                halfduplexserverCloseGroup(t, main, NULL, NULL);
            else if (tunnelConsumerPaused(t, main, true))
                serviceChanged(ls);
            else
                tunnelReleaseUpstreamInput(ls->upload_tunnel, ls->upload_line);
            break;
        }
        if (pairedWaitWritable(t, main, true))
        {
            if (draining && ! closeDrainArm(&ls->close_drain, getCurrentWorkerLoop()))
                halfduplexserverCloseGroup(t, main, NULL, "service close drain timer refused");
            break;
        }
        if (remaining-- == 0 || bytes >= kTunnelPayloadHandoffBytes)
        {
            halfduplexserverScheduleStartup(t, main);
            return;
        }

        if (! draining)
        {
            const bool waiting = tunnelRequestTurn(ls->upload_tunnel, ls->upload_line, true, false);
            discard    waiting;
            return;
        }
        sbuf_t *buf = tunnelPopStreamPiece(main, &ls->detached);
        bytes += sbufGetLength(buf);
        if (tunnelSubmitPayload(t, main, true, buf, NULL, NULL) == kTunnelPayloadRefused)
        {
            halfduplexserverCloseGroup(t, main, NULL, "service upload refused");
            return;
        }
    }
}

void halfduplexserverScheduleStartup(tunnel_t *t, line_t *main)
{
    halfduplexserver_lstate_t *ls = lineGetState(main, t);
    if (ls->state != kCsService || tunnelNotifyPending(t, main, true, kNotifyDelivery | kNotifyWritable) ||
        tunnelWakePending(&ls->close_deferred))
        return;
    /* Quiescence can refuse or cancel this wake. The worker's service
     * inventory still owns the line, any detached pieces and its deadline. */
    const bool scheduled = tunnelDefer(t, main, &ls->close_deferred, kTunnelWakeOrdinary, replayStartup, ls);
    discard    scheduled;
}

static void downloadChanged(halfduplexserver_lstate_t *ls)
{
    const bool paused = pairedConsumerPaused(ls->download_tunnel, ls->download_line, false);
    pairedSourcePressure(ls->ingress_tunnel, ls->main_line, false, paused);
}

static void serviceChanged(halfduplexserver_lstate_t *ls)
{
    const bool paused = pairedConsumerPaused(ls->ingress_tunnel, ls->main_line, true);
    if (paused)
    {
        if (tunnelDispatchAdmitCallback(ls->upload_line, ls->upload_tunnel))
            tunnelHoldUpstreamInput(ls->upload_tunnel, ls->upload_line);
    }
    else
        halfduplexserverScheduleStartup(ls->ingress_tunnel, ls->main_line);
}

void halfduplexserverProgress(tunnel_t *t, line_t *line)
{
    halfduplexserver_lstate_t *ls = lineGetState(line, t);
    if (tunnelNotified(t, line, true, kNotifyTurn))
    {
        submitUpload(t, line, ls);
        return;
    }
    if (tunnelNotified(t, line, false, kNotifyPressure))
    {
        // A secondary transport can belong to a different tunnel from
        // the one that creates and owns the service line.
        tunnel_t *owner = halfduplexserverOwner(t);
        if (tunnelDispatchAdmitCallback(ls->main_line, owner))
            downloadChanged(lineGetState(ls->main_line, owner));
        return;
    }
    if (tunnelNotified(t, line, true, kNotifyPressure))
        serviceChanged(ls);
    if (tunnelNotified(t, line, true, kNotifyDelivery | kNotifyWritable) && ! tunnelWakePending(&ls->close_deferred))
        replayStartup(ls);
}

void halfduplexserverBindService(halfduplexserver_lstate_t *service)
{
    // A transport can already have pressure before its introduction identifies its role.
    downloadChanged(service);
    if (service->upload_line)
        serviceChanged(service);
}
