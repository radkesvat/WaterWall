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

static sbuf_t *takeStartupTail(halfduplexserver_lstate_t *ls)
{
    if (bufferqueueGetEntryCount(&ls->startup_pending) == 1)
        return bufferqueuePopFront(&ls->startup_pending);
    const size_t length = bufferqueueGetLength(&ls->startup_pending);
    assert(length <= kTunnelPayloadHandoffBytes);
    sbuf_t *tail = bufferpoolGetBestFit(ls->startup_pool, length, bufferpoolGetLargeBufferPadding(ls->startup_pool));
    sbuf_t *entry;
    while ((entry = bufferqueuePopFront(&ls->startup_pending)) != NULL)
    {
        assert(! sbufIsSplice(entry));
        sbufConcatNoCheck(tail, entry);
        bufferpoolReuseBuffer(ls->startup_pool, entry);
    }
    return tail;
}

/* The service owns preparation through Init, permission feedback and
 * the last startup write. A subsequent upload Finish can transfer this
 * same work to the service's independently timed drain. */
static void replayStartup(void *userdata)
{
    halfduplexserver_lstate_t *ls   = userdata;
    tunnel_t                  *t    = ls->ingress_tunnel;
    line_t                    *main = ls->main_line;
    if (! tunnelDispatchAdmitCallback(main, t) || ls->state != kCsService ||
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
        if (ls->startup_initial == NULL && bufferqueueGetEntryCount(&ls->startup_pending) == 0)
        {
            // Init may have submitted an upload still waiting at the
            // ingress. Its first retained delivery will wake this service.
            if (! draining && ! tunnelInputHeld(ls->upload_tunnel, ls->upload_line, true) &&
                tunnelReceiverPayloadPending(ls->upload_tunnel, ls->upload_line, true))
                return;
            ls->startup_active = false;
            bufferbudgetAssertEmpty(&ls->startup_budget);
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

        sbuf_t *buf;
        if (ls->startup_initial != NULL)
            buf = tunnelTakeStreamPiece(main, &ls->startup_initial);
        else if (draining || bufferqueueGetLength(&ls->startup_pending) > kTunnelPayloadHandoffBytes)
            buf = tunnelPopStreamPiece(main, &ls->startup_pending);
        else
        {
            buf = takeStartupTail(ls);
            // Ready input can follow this tail directly. Keep the
            // source hold until pressure from the tail settles.
            ls->startup_active = false;
        }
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
        wloopDeferPending(&ls->close_deferred))
        return;
    /* Quiescence can refuse or cancel this wake. The worker's service
     * inventory still owns the line, both buffered inputs and its deadline. */
    discard wloopDefer(getCurrentWorkerLoop(), &ls->close_deferred, replayStartup, ls);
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
    if (tunnelNotified(t, line, true, kNotifyDelivery | kNotifyWritable) && ! wloopDeferPending(&ls->close_deferred))
        replayStartup(ls);
}

void halfduplexserverBindService(halfduplexserver_lstate_t *service)
{
    // A transport can already have pressure before its introduction identifies its role.
    downloadChanged(service);
    if (service->upload_line)
        serviceChanged(service);
}
