#include "structure.h"

#include "loggers/network_logger.h"

bool httpclientCloseDrainAllowed(httpclient_lstate_t *ls)
{
    if (ls->prev_finished && ls->h2_error_goaway)
        return false;
    if (ls->close_drain_deadline_ms == 0 || getHRTimeUs() / 1000 < ls->close_drain_deadline_ms)
        return true;
    LOGW("HttpClient: HTTP/2 upload drain timed out");
    return false;
}

static void closeDrainTimeout(wtimer_t *timer)
{
    httpclient_lstate_t *ls = weventGetUserdata(timer);
    assert(ls->close_drain_timer == timer);
    ls->close_drain_timer = NULL;
    uint64_t now          = getHRTimeUs() / 1000;
    if (now < ls->close_drain_deadline_ms)
    {
        if (wtimerReset(timer, (uint32_t) (ls->close_drain_deadline_ms - now)))
        {
            ls->close_drain_timer = timer;
            return;
        }
    }
    else
        LOGW("HttpClient: HTTP/2 upload drain timed out");
    httpclientCarrierClose(ls->tunnel, ls->line);
}

void httpclientCancelCloseDrain(httpclient_lstate_t *ls)
{
    wtimer_t *timer             = ls->close_drain_timer;
    ls->close_drain_timer       = NULL;
    ls->close_drain_deadline_ms = 0;
    if (timer != NULL)
    {
        weventSetUserData(timer, NULL);
        wtimerDelete(timer);
    }
}

bool httpclientBeginCloseDrain(httpclient_lstate_t *ls)
{
    assert(ls->line_role == kHttpClientLineCarrier);
    if (ls->close_drain_timer != NULL)
        return httpclientCloseDrainAllowed(ls);

    const httpclient_tstate_t *ts = tunnelGetState(ls->tunnel);
    assert(ts->close_drain_timeout_ms > 0);
    ls->close_drain_deadline_ms = getHRTimeUs() / 1000 + ts->close_drain_timeout_ms;
    ls->close_drain_timer =
        wtimerAdd(getWorkerLoop(lineGetWID(ls->line)), closeDrainTimeout, ts->close_drain_timeout_ms, 1);
    if (ls->close_drain_timer == NULL)
        return false;
    weventSetUserData(ls->close_drain_timer, ls);
    return true;
}

static void detachApplication(httpclient_lstate_t *ls)
{
    httpclient_lstate_t *app_ls = lineGetState(ls->application_line, ls->tunnel);
    ls->application_line        = NULL;
    ls->prev_finished           = true;
    httpclientLinestateDestroy(app_ls);
}

/* Release the detached application's hold so WINDOW_UPDATE can finish
 * the upload. Resume can synchronously close the carrier. */
static void releaseApplicationRead(httpclient_lstate_t *ls)
{
    if (ls->application_read_paused)
    {
        ls->application_read_paused = false;
        tunnelNextUpStreamResume(ls->tunnel, ls->line);
    }
}

void httpclientApplicationFinish(tunnel_t *t, line_t *application)
{
    httpclient_lstate_t *app_ls  = lineGetState(application, t);
    line_t              *carrier = app_ls->carrier_line;
    if (carrier == NULL)
    {
        httpclientLinestateDestroy(app_ls);
        return;
    }
    httpclient_lstate_t *ls      = lineGetState(carrier, t);
    lineRef(carrier);
    detachApplication(ls);
    if (! httpclientBeginCloseDrain(ls))
        httpclientCarrierClose(t, carrier);
    else
    {
        releaseApplicationRead(ls);
        if (lineIsAlive(carrier))
            httpclientProgressClose(t, carrier, ls);
    }
    lineUnref(carrier);
}

void httpclientProgressClose(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    if (ls->line_role != kHttpClientLineCarrier || ls->close_drain_timer == NULL || ls->startup_in_progress ||
        ls->h2_sending || ls->pending_up_draining || ls->receive.draining || ls->close_driving)
        return;
    lineRef(l);
    ls->close_driving = true;
    if (! httpclientCloseDrainAllowed(ls) || ls->h2_stream_failed)
        goto close;

    httpclient_tstate_t *ts = tunnelGetState(t);
    if (! ls->h2_request_headers_sent || (ts->websocket_enabled && ! ls->websocket_active))
        goto waiting;
    if (! httpclientTransportFlushPendingUp(t, l, ls))
        goto close;

    if (! ls->fin_sent)
    {
        ls->fin_sent = true;
        const bool sent = ts->websocket_enabled ? httpclientTransportSendWebSocketClose(t, l, ls)
                                                : httpclientTransportSendHttp2DataFrame(t, l, ls, NULL, true);
        if (! sent)
            goto close;
    }
    if (! ls->h2_end_stream_emitted && ls->application_line != NULL)
    {
        /* A peer Close can leave its reply waiting for credit. Finish the
         * application now, keeping only the independently owned carrier. */
        assert(ls->websocket_close_received);
        line_t *application = ls->application_line;
        detachApplication(ls);
        tunnelPrevDownStreamFinish(t, application);
        if (! lineIsAlive(l))
            goto done;
        releaseApplicationRead(ls);
        if (! lineIsAlive(l))
            goto done;
    }
    if (! ls->h2_end_stream_emitted)
        goto waiting;
    if (ts->stay_alive && ! ls->websocket_close_received)
    {
        /* The upload is complete. Keep the owned session reading control frames. */
        httpclientCancelCloseDrain(ls);
        goto waiting;
    }
close:
    if (lineIsAlive(l))
        httpclientCarrierClose(t, l);
    goto done;
waiting:
    ls->close_driving = false;
done:
    lineUnref(l);
}
