#include "transport.h"

#include "loggers/network_logger.h"

static bool httpclientTransportDrainRawDown(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    while (! bufferstreamIsEmpty(&ls->in_stream))
    {
        sbuf_t *buf = bufferstreamTakeChunk(&ls->in_stream);

        if (ls->prev_finished)
        {
            lineReuseBuffer(l, buf);
            continue;
        }

        if (! httpclientForwardDownstreamPayload(t, l, ls, buf))
        {
            return false;
        }
    }

    return true;
}

bool httpclientTransportFinishCustomUpgrade(tunnel_t *t, line_t *l, httpclient_lstate_t *ls)
{
    assert(ls->runtime_proto == kHttpClientRuntimeUpgradedRaw);
    assert(ls->split_role == kHttpClientSplitRoleNone);
    if (ls->h1_write_in_progress)
    {
        return true;
    }

    ls->h1_write_in_progress = true;
    do
    {
        if (! httpclientTransportDrainRawDown(t, l, ls))
        {
            return false;
        }
        while (bufferqueueGetEntryCount(&ls->pending_up) > 0)
        {
            if (! httpclientSendRawUp(t, l, ls, bufferqueuePopFront(&ls->pending_up)))
            {
                return false;
            }
        }
    } while (! bufferstreamIsEmpty(&ls->in_stream));

    ls->h1_write_in_progress = false;
    if (ls->receive.draining)
        return true;

    assert(ls->session == NULL && contextqueueLen(&ls->events_down) == 0);
    assert(! ls->prev_finished && ! ls->next_finished);
    httpclientLinestateDestroy(ls);
    tunnelBypassLine(t, l);
    return true;
}

bool httpclientTransportQueueRawInput(tunnel_t *t, line_t *l, sbuf_t *buf, bool upstream)
{
    httpclient_lstate_t *ls    = lineGetState(l, t);
    size_t               bytes = sbufGetLength(buf);
    if (bytes == 0)
    {
        lineReuseBuffer(l, buf);
        return true;
    }
    size_t charge = sbufGetAllocationCharge(buf);

    size_t pending_bytes  = upstream ? bufferqueueGetLength(&ls->pending_up) : bufferstreamGetLength(&ls->in_stream);
    size_t pending_charge = upstream ? bufferqueueGetCharge(&ls->pending_up) : bufferstreamGetCharge(&ls->in_stream);
    if (bytes > kHttpClientHttp1NestedMaxBytes || charge > kHttpClientHttp1NestedMaxCharge ||
        pending_bytes > kHttpClientHttp1NestedMaxBytes - bytes ||
        pending_charge > kHttpClientHttp1NestedMaxCharge - charge)
    {
        lineReuseBuffer(l, buf);
        LOGW("HttpClient: custom upgrade input limit exceeded");
        return false;
    }
    if (upstream)
    {
        if (! httpclientQueuePendingUp(l, ls, buf))
            return false;
    }
    else
    {
        bufferstreamPush(&ls->in_stream, buf);
    }
    return httpclientTransportFinishCustomUpgrade(t, l, ls);
}
