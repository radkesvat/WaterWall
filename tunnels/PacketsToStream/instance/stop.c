#include "structure.h"

#include "loggers/network_logger.h"

/*
 * A finalized packet chain has exactly one persistent packet line per worker.
 * Startup rollback can reach the lifecycle surface before finalization, in
 * which case there is no worker-local state to settle yet.
 */
static line_t *packetstostreamGetWorkerPacketLineForStop(tunnel_t *t, wid_t wid)
{
    tunnel_chain_t *chain = tunnelGetChain(t);
    if (chain == NULL || ! chain->finalized)
    {
        return NULL;
    }

    if (UNLIKELY(! chain->contains_packet_node))
    {
        LOGF("PacketsToStream: finalized chain lost its required packet topology");
        abortProgramNow(1);
    }

    if (UNLIKELY(chain->packet_lines == NULL || wid >= chain->workers_count))
    {
        LOGF("PacketsToStream: finalized packet chain has invalid worker %u packet-line geometry", (unsigned int) wid);
        abortProgramNow(1);
    }

    line_t *packet_line = tunnelchainGetWorkerPacketLine(chain, wid);
    if (UNLIKELY(packet_line == NULL || ! currentThreadOwnsWorker(wid) || lineGetWID(packet_line) != wid ||
                 ! tunnelchainIsWorkerPacketLine(chain, packet_line)))
    {
        LOGF("PacketsToStream: invalid finalized packet-line ownership on worker %u", (unsigned int) wid);
        abortProgramNow(1);
    }

    return packet_line;
}

static void packetstostreamCloseWorkerOutputLine(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls)
{
    line_t *stream_line = ls->line;

    ls->recreation_queued = false;
    if (stream_line != NULL)
        tunnelFailLine(t, stream_line);
    else
        packetstostreamResetOutputLineState(t, packet_line, ls);
}

void packetstostreamTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));

    packetstostream_tstate_t *ts = tunnelGetState(t);

    line_t *packet_line = packetstostreamGetWorkerPacketLineForStop(t, wid);
    if (packet_line != NULL)
    {
        packetstostream_lstate_t *ls = lineGetState(packet_line, t);
        discard                   wloopDeferCancel(getWorkerLoop(wid), &ls->recreate_retry);
        tunnelCancelNotify(t, packet_line, true, kNotifyIdle);
        if (ls->line != NULL)
            tunnelCancelNotify(t, ls->line, true, kNotifyDelivery | kNotifyPressure);
    }

    if (ts->worker_timers != NULL)
    {
        wtimerDeleteAndClear(&ts->worker_timers[wid]);
    }

    if (ts->worker_timeout_timers != NULL)
    {
        wtimerDeleteAndClear(&ts->worker_timeout_timers[wid]);
    }
}

void packetstostreamTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));

    line_t *packet_line = packetstostreamGetWorkerPacketLineForStop(t, wid);
    if (packet_line == NULL)
    {
        return;
    }

    packetstostream_lstate_t *ls = lineGetState(packet_line, t);
    packetstostreamCloseWorkerOutputLine(t, packet_line, ls);

    /* The buffer stream is owned by this packet line's worker pool. It must be
     * released here, before node-manager teardown retires that pool. */
    if (ls->read_stream.pool != NULL)
    {
        packetstostreamLinestateDestroy(ls);
    }
}
