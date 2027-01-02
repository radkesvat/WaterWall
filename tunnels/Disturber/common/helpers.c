#include "structure.h"

#include "loggers/network_logger.h"

static const char *disturberDirectionName(disturber_payload_direction_e direction)
{
    return direction == kDisturberPayloadDirectionUpstream ? "upstream" : "downstream";
}

static bool disturberDirectionIsEnabled(const disturber_tstate_t *ts, disturber_payload_direction_e direction)
{
    return direction == kDisturberPayloadDirectionUpstream ? ts->disturb_upstream : ts->disturb_downstream;
}

static disturber_direction_lstate_t *disturberGetDirectionState(disturber_lstate_t           *ls,
                                                                disturber_payload_direction_e direction)
{
    return direction == kDisturberPayloadDirectionUpstream ? &ls->upstream : &ls->downstream;
}

static void disturberForwardScheduledUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    disturber_lstate_t *ls = lineGetState(l, t);
    if (! ls->upstream.publication_open)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    tunnelNextUpstreamPayload(t, l, buf);
}

static void disturberForwardScheduledDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    disturber_lstate_t *ls = lineGetState(l, t);
    if (! ls->downstream.publication_open)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    tunnelPrevDownstreamPayload(t, l, buf);
}

static LineTaskFnWithBuf disturberGetForwardPayloadFn(disturber_payload_direction_e direction)
{
    return direction == kDisturberPayloadDirectionUpstream ? disturberForwardScheduledUpstreamPayload
                                                           : disturberForwardScheduledDownstreamPayload;
}

static void disturberScheduleForwardPayload(tunnel_t *t, line_t *l, sbuf_t *buf,
                                            disturber_payload_direction_e direction)
{
    const line_task_submit_result_e result =
        lineScheduleTaskWithBuf(l, disturberGetForwardPayloadFn(direction), t, buf, NULL);
    discard result;
}

bool disturberIsWorkerPacketLine(tunnel_t *t, line_t *l)
{
    // A normal companion can share the worker and chain with the packet line.
    const wid_t   wid         = getCurrentWorkerWID();
    const line_t *packet_line = tunnelchainCheckedPacketLine(tunnelGetChain(t), wid, kPacketLineOptional);
    if (UNLIKELY(l == NULL || lineGetWID(l) != wid || (l->is_packet_line && l != packet_line)))
    {
        LOGF("Disturber: unexpected line on worker %d", workerWIDForLog(wid));
        abortProgramNow(1);
    }
    return l == packet_line;
}

void disturberTunnelPayload(tunnel_t *t, line_t *l, sbuf_t *buf, disturber_payload_direction_e direction)
{
    disturber_tstate_t           *ts     = tunnelGetState(t);
    disturber_lstate_t           *ls     = lineGetState(l, t);
    disturber_direction_lstate_t *dir_ls = disturberGetDirectionState(ls, direction);
    LineTaskFnWithBuf             forward =
        direction == kDisturberPayloadDirectionUpstream ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload;
    const char *dir_name = disturberDirectionName(direction);

    if (! dir_ls->publication_open)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    if (! disturberDirectionIsEnabled(ts, direction))
    {
        forward(t, l, buf);
        return;
    }

    if (dir_ls->is_deadhang)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (nonCryptoPercentGateStep(&dir_ls->middle_close_gate))
    {
        LOGD("Disturber: Closing %s direction in the middle of transmission", dir_name);
        lineReuseBuffer(l, buf);
        if (disturberIsWorkerPacketLine(t, l))
        {
            dir_ls->is_deadhang = true;
            return;
        }
        tunnelCloseFrom(t, l);
        return;
    }

    if (nonCryptoPercentGateStep(&dir_ls->payload_loss_gate))
    {
        LOGD("Disturber: Dropping %s payload (chance: %d%%)", dir_name, ts->chance_payload_loss);
        lineReuseBuffer(l, buf);
        return;
    }

    sbuf_t *dup_buf = NULL;
    if (nonCryptoPercentGateStep(&dir_ls->payload_duplication_gate))
    {
        LOGD("Disturber: Duplicating %s payload (chance: %d%%)", dir_name, ts->chance_payload_duplication);
        dup_buf = sbufDuplicate(buf);
    }

    if (nonCryptoPercentGateStep(&dir_ls->payload_corruption_gate))
    {
        uint8_t *data = sbufGetMutablePtr(buf);
        uint32_t size = sbufGetLength(buf);

        if (size > 0)
        {
            // Corrupt up to 10% of the payload, at least 1 byte.
            uint32_t corrupt_bytes = (size > 10) ? (size / 10) : 1;
            for (uint32_t i = 0; i < corrupt_bytes; i++)
            {
                uint32_t offset = fastRand() % size;
                data[offset] ^= (uint8_t) (fastRand() & 0xFF);
            }
            LOGD("Disturber: Corrupted %s payload (corrupted bytes: %u)", dir_name, corrupt_bytes);
        }
    }

    if (dir_ls->held_payload != NULL)
    {
        LOGD("Disturber: Sending held %s payload before current one (chance: %d%%)",
             dir_name,
             ts->chance_payload_out_of_order);

        sbuf_t *held_buf     = dir_ls->held_payload;
        dir_ls->held_payload = NULL;

        if (dup_buf != NULL)
        {
            disturberScheduleForwardPayload(t, l, dup_buf, direction);
        }
        disturberScheduleForwardPayload(t, l, buf, direction);

        forward(t, l, held_buf);
        return;
    }

    if (nonCryptoPercentGateStep(&dir_ls->payload_out_of_order_gate))
    {
        dir_ls->held_payload = buf;
        if (dup_buf != NULL)
        {
            disturberScheduleForwardPayload(t, l, dup_buf, direction);
        }
        return;
    }

    if (nonCryptoPercentGateStep(&dir_ls->payload_delay_gate))
    {
        const uint32_t delay_ms = fastRandRange32((uint32_t) ts->delay_min_ms, (uint32_t) ts->delay_max_ms);
        LOGD("Disturber: Delaying %s payload by %u ms (chance: %d%%)",
             dir_name,
             (unsigned int) delay_ms,
             ts->chance_payload_delay);
        /* Fault-injection delay traffic is intentionally lossy on refusal. */
        const line_task_submit_result_e result =
            lineScheduleDelayedTaskWithBuf(l, disturberGetForwardPayloadFn(direction), delay_ms, t, buf, NULL);
        discard result;
        if (dup_buf != NULL)
        {
            disturberScheduleForwardPayload(t, l, dup_buf, direction);
        }
        return;
    }

    if (nonCryptoPercentGateStep(&dir_ls->connection_deadhang_gate))
    {
        LOGD("Disturber: Putting %s direction into deadhang (chance: %d%%)", dir_name, ts->chance_connection_deadhang);
        dir_ls->is_deadhang = true;
        lineReuseBuffer(l, buf);
        if (dup_buf != NULL)
        {
            disturberScheduleForwardPayload(t, l, dup_buf, direction);
        }
        return;
    }

    if (dup_buf != NULL)
    {
        disturberScheduleForwardPayload(t, l, dup_buf, direction);
    }

    forward(t, l, buf);
}
