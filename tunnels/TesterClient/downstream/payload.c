#include "structure.h"

#include "loggers/network_logger.h"

static bool testerclientInferPacketChunkIndex(tunnel_t *t, sbuf_t *buf, uint8_t *chunk_index_out)
{
    const uint8_t  chunk_count = testerclientGetChunkCount(t);
    const uint32_t payload_len = sbufGetLength(buf);

    for (uint8_t i = 0; i < chunk_count; ++i)
    {
        if (payload_len == testerclientGetChunkSize(t, i))
        {
            *chunk_index_out = i;
            return true;
        }
    }

    return false;
}

static void testerclientTunnelDownStreamPayloadStateless(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    testerclient_lstate_t *ls          = lineGetState(l, t);
    uint32_t               bad_offset  = 0;
    uint8_t                expected    = 0;
    uint8_t                actual      = 0;
    uint8_t                chunk_index = 0;
    const uint8_t          chunk_count = testerclientGetChunkCount(t);

    if (ls->response_complete)
    {
        lineReuseBuffer(l, buf);
        testerclientFail(t, l, "received extra packet-mode response payload after verification completed");
        return;
    }

    if (! testerclientInferPacketChunkIndex(t, buf, &chunk_index))
    {
        lineReuseBuffer(l, buf);
        testerclientFail(t, l, "received packet-mode response with unexpected packet size");
        return;
    }

    if (chunk_index >= ls->request_tx_index)
    {
        lineReuseBuffer(l, buf);
        testerclientFail(t, l, "received a stateless packet response for an unsent request");
        return;
    }

    if ((ls->packet_stateless_response_mask & (1U << chunk_index)) != 0)
    {
        lineReuseBuffer(l, buf);
        testerclientFail(t, l, "received duplicate packet-mode stateless response chunk");
        return;
    }

    if (! testerclientVerifyChunk(
            t, l, buf, chunk_index, kTesterClientDirectionResponse, &bad_offset, &expected, &actual))
    {
        LOGE("TesterClient: worker %u packet response chunk %u mismatch (size=%zu expected_size=%u bad_offset=%u "
             "expected=0x%02x actual=0x%02x)",
             (unsigned int) lineGetWID(l),
             (unsigned int) chunk_index,
             sbufGetLength(buf),
             (unsigned int) testerclientGetChunkSize(t, chunk_index),
             (unsigned int) bad_offset,
             (unsigned int) expected,
             (unsigned int) actual);
        lineReuseBuffer(l, buf);
        testerclientFail(t, l, "packet-mode stateless response chunk did not match the expected pattern");
        return;
    }

    lineReuseBuffer(l, buf);
    ls->packet_stateless_response_mask |= (1U << chunk_index);
    ls->response_rx_index += 1;

    if (ls->response_rx_index == chunk_count)
    {
        const uint32_t complete_mask = (1U << chunk_count) - 1U;
        if ((ls->packet_stateless_response_mask & complete_mask) != complete_mask)
        {
            /*
             * Category D: the counter and the mask are updated together on the
             * single path above, and duplicates are rejected before either is
             * touched, so they cannot disagree unless this state is corrupt.
             */
            LOGF("TesterClient: packet-mode stateless response count reached completion with missing chunks");
            abortProgramNow(1);
        }

        ls->response_complete = true;
        testerclientMarkWorkerComplete(t, l);
    }
}

void testerclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    testerclient_tstate_t *ts = tunnelGetState(t);
    if (ts->downstream_affinity != NULL)
    {
        packetAffinityForward(ts->downstream_affinity, l, buf);
        return;
    }
    testerclientTunnelDownStreamPayloadAfterAffinity(t, l, buf);
}

void testerclientTunnelDownStreamPayloadAfterAffinity(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    testerclient_lstate_t *ls = lineGetState(l, t);
    testerclient_tstate_t *ts = tunnelGetState(t);

    if (ls->terminal_failure)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ts->packet_mode)
    {
        if (ts->packet_stateless)
        {
            testerclientTunnelDownStreamPayloadStateless(t, l, buf);
            return;
        }

        uint32_t bad_offset  = 0;
        uint8_t  expected    = 0;
        uint8_t  actual      = 0;
        uint8_t  chunk_count = testerclientGetChunkCount(t);

        if (ls->response_complete)
        {
            lineReuseBuffer(l, buf);
            testerclientFail(t, l, "received extra packet-mode response payload after verification completed");
            return;
        }

        if (ls->response_rx_index >= chunk_count)
        {
            lineReuseBuffer(l, buf);
            testerclientFail(t, l, "received more packet-mode responses than expected");
            return;
        }

        // TesterServer replies to each packet. A Pause can delay the
        // remaining requests while replies to the submitted prefix arrive.
        if (ls->response_rx_index >= ls->request_tx_index)
        {
            lineReuseBuffer(l, buf);
            testerclientFail(t, l, "received a packet response for an unsent request");
            return;
        }

        if (! testerclientVerifyChunk(
                t, l, buf, ls->response_rx_index, kTesterClientDirectionResponse, &bad_offset, &expected, &actual))
        {
            LOGE("TesterClient: worker %u packet response chunk %u mismatch (size=%zu expected_size=%u bad_offset=%u "
                 "expected=0x%02x actual=0x%02x)",
                 (unsigned int) lineGetWID(l),
                 (unsigned int) ls->response_rx_index,
                 sbufGetLength(buf),
                 (unsigned int) testerclientGetChunkSize(t, ls->response_rx_index),
                 (unsigned int) bad_offset,
                 (unsigned int) expected,
                 (unsigned int) actual);
            lineReuseBuffer(l, buf);
            testerclientFail(t, l, "packet-mode response chunk did not match the expected pattern");
            return;
        }

        lineReuseBuffer(l, buf);
        ls->response_rx_index += 1;

        if (ls->response_rx_index == chunk_count)
        {
            ls->response_complete = true;
            testerclientMarkWorkerComplete(t, l);
        }
        return;
    }

    if (! ls->request_complete && ! ts->allow_early_response)
    {
        lineReuseBuffer(l, buf);
        testerclientFail(t, l, "received response payload before request send completed");
        return;
    }

    if (ls->response_complete)
    {
        lineReuseBuffer(l, buf);
        testerclientFail(t, l, "received extra response payload after verification completed");
        return;
    }

    bufferstreamPush(&ls->read_stream, buf);

    if (bufferstreamGetLength(&ls->read_stream) > testerclientGetRemainingBytes(t, ls->response_rx_index))
    {
        testerclientFail(t, l, "buffered response exceeds remaining expected bytes");
        return;
    }

    const uint8_t chunk_count = testerclientGetChunkCount(t);

    while (ls->response_rx_index < chunk_count &&
           bufferstreamGetLength(&ls->read_stream) >= testerclientGetChunkSize(t, ls->response_rx_index))
    {
        uint32_t bad_offset = 0;
        uint8_t  expected   = 0;
        uint8_t  actual     = 0;
        sbuf_t  *chunk_buffer =
            bufferstreamReadExact(&ls->read_stream, testerclientGetChunkSize(t, ls->response_rx_index));

        if (! testerclientVerifyChunk(t,
                                      l,
                                      chunk_buffer,
                                      ls->response_rx_index,
                                      kTesterClientDirectionResponse,
                                      &bad_offset,
                                      &expected,
                                      &actual))
        {
            lineReuseBuffer(l, chunk_buffer);
            LOGE("TesterClient: worker %u response chunk %u mismatch at byte %u (expected=0x%02x actual=0x%02x)",
                 (unsigned int) lineGetWID(l),
                 (unsigned int) ls->response_rx_index,
                 (unsigned int) bad_offset,
                 (unsigned int) expected,
                 (unsigned int) actual);
            testerclientFail(t, l, "response chunk did not match the expected pattern");
            return;
        }

        lineReuseBuffer(l, chunk_buffer);
        ls->response_rx_index += 1;
    }

    if (ls->response_rx_index == chunk_count)
    {
        // Admission bounded the buffered bytes by exactly the chunks consumed above.
        assert(bufferstreamIsEmpty(&ls->read_stream));

        ls->response_complete = true;
        testerclientMarkWorkerComplete(t, l);
    }
}
