#pragma once

#include "lwip/tcp.h"
#include "net/line.h"
#include "net/tunnel_input.h"

#include <assert.h>
#include <stdint.h>

/* tcp_sndbuf reports bytes. A single COPY can still need more segment
 * objects than the entire pool, with no outstanding ACK to free any.
 * ERR_MEM rolls back that call, so try shorter prefixes at the same address.
 * Halving the 16-bit length bounds this to 16 attempts, even for a tiny MSS.
 * The caller owns the suffix and decides when to output, pause or close. */
static inline err_t wwLwipBridgeWritePrefix(struct tcp_pcb *pcb, const uint8_t *data, uint32_t length,
                                            uint16_t *accepted)
{
    assert(length > 0);
    const uint16_t available = tcp_sndbuf(pcb);
    uint16_t       amount    = (uint16_t) LWIP_MIN(length, available);
    *accepted                = 0;
    while (amount > 0)
    {
        const err_t result = tcp_write(pcb, data, amount, TCP_WRITE_FLAG_COPY);
        if (result != ERR_MEM)
        {
            if (result == ERR_OK)
                *accepted = amount;
            return result;
        }
        amount /= 2;
    }
    return ERR_MEM;
}

/* A scaled send window can accept several 16-bit calls. The explicit
 * input gate keeps later deliveries behind this suffix until the ACK or
 * poll retry runs outside the stack. Only consume successful COPY calls. */
static inline err_t wwLwipBridgeWriteInput(struct tcp_pcb *pcb, stream_input_t *stream)
{
    bool  wrote  = false;
    err_t result = ERR_OK;
    while (streamAvailable(stream) != 0)
    {
        const uint32_t count = (uint32_t) min(streamAvailable(stream), (size_t) UINT16_MAX);
        const uint8_t *bytes = streamPeek(stream, count);
        if (UNLIKELY(bytes == NULL))
            return ERR_VAL;
        uint16_t accepted;
        result = wwLwipBridgeWritePrefix(pcb, bytes, count, &accepted);
        if (result != ERR_OK)
            break;
        streamConsume(stream, accepted);
        wrote = true;
    }
    if (wrote)
        tcp_output(pcb);
    return result;
}

/* Finish transfers a previously reserved suffix into the independent
 * closer. The packet bridge receives ordinary buffers only. No line,
 * view or worker allocation follows the PCB into that closer. */
static inline uint8_t *wwLwipBridgeDetachInput(input_t *input, line_t *line, uint32_t total)
{
    uint8_t *bytes  = memoryAllocate(total);
    uint32_t offset = 0;
    while (inputHasItem(input))
    {
        sbuf_t        *buf    = inputTake(input);
        const uint32_t length = sbufGetLength(buf);
        assert(length <= total - offset);
        memoryCopy(bytes + offset, sbufGetRawPtr(buf), length);
        offset += length;
        lineReuseBuffer(line, buf);
    }
    assert(offset == total);
    return bytes;
}
