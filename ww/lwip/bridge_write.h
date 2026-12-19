#pragma once

#include "lwip/tcp.h"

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
