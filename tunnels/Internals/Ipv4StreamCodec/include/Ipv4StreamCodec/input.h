#pragma once

#include "Ipv4StreamCodec/codec.h"
#include "line.h"

enum
{
    kIpv4StreamTurnPackets = 64
};

/* A TCP carrier borrows the WW cursor. UDP and an undecided carrier
 * transfer one whole record at entry. Several complete IP packets can
 * share a record, but a truncated one never borrows bytes from the next. */
stream_input_t *ipv4streamBeginRead(input_t *input, sbuf_t **record, buffer_pool_t *pool);
sbuf_t         *ipv4streamReadRecord(sbuf_t **record, buffer_pool_t *pool);
