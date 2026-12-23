#pragma once

#include "wwapi.h"

/* Initialize only the header of fresh storage with no runtime slots.
 * Some probes protect the page immediately after it. Use a chain for dispatch. */
static inline void testRawLineInit(line_t *line, wid_t wid)
{
    *line = (line_t) {
        .allocation_refs                          = 1,
        .wid                                      = wid,
        .lifetime_holds                           = 1,
        .routing_context.src_ctx.ip_address.type  = IPADDR_TYPE_V4,
        .routing_context.dest_ctx.ip_address.type = IPADDR_TYPE_V4,
    };
}
