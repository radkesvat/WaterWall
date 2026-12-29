#pragma once

#include "fixtures/buffer_ledger.h"

/* Link with --wrap=sbufCreateWithPadding alongside the pool wrappers. */
sbuf_t *__real_sbufCreateWithPadding(size_t length, uint16_t padding);
sbuf_t *__wrap_sbufCreateWithPadding(size_t length, uint16_t padding);
sbuf_t *__wrap_sbufCreateWithPadding(size_t length, uint16_t padding)
{
    /* A dedicated receive slice can reuse a freed splice source's
     * address. Clear it only on an actual allocation. Pooled checkouts
     * enter the ownership ledger separately. */
    sbuf_t *buf = __real_sbufCreateWithPadding(length, padding);
    twfRequire(! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, buf),
               "allocated an already-live buffer");
    twfLedgerForget(g_twf_buffers.recycled, &g_twf_buffers.recycled_count, buf);
    return buf;
}
