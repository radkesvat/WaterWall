#pragma once

sbuf_t *__real_sbufCreateWithPadding(size_t length, uint16_t padding);
sbuf_t *__wrap_sbufCreateWithPadding(size_t length, uint16_t padding);
sbuf_t *__wrap_sbufCreateWithPadding(size_t length, uint16_t padding)
{
    /* A dedicated DATA or receive slice can reuse an allocation retired
     * by sbufAppendMerge. Clear the old address only on actual allocation.
     * Pooled checkouts enter the ownership ledger separately. */
    sbuf_t *buf = __real_sbufCreateWithPadding(length, padding);
    twfRequire(! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, buf),
               "allocated an already-live buffer");
    twfLedgerForget(g_twf_buffers.recycled, &g_twf_buffers.recycled_count, buf);
    return buf;
}

sbuf_t *__real_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict first, sbuf_t *restrict second);
sbuf_t *__wrap_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict first, sbuf_t *restrict second);

sbuf_t *__wrap_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict first, sbuf_t *restrict second)
{
    sbuf_t *merged = __real_sbufAppendMerge(pool, first, second);
    /* The buffer_pool.c internal recycle bypasses GNU's external call wrapper. */
    twfLedgerForget(g_twf_buffers.live, &g_twf_buffers.live_count, second);
    if (! twfLedgerContains(g_twf_buffers.recycled, g_twf_buffers.recycled_count, second))
        twfLedgerRemember(g_twf_buffers.recycled, &g_twf_buffers.recycled_count, second, "too many merged buffers");
    if (merged != first)
    {
        twfLedgerForget(g_twf_buffers.live, &g_twf_buffers.live_count, first);
        if (! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, merged))
            twfTrackAcquired(merged);
    }
    return merged;
}
