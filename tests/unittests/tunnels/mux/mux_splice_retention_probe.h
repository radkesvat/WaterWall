/*
 * Covers: mux splice retention probe; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Opt-in fixture/header composition. The including suite owns setup, case publication, and
 * cleanup; this header has no independent CTest entry.
 * CTest: Shared header; see the including suite for execution.
 */
/* Included only by the two existing Mux frame fixtures. These wrappers observe
 * the real production representation helpers, not an alternative pipe reader. */
#pragma once

static uint64_t pqMaterializedBodyBytes;

void __real_sbufSpliceGatherPrefix(sbuf_t *buf, size_t bytes);
void __wrap_sbufSpliceGatherPrefix(sbuf_t *buf, size_t bytes);
void __wrap_sbufSpliceGatherPrefix(sbuf_t *buf, size_t bytes)
{
    pqMaterializedBodyBytes += bytes - sbufGetResidentPrefixLength(buf);
    __real_sbufSpliceGatherPrefix(buf, bytes);
}

/* The range helper can read the pipe inside its own object, outside the
 * linker's sbufSpliceReadToBuffer wrapper. Count only ordinary results. */
sbuf_t *__real_sbufMoveRangeTo(buffer_pool_t *pool, sbuf_t *buf, sbuf_t *dest, size_t bytes, size_t size,
                               uint16_t padding);
sbuf_t *__wrap_sbufMoveRangeTo(buffer_pool_t *pool, sbuf_t *buf, sbuf_t *dest, size_t bytes, size_t size,
                               uint16_t padding);
sbuf_t *__wrap_sbufMoveRangeTo(buffer_pool_t *pool, sbuf_t *buf, sbuf_t *dest, size_t bytes, size_t size,
                               uint16_t padding)
{
    const size_t prefix = sbufGetResidentPrefixLength(buf);
    sbuf_t      *out    = __real_sbufMoveRangeTo(pool, buf, dest, bytes, size, padding);
    if (bytes > prefix && ! sbufIsSplice(out))
        pqMaterializedBodyBytes += bytes - prefix;
    return out;
}

sbuf_t *__real_sbufSpliceReadToBuffer(sbuf_t *buf, sbuf_t *dest, size_t bytes);
sbuf_t *__wrap_sbufSpliceReadToBuffer(sbuf_t *buf, sbuf_t *dest, size_t bytes);
sbuf_t *__real_sbufSpliceMaterializeToBuffer(sbuf_t *buf, sbuf_t *dest, buffer_pool_t *pool);
sbuf_t *__wrap_sbufSpliceMaterializeToBuffer(sbuf_t *buf, sbuf_t *dest, buffer_pool_t *pool);

sbuf_t *__wrap_sbufSpliceReadToBuffer(sbuf_t *buf, sbuf_t *dest, size_t bytes)
{
    const size_t prefix = sbufGetResidentPrefixLength(buf);
    pqMaterializedBodyBytes += bytes > prefix ? bytes - prefix : 0;
    return __real_sbufSpliceReadToBuffer(buf, dest, bytes);
}

sbuf_t *__wrap_sbufSpliceMaterializeToBuffer(sbuf_t *buf, sbuf_t *dest, buffer_pool_t *pool)
{
    pqMaterializedBodyBytes += sbufGetLength(buf) - sbufGetResidentPrefixLength(buf);
    return __real_sbufSpliceMaterializeToBuffer(buf, dest, pool);
}

void __real_sbufReadRangeToMemory(sbuf_t *buf, void *dest, size_t bytes);
void __wrap_sbufReadRangeToMemory(sbuf_t *buf, void *dest, size_t bytes);
void __wrap_sbufReadRangeToMemory(sbuf_t *buf, void *dest, size_t bytes)
{
    const size_t prefix = sbufGetResidentPrefixLength(buf);
    pqMaterializedBodyBytes += bytes > prefix ? bytes - prefix : 0;
    __real_sbufReadRangeToMemory(buf, dest, bytes);
}
