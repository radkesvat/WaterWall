#pragma once

/* TrojanClient and VlessClient exercise first-request allocation and timer refusal.
 * Include once, in place of the ordinary line harness. Keep its ownership ledger
 * for every successful checkout. Link the harness wrappers and --wrap=wtimerReset. */
#define __wrap_bufferpoolTryGetBestFit trackedTryGetBestFit
#include "fixtures/failure/tunnel_line_failure_harness.h"
#undef __wrap_bufferpoolTryGetBestFit

#include "wloop_internal.h"

static bool fail_initial_allocation;
sbuf_t     *__wrap_bufferpoolTryGetBestFit(buffer_pool_t *pool, uint64_t size, uint16_t padding);
sbuf_t     *__wrap_bufferpoolTryGetBestFit(buffer_pool_t *pool, uint64_t size, uint16_t padding)
{
    if (fail_initial_allocation)
    {
        fail_initial_allocation = false;
        return NULL;
    }
    return trackedTryGetBestFit(pool, size, padding);
}

static bool refuse_first_payload_reset;
bool        __real_wtimerReset(wtimer_t *, uint32_t);
bool        __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool        __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms)
{
    return ! refuse_first_payload_reset && __real_wtimerReset(timer, timeout_ms);
}
