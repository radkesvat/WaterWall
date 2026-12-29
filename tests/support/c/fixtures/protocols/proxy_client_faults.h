#pragma once

/* Proxy clients exercise first-request allocation and timer refusal.
 * Include once, in place of the ordinary line harness. Keep its ownership ledger
 * for every successful checkout. Link the harness wrappers and --wrap=wtimerAdd. */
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

/* Refuse the replacement one-shot only. A close can also arm the
 * worker's repeating deadline sweep during the same callback. */
static bool refuse_first_payload_rearm;
wtimer_t   *__real_wtimerAdd(wloop_t *, wtimer_cb, uint32_t, uint32_t);
wtimer_t   *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t delay, uint32_t repeat);
wtimer_t   *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t delay, uint32_t repeat)
{
    if (refuse_first_payload_rearm && repeat == 1)
    {
        refuse_first_payload_rearm = false;
        return NULL;
    }
    return __real_wtimerAdd(loop, cb, delay, repeat);
}
