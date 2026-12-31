#pragma once

#include "wwapi.h"

enum
{
    kSpareMaxOpening  = 4,
    kSpareRetryBaseMs = 500,
    kSpareRetryMaxMs  = 30000
};

/* Embedded in each worker's pool. Only the owner queues reserved opens.
 * Startup posts a separate request with no reservation. */
typedef struct spare_refill_s
{
    tunnel_t *owner;
    void (*open)(tunnel_t *t, wid_t wid);
    void (*report_refusal)(wid_t wid, worker_message_cancel_reason_e reason);
    wtimer_t *retry_timer;
    uint32_t  connecting_count; // Queued opens and connecting lines, excluding the retry timer.
    uint32_t  unused_count;     // Established and still waiting for assignment.
    uint32_t  retry_base_ms;    // Zero during normal refill.
} spare_refill_t;

static inline void spareAdvanceBackoff(spare_refill_t *refill)
{
    refill->retry_base_ms =
        refill->retry_base_ms ? min(2U * refill->retry_base_ms, (uint32_t) kSpareRetryMaxMs) : kSpareRetryBaseMs;
}

static inline void spareResetBackoff(spare_refill_t *refill)
{
    refill->retry_base_ms = 0;
    wtimerDeleteAndClear(&refill->retry_timer);
}

static inline void spareReleaseOpening(spare_refill_t *refill)
{
    assert(refill->connecting_count > 0);
    --refill->connecting_count;
}

static inline void spareMarkEstablished(spare_refill_t *refill)
{
    // Est alone is insufficient to reset backoff. Finish can follow immediately.
    spareReleaseOpening(refill);
    ++refill->unused_count;
}

static inline void spareReleaseUnused(spare_refill_t *refill)
{
    assert(refill->unused_count > 0);
    --refill->unused_count;
}
