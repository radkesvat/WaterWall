#pragma once

#include "shiftbuffer.h"

/* Worker-owned accounting only: no buffer ownership or callbacks. A budget has
 * a stable address and outlives its queues and reservations. Limits are immutable;
 * SIZE_MAX is unrestricted, zero is a real allowance. */
typedef struct buffer_budget_cost_s
{
    size_t bytes;
    size_t charge;
} buffer_budget_cost_t;

typedef struct buffer_budget_s
{
    buffer_budget_cost_t limits;
    buffer_budget_cost_t used;
} buffer_budget_t;

/* Zero is empty. Move by assignment followed by clearing the source; never copy
 * a live reservation into independently released owners. */
typedef struct buffer_budget_reservation_s
{
    buffer_budget_t     *budget;
    buffer_budget_cost_t cost;
} buffer_budget_reservation_t;

void                 bufferbudgetInit(buffer_budget_t *budget, buffer_budget_cost_t limits);
buffer_budget_cost_t bufferbudgetGetUsage(const buffer_budget_t *budget);
buffer_budget_cost_t bufferbudgetGetLimits(const buffer_budget_t *budget);

/* Pace new production without reserving space. Empty payloads still cost
 * storage. Round half up without overflowing, even at SIZE_MAX. */
static inline bool bufferbudgetAtHighWater(buffer_budget_cost_t used, buffer_budget_cost_t limits)
{
    return used.charge >= limits.charge - limits.charge / 2 ||
           (used.bytes && used.bytes >= limits.bytes - limits.bytes / 2);
}

static inline bool bufferbudgetAtLowWater(buffer_budget_cost_t used, buffer_budget_cost_t limits)
{
    return used.charge <= limits.charge / 4 && used.bytes <= limits.bytes / 4;
}

/* Valid ordinary and splice buffers have a representable individual queue charge.
 * Adding other costs or acquiring a budget can still fail. */
buffer_budget_cost_t bufferbudgetGetCost(const sbuf_t *buf);
/* Checked form leaves cost unchanged if the charge would overflow. */
bool                 bufferbudgetTryGetCost(const sbuf_t *buf, buffer_budget_cost_t *cost);
bool                 bufferbudgetTryAcquire(buffer_budget_t *budget, buffer_budget_cost_t cost);
/* Accounting underflow is fatal in every build. */
void bufferbudgetRelease(buffer_budget_t *budget, buffer_budget_cost_t cost);

static inline void bufferbudgetReleaseBytes(buffer_budget_t *budget, size_t bytes)
{
    bufferbudgetRelease(budget, (buffer_budget_cost_t) {.bytes = bytes});
}

static inline void bufferbudgetReleaseCharge(buffer_budget_t *budget, size_t charge)
{
    bufferbudgetRelease(budget, (buffer_budget_cost_t) {.charge = charge});
}

/* Assert all owners have settled before their storage is reset. */
void bufferbudgetAssertEmpty(const buffer_budget_t *budget);
/* Requires an empty reservation; failure changes nothing. */
bool bufferbudgetTryReserve(buffer_budget_t *budget, const sbuf_t *buf, buffer_budget_reservation_t *reservation);
/* Each component of remaining must be <= its previous value. */
void bufferbudgetReservationReduce(buffer_budget_reservation_t *reservation, buffer_budget_cost_t remaining);
/* Consumes logical bytes only; preserves the original charge. */
void bufferbudgetReservationSetBytes(buffer_budget_reservation_t *reservation, size_t remaining);
/* Empty release is a no-op; live release clears the record. */
void bufferbudgetReservationRelease(buffer_budget_reservation_t *reservation);
