#include "buffer_budget.h"
#include "loggers/internal_logger.h"

void bufferbudgetInit(buffer_budget_t *budget, buffer_budget_cost_t limits)
{
    *budget = (buffer_budget_t) {.limits = limits};
}

buffer_budget_cost_t bufferbudgetGetUsage(const buffer_budget_t *budget)
{
    return budget->used;
}

buffer_budget_cost_t bufferbudgetGetLimits(const buffer_budget_t *budget)
{
    return budget->limits;
}

buffer_budget_cost_t bufferbudgetGetCost(const sbuf_t *buf)
{
    return (buffer_budget_cost_t) {sbufGetLength(buf), sbufGetQueueCharge(buf)};
}

bool bufferbudgetTryGetCost(const sbuf_t *buf, buffer_budget_cost_t *cost)
{
    size_t charge;
    if (! sbufTryGetQueueCharge(buf, &charge))
        return false;
    *cost = (buffer_budget_cost_t) {sbufGetLength(buf), charge};
    return true;
}

bool bufferbudgetTryAcquire(buffer_budget_t *budget, buffer_budget_cost_t cost)
{
    assert(budget->used.bytes <= budget->limits.bytes && budget->used.charge <= budget->limits.charge);
    if (cost.bytes > budget->limits.bytes - budget->used.bytes ||
        cost.charge > budget->limits.charge - budget->used.charge)
        return false;
    budget->used.bytes += cost.bytes;
    budget->used.charge += cost.charge;
    return true;
}

void bufferbudgetRelease(buffer_budget_t *budget, buffer_budget_cost_t cost)
{
    if (UNLIKELY(cost.bytes > budget->used.bytes || cost.charge > budget->used.charge))
    {
        LOGF("BufferBudget: retained ownership accounting underflow");
        abortProgramNow(1);
    }
    budget->used.bytes -= cost.bytes;
    budget->used.charge -= cost.charge;
}

void bufferbudgetAssertEmpty(const buffer_budget_t *budget)
{
    assert(budget->used.bytes == 0 && budget->used.charge == 0);
    discard budget;
}

bool bufferbudgetTryReserve(buffer_budget_t *budget, const sbuf_t *buf, buffer_budget_reservation_t *reservation)
{
    assert(reservation->budget == NULL);
    const buffer_budget_cost_t cost = bufferbudgetGetCost(buf);
    if (! bufferbudgetTryAcquire(budget, cost))
        return false;
    *reservation = (buffer_budget_reservation_t) {budget, cost};
    return true;
}

void bufferbudgetReservationReduce(buffer_budget_reservation_t *reservation, buffer_budget_cost_t remaining)
{
    assert(reservation->budget != NULL);
    assert(remaining.bytes <= reservation->cost.bytes && remaining.charge <= reservation->cost.charge);
    bufferbudgetRelease(reservation->budget,
                        (buffer_budget_cost_t) {reservation->cost.bytes - remaining.bytes,
                                                reservation->cost.charge - remaining.charge});
    reservation->cost = remaining;
}

void bufferbudgetReservationSetBytes(buffer_budget_reservation_t *reservation, size_t remaining)
{
    buffer_budget_cost_t cost = reservation->cost;
    cost.bytes                = remaining;
    bufferbudgetReservationReduce(reservation, cost);
}

void bufferbudgetReservationRelease(buffer_budget_reservation_t *reservation)
{
    if (reservation->budget == NULL)
        return;
    bufferbudgetRelease(reservation->budget, reservation->cost);
    *reservation = (buffer_budget_reservation_t) {0};
}
