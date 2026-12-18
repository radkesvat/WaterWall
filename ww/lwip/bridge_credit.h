#pragma once

#include "wwapi.h"

/* A subset of the PCB's already checked rx_uncredited. The bridge slot
 * owns the decision. A detached TCP drain accounts for the complete
 * outstanding amount even if Finish wins before reverse feedback settles. */
typedef struct ww_lwip_bridge_credit_s
{
    tunnel_feedback_t decision;
    uint32_t          pending;
    bool              resume_writer;
} ww_lwip_bridge_credit_t;

/* Record ownership before submission. A direct dispatch can already have
 * transferred the full debt to a closer and cleared the slot on return. */
static inline void wwLwipBridgeRecordCredit(ww_lwip_bridge_credit_t *credit, uint32_t amount)
{
    assert(amount <= UINT32_MAX - credit->pending);
    credit->pending += amount;
}

/* The line task or active flow holds the allocation. Read credit and
 * releasing a blocked writer both need the final state of this same line. */
static inline void wwLwipBridgeAwaitFeedback(ww_lwip_bridge_credit_t *credit, line_t *line, uint32_t paused,
                                             void (*settle)(void *), void *owner)
{
    if (credit->pending != 0 || paused != 0 || credit->resume_writer)
    {
        const bool admitted = tunnelAfterFeedback(line, &credit->decision, settle, owner);
        discard    admitted; // Quiescence leaves credit with the PCB through owner drain.
    }
}

static inline void wwLwipBridgeCancelCredit(ww_lwip_bridge_credit_t *credit)
{
    tunnelCancelFeedback(&credit->decision);
    credit->pending       = 0;
    credit->resume_writer = false;
}
