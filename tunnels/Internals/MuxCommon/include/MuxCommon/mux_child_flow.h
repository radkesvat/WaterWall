#pragma once

#include "tunnel.h"

/* Owner-worker state embedded in a child. Links borrow the containing state;
 * membership is a local pressure reason, independent of peer pressure. Unlink before detaching or destroying the child.
 */
typedef struct mux_child_flow_s
{
    struct mux_child_flow_s *hold_prev;
    struct mux_child_flow_s *hold_next;
    bool                     peer_flow_paused : 1;      // Peer requested the child's producer pause.
    bool                     parent_write_paused : 1;   // Membership in the parent's local hold FIFO.
    bool                     capacity_paused : 1;       // WW holds an intact Reactive batch at Mux.
    bool                     wire_paused : 1; // Credit Mux startup, staging, transport, credit or close pressure.
} mux_child_flow_t;

typedef struct mux_hold_list_s
{
    mux_child_flow_t *head;
    mux_child_flow_t *tail;
    uint32_t          count;
} mux_hold_list_t;

/* Callback-free, allocation-free FIFO operations. Add requires an attached,
 * open child. A held child belongs to exactly one list; Remove requires that
 * same list. Repeated Add/Remove preserve membership and other holds. */
void muxHoldAdd(mux_hold_list_t *list, mux_child_flow_t *child);
void muxHoldRemove(mux_hold_list_t *list, mux_child_flow_t *child);
bool muxChildSourcePaused(const mux_child_flow_t *child, bool child_open);

typedef enum mux_orientation_e
{
    kMuxChildrenTowardPrev,
    kMuxChildrenTowardNext,
} mux_orientation_t;

/* Apply this child's combined pressure to the source of its data.
 * Independent input gates and wire credit have separate owners. */
void muxChildFlowSync(tunnel_t *t, line_t *child_l, mux_child_flow_t *flow, bool child_open, bool quiescing,
                      mux_orientation_t orientation);
