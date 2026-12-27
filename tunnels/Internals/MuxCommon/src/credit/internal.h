#pragma once
#include "MuxCommon/credit/packed.h"
#include "MuxCommon/credit/parent.h"
#include "loggers/network_logger.h"

/* Work, feedback, releases and closing deadlines are independent. An
 * inactive CID never participates in a pump walk. */
typedef struct mux_session_s mux_session_t;
typedef struct
{
    mux_session_t *head, *tail;
} mux_list_t;
typedef enum
{
    kReady,
    kFeedback,
    kDirty,
    kClosing,
    kExpired,
    kStartup,
    kTransport,
    kShared,
    kOpening,
    kListCount
} mux_list_id_t;
typedef struct
{
    mux_session_t *prev, *next;
} mux_link_t;

struct mux_session_s
{
    mux_credit_parent_t   *owner;
    tunnel_feedback_wait_t handoff, reader_sealed;
    mux_link_t             links[kListCount];
    mux_credit_t           tx;
    mux_window_t           window;
    mux_credit_t           rx; // committed = declared, released = published
    uint64_t               arrived, retired, close_at;
    // Keep the first buffer directly. A short transfer leaves its suffix
    // under the same reservation, ahead of any later callback.
    sbuf_t                     *head;
    buffer_budget_reservation_t head_cost;
    buffer_queue_t              staged;
    /* Borrowed only between Attach and Detach. Neither a blocked write nor
     * an outstanding debit keeps an application line alive. */
    line_t              *child;
    mux_child_flow_t    *flow;
    buffer_queue_t      *queue;
    mux_pressure_child_t pressure;
    mux_cid_t            cid;
    uint32_t             first_size, pending_delivery;
    bool                 opened : 1;
    bool                 attached_once : 1;
    bool                 paused : 1;
    bool                 pause_sent : 1;
    bool                 peer_paused : 1;
    bool                 first_received : 1;
    bool                 first_queued : 1;
    bool                 report_due : 1;
    bool                 closing : 1;
    bool                 reset : 1;
    bool                 terminal_sent : 1;
    bool                 peer_terminal : 1;
    bool                 done_sent : 1;
    bool                 peer_done : 1;
};
#define i_type mux_session_map_t
#define i_key  mux_cid_t
#define i_val  mux_session_t *
#include "stc/hmap.h"
#undef i_val
#undef i_key
#undef i_type

struct mux_credit_parent_s
{
    mux_credit_config_t  config;
    tunnel_t            *t;
    line_t              *parent;
    buffer_pool_t       *pool;
    wloop_t             *loop;
    mux_credit_parent_t *prev, *next;
    mux_credit_parent_t *due_prev, *due_next;
    uint64_t             deadline, handshake_at, release_at, grace_at;
    mux_credit_params_t  local;
    mux_credit_pool_t    tx, rx;
    uint32_t             initial_window;
    mux_session_map_t    sessions;
    mux_list_t           lists[kListCount];
    buffer_budget_t      staging;
    buffer_budget_t     *inbound;
    bool                 input_failed, finishing;
    mux_frame_t          frame;
    size_t               turn_bytes;
    uint32_t             remaining;
    uint32_t             pong;
    mux_cid_t            pending_writer;
    uint16_t             padding;
    bool                 client, started, sent, received, pong_pending;
    bool                 running, destroyed, input_ready, check_idle, read_turn;
    bool                 transport_blocked;
};

static inline uint64_t muxNow(const mux_credit_parent_t *p)
{
    return wloopNowMonotonicMS(p->loop);
}

bool muxCreditSchedule(mux_credit_parent_t *p, uint64_t deadline);
void muxCreditUnlink(mux_credit_parent_t *p);
void muxCreditDefer(mux_credit_parent_t *p);
