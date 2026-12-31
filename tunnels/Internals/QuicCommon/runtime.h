#pragma once

#include "../session_output.h"
#include "quic_common.h"
#include "tunnel_progress.h"

enum
{
    kQuicPumpWork = 256
};

typedef enum quic_side
{
    kQuicApplication,
    kQuicCarrier
} quic_side_t;

/* Registry membership, each occupied slot and the entered driver protect the
 * context independently. Detaching either side cancels pressure release. */
struct quic_context
{
    tunnel_t                   *tunnel;
    line_t                     *application_line;
    line_t                     *carrier_line;
    wid_t                       wid;
    buffer_pool_t              *pool;
    ww_quic_engine_t           *engine;
    tunnel_wake_t               alarm;
    tunnel_wake_t               pump_deferred;
    quic_context_t             *previous;
    quic_context_t             *next;
    buffer_budget_t             application_budget;
    buffer_budget_t             input_budget;
    buffer_queue_t              application;
    buffer_queue_t              input;
    sbuf_t                     *active_application;
    buffer_budget_reservation_t application_reservation;
    uint64_t                    drain_deadline_us;
    uint8_t                     slot_refs;
    bool                        draining : 1;
    bool                        fin_sent : 1;
    bool                        attached : 1;
    bool                        driving : 1;
    bool                        started : 1;
    bool                        pressure : 1;
    bool                        release_pressure : 1;
};

static inline size_t quicApplicationEntries(quic_context_t *context)
{
    return bufferqueueGetEntryCount(&context->application) + (context->active_application != NULL);
}

/* A client opens the next-side carrier at once. A server waits for
 * authenticated stream opening before creating its next-side service. */
void           quicStartLine(tunnel_t *t, line_t *line);
void           quicProtocolProgress(tunnel_t *t, line_t *line);
void           quicSlotDestroy(tunnel_t *t, line_t *line, line_cleanup_reason_t reason);
input_result_t quicSubmitApplication(tunnel_t *t, line_t *l, input_t *input);
input_result_t quicSubmitCarrier(tunnel_t *t, line_t *l, input_t *input);
/* Application Finish leaves accepted writes on the carrier. Carrier Finish
 * can retain the receive side to hand off a complete stream to the application.
 * Neither helper reflects Finish toward its caller. */
void quicFinishApplication(tunnel_t *t, line_t *l);
void quicFinishCarrier(tunnel_t *t, line_t *l);
void quicRelayEst(tunnel_t *t, line_t *l);

quic_context_t *quicGetContext(tunnel_t *t, line_t *l);
bool            quicEnter(quic_context_t *context);
void            quicLeave(quic_context_t *context);
void            quicRetire(quic_context_t *context, bool fail_stream);
void            quicFail(quic_context_t *context, const char *reason);
void            quicPromoteService(quic_context_t *context);
void            quicStartDrainDeadline(quic_context_t *context, uint64_t elapsed_ms);
void            quicPeerFinish(quic_context_t *context);
void            quicReleaseActiveApplication(quic_context_t *context);
bool            quicFeedCarrierDatagram(quic_context_t *context);
void            quicReleaseApplicationPressure(quic_context_t *context);
void            quicCancelProgress(quic_context_t *context);
bool            quicCarrierPaused(quic_context_t *context);
void            quicResumeApplication(quic_context_t *context);
void            quicUpdateApplicationPressure(quic_context_t *context);
void            quicPump(quic_context_t *context);
void            quicWake(void *userdata);
void            quicCancelWakeups(quic_context_t *context);
void            quicScheduleWakeups(quic_context_t *context, bool more_work);
