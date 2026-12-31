#pragma once

#include "../../../session_output_result.h"
#include "wwapi.h"

#include "EnetCommon/settings.h"

/*
 * One ENet session on one WaterWall worker.
 *
 * A session owns one EnetCommon driver, one worker timer, and the buffers that travel between the driver and the
 * node. The driver's sinks only stage; the session hands staged datagrams and stream bytes to the node after the
 * driver call has returned, so a neighbouring tunnel can never reenter ENet.
 *
 * Input received inside a callback joins the FIFO. A waiting write can pause its producer immediately.
 * Every call for one session happens on its worker.
 */

typedef struct enet_session_s enet_session_t;

typedef enum enet_session_result_e
{
    kEnetSessionClosed,          /* the local close finished */
    kEnetSessionPeerClosed,      /* the peer disconnected, or it timed out */
    kEnetSessionAborted,         /* the owner aborted: the carrier finished or the worker is stopping */
    kEnetSessionDrainTimeout,    /* close-drain-timeout-ms expired before the peer confirmed the close */
    kEnetSessionConnectTimeout,  /* server: no native connection within no-recv-timeout-ms */
    kEnetSessionProtocolFailure, /* the peer broke the stream contract, or ENet failed */
    kEnetSessionCapacityFailure, /* the hard send cap or the nested-input budget refused data */
} enet_session_result_t;

typedef struct enet_session_config_s
{
    enet_settings_t settings;
    bool            client;            /* true sends the native connect request; false waits for one */
    buffer_pool_t  *pool;              /* owner worker's pool; outlives the session */
    struct session_output_s *output; /* Endpoint owning independent wakes, or NULL for a standalone driver. */
    wloop_t        *loop;              /* NULL permits deterministic explicit Tick calls */
    uint64_t (*now)(void *clock_user); /* NULL uses the loop's monotonic clock */
    void *clock_user;
} enet_session_config_t;

typedef struct enet_session_callbacks_s
{
    /* A line-backed endpoint checks its live links once per driver entry. */
    bool (*admit)(void *user);
    /* Check the destination before handoff. A terminal pass cannot wait for a wake. */
    session_output_result_t (*check_output)(void *user, bool wire, unsigned sent, bool terminal);
    /* emit and payload transfer the entire buffer on every return. */
    void (*emit)(void *user, sbuf_t *packet);
    void (*payload)(void *user, sbuf_t *payload);
    /* The native handshake finished. Called once, before the first payload. */
    void (*connected)(void *user);
    /* The local send hold changed. The new state is published before the call. */
    void (*pressure)(void *user, bool paused);
    /* The session ended. Called once. It may release the owner's reference; destroy_user runs at final release. */
    void (*terminal)(void *user, enet_session_result_t result);
    void (*destroy_user)(void *user);
} enet_session_callbacks_t;

/* Create owns one reference. Returns NULL when ENet or the worker timer refuses the session. */
enet_session_t *enetSessionCreate(const enet_session_config_t *config, const enet_session_callbacks_t *callbacks,
                                  void *user);
void            enetSessionRetain(enet_session_t *session);
void            enetSessionRelease(enet_session_t *session);
/* Start after publication. The client's carrier Init may still be queued ahead of the first datagrams. */
void enetSessionStart(enet_session_t *session);
/* Continue a staged batch after a deferred or blocked output. */
void enetSessionContinue(void *session);
/* Send takes ownership of application bytes. They are dropped after AppFinish. */
void enetSessionSend(enet_session_t *session, sbuf_t *payload);
/* Input takes ownership of one carrier datagram. */
void enetSessionInput(enet_session_t *session, sbuf_t *packet);
/* The application finished: deliver what was accepted, then close. Ends with kEnetSessionClosed, or with
 * kEnetSessionDrainTimeout at the deadline. */
void enetSessionAppFinishAt(enet_session_t *session, uint64_t submitted_ms);
void enetSessionAppFinish(enet_session_t *session);
/* Stop sending. The carrier drain owns the receive queue and admitted
 * datagrams. A step can consume a control packet without producing bytes. */
void enetSessionCarrierFinish(enet_session_t *session);
sbuf_t *enetSessionTakeReceived(enet_session_t *session);
/* Ends the session now and runs the terminal callback before returning. Nothing is emitted. */
void enetSessionAbort(enet_session_t *session, enet_session_result_t result);
/* Runs protocol timers at the given time. The worker timer calls it; tests without a loop call it directly. */
void enetSessionTick(enet_session_t *session, uint64_t now);
/* Worker quiescence: detaches the timer and stops every callback except the terminal one. */
void enetSessionQuiesce(enet_session_t *session);
bool enetSessionIsAlive(const enet_session_t *session);
bool enetSessionIsConnected(const enet_session_t *session);
/* Private bytes or remaining receive work. Valid through the terminal callback. */
bool enetSessionHasUndeliveredStream(const enet_session_t *session);
/* Local send hold; published before the pressure callback. */
bool enetSessionIsPressured(const enet_session_t *session);
/* Outstanding application bytes, including writes still waiting in the input FIFO. */
size_t enetSessionQueuedBytes(const enet_session_t *session);
/* Read-only diagnostics for focused tests. */
uint64_t enetSessionDroppedDatagrams(const enet_session_t *session);
uint64_t enetSessionCloseDeadline(const enet_session_t *session);
