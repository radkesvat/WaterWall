#pragma once

/*
 * Declares cross-worker pipe tunnel APIs.
 */

#include "tunnel.h"

/**
 * @brief Create a new pipeline tunnel.
 *
 * @param child Pointer to the child tunnel.
 * @return tunnel_t* Pointer to the created tunnel.
 */
tunnel_t *pipetunnelCreate(tunnel_t *child);

/** Borrow the wrapped tunnel during construction, before next is linked. */
tunnel_t *pipetunnelGetChild(tunnel_t *wrapper);

/**
 * @brief Destroy the pipeline tunnel.
 *
 * @param t Pointer to the tunnel.
 */
void pipetunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);

/**
 * @brief Pipe to a specific WID.
 * Copies ingress metadata, the source line's current mark and destination transport
 * offer before destination-worker Init. An offer allowing UDP also copies
 * the destination and keeps whole datagrams in both directions for the
 * lifetime of the pair. Only exact TCP permits splitting a handoff.
 * A source transport's outstanding write
 * hold applies to the companion before Init. Each worker parks data until
 * its consumer is available and publishes its own hold to the other worker.
 * A separate allowance per direction covers posted and parked pieces.
 * Unsent pieces wait on the source line under its normal input limit.
 *
 * Both wrapper and child have already joined this transport. On success
 * transfer delivered stream bytes through pipeReplayUpstreamInput() or an
 * owned buffer through pipeReplayUpstreamPayload(). Detach any local
 * protocol duties. The original child remains a participant until it
 * receives upstream Finish. A refusal leaves the original attachment intact.
 *
 * @param t Wrapped child, on the transport worker.
 * @param l Managed, borrowed transport.
 * @param wid_to WID to pipe to.
 */
bool pipeTo(tunnel_t *t, line_t *l, wid_t wid_to);

/* For a shared owner reserving demand before migration. On refusal
 * the caller still owns it. After publication the receiving worker
 * returns it during wrapper cleanup unless the child's Init assumed
 * ownership with pipeClaimReservation(). */
typedef void (*PipeReleaseReservationFn)(tunnel_t *child, wid_t wid);
bool pipeToWithReservation(tunnel_t *child, line_t *line, wid_t wid_to, PipeReleaseReservationFn release);
void pipeClaimReservation(tunnel_t *child, line_t *line);

/* Can a new assignment use the selected return edge through this
 * wrapper? A companion also checks the sending worker's published end. */
bool pipeCanReply(tunnel_t *child, line_t *line);

/** A companion can serve local traffic, but cannot be piped a second time.
 * Called by the wrapped child on the line's worker. */
bool pipeIsCompanion(tunnel_t *child, line_t *line);

/**
 * Replay one owned buffer on the borrowed line's worker immediately after
 * pipeTo() or pipeToWithReservation() succeeds. PipeTunnel splits exact TCP
 * streams as needed and keeps each datagram whole, including empty ones.
 * The entire buffer precedes later source deliveries even when the pipe is full.
 * Ownership transfers on every call. A true return permits another immediate
 * replay without an intervening callback. On false, release any other buffers
 * still owned locally. The wrapper handles a refused worker post.
 */
bool pipeReplayUpstreamPayload(tunnel_t *child, line_t *line, sbuf_t *payload);

/* Replay the delivered bytes of an exact TCP input in the child's
 * protected callback. Ignore empty stream segments. A refused post owns
 * its piece and WW keeps any untaken suffix for cleanup. Stop on false. */
static inline bool pipeReplayUpstreamInput(tunnel_t *child, line_t *line, stream_input_t *stream)
{
    streamDiscardEmpty(stream);
    while (streamAvailable(stream))
    {
        sbuf_t *piece = streamTakeBytes(stream, MIN_SIZE(streamAvailable(stream), kTunnelPayloadHandoffBytes));
        if (! piece || ! pipeReplayUpstreamPayload(child, line, piece))
            return false;
    }
    return true;
}
