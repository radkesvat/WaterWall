#pragma once

/*
 * Declares cross-worker pipe tunnel APIs.
 */

#include "line.h"
#include "splice_buffer.h"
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
 *
 * Both wrapper and child have already joined this transport. On success
 * transfer setup bytes through pipeReplayUpstreamPieces() for a stream,
 * or pipeReplayUpstreamPayload() for a whole datagram. Detach any
 * local protocol duties. The original child remains a participant until it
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
 * Replay one saved upstream payload on the borrowed line's worker immediately
 * after a successful pipeTo() or a true return from the preceding replay.
 * Post this prefix to the destination inbox before later source deliveries
 * can enter the wrapper. A refused post closes through the wrapper's owner.
 * Ownership of the payload transfers on every call. A true return allows the
 * caller to submit the next piece immediately without an intervening callback.
 * On false, release the remaining locally owned pieces.
 */
bool pipeReplayUpstreamPayload(tunnel_t *child, line_t *line, sbuf_t *payload);

/* A saved stream prefix can span more than one dispatch allowance.
 * Transfer every piece before later carrier input, honoring the wrapper's
 * permission after each post. Consumes the buffer on both outcomes.
 * Datagram callers always use pipeReplayUpstreamPayload() for a whole record. */
static inline bool pipeReplayUpstreamPieces(tunnel_t *child, line_t *line, sbuf_t *buf)
{
    buffer_pool_t *pool = lineGetBufferPool(line);
    while (sbufGetLength(buf) > kTunnelPayloadHandoffBytes)
    {
        sbuf_t *piece = sbufMoveRangeTo(pool,
                                        buf,
                                        NULL,
                                        kTunnelPayloadHandoffBytes,
                                        kTunnelPayloadHandoffBytes,
                                        bufferpoolGetLargeBufferPadding(pool));
        if (! pipeReplayUpstreamPayload(child, line, piece))
        {
            bufferpoolReuseBuffer(pool, buf);
            return false;
        }
    }
    return pipeReplayUpstreamPayload(child, line, buf);
}
