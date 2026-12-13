#pragma once

/*
 * Declares cross-worker pipe tunnel APIs.
 */

#include "shiftbuffer.h"
#include "tunnel.h"

/**
 * @brief Create a new pipeline tunnel.
 *
 * @param child Pointer to the child tunnel.
 * @return tunnel_t* Pointer to the created tunnel.
 */
tunnel_t *pipetunnelCreate(tunnel_t *child);

/**
 * @brief Destroy the pipeline tunnel.
 *
 * @param t Pointer to the tunnel.
 */
void pipetunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);

/**
 * @brief Pipe to a specific WID.
 * Copies ingress metadata, the source line's current mark and destination transport
 * offer before destination-worker Init. A source transport's outstanding write
 * hold parks return traffic and notifies the initialized target before upstream
 * replay. Each receiving worker retains paused payload in FIFO order until Resume.
 *
 * @param t Pointer to the tunnel.
 * @param l Pointer to the line.
 * @param wid_to WID to pipe to.
 */
bool pipeTo(tunnel_t *t, line_t *l, wid_t wid_to);

/** A companion can serve local traffic, but cannot be piped a second time.
 * Called by the wrapped child on the line's worker. */
bool pipeIsCompanion(tunnel_t *child, line_t *line);

/**
 * Replay one saved upstream payload on the borrowed line's worker immediately
 * after a successful pipeTo() or a true return from the preceding replay.
 * Ownership of the payload transfers on every call. A true return allows the
 * caller to submit the next piece immediately without an intervening callback.
 * On false, release the remaining locally owned pieces.
 */
bool pipeReplayUpStreamPayload(tunnel_t *child, line_t *line, sbuf_t *payload);
