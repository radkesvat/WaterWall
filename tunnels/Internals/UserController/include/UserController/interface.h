#pragma once
#include "wwapi.h"

WW_EXPORT node_t nodeUserControllerGet(void);

/* Insert the private controller only on the server's ordinary output.
 * The server declares any unauthenticated fallback separately. */
WW_EXPORT WW_MUST_USE bool usercontrollerDescribeOutput(topology_t *graph, tunnel_t *owner, tunnel_t *controller);

typedef enum usercontroller_payload_mode_e
{
    kUserControllerPayloadStream = 1,
    kUserControllerPayloadDatagram
} usercontroller_payload_mode_t;

/* Pure owner-worker metadata query. Bound during construction, before Prepare,
 * as an alternative to JSON payload-mode. Init saves its result once; later
 * destination-context changes never alter the saved framing. */
typedef usercontroller_payload_mode_t (*usercontroller_payload_mode_resolver_t)(tunnel_t *owner, line_t *line);
WW_EXPORT void usercontrollerSetPayloadModeResolver(tunnel_t *controller, tunnel_t *owner,
                                                    usercontroller_payload_mode_resolver_t resolver);

/* A protected-output child borrows the owner's settings. Set the owner's
 * output layer first. A failed create leaves the child descriptor empty. */
WW_EXPORT WW_MUST_USE bool usercontrollerCreateChild(node_t *child, tunnel_t *owner,
                                                     usercontroller_payload_mode_resolver_t resolver);
WW_EXPORT void             usercontrollerDestroyChild(node_t *child);

/**
 * @brief Bring an already-open line under per-user limit enforcement, on demand.
 *
 * This performs the same admission the UserController normally does at upstream
 * `Init` (check connection/IP/traffic/expiry/enabled limits, reserve a connection
 * + IP slot, and start sweep-tracking the line), but at an arbitrary later point.
 *
 * It exists for nodes that authenticate a user *after* the line first traversed
 * the UserController, so enforcement could not happen at line start. The line
 * passes through unmanaged at first; once the node resolves the peer to a user it
 * records it with `lineAddUser()` and calls this function to apply the limits.
 *
 * WireGuardServer attaches accounts before Init on its private PTC connection
 * path. Its carrier and packet lines do not use this promotion API.
 *
 * Behavior (mirrors upstream `Init`):
 *   - line already managed                -> kUserAdmissionOk (idempotent; no second reservation)
 *   - line carries no valid user handle   -> kUserAdmissionOk (left as an unmanaged passthrough)
 *   - admitted                            -> line becomes managed + sweep-tracked, returns kUserAdmissionOk
 *   - rejected (disabled/expired/limited) -> the matching kUserAdmission* code; line stays UNMANAGED
 *
 * A non-OK call makes no new reservation. The caller handles rejection of a
 * live line. A retiring or expired line returns kUserAdmissionInvalid. On
 * expiry the dispatcher requests Abort and owns cleanup.
 *
 * Must be called on the line's owner worker (`lineIsOnCurrentWorker(l)`), and
 * only on a line that has traversed this UserController instance (so its
 * UserController line state already exists). Do not call it on packet lines.
 *
 * @param t UserController tunnel instance (the caller keeps this from creation).
 * @param l Line to promote.
 * @return user_admission_result_t admission outcome.
 */
WW_EXPORT user_admission_result_t usercontrollerTunnelTryManageLine(tunnel_t *t, line_t *l);
