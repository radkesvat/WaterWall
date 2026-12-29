#pragma once

#include "AuthenticationServer/structure.h"

/* state_lock protects the history, subscriber handles and all stream positions.
 * Only the subscriber's worker may consume line state or deliver frames. */
void     authenticationserverPolicyRetireLocked(authenticationserver_tstate_t *ts, uint64_t id, uint64_t membership);
void     authenticationserverPolicyStartLocked(tunnel_t *t);
void     authenticationserverPolicyTickLocked(authenticationserver_tstate_t *ts);
void     authenticationserverPolicyScheduleLocked(authenticationserver_tstate_t  *ts,
                                                  authenticationserver_session_t *session);
void     authenticationserverPolicyEndSessionLocked(authenticationserver_tstate_t  *ts,
                                                    authenticationserver_session_t *session);
bool     authenticationserverWatchSubscription(tunnel_t *t, line_t *l, authenticationserver_lstate_t *ls);
uint64_t authenticationserverPolicyFloor(const authenticationserver_tstate_t *ts);
bool     authenticationserverPolicyRetained(const authenticationserver_tstate_t *ts, uint64_t after);
void     authenticationserverSessionDetach(authenticationserver_lstate_t *ls);
bool     authenticationserverDeliverFrame(tunnel_t *t, line_t *l, sbuf_t *frame, uint64_t config, uint64_t stats,
                                          bool brotli);
sbuf_t  *authenticationserverInstalledHandle(const uint8_t correlation_id[4], tunnel_t *t, line_t *l,
                                             authenticationserver_session_t *session, const uint8_t *data,
                                             uint32_t length);
