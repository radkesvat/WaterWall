#pragma once

#include "interface.h"
#include "structure.h"

static inline int trojanserverCompareUserHash(const void *left, const void *right)
{
    const trojanserver_user_t *a = left;
    const trojanserver_user_t *b = right;
    return memoryCompare(a->sha224, b->sha224, SHA224_DIGEST_SIZE);
}

void trojanserverLinestateInitialize(trojanserver_lstate_t *ls, tunnel_t *t, line_t *l, trojanserver_line_kind_t kind);
void trojanserverCleanup(tunnel_t *t, line_t *l);
void trojanserverLinestateDestroy(trojanserver_lstate_t *ls);
void trojanserverTunnelstateDestroy(trojanserver_tstate_t *ts);

/* False ends the current operation, including a completed TCP handoff. */
bool trojanserverPump(tunnel_t *t, line_t *l);

void trojanserverCloseLineFromUpstream(tunnel_t *t, line_t *l);
void trojanserverCloseLineFromDownstream(tunnel_t *t, line_t *l);
void trojanserverCloseLineBidirectional(tunnel_t *t, line_t *l);
void trojanserverOnNextEstablished(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls);
bool trojanserverSendFallbackPayload(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls, sbuf_t *buf);
fallback_replay_result_e trojanserverDrainFallbackPayload(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls,
                                                          bool *dispatched);

bool trojanserverIsUdp(const trojanserver_lstate_t *ls);
void trojanserverSetPrevPaused(tunnel_t *t, line_t *l, bool paused);
void trojanserverSetNextPaused(tunnel_t *t, line_t *l, bool paused);

/* Shared implementation helpers; callbacks retain their directional admission. */
void                       trojanserverApplyDestinationContext(line_t *l, const socks_address_t *target, bool udp);
trojanserver_auth_result_t trojanserverAuthenticateHash(tunnel_t *t, line_t *l,
                                                        const uint8_t  sha224[SHA224_DIGEST_SIZE],
                                                        user_handle_t *user_handle_out);

void    trojanserverRecordLineUser(line_t *l, trojanserver_lstate_t *ls, const user_handle_t *user_handle);
void    trojanserverResetHeader(trojanserver_lstate_t *ls);
bool    trojanserverParseInitial(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls);
bool    trojanserverDecodeUdp(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls, line_t **selected);
void    trojanserverCloseFallbackFromUpstream(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls);
bool    trojanserverStartFallback(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls);
void    trojanserverDetachBackend(tunnel_t *t, trojanserver_lstate_t *remote);
void    trojanserverCloseUdpRemoteLines(tunnel_t *t, trojanserver_lstate_t *client, bool orderly);
line_t *trojanserverGetOrCreateUdpRemoteLine(tunnel_t *t, line_t *client_l, trojanserver_lstate_t *client,
                                             const socks_address_t *target);
void    trojanserverDeliverDatagram(tunnel_t *t, line_t *l, trojanserver_lstate_t *remote, sbuf_t *buf);
void    trojanserverReconcileSource(tunnel_t *t, trojanserver_lstate_t *client);
