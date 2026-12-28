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
void trojanserverProgress(tunnel_t *t, line_t *line);
void trojanserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason);
void trojanserverLinestateDestroy(trojanserver_lstate_t *ls);
void trojanserverTunnelstateDestroy(trojanserver_tstate_t *ts);

input_result_t trojanserverDrainUdp(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls, stream_input_t *stream,
                                    bool finishing);
void           trojanserverFinishUdp(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls);

void trojanserverOnNextEstablished(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls);
void                     trojanserverFallbackTask(tunnel_t *t, line_t *l);
void                     trojanserverSendFallbackPayload(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls);

bool trojanserverIsUdp(const trojanserver_lstate_t *ls);

/* Shared implementation helpers; callbacks retain their directional admission. */
void                       trojanserverApplyDestinationContext(line_t *l, const socks_address_t *target, bool udp);
trojanserver_auth_result_t trojanserverAuthenticateHash(tunnel_t *t, line_t *l,
                                                        const uint8_t  sha224[SHA224_DIGEST_SIZE],
                                                        user_handle_t *user_handle_out);

void    trojanserverRecordLineUser(line_t *l, trojanserver_lstate_t *ls, const user_handle_t *user_handle);
bool    trojanserverParseInitial(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls, input_t *input);
void    trojanserverScheduleInput(trojanserver_lstate_t *client);
bool    trojanserverStartFallback(tunnel_t *t, line_t *l);
void    trojanserverDetachBackend(tunnel_t *t, trojanserver_lstate_t *remote);
void    trojanserverCloseUdpRemoteLines(tunnel_t *t, trojanserver_lstate_t *client, bool orderly);
line_t *trojanserverGetOrCreateUdpRemoteLine(tunnel_t *t, line_t *client_l, trojanserver_lstate_t *client,
                                             const socks_address_t *target, hash_t hash);
void    trojanserverDeliverDatagram(tunnel_t *t, line_t *l, trojanserver_lstate_t *remote, sbuf_t *buf);
void    trojanserverReconcileSource(tunnel_t *t, trojanserver_lstate_t *client);
