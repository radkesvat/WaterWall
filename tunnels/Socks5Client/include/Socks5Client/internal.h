#pragma once

/* Implementation-only helpers; node exports remain in interface.h. */
#include "ProxyClientCommon/destination.h"
#include "SocksAddress/socks5.h"
#include "structure.h"
#include "tunnel_flow_advanced.h"

static inline proxy_client_protocol_t socks5clientTargetProtocol(socks5client_protocol_t protocol)
{
    return protocol == kSocks5ClientProtocolDestContext ? kProxyClientProtocolDestContext
           : protocol == kSocks5ClientProtocolTcp       ? kProxyClientProtocolTcp
                                                        : kProxyClientProtocolUdp;
}

void socks5clientLinestateInitialize(socks5client_lstate_t *ls, tunnel_t *t, line_t *l, socks5client_line_kind_t kind);
void socks5clientLinestateDestroy(socks5client_lstate_t *ls);

void socks5clientProgress(tunnel_t *t, line_t *line);
void socks5clientCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason);

void socks5clientTunnelstateDestroy(socks5client_tstate_t *ts);
bool socks5clientApplyTargetContext(tunnel_t *t, line_t *l);
void socks5clientSendGreeting(tunnel_t *t, line_t *l, socks5client_lstate_t *ls);
void socks5clientSendAuthRequest(tunnel_t *t, line_t *l, socks5client_lstate_t *ls);
bool socks5clientSendCommand(tunnel_t *t, line_t *l, socks5client_lstate_t *ls);
void socks5clientDrainHandshakeInput(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, input_t *input);
void socks5clientStartUdpAssociation(tunnel_t *t, line_t *l, socks5client_lstate_t *ls);
void socks5clientForwardUdpApplicationPayload(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, sbuf_t *buf);
bool socks5clientHandleUdpRelayPayload(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, sbuf_t *buf);

void socks5clientDrainDatagrams(tunnel_t *t, line_t *l);
void socks5clientQueueDatagram(tunnel_t *t, line_t *l, sbuf_t *buf);
/* Application, control and relay are separate normal lines on this worker.
 * The relay does not exist until the control exchange has succeeded. */
void socks5clientWatchReplyPressure(socks5client_lstate_t *app);

static inline bool socks5clientReplayPending(const socks5client_lstate_t *app)
{
    return tunnelWakePending(&app->wake) || tunnelNotifyPending(app->tunnel, app->line, true, kNotifyTurn) ||
           (app->udp_line && tunnelNotifyPending(app->tunnel, app->udp_line, true, kNotifyCapacity | kNotifyWritable));
}

static inline bool socks5clientTransportsPaused(const socks5client_lstate_t *app)
{
    assert(app->kind == kSocks5ClientLineKindUdpApplication);
    return (app->control_line && tunnelConsumerPaused(app->tunnel, app->control_line, true)) ||
           (app->udp_line && tunnelConsumerPaused(app->tunnel, app->udp_line, true));
}

bool socks5clientForwardUdpPayloadToRelay(tunnel_t *t, line_t *application_l, socks5client_lstate_t *application_ls,
                                          sbuf_t *buf);
bool socks5clientStartUdpRelayLine(tunnel_t *t, line_t *control_l, socks5client_lstate_t *control_ls,
                                   const socks_address_t *relay_addr);
