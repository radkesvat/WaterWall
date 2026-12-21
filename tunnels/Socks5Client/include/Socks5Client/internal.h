#pragma once

/* Implementation-only helpers; node exports remain in interface.h. */
#include "SocksAddress/socks5.h"
#include "structure.h"

void socks5clientLinestateInitialize(socks5client_lstate_t *ls, tunnel_t *t, line_t *l, socks5client_line_kind_t kind);
void socks5clientLinestateDestroy(socks5client_lstate_t *ls);

void socks5clientCleanup(tunnel_t *t, line_t *line);

typedef enum socks5client_close_origin_e
{
    kSocks5ClientCloseInternal,
    kSocks5ClientCloseFromPrev,
    kSocks5ClientCloseFromNext
} socks5client_close_origin_t;

void socks5clientTunnelstateDestroy(socks5client_tstate_t *ts);
bool socks5clientApplyTargetContext(tunnel_t *t, line_t *l);
void socks5clientSendGreeting(tunnel_t *t, line_t *l, socks5client_lstate_t *ls);
void socks5clientSendAuthRequest(tunnel_t *t, line_t *l, socks5client_lstate_t *ls);
bool socks5clientSendCommand(tunnel_t *t, line_t *l, socks5client_lstate_t *ls);
void socks5clientDrainHandshakeInput(tunnel_t *t, line_t *l, socks5client_lstate_t *ls);
void socks5clientStartUdpAssociation(tunnel_t *t, line_t *l, socks5client_lstate_t *ls);
void socks5clientForwardUdpApplicationPayload(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, sbuf_t *buf);
bool socks5clientHandleUdpRelayPayload(tunnel_t *t, line_t *l, socks5client_lstate_t *ls, sbuf_t *buf);
void socks5clientCloseLine(tunnel_t *t, line_t *l, socks5client_close_origin_t origin);
void socks5clientCloseLineBidirectional(tunnel_t *t, line_t *l);

void socks5clientDrainDatagrams(tunnel_t *t, line_t *l);
void socks5clientQueueDatagram(tunnel_t *t, line_t *l, sbuf_t *buf);
void socks5clientSetNextPaused(tunnel_t *t, line_t *l, bool paused);

bool socks5clientForwardUdpPayloadToRelay(tunnel_t *t, line_t *application_l, socks5client_lstate_t *application_ls,
                                          sbuf_t *buf);
bool socks5clientStartUdpRelayLine(tunnel_t *t, line_t *control_l, socks5client_lstate_t *control_ls,
                                   const socks_address_t *relay_addr);
