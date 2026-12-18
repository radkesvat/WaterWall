#pragma once

#include "Socks5Client/structure.h"
#include "fixtures/managed_lines.h"

/* Configure the same normal flow callbacks and UDP reservation as production.
 * A test supplies its target, policy and any mock provider independently. */
static inline tunnel_t *twfSocks5Client(void)
{
    static node_t metadata = {.type = (char *) "Socks5Client", .required_padding_left = kSocks5ClientUdpHeaderMaxLen};
    tunnel_t     *t        = tunnelCreate(&metadata, sizeof(socks5client_tstate_t), sizeof(socks5client_lstate_t));
    twfRequire(t != NULL, "failed to create Socks5Client fixture");
    t->fnInitU    = socks5clientTunnelUpStreamInit;
    t->fnFinU     = socks5clientTunnelUpStreamFinish;
    t->fnPayloadU = socks5clientTunnelUpStreamPayload;
    t->fnPauseU   = socks5clientTunnelUpStreamPause;
    t->fnResumeU  = socks5clientTunnelUpStreamResume;
    t->fnEstD     = socks5clientTunnelDownStreamEst;
    t->fnFinD     = socks5clientTunnelDownStreamFinish;
    t->fnPayloadD = socks5clientTunnelDownStreamPayload;
    t->fnPauseD   = socks5clientTunnelDownStreamPause;
    t->fnResumeD  = socks5clientTunnelDownStreamResume;
    return t;
}
