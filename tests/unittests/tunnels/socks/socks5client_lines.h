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
    t->fnInitU    = socks5clientTunnelUpstreamInit;
    t->fnFinishU  = socks5clientTunnelUpstreamFinish;
    t->fnPayloadU = socks5clientTunnelUpstreamPayload;
    t->fnPauseU   = socks5clientTunnelUpstreamPause;
    t->fnResumeU  = socks5clientTunnelUpstreamResume;
    t->fnEstD     = socks5clientTunnelDownstreamEst;
    t->fnFinishD  = socks5clientTunnelDownstreamFinish;
    t->fnPayloadD = socks5clientTunnelDownstreamPayload;
    t->fnPauseD   = socks5clientTunnelDownstreamPause;
    t->fnResumeD  = socks5clientTunnelDownstreamResume;
    return t;
}
