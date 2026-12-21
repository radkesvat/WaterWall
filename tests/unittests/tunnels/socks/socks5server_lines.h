#pragma once

#include "Socks5Server/structure.h"
#include "fixtures/managed_lines.h"

/* Configure the same normal flow callbacks and UDP reservation as production.
 * A test supplies its target, policy and any mock provider independently. */
static inline tunnel_t *twfSocks5Server(void)
{
    static node_t metadata = {.type = (char *) "Socks5Server", .required_padding_left = kSocks5ServerUdpHeaderMaxLen};
    tunnel_t     *t        = tunnelCreate(&metadata, sizeof(socks5server_tstate_t), sizeof(socks5server_lstate_t));
    twfRequire(t != NULL, "failed to create Socks5Server fixture");
    t->fnInitU    = socks5serverTunnelUpstreamInit;
    t->fnFinishU  = socks5serverTunnelUpstreamFinish;
    t->fnPayloadU = socks5serverTunnelUpstreamPayload;
    t->fnPauseU   = socks5serverTunnelUpstreamPause;
    t->fnResumeU  = socks5serverTunnelUpstreamResume;
    t->fnEstD     = socks5serverTunnelDownstreamEst;
    t->fnFinishD  = socks5serverTunnelDownstreamFinish;
    t->fnPayloadD = socks5serverTunnelDownstreamPayload;
    t->fnPauseD   = socks5serverTunnelDownstreamPause;
    t->fnResumeD  = socks5serverTunnelDownstreamResume;
    return t;
}
