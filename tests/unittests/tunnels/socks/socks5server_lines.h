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
    t->fnInitU    = socks5serverTunnelUpStreamInit;
    t->fnFinU     = socks5serverTunnelUpStreamFinish;
    t->fnPayloadU = socks5serverTunnelUpStreamPayload;
    t->fnPauseU   = socks5serverTunnelUpStreamPause;
    t->fnResumeU  = socks5serverTunnelUpStreamResume;
    t->fnEstD     = socks5serverTunnelDownStreamEst;
    t->fnFinD     = socks5serverTunnelDownStreamFinish;
    t->fnPayloadD = socks5serverTunnelDownStreamPayload;
    t->fnPauseD   = socks5serverTunnelDownStreamPause;
    t->fnResumeD  = socks5serverTunnelDownStreamResume;
    return t;
}
