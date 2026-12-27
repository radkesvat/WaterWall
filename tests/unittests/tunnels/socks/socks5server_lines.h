#pragma once

#include "Socks5Server/internal.h"
#include "fixtures/managed_lines.h"

/* Configure the same normal flow callbacks and UDP reservation as production.
 * A test supplies its target, policy and any mock provider independently. */
static inline tunnel_t *twfSocks5Server(void)
{
    static node_t metadata = {.type = (char *) "Socks5Server", .required_padding_left = kSocks5ServerUdpHeaderMaxLen};
    tunnel_t     *t        = tunnelCreate(&metadata, sizeof(socks5server_tstate_t), sizeof(socks5server_lstate_t));
    twfRequire(t != NULL, "failed to create Socks5Server fixture");
    t->onLineCleanup = socks5serverCleanup;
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

/* Tests that seed an active endpoint still need the attached TCP control
 * slot that owns it. Create both lines on the selected provider worker. */
static inline line_t *twfSocks5Control(tunnel_t *owner, tunnel_t *server, udplistener_dynamic_endpoint_handle_t handle)
{
    line_t *control = twfObservedLine(owner);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(control), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(control), IP_PROTO_TCP);
    tunnelNextUpstreamInit(owner, control);
    socks5server_lstate_t *ls = lineGetState(control, server);
    ls->phase                 = kSocks5ServerPhaseUdpControl;
    ls->dynamic_handle        = handle;
    return control;
}

static inline void twfSocks5CloseEndpoint(tunnel_t *provider, udplistener_dynamic_endpoint_handle_t handle)
{
    discard provider;
    discard handle;
}
