/*
 * Covers: easy nodes splice user; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Auxiliary translation unit; linked into its owning suite with the same feature/seam
 * definitions. The suite driver owns initialization and teardown.
 * Cases: testUserControllerSplice
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.easy_nodes_splice_unit
 */
#include "UserController/structure.h"
#include "easy_nodes_splice_fixture.h"

static uint64_t        upload, download;
static unsigned        account_calls, releases;
static bool            reject;
bool __wrap_authenticationclientUserObservePayload(tunnel_t *t, const user_handle_t *handle, uint64_t up, uint64_t down,
                                                   uint64_t now);
user_bandwidth_result_t  __wrap_authenticationclientUserBandwidthPreview(tunnel_t *t, const user_handle_t *handle,
                                                                         user_bandwidth_direction_t direction,
                                                                         uint64_t ticket, uint64_t bytes, bool datagram);
user_delivery_decision_t __wrap_authenticationclientUserReserveDelivery(tunnel_t *t, const user_handle_t *handle,
                                                                        user_bandwidth_direction_t direction,
                                                                        uint64_t ticket, uint64_t bytes, bool datagram,
                                                                        bool more, user_delivery_grant_t *grant);
user_delivery_decision_t __wrap_authenticationclientUserSettleDelivery(tunnel_t *t, const user_handle_t *handle,
                                                                       const user_delivery_grant_t *grant,
                                                                       bool                         deliver);
void                     __wrap_authenticationclientUserReleaseConnection(tunnel_t *t, const user_handle_t *handle,
                                                                          const user_ip_key_t *ip);
bool __wrap_authenticationclientUserObservePayload(tunnel_t *t, const user_handle_t *handle, uint64_t up, uint64_t down,
                                                   uint64_t now)
{
    discard t;
    discard handle;
    discard now;
    discard up;
    discard down;
    return reject;
}
user_bandwidth_result_t __wrap_authenticationclientUserBandwidthPreview(tunnel_t *t, const user_handle_t *handle,
                                                                        user_bandwidth_direction_t direction,
                                                                        uint64_t ticket, uint64_t bytes, bool datagram)
{
    discard t;
    discard handle;
    discard direction;
    discard ticket;
    discard datagram;
    return (user_bandwidth_result_t) {.decision = kUserDeliveryForward, .grant = bytes};
}
user_delivery_decision_t __wrap_authenticationclientUserReserveDelivery(tunnel_t *t, const user_handle_t *handle,
                                                                        user_bandwidth_direction_t direction,
                                                                        uint64_t ticket, uint64_t bytes, bool datagram,
                                                                        bool more, user_delivery_grant_t *grant)
{
    discard t;
    discard handle;
    discard ticket;
    discard datagram;
    discard more;
    *grant = (user_delivery_grant_t) {.bytes = bytes, .direction = direction};
    return kUserDeliveryForward;
}
user_delivery_decision_t __wrap_authenticationclientUserSettleDelivery(tunnel_t *t, const user_handle_t *handle,
                                                                       const user_delivery_grant_t *grant, bool deliver)
{
    discard t;
    discard handle;
    if (! deliver)
        return kUserDeliveryReject;
    if (grant->direction == kUserBandwidthUpload)
        upload += grant->bytes;
    else
        download += grant->bytes;
    ++account_calls;
    return kUserDeliveryForward;
}
void __wrap_authenticationclientUserReleaseConnection(tunnel_t *t, const user_handle_t *handle, const user_ip_key_t *ip)
{
    discard t;
    discard handle;
    discard ip;
    ++releases;
}
void testUserControllerSplice(bool splice)
{
    for (unsigned reverse = 0; reverse < 2; ++reverse)
    {
        for (unsigned managed = 0; managed < 2; ++managed)
        {
            easy_fixture_t f;
            easySetup(&f, tunnelCreate(NULL, sizeof(usercontroller_tstate_t), kLineStateSize));
            usercontrollerBindBandwidth(f.node);
            f.node->onLineCleanup                  = usercontrollerLinestateDestroy;
            f.node->fnInitU                        = usercontrollerTunnelUpstreamInit;
            f.node->fnFinishU                      = usercontrollerTunnelUpstreamFinish;
            f.node->fnFinishD                      = usercontrollerTunnelDownstreamFinish;
            f.node->fnPayloadU                     = usercontrollerTunnelUpstreamPayload;
            f.node->fnPayloadD                     = usercontrollerTunnelDownstreamPayload;
            usercontroller_worker_state_t worker   = {0};
            usercontroller_tstate_t      *settings = tunnelGetState(f.node);
            settings->fixed_payload_mode           = kUserControllerPayloadStream;
            settings->worker_states                = &worker;
            settings->worker_count                 = 1;
            tunnelNextUpstreamInit(f.prev, f.line);
            usercontroller_lstate_t *ls = usercontrollerGetLineState(f.node, f.line);
            ls->managed                 = managed;
            upload = download = account_calls = releases = 0;
            reject                                       = false;
            sbuf_t *buf                                  = easyPayload(splice);
            easyExpect(&f, buf, "prebody", 7, 3);
            tunnelNextUpstreamPayload(f.prev, f.line, buf);
            easyRequire(f.expected == NULL && f.upstream == 1, "user upstream forwarding");
            easyRequire(upload == (managed ? 7 : 0) && download == 0, "upstream logical accounting");
            buf = easyPayload(splice);
            easyExpect(&f, buf, "prebody", 7, 3);
            tunnelPrevDownstreamPayload(f.next, f.line, buf);
            easyRequire(f.expected == NULL && f.downstream == 1, "user downstream forwarding");
            easyRequire(upload == (managed ? 7 : 0) && download == (managed ? 7 : 0) && account_calls == managed * 2,
                        "downstream logical accounting");
            if (managed)
            {
                reject = true;
                buf    = easyPayload(splice);
                easyWatch(buf);
                if (reverse)
                    tunnelPrevDownstreamPayload(f.next, f.line, buf);
                else
                    tunnelNextUpstreamPayload(f.prev, f.line, buf);
                easyRequireDisposed();
                easyRequire(! lineIsAlive(f.line) && f.line->aborting && f.finishes == 0 && releases == 1,
                            "rejection must dispose then close/release once");
            }
            else
            {
                tunnelCloseFrom(reverse ? f.next : f.prev, f.line);
                easyRequire(! lineIsAlive(f.line) && f.finishes == 1, "anonymous relay reflected or missed Finish");
            }
            easyTeardown(&f);
        }
    }
}
