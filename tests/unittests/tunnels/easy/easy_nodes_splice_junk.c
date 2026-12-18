/*
 * Covers: easy nodes splice junk; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Auxiliary translation unit; linked into its owning suite with the same feature/seam
 * definitions. The suite driver owns initialization and teardown.
 * Cases: testJunkSplice
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.easy_nodes_splice_unit
 */
#include "JunkDatagramSender/structure.h"
#include "easy_nodes_splice_fixture.h"

void testJunkSplice(bool splice)
{
    for (unsigned close = 0; close < 2; ++close)
    {
        easy_fixture_t f;
        node_t         descriptor = {.type = (char *) "JunkDatagramSender"};
        easySetup(&f, junkdatagramsenderTunnelCreate(&descriptor));
        junkdatagramsender_tstate_t *ts = tunnelGetState(f.node);
        ts->selected_protocol_mask      = UINT64_C(1) << kJunkDatagramSenderProtocolDns;
        ts->packet_count_min = ts->packet_count_max = 1;
        ts->resend_again_times                      = 1;
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.line), IP_PROTO_UDP);
        tunnelNextUpStreamInit(f.prev, f.line);
        f.close_on_payload = close;
        sbuf_t *buf        = easyPayload(splice);
        easyExpect(&f, buf, "prebody", 7, 3);
        if (close)
            easyWatch(buf);
        tunnelNextUpStreamPayload(f.prev, f.line, buf);
        if (close)
        {
            easyRequireDisposed();
            easyRequire(! lineIsAlive(f.line) && f.upstream == 1 && f.finishes == 1,
                        "junk-triggered death must discard application buffer and reach the owner once");
        }
        else
        {
            easyRequire(f.expected == NULL && f.upstream == 2, "junk then opaque application ordering");
            buf = easyPayload(splice);
            easyExpect(&f, buf, "prebody", 7, 3);
            tunnelPrevDownStreamPayload(f.next, f.line, buf);
            easyRequire(f.expected == NULL && f.downstream == 1, "opaque downstream application");
            tunnelCloseFrom(f.next, f.line, NULL);
            easyRequire(! lineIsAlive(f.line), "junk retained its retired application line");
            buf                  = easyPayload(splice);
            easyWatch(buf);
            tunnelNextUpStreamPayload(f.prev, f.line, buf);
            easyRequireDisposed();
            buf = easyPayload(splice);
            easyWatch(buf);
            tunnelPrevDownStreamPayload(f.next, f.line, buf);
            easyRequireDisposed();
            easyRequire(f.upstream == 2 && f.downstream == 1, "terminal direction published data");
        }
        easyTeardown(&f);
    }
}
