/* Node-level fallback FIFO, scheduling, reentry and Finish lifetime regressions.
 * The shared cases and their explicit byte/callback/ownership assertions live in
 * fallback_replay_server_suite.h. CTest:
 * waterwall.vlessserver_fallback_finish_lifetime_unit. */
#include "VlessServer/internal.h"

typedef vlessserver_tstate_t fallback_server_tstate_t;
typedef vlessserver_lstate_t fallback_server_lstate_t;
#define kFallbackServerLineKindClient         kVlessServerLineKindClient
#define kFallbackServerMaxPendingBytes        kVlessServerMaxPendingBytes
#define fallbackServerLinestateInitialize     vlessserverLinestateInitialize
#define fallbackServerStartFallback           vlessserverStartFallback
#define fallbackServerSendFallbackPayload     vlessserverSendFallbackPayload
#define fallbackServerTunnelUpstreamPayload   vlessserverTunnelUpstreamPayload
#define fallbackServerTunnelUpstreamFinish    vlessserverTunnelUpstreamFinish
#define fallbackServerTunnelDownstreamPayload vlessserverTunnelDownstreamPayload
#define fallbackServerTunnelDownstreamEst     vlessserverTunnelDownstreamEst
#define fallbackServerTunnelDownstreamPause   vlessserverTunnelDownstreamPause
#define fallbackServerTunnelDownstreamResume  vlessserverTunnelDownstreamResume
#define fallbackServerTunnelDownstreamFinish  vlessserverTunnelDownstreamFinish

static void fallbackServerRetainInitialTranscript(fallback_server_lstate_t *ls, buffer_pool_t *pool);

#include "fixtures/protocols/fallback_replay_server_suite.h"

static void fallbackServerRetainInitialTranscript(fallback_server_lstate_t *ls, buffer_pool_t *pool)
{
    sbuf_t *input = fallbackFinishMakePayload(pool, "prefix-tail");
    twfRequire(bufferreaderTryPush(&ls->reader, &input, kVlessServerMaxBufferedBytes) &&
                   bufferreaderGather(&ls->reader, 6),
               "initial fallback transcript could not enter the reader");
}

int main(void)
{
    fallbackReplayRunServerSuite();
    printf("vlessserver_fallback_finish_lifetime_test: all cases passed\n");
    return 0;
}
