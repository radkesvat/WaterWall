/* Node-level fallback FIFO, scheduling, reentry and Finish lifetime regressions.
 * The shared cases and their explicit byte/callback/ownership assertions live in
 * fallback_replay_server_suite.h. CTest:
 * waterwall.vmessserver_fallback_finish_lifetime_unit. */
#include "VmessServer/internal.h"

typedef vmessserver_tstate_t fallback_server_tstate_t;
typedef vmessserver_lstate_t fallback_server_lstate_t;
#define kFallbackServerLineKindClient         kVmessServerLineKindClient
#define fallbackServerLinestateInitialize     vmessserverLinestateInitialize
#define fallbackServerStartFallback           vmessserverStartFallback
#define fallbackServerTask                    vmessserverFallbackTask
#define fallbackServerTunnelUpstreamPayload   vmessserverTunnelUpstreamPayload
#define fallbackServerTunnelUpstreamFinish    vmessserverTunnelUpstreamFinish
#define fallbackServerTunnelDownstreamPayload vmessserverTunnelDownstreamPayload
#define fallbackServerTunnelDownstreamEst     vmessserverTunnelDownstreamEst
#define fallbackServerCleanup                 vmessserverCleanup

#include "fixtures/protocols/fallback_replay_server_suite.h"

int main(void)
{
    fallbackReplayRunServerSuite();
    printf("vmessserver_fallback_finish_lifetime_test: all cases passed\n");
    return 0;
}
