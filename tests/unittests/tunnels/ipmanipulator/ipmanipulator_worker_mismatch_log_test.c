/*
 * A foreign packet stays with the caller. Each refusal identifies both
 * workers, while the separate guidance warning is limited per instance.
 * CTest: waterwall.ipmanipulator_worker_mismatch_log_unit
 */
#include "loggers/network_logger.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#include "IpManipulator/structure.h"

static unsigned int mismatch_warnings;
static unsigned int guidance_warnings;
static char         packet_worker[32];

static void captureLog(int level, const char *buf, int len)
{
    if (level != LOG_LEVEL_WARN)
        return;

    char record[1024];
    snprintf(record, sizeof(record), "%.*s", len, buf);
    if (strstr(record, "overlap-sni") != NULL && strstr(record, packet_worker) != NULL &&
        strstr(record, "worker 1") != NULL)
        ++mismatch_warnings;
    else if (strstr(record, "guidance") != NULL)
        ++guidance_warnings;
}

int main(void)
{
    testCaseSet("ipmanipulator_worker_mismatch_log_test");
    logger_t *logger = loggerCreate();
    require(logger != NULL, "failed to create network logger");
    loggerSetHandler(logger, captureLog);
    setNetworkLogger(logger);

    tunnel_t *t = memoryAllocateAlignedZero(sizeof(*t) + sizeof(ipmanipulator_tstate_t), kCpuLineCacheSize);
    require(t != NULL, "failed to allocate IpManipulator test tunnel");
    t->tstate_size                                      = sizeof(ipmanipulator_tstate_t);
    ((ipmanipulator_tstate_t *) tunnelGetState(t))->mtu = 1500;

    ipmanipulator_tstate_t *state = tunnelGetState(t);
    atomicLogRateLimiterInitialize(&state->worker_mismatch_guidance_limiter);

    ipmanipulator_delay_barrier_t barrier        = {.deadline_ms = 1, .owner_wid = 1};
    bool                          needs_schedule = false;

    for (wid_t packet_wid = 2; packet_wid <= 3; ++packet_wid)
    {
        line_t *packet_line = memoryAllocateZero(sizeof(*packet_line));
        sbuf_t *packet      = sbufCreate(1);
        require(packet_line != NULL && packet != NULL, "failed to allocate mismatch packet fixture");
        packet_line->wid = packet_wid;
        snprintf(packet_worker, sizeof(packet_worker), "worker %u", (unsigned int) packet_wid);
        const unsigned int before = mismatch_warnings;
        require(! ipmanipulatorDelayBarrierTryEnqueue(
                    t, kIpManipulatorDelayBarrierOverlapSni, &barrier, packet_line, packet, false, &needs_schedule),
                "cross-worker packet unexpectedly joined the delay barrier");
        require(! needs_schedule && barrier.count == 0, "refused packet left work on the barrier");
        require(mismatch_warnings == before + 1, "expected one warning identifying both workers per refusal");
        require(guidance_warnings == 1, "expected guidance only on the first refusal");
        sbufDestroy(packet);
        memoryFree(packet_line);
    }

    memoryFreeAligned(t);
    networkloggerDestroy();
    return 0;
}
