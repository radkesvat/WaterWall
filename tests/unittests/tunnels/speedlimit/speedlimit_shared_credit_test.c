/*
 * CTest: waterwall.speedlimit_shared_credit_unit.
 * Two bound worker threads start with one complete bucket each, or one
 * between them. The losing writer must retain exactly its own FIFO and
 * final Finish must release it on that worker. No timing or throughput oracle.
 */
#include "SpeedLimit/interface.h"
#include "SpeedLimit/structure.h"
#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/managed_lines.h"

#include <pthread.h>

enum
{
    kWorkers = 2,
    kBytes   = 16
};

typedef struct credit_probe_s
{
    pthread_barrier_t *barrier;
    tunnel_t          *owner;
    line_t            *line;
    sbuf_t            *input;
    sbuf_t            *output;
    unsigned           pauses;
    unsigned           finishes;
} credit_probe_t;

static credit_probe_t probes[kWorkers];

static credit_probe_t *probeFor(line_t *line)
{
    twfRequire(lineIsOnCurrentWorker(line), "shaper crossed workers");
    credit_probe_t *probe = &probes[lineGetWID(line)];
    twfRequire(probe->line == line, "shared credit crossed lines");
    return probe;
}

static void receiverInit(tunnel_t *t, line_t *line)
{
    discard t;
    discard probeFor(line);
}

static void receiverPayload(tunnel_t *t, line_t *line, sbuf_t *buffer)
{
    discard         t;
    credit_probe_t *probe = probeFor(line);
    twfRequire(probe->output == NULL && probe->finishes == 0, "duplicate or post-Finish output");
    /* Leave buffer ledger operations on the coordinator after the join. */
    probe->output = buffer;
}

static void receiverFinish(tunnel_t *t, line_t *line)
{
    discard         t;
    credit_probe_t *probe = probeFor(line);
    twfRequire(probe->output != NULL, "Finish overtook accepted bytes");
    ++probe->finishes;
}

static void sourcePause(tunnel_t *t, line_t *line)
{
    discard t;
    ++probeFor(line)->pauses;
}

static void submit(credit_probe_t *probe)
{
    int rc = pthread_barrier_wait(probe->barrier);
    twfRequire(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD, "worker barrier failed");
    tunnelNextUpstreamPayload(probe->owner, probe->line, probe->input);
}

static WTHREAD_ROUTINE(submitSecond)
{
    testWorkerBindWID(1);
    submit(userdata);
    testWorkerUnbindWID();
    return 0;
}

static void caseConcurrentCredit(bool shared)
{
    twfSetCase(shared ? "one shared credit grant across two workers" : "one full credit grant per worker");
    tos_worker_env_t env;
    tosResetProcessApi(true);
    tosWorkerEnvSetup(&env, kWorkers, 8192, 1024);
    node_t descriptor = nodeSpeedLimitGet();
    descriptor.node_settings_json =
        cJSON_Parse(shared ? "{\"bytes-per-sec\":16,\"limit-mode\":\"all-lines\",\"work-mode\":\"pause\"}"
                           : "{\"bytes-per-sec\":16,\"limit-mode\":\"per-worker\",\"work-mode\":\"pause\"}");
    tunnel_t *owner  = tunnelCreate(NULL, 0, 0);
    tunnel_t *shaper = descriptor.createHandle(&descriptor);
    tunnel_t *next   = tunnelCreate(NULL, 0, 0);
    twfRequire(owner != NULL && shaper != NULL && next != NULL, "credit fixture setup");
    tunnelBind(owner, shaper);
    tunnelBind(shaper, next);
    owner->fnPauseD          = sourcePause;
    next->fnInitU            = receiverInit;
    next->fnPayloadU         = receiverPayload;
    next->fnFinishU          = receiverFinish;
    tunnel_t         *path[] = {owner, shaper, next};
    tunnel_chain_t   *chain  = twfChainCreateForWorkers(path, ARRAY_SIZE(path), false, kWorkers);
    pthread_barrier_t barrier;
    twfRequire(pthread_barrier_init(&barrier, NULL, kWorkers) == 0, "worker barrier creation");
    const uint64_t now = env.loops[0]->cur_hrtime;
    for (wid_t wid = 0; wid < kWorkers; ++wid)
    {
        discard tosSetCurrentWorker(wid);
        env.loops[wid]->cur_hrtime = now;
        line_t *line               = twfObservedLine(owner);
        sbuf_t *buffer             = bufferpoolGetSmallBuffer(env.pools[wid]);
        sbufSetLength(buffer, kBytes);
        memorySet(sbufGetMutablePtr(buffer), (uint8_t) ('A' + wid), kBytes);
        probes[wid] = (credit_probe_t) {.barrier = &barrier, .owner = owner, .line = line, .input = buffer};
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
        tunnelNextUpstreamInit(owner, line);
    }
    discard   tosSetCurrentWorker(0);
    wthread_t second;
    twfRequire(threadCreate(&second, submitSecond, &probes[1]) == kWThreadErrorNone, "worker thread creation");
    submit(&probes[0]);
    twfRequire(safeThreadJoin(second), "second worker join");
    twfRequire(pthread_barrier_destroy(&barrier) == 0, "worker barrier destruction");

    unsigned direct = 0;
    for (wid_t wid = 0; wid < kWorkers; ++wid)
    {
        discard              tosSetCurrentWorker(wid);
        credit_probe_t      *probe   = &probes[wid];
        speedlimit_lstate_t *ls      = lineGetState(probe->line, shaper);
        bool                 waiting = probe->output == NULL;
        direct += ! waiting;
        twfRequire(probe->pauses == (unsigned) waiting && trafficshaperPending(&ls->up) == (size_t) waiting &&
                       (ls->up.timer != NULL) == waiting,
                   "wrong local pressure or pending timer after grant");
        tunnelCloseFrom(owner, probe->line, NULL);
        twfRequire(probe->finishes == 1 && sbufGetLength(probe->output) == kBytes, "final handoff count or size");
        for (size_t i = 0; i < kBytes; ++i)
            twfRequire(sbufGetRawPtr(probe->output)[i] == (uint8_t) ('A' + wid), "wrong worker payload");
        bufferpoolReuseBuffer(env.pools[wid], probe->output);
        twfReleaseObservedLine(probe->line);
        speedlimit_tstate_t *ts = tunnelGetState(shaper);
        twfRequire(ts->worker_buckets[wid].active_lines == NULL && wloopNTimers(env.loops[wid]) == 0,
                   "worker retained a retired line or timer");
        shaper->onWorkerQuiesce(shaper, wid, wwLifecycleProcessShutdown());
        shaper->onWorkerStop(shaper, wid, wwLifecycleProcessShutdown());
    }
    twfRequireEqualU32(direct, shared ? 1 : kWorkers, "incorrect simultaneous credit grants");
    twfChainDestroy(chain);
    tunnelDestroy(owner);
    tunnelDestroy(shaper);
    tunnelDestroy(next);
    cJSON_Delete(descriptor.node_settings_json);
    memoryFree(descriptor.type);
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    tosWorkerEnvTeardown(&env);
}

int main(void)
{
    caseConcurrentCredit(false);
    caseConcurrentCredit(true);
    return 0;
}
