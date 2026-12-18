#pragma once

/* Small single-worker fixture for tests without a wrapped worker environment.
 * Use the real loop for deadlines, deferred work and dispatch yields. */
#include "fixtures/managed_lines.h"

static void twfRuntimeSetup(void)
{
    static char            off[]        = "OFF";
    ww_construction_data_t data         = {0};
    data.workers_count                  = 1;
    data.ram_profile                    = kRamProfileS1Memory;
    data.mtu_size                       = 1500;
    data.internal_logger_data.log_level = data.core_logger_data.log_level = off;
    data.network_logger_data.log_level = data.dns_logger_data.log_level = off;
    twfRequire(wwStartupSucceeded(createGlobalState(data)), "initialize runtime");
}

static void twfRuntimeTeardown(void)
{
    worker_t                     *worker  = getWorker(0);
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    twfRequire(workerInstallApplicationQuiesceRequest(worker, context) != kWorkerQuiesceRequestUnavailable, "quiesce");
    workerPerformQuiesce(worker, context);
    twfRequire(workerRequestDrain(worker), "request drain");
    workerPerformDrain(worker, context);
    twfRequire(workerRequestTeardown(worker), "request teardown");
    workerPerformTeardown(worker);
    destroyGlobalState();
}
