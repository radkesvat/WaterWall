#pragma once

#include "fixtures/assertions.h"
#include "loggers/log_rate_limiter.h"
#include "loggers/network_logger.h"

/* Keep the real atomic gate and logger. Only replace the clock in these
 * Linux fixtures, so the boundary never depends on scheduler timing. */
static uint64_t    warning_time_ms;
static unsigned    warning_count;
static const char *warning_text;

bool __real_atomicLogRateLimiterShouldLog(atomic_log_rate_limiter_t *limiter, uint64_t interval_ms);
bool __wrap_atomicLogRateLimiterShouldLog(atomic_log_rate_limiter_t *limiter, uint64_t interval_ms);
bool __wrap_atomicLogRateLimiterShouldLog(atomic_log_rate_limiter_t *limiter, uint64_t interval_ms)
{
    if (warning_text == NULL)
        return __real_atomicLogRateLimiterShouldLog(limiter, interval_ms);
    return atomicLogRateLimiterShouldLogAt(limiter, interval_ms, warning_time_ms);
}

static void captureAuthWarning(int level, const char *text, int length)
{
    if (level == LOG_LEVEL_WARN && length > 0 && strstr(text, warning_text) != NULL)
    {
        twfRequire(strstr(text, "u:p") == NULL && strstr(text, "fixture-data") == NULL,
                   "warning included credential bytes");
        ++warning_count;
    }
}

static void checkAuthWarnings(const char *text, void (*begin_instance)(void), void (*emit)(void),
                              void (*end_instance)(void))
{
    logger_t *logger = createNetworkLogger(NULL, false);
    twfRequire(logger != NULL, "network logger setup failed");
    warning_text = text;
    loggerSetLevel(logger, LOG_LEVEL_WARN);
    loggerSetHandler(logger, captureAuthWarning);

    begin_instance();
    warning_time_ms = 100;
    emit();
    twfRequireEqualU32(warning_count, 1, "first warning missing with verbose disabled");
    warning_time_ms = 1099;
    emit();
    twfRequireEqualU32(warning_count, 1, "repeat warning inside the one-second interval");
    warning_time_ms = 1100;
    emit();
    twfRequireEqualU32(warning_count, 2, "warning missing at the interval boundary");
    end_instance();

    begin_instance();
    emit();
    twfRequireEqualU32(warning_count, 3, "another instance suppressed the first warning");
    end_instance();
    networkloggerDestroy();
    warning_text = NULL;
}
