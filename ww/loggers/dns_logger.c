#include "dns_logger.h"
#include "wlog_internal.h"

struct logger_s;
static logger_t *dns_logger = NULL;

void dnsloggerDestroy(void)
{
    if (dns_logger)
    {
        loggerSyncFile(dns_logger);
        loggerDestroy(dns_logger);
        dns_logger = NULL;
    }
}

static void dnsLoggerHandleOnlyStdStream(int loglevel, const char *buf, int len)
{
    switch (loglevel)
    {
    case LOG_LEVEL_WARN:
    case LOG_LEVEL_ERROR:
    case LOG_LEVEL_FATAL:
        stderrLogger(loglevel, buf, len);
        break;
    default:
        stdoutLogger(loglevel, buf, len);
        break;
    }
}

static void dnsLoggerHandleWithStdStream(int loglevel, const char *buf, int len)
{
    dnsLoggerHandleOnlyStdStream(loglevel, buf, len);
    loggerWriteWithLevel(dns_logger, loglevel, buf, len);
}

static void dnsLoggerHandle(int loglevel, const char *buf, int len)
{
    loggerWriteWithLevel(dns_logger, loglevel, buf, len);
}

logger_t *getDnsLogger(void)
{
    return dns_logger;
}
void setDnsLogger(logger_t *newlogger)
{
    assert(dns_logger == NULL);
    dns_logger = newlogger;
}

logger_t *createDnsLogger(const char *log_file, bool console)
{
    assert(dns_logger == NULL);
    logger_t *logger = loggerCreate();
    if (UNLIKELY(logger == NULL))
    {
        return NULL;
    }
    bool path_accepted = loggerSetFile(logger, log_file);
    if (console)
    {
        if (path_accepted)
        {
            loggerSetBuiltinFileHandler(logger, dnsLoggerHandleWithStdStream, true);
        }
        else
        {

            loggerSetHandler(logger, dnsLoggerHandleOnlyStdStream);
        }
    }
    else if (path_accepted)
    {
        loggerSetBuiltinFileHandler(logger, dnsLoggerHandle, false);
    }
    else
    {
        // no logger
    }
    dns_logger = logger;
    return logger;
}

logger_handler getDnsLoggerHandle(void)
{
    return loggerGetHandle(dns_logger);
}
