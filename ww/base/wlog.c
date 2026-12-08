/**
 * @file wlog.c
 * @brief Implementation of thread-safe logging, formatting, and file rotation.
 */

#include "wlog_internal.h"
#include "wmutex.h"
#include "wthread.h"

#include "wtime.h"

#if defined(va_copy)
#define LOGGER_VA_COPY(dst, src) va_copy(dst, src)
#elif defined(__va_copy)
#define LOGGER_VA_COPY(dst, src) __va_copy(dst, src)
#else
#define LOGGER_VA_COPY(dst, src) ((dst) = (src))
#endif

/* Each slot has one producer (a bound worker, or the serialized foreign
 * producers). Sequence numbers are per destination and per producer, so gaps
 * can be reported in the right file without storing a record for every drop. */
enum
{
    kLogWorkerSlots   = 255,
    kLogForeignSlot   = kLogWorkerSlots,
    kLogProducerSlots = kLogWorkerSlots + 1
};

typedef struct logger_sequence_s
{
    atomic_ullong published;
    uint64_t      consumed; // consumer mutex
    uint64_t      snapshot; // consumer mutex
    atomic_bool   submitting;
} logger_sequence_t;

typedef enum logger_file_admission_e
{
    kLoggerFileDisabled,
    kLoggerFileEnabled,
    kLoggerFileReconfiguring
} logger_file_admission_t;

typedef enum logger_handler_mode_e
{
    kLoggerCustomHandler,
    kLoggerBuiltinFileHandler,
    kLoggerBuiltinFileAndConsoleHandler
} logger_handler_mode_t;

struct logger_s
{
    logger_handler        handler;
    logger_handler_mode_t handler_mode;
    atomic_uint           bufsize;

    atomic_int level;
    atomic_int enable_color;
    char       format[64];

    // for file logger
    char               filepath[256];
    unsigned long long max_filesize;
    int                remain_days;
    int                enable_fsync;
    FILE              *fp_;
    char               cur_logfile[256];
    int64_t            last_logfile_day;
    int                can_write_cnt;

    // Only the consumer/control path touches this state, under write_mutex_.
    bool     file_error_reported;
    uint64_t file_error_last_ms;
    uint64_t file_errors_suppressed;

    wmutex_t mutex_;         // protects handler + format (level/color/bufsize are lock-free atomics)
    wmutex_t handler_mutex_; // serializes sink/handler calls without blocking config or formatting
    wmutex_t write_mutex_;   // protects file state; held by whoever writes queued lines to the file

    atomic_int        file_admission; // logger_file_admission_t
    logger_sequence_t sequence[kLogProducerSlots];
    struct logger_s  *writer_next; // protected by the consumer mutex
};

typedef struct log_ring_s
{
    // The two indices are written by different threads. Keep them on separate
    // cache lines; unsigned arithmetic supports wrap at UINT32_MAX.
    _Alignas(64) atomic_u32_t read_pos;
    _Alignas(64) atomic_u32_t write_pos;
    atomic_ptr_t storage; // lazily allocated; retained until the last logger
} log_ring_t;

/* A producer renders all bytes except the timestamp digits. This preserves
 * the exact format snapshot, truncation, repeated %s, and return length
 * without retaining a va_list or referenced caller storage. The default
 * date/time prefix needs just one fixup. */
typedef enum logger_time_field_e
{
    kLogTimeYear,
    kLogTimeMonth,
    kLogTimeDay,
    kLogTimeHour,
    kLogTimeMinute,
    kLogTimeSecond,
    kLogTimeMillis,
    kLogTimeMicros,
    kLogTimeDefaultPrefix
} logger_time_field_t;

enum
{
    kLogMaxTimePatches = 32, // at most 31 two-character fields in format[64]
    kLogClockBatchSize = 64
};

typedef struct logger_time_patch_s
{
    uint32_t offset;
    uint8_t  field;
} logger_time_patch_t;

typedef struct logger_time_patches_s
{
    unsigned int        count;
    logger_time_patch_t fields[kLogMaxTimePatches];
} logger_time_patches_t;

typedef struct logger_clock_s
{
    datetime_t date;
    int64_t    day_number; // Gregorian local calendar day, independent of UTC offset
    char       text[26];   // yyyy-mm-dd HH:MM:SS.uuuuuu, no terminating NUL
} logger_clock_t;

typedef struct logger_batch_clock_s
{
    logger_clock_t sample;
    unsigned int   remaining;
} logger_batch_clock_t;

typedef struct log_record_s
{
    logger_t *destination;
    uint64_t  sequence;
    uint32_t  length;
    uint8_t   patch_count;
} log_record_t;

_Static_assert((DEFAULT_LOG_FILE_QUEUE_SIZE & (DEFAULT_LOG_FILE_QUEUE_SIZE - 1)) == 0,
               "foreign log ring capacity must be a power of two");
_Static_assert((DEFAULT_LOG_WORKER_RING_SIZE & (DEFAULT_LOG_WORKER_RING_SIZE - 1)) == 0,
               "worker log ring capacity must be a power of two");

/* The service is deliberately independent of GSTATE and worker_t. The
 * lifecycle lock protects construction/join; a separate start lock never
 * waits for disk operations. Neither is acquired on the already-started
 * producer path. The consumer lock serializes the
 * single writer, synchronous FATAL/control drains, and logger registry.
 * Neither the producer rings nor the foreign-producer lock are held across
 * file I/O. Lock order: lifecycle -> consumer -> logger write_mutex_. */
#ifdef OS_WIN
static SRWLOCK s_lifecycle_mutex = SRWLOCK_INIT;
#define loggerLifecycleLock()   AcquireSRWLockExclusive(&s_lifecycle_mutex)
#define loggerLifecycleUnlock() ReleaseSRWLockExclusive(&s_lifecycle_mutex)
#else
static pthread_mutex_t s_lifecycle_mutex = PTHREAD_MUTEX_INITIALIZER;
#define loggerLifecycleLock()   pthread_mutex_lock(&s_lifecycle_mutex)
#define loggerLifecycleUnlock() pthread_mutex_unlock(&s_lifecycle_mutex)
#endif

static struct
{
    wmutex_t    consumer_mutex;
    wmutex_t    foreign_mutex;
    wmutex_t    start_mutex;
    wsem_t      wake;
    atomic_bool started;
    atomic_bool stopping;
    atomic_bool wake_pending;
    wthread_t   thread;
    size_t      references;
    logger_t   *loggers;
    log_ring_t  rings[kLogProducerSlots];
} s_writer;

static thread_local unsigned int s_producer_slot = kLogForeignSlot;
// Preserve the write-through contract of legacy/custom loggerWrite handlers.
static thread_local bool s_write_through = false;

/* A nested logging operation may escalate urgency, but must never downgrade
 * the write-through context established by an enclosing FATAL handler. */
static inline bool loggerNeedsWriteThrough(int level)
{
    return level == LOG_LEVEL_FATAL || s_write_through;
}

static bool loggerWriterRegister(logger_t *logger);
static void loggerWriterUnregister(logger_t *logger);
static void loggerDrainRingsLocked(void);
static void loggerCloseFileAdmissionLocked(logger_t *logger);

void loggerBindProducer(unsigned int slot)
{
    if (UNLIKELY(slot >= kLogWorkerSlots))
    {
        printError("Logger: invalid producer slot\n");
        abortProgramNow(1);
    }
    s_producer_slot = slot;
}

void loggerUnbindProducer(void)
{
    s_producer_slot = kLogForeignSlot;
}

static bool loggerFilePathDisablesFile(const char *filepath)
{
    if (filepath == NULL)
    {
        return true;
    }

    size_t path_len = stringLength(filepath);
    if (path_len == 0)
    {
        return true;
    }

    char last = filepath[path_len - 1];
#ifdef OS_WIN
    return last == '/' || last == '\\';
#else
    return last == '/';
#endif
}

/**
 * @brief Initialize a logger object with default settings.
 *
 * @param logger Logger instance to initialize.
 */
static bool initLogger(logger_t *logger)
{
    logger->handler      = NULL;
    logger->handler_mode = kLoggerCustomHandler;
    logger->bufsize      = DEFAULT_LOG_MAX_BUFSIZE;

    logger->level        = DEFAULT_LOG_LEVEL;
    logger->enable_color = 0;
    // NOTE: format is faster 6% than snprintf
    // logger->format[0] = '\0';
    stringCopyN(logger->format, DEFAULT_LOG_FORMAT, sizeof(logger->format));

    logger->fp_             = NULL;
    logger->max_filesize    = DEFAULT_LOG_MAX_FILESIZE;
    logger->remain_days     = DEFAULT_LOG_REMAIN_DAYS;
    logger->enable_fsync    = 1;
    logger->filepath[0]     = '\0';
    logger->cur_logfile[0]  = '\0';
    logger->last_logfile_day       = 0;
    logger->can_write_cnt   = -1;
    logger->file_error_reported    = false;
    logger->file_error_last_ms     = 0;
    logger->file_errors_suppressed = 0;
    if (UNLIKELY(! mutexTryInit(&logger->mutex_)))
    {
        return false;
    }
    if (UNLIKELY(! mutexTryInit(&logger->handler_mutex_)))
    {
        mutexDestroy(&logger->mutex_);
        return false;
    }
    if (UNLIKELY(! mutexTryInit(&logger->write_mutex_)))
    {
        mutexDestroy(&logger->handler_mutex_);
        mutexDestroy(&logger->mutex_);
        return false;
    }
    for (unsigned int i = 0; i < kLogProducerSlots; ++i)
    {
        atomic_init(&logger->sequence[i].published, 0);
        logger->sequence[i].consumed = 0;
        logger->sequence[i].snapshot = 0;
        atomic_init(&logger->sequence[i].submitting, false);
    }
    atomic_init(&logger->file_admission, kLoggerFileEnabled);
    stringCopyN(logger->filepath, DEFAULT_LOG_FILE, sizeof(logger->filepath));
    logger->writer_next = NULL;
    if (! loggerWriterRegister(logger))
    {
        mutexDestroy(&logger->write_mutex_);
        mutexDestroy(&logger->handler_mutex_);
        mutexDestroy(&logger->mutex_);
        return false;
    }
    return true;
}

logger_t *loggerCreate(void)
{
    logger_t *logger = (logger_t *) memoryAllocate(sizeof(logger_t));
    if (UNLIKELY(! initLogger(logger)))
    {
        memoryFree(logger);
        return NULL;
    }
    return logger;
}

void loggerDestroy(logger_t *logger)
{
    if (logger != NULL)
    {
        // As before, the owner must quiesce users of this logger before freeing it.
        // Unregister drains all records referencing it before releasing storage.
        loggerWriterUnregister(logger);
        mutexDestroy(&logger->write_mutex_);
        mutexDestroy(&logger->handler_mutex_);
        mutexDestroy(&logger->mutex_);
        memoryFree(logger);
    }
}

void loggerSetHandler(logger_t *logger, logger_handler fn)
{
    if (logger == NULL)
    {
        return;
    }
    mutexLock(&logger->mutex_);
    logger->handler      = fn;
    logger->handler_mode = kLoggerCustomHandler;
    mutexUnlock(&logger->mutex_);
}

void loggerSetBuiltinFileHandler(logger_t *logger, logger_handler fn, bool console)
{
    if (logger == NULL)
    {
        return;
    }
    mutexLock(&logger->mutex_);
    logger->handler      = fn;
    logger->handler_mode = console ? kLoggerBuiltinFileAndConsoleHandler : kLoggerBuiltinFileHandler;
    mutexUnlock(&logger->mutex_);
}

void loggerSetLevel(logger_t *logger, int level)
{
    if (logger == NULL)
    {
        return;
    }
    // level is a lock-free atomic; a relaxed store keeps the gate path mutex-free
    atomicStoreRelaxed(&logger->level, level);
}

void loggerSetLevelByString(logger_t *logger, const char *szLoglevel)
{
    if (logger == NULL)
    {
        return;
    }

    int loglevel = DEFAULT_LOG_LEVEL;
    if (szLoglevel == NULL)
    {
        loglevel = DEFAULT_LOG_LEVEL;
    }
    else if (strcmp(szLoglevel, "VERBOSE") == 0)
    {
        loglevel = LOG_LEVEL_VERBOSE;
    }
    else if (strcmp(szLoglevel, "DEBUG") == 0)
    {
        loglevel = LOG_LEVEL_DEBUG;
    }
    else if (strcmp(szLoglevel, "INFO") == 0)
    {
        loglevel = LOG_LEVEL_INFO;
    }
    else if (strcmp(szLoglevel, "WARN") == 0)
    {
        loglevel = LOG_LEVEL_WARN;
    }
    else if (strcmp(szLoglevel, "ERROR") == 0)
    {
        loglevel = LOG_LEVEL_ERROR;
    }
    else if (strcmp(szLoglevel, "FATAL") == 0)
    {
        loglevel = LOG_LEVEL_FATAL;
    }
    else if (strcmp(szLoglevel, "SILENT") == 0)
    {
        loglevel = LOG_LEVEL_SILENT;
    }
    else
    {
        loglevel = DEFAULT_LOG_LEVEL;
    }
    atomicStoreRelaxed(&logger->level, loglevel);
}

int loggerCheckWriteLevel(logger_t *logger, log_level_e level)
{
    if (logger == NULL)
    {
        return 0;
    }
    // gate check is a single relaxed atomic load; no mutex required
    return atomicLoadRelaxed(&logger->level) <= (int) level;
}

logger_handler loggerGetHandle(logger_t *logger)
{
    if (logger == NULL)
    {
        return NULL;
    }
    mutexLock(&logger->mutex_);
    logger_handler handler = logger->handler;
    mutexUnlock(&logger->mutex_);
    return handler;
}

void loggerSetFormat(logger_t *logger, const char *format)
{
    if (logger == NULL)
    {
        return;
    }

    mutexLock(&logger->mutex_);
    if (format)
    {
        stringCopyN(logger->format, format, sizeof(logger->format));
    }
    else
    {
        logger->format[0] = '\0';
    }
    mutexUnlock(&logger->mutex_);
}

void loggerSetRemainDays(logger_t *logger, int days)
{
    if (logger == NULL)
    {
        return;
    }
    mutexLock(&logger->write_mutex_);
    logger->remain_days = days;
    mutexUnlock(&logger->write_mutex_);
}

void loggerSetMaxBufSIze(logger_t *logger, unsigned int bufsize)
{
    if (logger == NULL || bufsize < 2 || bufsize > (unsigned int) INT_MAX)
    {
        return;
    }

    // loggerPrintVA() now renders into a per-call stack/heap buffer, so there is
    // no shared render buffer to reallocate here; just record the new maximum.
    atomicStoreRelaxed(&logger->bufsize, bufsize);
}

void loggerEnableColor(logger_t *logger, int on)
{
    if (logger == NULL)
    {
        return;
    }
    atomicStoreRelaxed(&logger->enable_color, on);
}

enum
{
    kLoggerFileErrorIntervalMs = 5000
};

static uint64_t loggerFileErrorTimeMS(void)
{
#ifdef OS_WIN
    return GetTickCount64();
#else
    return getHRTimeUs() / 1000ULL;
#endif
}

/* Never call a logger handler or enqueue a diagnostic about this sink.
 * In particular, the consumer may already own every relevant logging lock.
 * Count suppressed failure events, not lost lines: a buffered I/O failure
 * may affect more than one line and a short write may have persisted a prefix.
 * FATAL failures bypass the limiter so their fallback cannot be silent. */
static void loggerReportFileErrorLocked(logger_t *logger, const char *operation, int error, bool urgent)
{
    const uint64_t now = loggerFileErrorTimeMS();
    if (! urgent && logger->file_error_reported && now >= logger->file_error_last_ms &&
        now - logger->file_error_last_ms < kLoggerFileErrorIntervalMs)
    {
        if (logger->file_errors_suppressed != UINT64_MAX)
        {
            ++logger->file_errors_suppressed;
        }
        return;
    }

    char      note[512];
    const int len                  = snprintf(note,
                             sizeof(note),
                             "Logger: %s failed for '%s' (errno=%d); log data may be lost; "
                                              "%llu additional file errors suppressed\n",
                             operation,
                             logger->cur_logfile,
                             error != 0 ? error : EIO,
                             (unsigned long long) logger->file_errors_suppressed);
    logger->file_error_reported    = true;
    logger->file_error_last_ms     = now;
    logger->file_errors_suppressed = 0;
    if (len > 0)
    {
        stderrLogger(LOG_LEVEL_ERROR, note, (int) min((size_t) len, sizeof(note) - 1));
    }
}

/* Close a stream exactly once, even when fclose reports an error. It may
 * flush buffered data, so its return value matters just as much as fflush. */
static bool loggerCloseFileLocked(logger_t *logger, bool urgent)
{
    FILE *fp              = logger->fp_;
    logger->fp_           = NULL;
    logger->can_write_cnt = -1;
    if (fp != NULL)
    {
        errno = 0;
        if (fclose(fp) != 0)
        {
            loggerReportFileErrorLocked(logger, "fclose", errno, urgent);
            return false;
        }
    }
    return true;
}

static bool loggerFlushFileLocked(logger_t *logger, bool urgent)
{
    FILE *fp = logger->fp_;
    if (fp == NULL)
    {
        return true;
    }
    errno = 0;
    if (fflush(fp) != 0 || ferror(fp))
    {
        loggerReportFileErrorLocked(logger, "fflush", errno, urgent);
        // Do not replay uncertain data. A later record may reopen the file.
        loggerCloseFileLocked(logger, false);
        return false;
    }
    return true;
}

bool loggerSetFile(logger_t *logger, const char *filepath)
{
    if (logger == NULL)
    {
        return false;
    }

    // Close admission before draining the old destination. Producers do not
    // take this lock; while a path is changing, new file submissions are refused.
    mutexLock(&s_writer.consumer_mutex);
    loggerCloseFileAdmissionLocked(logger);
    loggerDrainRingsLocked();
    mutexLock(&logger->write_mutex_);
    if (loggerFilePathDisablesFile(filepath))
    {
        loggerCloseFileLocked(logger, false);
        logger->filepath[0]     = 0X0;
        logger->cur_logfile[0]  = '\0';
        logger->last_logfile_day = 0;
        logger->can_write_cnt   = -1;
        mutexUnlock(&logger->write_mutex_);
        atomicStore(&logger->file_admission, kLoggerFileDisabled);
        mutexUnlock(&s_writer.consumer_mutex);
        return false;
    }

    loggerCloseFileLocked(logger, false);

    stringCopyN(logger->filepath, filepath, sizeof(logger->filepath));

    // remove suffix .log
    char *suffix = strrchr(logger->filepath, '.');
    if (suffix && strcmp(suffix, ".log") == 0)
    {
        *suffix = '\0';
    }
    logger->cur_logfile[0]  = '\0';
    logger->last_logfile_day = 0;
    logger->can_write_cnt   = -1;
    mutexUnlock(&logger->write_mutex_);
    atomicStore(&logger->file_admission, kLoggerFileEnabled);
    mutexUnlock(&s_writer.consumer_mutex);
    return true;
}

void loggerSetMaxFileSize(logger_t *logger, unsigned long long filesize)
{
    if (logger == NULL)
    {
        return;
    }
    mutexLock(&logger->write_mutex_);
    logger->max_filesize = filesize;
    mutexUnlock(&logger->write_mutex_);
}

void loggerSetMaxFileSizeByStr(logger_t *logger, const char *str)
{
    if (logger == NULL || str == NULL)
    {
        return;
    }

    int num = atoi(str);
    if (num <= 0)
        return;
    // 16 16M 16MB
    const char *e = str;
    while (*e != '\0')
        ++e;
    --e;
    char unit;
    if (*e >= '0' && *e <= '9')
        unit = 'M';
    else if (*e == 'B')
        unit = *(e - 1);
    else
        unit = *e;
    unsigned long long filesize = (unsigned long long) num;
    switch (unit)
    {
    case 'K':
        filesize <<= 10;
        break;
    case 'M':
        filesize <<= 20;
        break;
    case 'G':
        filesize <<= 30;
        break;
    default:
        filesize <<= 20;
        break;
    }
    mutexLock(&logger->write_mutex_);
    logger->max_filesize = filesize;
    mutexUnlock(&logger->write_mutex_);
}

void loggerEnableFileSync(logger_t *logger, int on)
{
    if (logger == NULL)
    {
        return;
    }
    mutexLock(&logger->write_mutex_);
    logger->enable_fsync = on;
    mutexUnlock(&logger->write_mutex_);
}

void loggerSyncFile(logger_t *logger)
{
    if (logger == NULL)
    {
        return;
    }
    mutexLock(&s_writer.consumer_mutex);
    loggerDrainRingsLocked();
    mutexLock(&logger->write_mutex_);
    loggerFlushFileLocked(logger, false);
    mutexUnlock(&logger->write_mutex_);
    mutexUnlock(&s_writer.consumer_mutex);
}

const char *loggerSetCurrentFile(logger_t *logger)
{
    if (logger == NULL)
    {
        return "";
    }
    static thread_local char snapshot[sizeof(logger->cur_logfile)];
    mutexLock(&logger->write_mutex_);
    stringCopyN(snapshot, logger->cur_logfile, sizeof(snapshot));
    mutexUnlock(&logger->write_mutex_);
    return snapshot;
}

/**
 * @brief Convert integer to zero-padded decimal text.
 *
 * @param i Value to convert.
 * @param buf Output buffer.
 * @param len Fixed output width.
 * @return Number of written chars.
 */
static int i2a(int i, char *buf, int len)
{
    for (int l = len - 1; l >= 0; --l)
    {
        if (i == 0)
        {
            buf[l] = '0';
        }
        else
        {
            buf[l] = (char) (i % 10) + '0';
            i /= 10;
        }
    }
    return len;
}

/* Same local calendar date drives both the rendered timestamp and rotation.
 * Use a civil-day ordinal instead of dividing a UTC timestamp by 86400. */
static int64_t loggerCalendarDay(const datetime_t *date)
{
    static const int month_days[] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    const int64_t    y            = (int64_t) date->year - 1;
    return y * 365 + y / 4 - y / 100 + y / 400 + month_days[date->month - 1] + date->day +
           (date->month > 2 && IS_LEAP_YEAR(date->year));
}

static void loggerSampleClock(logger_clock_t *clock)
{
    int usec;
#ifdef OS_WIN
    SYSTEMTIME tm;
    GetLocalTime(&tm);
    clock->date = (datetime_t) {.year  = tm.wYear,
                                .month = tm.wMonth,
                                .day   = tm.wDay,
                                .hour  = tm.wHour,
                                .min   = tm.wMinute,
                                .sec   = tm.wSecond,
                                .ms    = tm.wMilliseconds};
    usec        = tm.wMilliseconds * 1000;
#else
    struct timeval tv = {0};
    struct tm      tm = {0};
    getTimeOfDay(&tv, NULL);
    time_t seconds = tv.tv_sec;
    localtime_r(&seconds, &tm);
    clock->date = (datetime_t) {.year  = tm.tm_year + 1900,
                                .month = tm.tm_mon + 1,
                                .day   = tm.tm_mday,
                                .hour  = tm.tm_hour,
                                .min   = tm.tm_min,
                                .sec   = tm.tm_sec,
                                .ms    = (int) tv.tv_usec / 1000};
    usec        = (int) tv.tv_usec;
#endif
    clock->day_number = loggerCalendarDay(&clock->date);
    memoryCopy(clock->text, "0000-00-00 00:00:00.000000", sizeof(clock->text));
    i2a(clock->date.year, clock->text, 4);
    i2a(clock->date.month, clock->text + 5, 2);
    i2a(clock->date.day, clock->text + 8, 2);
    i2a(clock->date.hour, clock->text + 11, 2);
    i2a(clock->date.min, clock->text + 14, 2);
    i2a(clock->date.sec, clock->text + 17, 2);
    i2a(usec, clock->text + 20, 6);
}

static const logger_clock_t *loggerBatchTime(logger_batch_clock_t *batch)
{
    if (batch->remaining == 0)
    {
        loggerSampleClock(&batch->sample);
        batch->remaining = kLogClockBatchSize;
    }
    --batch->remaining;
    return &batch->sample;
}

static unsigned int loggerTimeFieldOffset(logger_time_field_t field)
{
    static const uint8_t offsets[] = {0, 5, 8, 11, 14, 17, 20, 20, 0};
    return offsets[field];
}

static unsigned int loggerTimeFieldWidth(logger_time_field_t field)
{
    static const uint8_t widths[] = {4, 2, 2, 2, 2, 2, 3, 6, 23};
    return widths[field];
}

static unsigned int loggerPatchWidth(const logger_time_patch_t *patch, size_t len)
{
    return (unsigned int) min((size_t) loggerTimeFieldWidth((logger_time_field_t) patch->field), len - patch->offset);
}

static void loggerFillTimePatches(char *buf, size_t len, const logger_time_patch_t *patches, unsigned int count,
                                  const logger_clock_t *clock)
{
    for (unsigned int i = 0; i < count; ++i)
    {
        const logger_time_patch_t *patch = &patches[i];
        memoryCopy(buf + patch->offset,
                   clock->text + loggerTimeFieldOffset((logger_time_field_t) patch->field),
                   loggerPatchWidth(patch, len));
    }
}

#if defined(__GNUC__) && ! defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
#endif

/* Build a daily name directly from local calendar fields. */
static void logfile_name(const char *filepath, const datetime_t *date, char *buf, int len)
{
    snprintf(buf, (size_t) len, "%s.%04d%02d%02d.log", filepath, date->year, date->month, date->day);
}
#if defined(__GNUC__) && ! defined(__clang__)
#pragma GCC diagnostic pop
#endif

static FILE *loggerOpenFileLocked(logger_t *logger, const char *mode, bool urgent)
{
    FILE *fp = NULL;
    errno    = 0;
#ifdef OS_UNIX
    fp              = fopen(logger->cur_logfile, mode);
    const int error = errno;
#else
    const int error = (int) fopen_s(&fp, logger->cur_logfile, mode);
#endif
    if (fp == NULL)
    {
        loggerReportFileErrorLocked(logger, mode[0] == 'w' ? "fopen (truncate)" : "fopen (append)", error, urgent);
    }
    return fp;
}

/**
 * @brief Rotate/open current logfile and enforce retention/size rules.
 *
 * @param logger Logger instance.
 * @return Writable FILE handle, or NULL on failure.
 */
static FILE *shiftLogFile(logger_t *logger, const logger_clock_t *clock, bool urgent)
{
    if (logger->filepath[0] == '\0')
    {
        return NULL;
    }

    if (clock->day_number != logger->last_logfile_day)
    {
        const int64_t interval_days = logger->last_logfile_day == 0 ? 30 : clock->day_number - logger->last_logfile_day;
        loggerCloseFileLocked(logger, false);
        // Do the daily retention scan once per date, even if opening the file
        // fails repeatedly. Retrying an open must not repeat the entire scan.
        logger->last_logfile_day = clock->day_number;
        if (logger->remain_days >= 0)
        {
            // Step through civil dates, not 24-hour intervals (DST days can
            // have 23 or 25 hours). Preserve the existing retention window.
            datetime_t date = clock->date;
            datetimePast(&date, logger->remain_days);
            const int64_t last = max(interval_days, (int64_t) logger->remain_days);
            char          rm_logfile[256];
            for (int64_t i = logger->remain_days; i <= last; ++i)
            {
                logfile_name(logger->filepath, &date, rm_logfile, sizeof(rm_logfile));
                remove(rm_logfile);
                if (i != last)
                {
                    datetimePast(&date, 1);
                }
            }
        }
    }

    // open today logfile
    if (logger->fp_ == NULL)
    {
        logfile_name(logger->filepath, &clock->date, logger->cur_logfile, sizeof(logger->cur_logfile));

        logger->fp_ = loggerOpenFileLocked(logger, "a", urgent);
    }

    // NOTE: estimate can_write_cnt to avoid frequent fseek/ftell.
    // Seeking a non-seekable sink (e.g. a FIFO) is not a failed log write,
    // but fseek can also fail while flushing pending stdio output.
    if (logger->fp_ && --logger->can_write_cnt < 0)
    {
        errno = 0;
        if (fseek(logger->fp_, 0, SEEK_END) != 0)
        {
            const int error = errno;
            if (ferror(logger->fp_))
            {
                loggerReportFileErrorLocked(logger, "fseek (flush)", error, urgent);
                loggerCloseFileLocked(logger, false);
                return NULL;
            }
            if (error != ESPIPE)
            {
                loggerReportFileErrorLocked(logger, "fseek", error, false);
            }
            logger->can_write_cnt = 0;
            return logger->fp_;
        }

        errno         = 0;
        long file_pos = ftell(logger->fp_);
        if (file_pos < 0)
        {
            const int error = errno;
            if (error != ESPIPE)
            {
                loggerReportFileErrorLocked(logger, "ftell", error, false);
            }
            logger->can_write_cnt = 0;
            return logger->fp_;
        }

        unsigned long long filesize = (unsigned long long) file_pos;
        if (filesize > logger->max_filesize)
        {
            // Do not truncate after an uncertain close. Retry on a later record.
            if (! loggerCloseFileLocked(logger, urgent))
            {
                return NULL;
            }
            logger->fp_ = loggerOpenFileLocked(logger, "w", urgent);
            if (logger->fp_ != NULL && loggerCloseFileLocked(logger, urgent))
            {
                // Reopen in append mode for multi-process writers.
                logger->fp_ = loggerOpenFileLocked(logger, "a", urgent);
            }
        }
        else
        {
            logger->can_write_cnt = (int) ((logger->max_filesize - filesize) / atomicLoadRelaxed(&logger->bufsize));
        }
    }

    return logger->fp_;
}

/* Write a single record (possibly wrapped in its ring). Keep rotation and
 * flushing at record granularity. Caller holds the destination write mutex. */
static void loggerWriteFilePartsLocked(logger_t *logger, const char *first, size_t first_len, const char *second,
                                       size_t second_len, bool force_flush, const logger_clock_t *clock)
{
    FILE *fp      = shiftLogFile(logger, clock, force_flush);
    bool  written = fp != NULL;
    if (written)
    {
        errno = 0;
        // Never write the second fragment after a failed first fragment.
        // Replaying the entire record after a partial write would duplicate data.
        if (fwrite(first, 1, first_len, fp) != first_len || ferror(fp) ||
            (second_len != 0 && (fwrite(second, 1, second_len, fp) != second_len || ferror(fp))))
        {
            loggerReportFileErrorLocked(logger, "fwrite", errno, force_flush);
            loggerCloseFileLocked(logger, false);
            written = false;
        }
        else if (force_flush || logger->enable_fsync)
        {
            written = loggerFlushFileLocked(logger, force_flush);
        }
    }

    if (! written && force_flush)
    {
        // The original fatal diagnostic is more useful than an I/O error alone.
        // Best effort only; stderr itself may be unavailable or blocked.
        stderrLogger(LOG_LEVEL_FATAL, first, (int) first_len);
        if (second_len != 0)
        {
            stderrLogger(LOG_LEVEL_FATAL, second, (int) second_len);
        }
    }
}

static void loggerWriteFileLocked(logger_t *logger, const char *buf, size_t len, bool force_flush,
                                  const logger_clock_t *clock)
{
    loggerWriteFilePartsLocked(logger, buf, len, NULL, 0, force_flush, clock);
}

static void loggerWriterNotify(void)
{
    // Reset by the writer *before* scanning. A publication either belongs to
    // that scan or posts the next token; a stalled writer accumulates at most
    // one wakeup, not one semaphore permit per message.
    if (! atomicExchangeExplicit(&s_writer.wake_pending, true, memory_order_acq_rel))
    {
#if defined(OS_WIN) || defined(__MACH__)
        const bool posted = semaphorePost(&s_writer.wake) != 0;
#else
        const bool posted = semaphorePost(&s_writer.wake) == 0;
#endif
        if (UNLIKELY(! posted))
        {
            printError("Logger: cannot signal file writer\n");
            abortProgramNow(1);
        }
    }
}

static uint32_t loggerRingCapacity(unsigned int slot)
{
    return slot == kLogForeignSlot ? DEFAULT_LOG_FILE_QUEUE_SIZE : DEFAULT_LOG_WORKER_RING_SIZE;
}

static void loggerRingCopyIn(char *storage, uint32_t capacity, uint32_t pos, const void *data, size_t len)
{
    const size_t offset = pos & (capacity - 1U);
    const size_t first  = min(len, (size_t) capacity - offset);
    memoryCopy(storage + offset, data, first);
    if (len > first)
    {
        memoryCopy(storage, (const char *) data + first, len - first);
    }
}

static void loggerRingCopyOut(const char *storage, uint32_t capacity, uint32_t pos, void *data, size_t len)
{
    const size_t offset = pos & (capacity - 1U);
    const size_t first  = min(len, (size_t) capacity - offset);
    memoryCopy(data, storage + offset, first);
    if (len > first)
    {
        memoryCopy((char *) data + first, storage, len - first);
    }
}

static void loggerReportDropsLocked(logger_t *logger, uint64_t count, logger_batch_clock_t *batch)
{
    if (count != 0)
    {
        char note[128];
        const int len = snprintf(note,
                                 sizeof(note),
                                 "Logger: %llu log lines were dropped because the log file did not keep up\n",
                                 (unsigned long long) count);
        if (len > 0)
        {
            loggerWriteFileLocked(logger, note, min((size_t) len, sizeof(note) - 1), false, loggerBatchTime(batch));
        }
    }
}

/* Only the consumer mutex holder may advance a ring's read position. A
 * bounded snapshot per producer gives other rings a turn even under a flood.
 * Snapshot attempts BEFORE the tail: a published attempt for an accepted
 * record always follows its tail publication. Hence any missing sequence up
 * to that snapshot is a real drop, not an accepted but unconsumed record. */
static void loggerDrainRingLocked(unsigned int slot, logger_batch_clock_t *batch)
{
    log_ring_t *ring    = &s_writer.rings[slot];
    char       *storage = atomicLoadPtrExplicit(&ring->storage, memory_order_acquire);
    if (storage == NULL)
    {
        return;
    }
    for (logger_t *logger = s_writer.loggers; logger != NULL; logger = logger->writer_next)
    {
        logger_sequence_t *seq = &logger->sequence[slot];
        seq->snapshot          = atomicLoadU64Explicit(&seq->published, memory_order_acquire);
    }

    const uint32_t capacity = loggerRingCapacity(slot);
    uint32_t       pos      = atomicLoadU32Relaxed(&ring->read_pos);
    const uint32_t end      = atomicLoadU32Explicit(&ring->write_pos, memory_order_acquire);
    while (pos != end)
    {
        log_record_t record;
        loggerRingCopyOut(storage, capacity, pos, &record, sizeof(record));
        pos += (uint32_t) sizeof(record);
        logger_time_patch_t patches[kLogMaxTimePatches];
        const size_t        patch_bytes = (size_t) record.patch_count * sizeof(patches[0]);
        if (patch_bytes != 0)
        {
            loggerRingCopyOut(storage, capacity, pos, patches, patch_bytes);
            pos += (uint32_t) patch_bytes;
        }
        logger_t          *logger = record.destination;
        logger_sequence_t *seq    = &logger->sequence[slot];
        const size_t       offset = pos & (capacity - 1U);
        const size_t       first  = min((size_t) record.length, (size_t) capacity - offset);

        mutexLock(&logger->write_mutex_);
        loggerReportDropsLocked(logger, record.sequence - seq->consumed - 1U, batch);
        const logger_clock_t *clock = loggerBatchTime(batch);
        // Only the consumer owns these bytes until it advances read_pos.
        for (unsigned int i = 0; i < record.patch_count; ++i)
        {
            const logger_time_patch_t *patch = &patches[i];
            loggerRingCopyIn(storage,
                             capacity,
                             pos + patch->offset,
                             clock->text + loggerTimeFieldOffset((logger_time_field_t) patch->field),
                             loggerPatchWidth(patch, record.length));
        }
        loggerWriteFilePartsLocked(
            logger, storage + offset, first, storage, (size_t) record.length - first, false, clock);
        mutexUnlock(&logger->write_mutex_);
        seq->consumed = record.sequence;

        pos += record.length;
        // All native writes have returned; the producer may reuse these bytes.
        atomicStoreU32Explicit(&ring->read_pos, pos, memory_order_release);
    }
    for (logger_t *logger = s_writer.loggers; logger != NULL; logger = logger->writer_next)
    {
        logger_sequence_t *seq = &logger->sequence[slot];
        if (seq->snapshot > seq->consumed)
        {
            mutexLock(&logger->write_mutex_);
            loggerReportDropsLocked(logger, seq->snapshot - seq->consumed, batch);
            mutexUnlock(&logger->write_mutex_);
            seq->consumed = seq->snapshot;
        }
    }
}

static void loggerDrainRingsLocked(void)
{
    // No clock read when idle. Refresh at most every bounded group of
    // records, even if a large number of producer rings are ready.
    logger_batch_clock_t batch = {0};
    for (unsigned int slot = 0; slot < kLogProducerSlots; ++slot)
    {
        loggerDrainRingLocked(slot, &batch);
    }
}

/* Stop accepting records for a changing/destroyed destination. The SC
 * store/load pair on each producer's submission flag and file_admission makes
 * the closure a barrier without a shared producer-side read/modify/write.
 * No producer holds its flag while acquiring the lifecycle or consumer lock. */
static void loggerCloseFileAdmissionLocked(logger_t *logger)
{
    atomicStore(&logger->file_admission, kLoggerFileReconfiguring);
    for (unsigned int slot = 0; slot < kLogProducerSlots; ++slot)
    {
        while (atomicLoad(&logger->sequence[slot].submitting))
        {
            wwSleepMS(1);
        }
    }
}

static WTHREAD_ROUTINE(loggerFileWriterThread) // NOLINT
{
    discard userdata;
    // Intentionally no worker binding, event loop, worker pools or GSTATE access.
    for (;;)
    {
#ifdef OS_WIN
        const bool waited = semaphoreWait(&s_writer.wake) == WAIT_OBJECT_0;
#else
        const bool waited = semaphoreWait(&s_writer.wake);
#endif
        if (UNLIKELY(! waited))
        {
            printError("Logger: file writer wait failed\n");
            abortProgramNow(1);
        }
        discard atomicExchangeExplicit(&s_writer.wake_pending, false, memory_order_acq_rel);

        mutexLock(&s_writer.consumer_mutex);
        loggerDrainRingsLocked();
        mutexUnlock(&s_writer.consumer_mutex);
        if (atomicLoadExplicit(&s_writer.stopping, memory_order_acquire))
        {
            break;
        }
    }
    return 0;
}

/* The synchronization objects live from the first logger to the last. Rings
 * and the native thread are lazy, so a console-only process has neither. */
static bool loggerWriterRegister(logger_t *logger)
{
    loggerLifecycleLock();
    if (s_writer.references == 0)
    {
        if (! mutexTryInit(&s_writer.consumer_mutex))
        {
            loggerLifecycleUnlock();
            return false;
        }
        if (! mutexTryInit(&s_writer.foreign_mutex))
        {
            mutexDestroy(&s_writer.consumer_mutex);
            loggerLifecycleUnlock();
            return false;
        }
        if (! mutexTryInit(&s_writer.start_mutex))
        {
            mutexDestroy(&s_writer.foreign_mutex);
            mutexDestroy(&s_writer.consumer_mutex);
            loggerLifecycleUnlock();
            return false;
        }
        if (! semaphoreTryInit(&s_writer.wake, 0))
        {
            mutexDestroy(&s_writer.start_mutex);
            mutexDestroy(&s_writer.foreign_mutex);
            mutexDestroy(&s_writer.consumer_mutex);
            loggerLifecycleUnlock();
            return false;
        }
        atomicStoreRelaxed(&s_writer.started, false);
        atomicStoreRelaxed(&s_writer.stopping, false);
        atomicStoreRelaxed(&s_writer.wake_pending, false);
    }

    mutexLock(&s_writer.consumer_mutex);
    logger->writer_next = s_writer.loggers;
    s_writer.loggers    = logger;
    ++s_writer.references;
    mutexUnlock(&s_writer.consumer_mutex);
    loggerLifecycleUnlock();
    return true;
}

static bool loggerWriterEnsureStarted(void)
{
    if (atomicLoadExplicit(&s_writer.started, memory_order_acquire))
    {
        return true;
    }
    // A live logger keeps the service alive. Do not use the lifecycle lock
    // here: a concurrent logger registration/destruction may wait for I/O.
    mutexLock(&s_writer.start_mutex);
    bool started = atomicLoadRelaxed(&s_writer.started);
    if (! started)
    {
        started = threadCreate(&s_writer.thread, loggerFileWriterThread, NULL) == kWThreadErrorNone;
        if (started)
        {
            atomicStoreExplicit(&s_writer.started, true, memory_order_release);
        }
    }
    mutexUnlock(&s_writer.start_mutex);
    return started;
}

static void loggerWriterUnregister(logger_t *logger)
{
    loggerLifecycleLock();
    mutexLock(&s_writer.consumer_mutex);
    loggerCloseFileAdmissionLocked(logger);
    loggerDrainRingsLocked();

    logger_t **link = &s_writer.loggers;
    while (*link != logger)
    {
        link = &(*link)->writer_next;
    }
    *link = logger->writer_next;

    mutexLock(&logger->write_mutex_);
    loggerCloseFileLocked(logger, false);
    mutexUnlock(&logger->write_mutex_);
    mutexUnlock(&s_writer.consumer_mutex);

    if (--s_writer.references == 0)
    {
        if (atomicLoadRelaxed(&s_writer.started))
        {
            atomicStoreExplicit(&s_writer.stopping, true, memory_order_release);
            loggerWriterNotify();
            if (! safeThreadJoin(s_writer.thread))
            {
                printError("Logger: cannot join the file writer thread\n");
                abortProgramNow(1);
            }
        }
        // No loggers or producers remain. The joined consumer can no longer
        // reference any ring. TLS retains a slot number, never a freed pointer.
        for (unsigned int slot = 0; slot < kLogProducerSlots; ++slot)
        {
            log_ring_t *ring    = &s_writer.rings[slot];
            char       *storage = atomicLoadPtrExplicit(&ring->storage, memory_order_relaxed);
            if (storage != NULL)
            {
                memoryFree(storage);
            }
            atomicStorePtrExplicit(&ring->storage, NULL, memory_order_relaxed);
            atomicStoreU32Relaxed(&ring->read_pos, 0);
            atomicStoreU32Relaxed(&ring->write_pos, 0);
        }
        atomicStoreRelaxed(&s_writer.started, false);
        semaphoreDestroy(&s_writer.wake);
        mutexDestroy(&s_writer.start_mutex);
        mutexDestroy(&s_writer.foreign_mutex);
        mutexDestroy(&s_writer.consumer_mutex);
    }
    loggerLifecycleUnlock();
}

static void loggerWriteFileNow(logger_t *logger, const char *buf, size_t len, bool force_flush,
                               const logger_time_patches_t *patches)
{
    mutexLock(&s_writer.consumer_mutex);
    if (atomicLoadRelaxed(&logger->file_admission) == kLoggerFileEnabled)
    {
        loggerDrainRingsLocked();
        mutexLock(&logger->write_mutex_);
        logger_clock_t clock;
        loggerSampleClock(&clock);
        if (patches != NULL)
        {
            // Deferred records originate only from loggerPrintVA's writable
            // private render buffer. Raw loggerWrite/fileLogger bytes have no fixups.
            loggerFillTimePatches((char *) buf, len, patches->fields, patches->count, &clock);
        }
        loggerWriteFileLocked(logger, buf, len, force_flush, &clock);
        mutexUnlock(&logger->write_mutex_);
    }
    mutexUnlock(&s_writer.consumer_mutex);
}

static void loggerSubmitRecord(logger_t *logger, unsigned int slot, const char *buf, uint32_t len,
                               const logger_time_patches_t *patches)
{
    logger_sequence_t *seq = &logger->sequence[slot];
    atomicStore(&seq->submitting, true);
    if (atomicLoad(&logger->file_admission) == kLoggerFileEnabled)
    {
        log_ring_t    *ring     = &s_writer.rings[slot];
        const uint32_t capacity = loggerRingCapacity(slot);
        char          *storage  = atomicLoadPtrExplicit(&ring->storage, memory_order_relaxed);
        if (storage == NULL)
        {
            storage = (char *) memoryAllocate(capacity);
            atomicStorePtrExplicit(&ring->storage, storage, memory_order_release);
        }
        const uint64_t sequence = atomicLoadU64Relaxed(&seq->published) + 1U;
        const uint32_t tail     = atomicLoadU32Relaxed(&ring->write_pos);
        const uint32_t head     = atomicLoadU32Explicit(&ring->read_pos, memory_order_acquire);
        const unsigned int patch_count = patches == NULL ? 0 : patches->count;
        const size_t       patch_bytes = patch_count * sizeof(logger_time_patch_t);
        const size_t       need        = sizeof(log_record_t) + patch_bytes + (size_t) len;
        if (need <= (size_t) capacity - (tail - head))
        {
            const log_record_t record = {
                .destination = logger, .sequence = sequence, .length = len, .patch_count = (uint8_t) patch_count};
            loggerRingCopyIn(storage, capacity, tail, &record, sizeof(record));
            uint32_t pos = tail + (uint32_t) sizeof(record);
            if (patch_count != 0)
            {
                loggerRingCopyIn(storage, capacity, pos, patches->fields, patch_bytes);
                pos += (uint32_t) patch_bytes;
            }
            loggerRingCopyIn(storage, capacity, pos, buf, len);
            atomicStoreU32Explicit(&ring->write_pos, tail + (uint32_t) need, memory_order_release);
        }
        // A full ring drops the record but publishes its sequence. The writer
        // will infer and report the gap, including a trailing run of drops.
        atomicStoreU64Explicit(&seq->published, sequence, memory_order_release);
        loggerWriterNotify();
    }
    atomicStore(&seq->submitting, false);
}

static void loggerWriteImpl(logger_t *logger, const char *buf, int len, bool write_through,
                            const logger_time_patches_t *patches)
{
    if (logger == NULL || buf == NULL || len <= 0)
    {
        return;
    }
    // A FATAL write must wait for an in-progress file configuration change;
    // temporary admission closure is not permission to drop it.
    const int admission = (int) atomicLoadExplicit(&logger->file_admission, memory_order_acquire);
    if (write_through)
    {
        if (admission != kLoggerFileDisabled)
        {
            // FATAL must leave stdio buffering behind even when normal flushing is disabled.
            loggerWriteFileNow(logger, buf, (size_t) len, true, patches);
        }
        return;
    }
    if (admission != kLoggerFileEnabled)
    {
        return;
    }
    if (UNLIKELY(! loggerWriterEnsureStarted()))
    {
        // Keep the existing thread-creation-failure contract.
        loggerWriteFileNow(logger, buf, (size_t) len, false, patches);
        return;
    }

    const unsigned int slot = s_producer_slot;
    if (slot == kLogForeignSlot)
    {
        // Foreign callers are serialized only against other foreign producers,
        // never the consumer or a worker-owned ring.
        mutexLock(&s_writer.foreign_mutex);
        loggerSubmitRecord(logger, slot, buf, (uint32_t) len, patches);
        mutexUnlock(&s_writer.foreign_mutex);
    }
    else
    {
        loggerSubmitRecord(logger, slot, buf, (uint32_t) len, patches);
    }
}

void loggerWrite(logger_t *logger, const char *buf, int len)
{
    loggerWriteImpl(logger, buf, len, s_write_through, NULL);
}

void loggerWriteWithLevel(logger_t *logger, int level, const char *buf, int len)
{
    loggerWriteImpl(logger, buf, len, loggerNeedsWriteThrough(level), NULL);
}

/**
 * @brief Append one character to bounded output buffer.
 *
 * @param buf Output buffer.
 * @param bufsize Buffer capacity.
 * @param len Current length (in/out).
 * @param c Character to append.
 */
static inline void loggerAppendChar(char *buf, int bufsize, int *len, char c)
{
    if (*len < bufsize - 1)
    {
        buf[(*len)++] = c;
    }
}

/* Reserve exactly the old field width on a producer, or render the sampled
 * digits immediately for synchronous console/custom handlers. */
static inline void loggerAppendTimeField(char *buf, int bufsize, int *len, logger_time_field_t field,
                                         const logger_clock_t *clock, logger_time_patches_t *patches)
{
    const int width = min((int) loggerTimeFieldWidth(field), bufsize - 1 - *len);
    if (width <= 0)
    {
        return;
    }
    if (patches != NULL)
    {
        assert(patches->count < kLogMaxTimePatches);
        patches->fields[patches->count++] = (logger_time_patch_t) {.offset = (uint32_t) *len, .field = (uint8_t) field};
        memset(buf + *len, '0', (size_t) width);
    }
    else
    {
        memoryCopy(buf + *len, clock->text + loggerTimeFieldOffset(field), (size_t) width);
    }
    *len += width;
}

/**
 * @brief Append formatted text from `va_list` with bounds checking.
 *
 * @param buf Output buffer.
 * @param bufsize Buffer capacity.
 * @param len Current length (in/out).
 * @param fmt Format string.
 * @param ap Variadic arguments.
 */
static inline void loggerAppendVFormat(char *buf, int bufsize, int *len, const char *fmt, va_list ap)
{
    int avail = bufsize - *len;
    if (avail <= 0)
    {
        return;
    }

    int wrote = vsnprintf(buf + *len, (size_t) avail, fmt, ap);
    if (wrote <= 0)
    {
        return;
    }

    if (wrote >= avail)
    {
        *len = bufsize - 1;
    }
    else
    {
        *len += wrote;
    }
}

/**
 * @brief Variadic wrapper for `loggerAppendVFormat`.
 *
 * @param buf Output buffer.
 * @param bufsize Buffer capacity.
 * @param len Current length (in/out).
 * @param fmt Format string.
 */
static inline void loggerAppendFormat(char *buf, int bufsize, int *len, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    loggerAppendVFormat(buf, bufsize, len, fmt, ap);
    va_end(ap);
}

static inline void loggerAppendMessageFormat(char *buf, int bufsize, int *len, const char *fmt, va_list ap)
{
    va_list ap_copy;
    LOGGER_VA_COPY(ap_copy, ap);
    loggerAppendVFormat(buf, bufsize, len, fmt, ap_copy);
    va_end(ap_copy);
}

/**
 * @brief Pick a render buffer for one log line.
 *
 * Returns @p stack_buf (capacity DEFAULT_LOG_MAX_BUFSIZE) for the common case;
 * heap-allocates only when a larger maximum line length is configured.
 *
 * @param stack_buf Caller-owned stack buffer of DEFAULT_LOG_MAX_BUFSIZE bytes.
 * @param bufsize Configured maximum line size.
 * @param heap_out Out: heap pointer the caller must free, or NULL.
 * @return Buffer to render into.
 */
static char *loggerAcquireRenderBuffer(char *stack_buf, int bufsize, char **heap_out)
{
    *heap_out = NULL;
    if (bufsize > DEFAULT_LOG_MAX_BUFSIZE)
    {
        *heap_out = memoryAllocate((size_t) bufsize);
        return *heap_out;
    }
    return stack_buf;
}

int loggerPrintVA(logger_t *logger, int level, const char *fmt, va_list ap)
{
    if (UNLIKELY(logger == NULL || fmt == NULL))
    {
        return -1;
    }

    // Gate first: a relaxed atomic load lets the common filtered-out case
    // return immediately without ever touching mutex_.
    if (level < atomicLoadRelaxed(&logger->level))
    {
        return -10;
    }

    int bufsize = (int) atomicLoadRelaxed(&logger->bufsize);
    if (bufsize < 2)
    {
        return -1;
    }
    int enable_color = atomicLoadRelaxed(&logger->enable_color);

    // handler and format are not atomic: snapshot them under mutex_, then render
    // and emit the line outside of it so stdout/stderr/file writes never hold it.
    mutexLock(&logger->mutex_);
    logger_handler handler = logger->handler;
    const logger_handler_mode_t handler_mode = logger->handler_mode;
    char                        format[64];
    stringCopyN(format, logger->format, sizeof(format));
    mutexUnlock(&logger->mutex_);

    char  stack_buf[DEFAULT_LOG_MAX_BUFSIZE];
    char *heap_buf = NULL;
    char *buf      = loggerAcquireRenderBuffer(stack_buf, bufsize, &heap_buf);

    // File-only built-ins leave timestamp rendering to the consumer (also
    // for FATAL, where the caller becomes the consumer under its mutex).
    // Console/custom handlers retain caller-time formatting.
    logger_time_patches_t  deferred = {.count = 0};
    logger_time_patches_t *patches  = handler_mode == kLoggerBuiltinFileHandler ? &deferred : NULL;
    logger_clock_t         clock;
    if (patches == NULL)
    {
        loggerSampleClock(&clock);
    }

    const char *pcolor = "";
    const char *plevel = "UNKWN";
#define XXX(id, str, clr)                                                                                              \
    case id:                                                                                                           \
        plevel = str;                                                                                                  \
        pcolor = clr;                                                                                                  \
        break;

    switch (level)
    {
    case LOG_LEVEL_VERBOSE:
        plevel = "VERBO";
        pcolor = CLR_WHITE;
        break;
    case LOG_LEVEL_SILENT:
        plevel = "SILEN";
        pcolor = CLR_WHITE;
        break;
        LOG_LEVEL_MAP(XXX)
    }
#undef XXX

    int len = 0;

    if (enable_color)
    {
        loggerAppendFormat(buf, bufsize, &len, "%s", pcolor);
    }

    const char *p = *format ? format : DEFAULT_LOG_FORMAT;
    while (*p)
    {
        if (*p == '%')
        {
            static const char timestamp_prefix[] = "%y-%m-%d %H:%M:%S.%z";
            if (strncmp(p, timestamp_prefix, sizeof(timestamp_prefix) - 1) == 0)
            {
                loggerAppendTimeField(buf, bufsize, &len, kLogTimeDefaultPrefix, &clock, patches);
                p += sizeof(timestamp_prefix) - 1;
                if (len >= bufsize - 1)
                {
                    break;
                }
                continue;
            }
            ++p;
            if (*p == '\0')
            {
                break;
            }

            switch (*p)
            {
            case 'y':
                loggerAppendTimeField(buf, bufsize, &len, kLogTimeYear, &clock, patches);
                break;
            case 'm':
                loggerAppendTimeField(buf, bufsize, &len, kLogTimeMonth, &clock, patches);
                break;
            case 'd':
                loggerAppendTimeField(buf, bufsize, &len, kLogTimeDay, &clock, patches);
                break;
            case 'H':
                loggerAppendTimeField(buf, bufsize, &len, kLogTimeHour, &clock, patches);
                break;
            case 'M':
                loggerAppendTimeField(buf, bufsize, &len, kLogTimeMinute, &clock, patches);
                break;
            case 'S':
                loggerAppendTimeField(buf, bufsize, &len, kLogTimeSecond, &clock, patches);
                break;
            case 'z':
                loggerAppendTimeField(buf, bufsize, &len, kLogTimeMillis, &clock, patches);
                break;
            case 'Z':
                loggerAppendTimeField(buf, bufsize, &len, kLogTimeMicros, &clock, patches);
                break;
            case 'l':
                loggerAppendChar(buf, bufsize, &len, *plevel);
                break;
            case 'L':
                for (int i = 0; i < 5; ++i)
                {
                    loggerAppendChar(buf, bufsize, &len, plevel[i]);
                }
                break;
            case 's': {
                loggerAppendMessageFormat(buf, bufsize, &len, fmt, ap);
            }
            break;
            case '%':
                loggerAppendChar(buf, bufsize, &len, '%');
                break;
            default:
                break;
            }
        }
        else
        {
            loggerAppendChar(buf, bufsize, &len, *p);
        }
        ++p;
        if (len >= bufsize - 1)
            break;
    }

    if (enable_color && len < bufsize)
    {
        loggerAppendFormat(buf, bufsize, &len, "%s", CLR_CLR);
    }

    loggerAppendChar(buf, bufsize, &len, '\n');

    if (handler && handler_mode != kLoggerCustomHandler)
    {
        if (handler_mode == kLoggerBuiltinFileAndConsoleHandler)
        {
            // Preserve synchronous console serialization, but do not hold
            // the handler lock while submitting or synchronously writing a file.
            mutexLock(&logger->handler_mutex_);
            if (level == LOG_LEVEL_WARN || level == LOG_LEVEL_ERROR || level == LOG_LEVEL_FATAL)
            {
                stderrLogger(level, buf, len);
            }
            else
            {
                stdoutLogger(level, buf, len);
            }
            mutexUnlock(&logger->handler_mutex_);
        }
        loggerWriteImpl(logger, buf, len, loggerNeedsWriteThrough(level), patches);
    }
    else if (handler)
    {
        // serialize custom sink calls so concurrent log lines are not interleaved,
        // without blocking logger configuration or formatting on mutex_.
        mutexLock(&logger->handler_mutex_);
        const bool write_through = s_write_through;
        s_write_through          = loggerNeedsWriteThrough(level);
        handler(level, buf, len);
        s_write_through = write_through;
        mutexUnlock(&logger->handler_mutex_);
    }

    if (heap_buf != NULL)
    {
        memoryFree(heap_buf);
    }
    return len;
}

void stdoutLogger(int loglevel, const char *buf, int len)
{
    discard loglevel;
    if (buf == NULL || len <= 0)
    {
        return;
    }
    ssize_t count = write(fileno(stdout), buf, (size_t) len);
    discard count;
}

void stderrLogger(int loglevel, const char *buf, int len)
{
    discard loglevel;
    if (buf == NULL || len <= 0)
    {
        return;
    }
    ssize_t count = write(fileno(stderr), buf, (size_t) len);
    discard count;
}

void fileLogger(int loglevel, const char *buf, int len)
{
    loggerWriteWithLevel(loggerGetDefaultLogger(), loglevel, buf, len);
}
