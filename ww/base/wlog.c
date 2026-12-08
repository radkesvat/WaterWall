/**
 * @file wlog.c
 * @brief Implementation of thread-safe logging, formatting, and file rotation.
 */

#include "wlog_internal.h"
#include "wmutex.h"
#include "wthread.h"

// #include "wtime.h"
#define SECONDS_PER_HOUR 3600
#define SECONDS_PER_DAY  86400  // 24*3600
#define SECONDS_PER_WEEK 604800 // 7*24*3600;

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
    time_t             last_logfile_ts;
    int                can_write_cnt;
    int                gmtoff;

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

typedef struct log_record_s
{
    logger_t *destination;
    uint64_t  sequence;
    uint32_t  length;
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
    logger->last_logfile_ts = 0;
    logger->can_write_cnt   = -1;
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
    time_t    ts = time(NULL);
    struct tm local_tm;
    struct tm gmt_tm;
#ifdef OS_UNIX
    localtime_r(&ts, &local_tm);
    gmtime_r(&ts, &gmt_tm);
#else
    localtime_s(&local_tm, &ts);
    gmtime_s(&gmt_tm, &ts);
#endif
    logger_t *logger = (logger_t *) memoryAllocate(sizeof(logger_t));
    // Keep the existing rotation policy, but avoid shared mutable timezone state.
    logger->gmtoff = (local_tm.tm_hour - gmt_tm.tm_hour) * SECONDS_PER_HOUR;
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
        if (logger->fp_)
        {
            fclose(logger->fp_);
            logger->fp_ = NULL;
        }
        logger->filepath[0]     = 0X0;
        logger->cur_logfile[0]  = '\0';
        logger->last_logfile_ts = 0;
        logger->can_write_cnt   = -1;
        mutexUnlock(&logger->write_mutex_);
        atomicStore(&logger->file_admission, kLoggerFileDisabled);
        mutexUnlock(&s_writer.consumer_mutex);
        return false;
    }

    if (logger->fp_)
    {
        fclose(logger->fp_);
        logger->fp_ = NULL;
    }

    stringCopyN(logger->filepath, filepath, sizeof(logger->filepath));

    // remove suffix .log
    char *suffix = strrchr(logger->filepath, '.');
    if (suffix && strcmp(suffix, ".log") == 0)
    {
        *suffix = '\0';
    }
    logger->cur_logfile[0]  = '\0';
    logger->last_logfile_ts = 0;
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
    if (logger->fp_)
    {
        fflush(logger->fp_);
    }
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

#if defined(__GNUC__) && ! defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
#endif

/**
 * @brief Build daily rotated logfile name from base path and timestamp.
 *
 * @param filepath Base file path.
 * @param ts Timestamp used for date suffix.
 * @param buf Output buffer.
 * @param len Output buffer size.
 */
static void logfile_name(const char *filepath, time_t ts, char *buf, int len)
{
    static thread_local struct tm tm;
#ifdef OS_UNIX
    localtime_r(&ts, &tm);
#else
    localtime_s(&tm, &ts);
#endif
    snprintf(buf, (size_t) len, "%s.%04d%02d%02d.log", filepath, tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
}
#if defined(__GNUC__) && ! defined(__clang__)
#pragma GCC diagnostic pop
#endif

/**
 * @brief Rotate/open current logfile and enforce retention/size rules.
 *
 * @param logger Logger instance.
 * @return Writable FILE handle, or NULL on failure.
 */
static FILE *shiftLogFile(logger_t *logger)
{
    if (logger->filepath[0] == '\0')
    {
        return NULL;
    }

    time_t ts_now = time(NULL);
    int    interval_days = logger->last_logfile_ts == 0
                               ? 0
                               : (int) ((ts_now + logger->gmtoff) / SECONDS_PER_DAY -
                                     (logger->last_logfile_ts + logger->gmtoff) / SECONDS_PER_DAY);
    if (logger->fp_ == NULL || interval_days > 0)
    {
        // close old logfile
        if (logger->fp_)
        {
            fclose(logger->fp_);
            logger->fp_ = NULL;
        }
        else
        {
            interval_days = 30;
        }

        if (logger->remain_days >= 0)
        {
            char rm_logfile[256] = {0};
            if (interval_days >= logger->remain_days)
            {
                // remove [today-interval_days, today-remain_days] logfile
                for (int i = interval_days; i >= logger->remain_days; --i)
                {
                    time_t ts_rm = ts_now - i * SECONDS_PER_DAY;
                    logfile_name(logger->filepath, ts_rm, rm_logfile, sizeof(rm_logfile));
                    remove(rm_logfile);
                }
            }
            else
            {
                // remove today-remain_days logfile
                time_t ts_rm = ts_now - logger->remain_days * SECONDS_PER_DAY;
                logfile_name(logger->filepath, ts_rm, rm_logfile, sizeof(rm_logfile));
                remove(rm_logfile);
            }
        }
    }

    // open today logfile
    if (logger->fp_ == NULL)
    {
        logfile_name(logger->filepath, ts_now, logger->cur_logfile, sizeof(logger->cur_logfile));

#if defined(OS_UNIX)
        logger->fp_ = fopen(logger->cur_logfile, "a");
#else
        fopen_s(&(logger->fp_), logger->cur_logfile, "a");
#endif
        logger->last_logfile_ts = ts_now;
    }

    // NOTE: estimate can_write_cnt to avoid frequent fseek/ftell
    if (logger->fp_ && --logger->can_write_cnt < 0)
    {
        if (fseek(logger->fp_, 0, SEEK_END) != 0)
        {
            logger->can_write_cnt = 0;
            return logger->fp_;
        }

        long file_pos = ftell(logger->fp_);
        if (file_pos < 0)
        {
            logger->can_write_cnt = 0;
            return logger->fp_;
        }

        unsigned long long filesize = (unsigned long long) file_pos;
        if (filesize > logger->max_filesize)
        {
            fclose(logger->fp_);
            logger->fp_ = NULL;
            // ftruncate
#if defined(OS_UNIX)
            logger->fp_ = fopen(logger->cur_logfile, "w");
#else
            fopen_s(&(logger->fp_), logger->cur_logfile, "w");
#endif

            // reopen with O_APPEND for multi-processes
            if (logger->fp_)
            {
                fclose(logger->fp_);
#if defined(OS_UNIX)
                logger->fp_ = fopen(logger->cur_logfile, "a");
#else
                fopen_s(&(logger->fp_), logger->cur_logfile, "a");
#endif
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
                                       size_t second_len, bool force_flush)
{
    FILE *fp = shiftLogFile(logger);
    if (fp != NULL)
    {
        fwrite(first, 1, first_len, fp);
        if (second_len != 0)
        {
            fwrite(second, 1, second_len, fp);
        }
        if (force_flush || logger->enable_fsync)
        {
            fflush(fp);
        }
    }
}

static void loggerWriteFileLocked(logger_t *logger, const char *buf, size_t len, bool force_flush)
{
    loggerWriteFilePartsLocked(logger, buf, len, NULL, 0, force_flush);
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

static void loggerReportDropsLocked(logger_t *logger, uint64_t count)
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
            loggerWriteFileLocked(logger, note, min((size_t) len, sizeof(note) - 1), false);
        }
    }
}

/* Only the consumer mutex holder may advance a ring's read position. A
 * bounded snapshot per producer gives other rings a turn even under a flood.
 * Snapshot attempts BEFORE the tail: a published attempt for an accepted
 * record always follows its tail publication. Hence any missing sequence up
 * to that snapshot is a real drop, not an accepted but unconsumed record. */
static void loggerDrainRingLocked(unsigned int slot)
{
    log_ring_t *ring    = &s_writer.rings[slot];
    const char *storage = atomicLoadPtrExplicit(&ring->storage, memory_order_acquire);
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
        logger_t          *logger = record.destination;
        logger_sequence_t *seq    = &logger->sequence[slot];
        const size_t       offset = pos & (capacity - 1U);
        const size_t       first  = min((size_t) record.length, (size_t) capacity - offset);

        mutexLock(&logger->write_mutex_);
        loggerReportDropsLocked(logger, record.sequence - seq->consumed - 1U);
        loggerWriteFilePartsLocked(logger, storage + offset, first, storage, (size_t) record.length - first, false);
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
            loggerReportDropsLocked(logger, seq->snapshot - seq->consumed);
            mutexUnlock(&logger->write_mutex_);
            seq->consumed = seq->snapshot;
        }
    }
}

static void loggerDrainRingsLocked(void)
{
    for (unsigned int slot = 0; slot < kLogProducerSlots; ++slot)
    {
        loggerDrainRingLocked(slot);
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
    if (logger->fp_ != NULL)
    {
        fclose(logger->fp_);
        logger->fp_ = NULL;
    }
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

static void loggerWriteFileNow(logger_t *logger, const char *buf, size_t len, bool force_flush)
{
    mutexLock(&s_writer.consumer_mutex);
    if (atomicLoadRelaxed(&logger->file_admission) == kLoggerFileEnabled)
    {
        loggerDrainRingsLocked();
        mutexLock(&logger->write_mutex_);
        loggerWriteFileLocked(logger, buf, len, force_flush);
        mutexUnlock(&logger->write_mutex_);
    }
    mutexUnlock(&s_writer.consumer_mutex);
}

static void loggerSubmitRecord(logger_t *logger, unsigned int slot, const char *buf, uint32_t len)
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
        const size_t   need     = sizeof(log_record_t) + (size_t) len;
        if (need <= (size_t) capacity - (tail - head))
        {
            const log_record_t record = {.destination = logger, .sequence = sequence, .length = len};
            loggerRingCopyIn(storage, capacity, tail, &record, sizeof(record));
            loggerRingCopyIn(storage, capacity, tail + (uint32_t) sizeof(record), buf, len);
            atomicStoreU32Explicit(&ring->write_pos, tail + (uint32_t) need, memory_order_release);
        }
        // A full ring drops the record but publishes its sequence. The writer
        // will infer and report the gap, including a trailing run of drops.
        atomicStoreU64Explicit(&seq->published, sequence, memory_order_release);
        loggerWriterNotify();
    }
    atomicStore(&seq->submitting, false);
}

static void loggerWriteImpl(logger_t *logger, const char *buf, int len, bool write_through)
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
            loggerWriteFileNow(logger, buf, (size_t) len, true);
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
        loggerWriteFileNow(logger, buf, (size_t) len, false);
        return;
    }

    const unsigned int slot = s_producer_slot;
    if (slot == kLogForeignSlot)
    {
        // Foreign callers are serialized only against other foreign producers,
        // never the consumer or a worker-owned ring.
        mutexLock(&s_writer.foreign_mutex);
        loggerSubmitRecord(logger, slot, buf, (uint32_t) len);
        mutexUnlock(&s_writer.foreign_mutex);
    }
    else
    {
        loggerSubmitRecord(logger, slot, buf, (uint32_t) len);
    }
}

void loggerWrite(logger_t *logger, const char *buf, int len)
{
    loggerWriteImpl(logger, buf, len, s_write_through);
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

/**
 * @brief Append fixed-width zero-padded integer.
 *
 * @param buf Output buffer.
 * @param bufsize Buffer capacity.
 * @param len Current length (in/out).
 * @param value Integer value.
 * @param width Printed width.
 */
static inline void loggerAppendFixedInt(char *buf, int bufsize, int *len, int value, int width)
{
    char num_buf[8] = {0};
    i2a(value, num_buf, width);

    for (int i = 0; i < width; ++i)
    {
        loggerAppendChar(buf, bufsize, len, num_buf[i]);
    }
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

    int year, month, day, hour, min, sec, us;
#ifdef _WIN32
    SYSTEMTIME tm;
    GetLocalTime(&tm);
    year  = tm.wYear;
    month = tm.wMonth;
    day   = tm.wDay;
    hour  = tm.wHour;
    min   = tm.wMinute;
    sec   = tm.wSecond;
    us    = tm.wMilliseconds * 1000;
#else
    struct timeval                tv;
    static thread_local struct tm tm;
    getTimeOfDay(&tv, NULL);
    time_t tt = tv.tv_sec;
    localtime_r(&tt, &tm);
    year  = tm.tm_year + 1900;
    month = tm.tm_mon + 1;
    day   = tm.tm_mday;
    hour  = tm.tm_hour;
    min   = tm.tm_min;
    sec   = tm.tm_sec;
    us    = (int) tv.tv_usec;
#endif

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

    const char *p = format;
    if (*p)
    {
        while (*p)
        {
            if (*p == '%')
            {
                ++p;
                if (*p == '\0')
                {
                    break;
                }

                switch (*p)
                {
                case 'y':
                    loggerAppendFixedInt(buf, bufsize, &len, year, 4);
                    break;
                case 'm':
                    loggerAppendFixedInt(buf, bufsize, &len, month, 2);
                    break;
                case 'd':
                    loggerAppendFixedInt(buf, bufsize, &len, day, 2);
                    break;
                case 'H':
                    loggerAppendFixedInt(buf, bufsize, &len, hour, 2);
                    break;
                case 'M':
                    loggerAppendFixedInt(buf, bufsize, &len, min, 2);
                    break;
                case 'S':
                    loggerAppendFixedInt(buf, bufsize, &len, sec, 2);
                    break;
                case 'z':
                    loggerAppendFixedInt(buf, bufsize, &len, us / 1000, 3);
                    break;
                case 'Z':
                    loggerAppendFixedInt(buf, bufsize, &len, us, 6);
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
    }
    else
    {
        loggerAppendFormat(buf,
                           bufsize,
                           &len,
                           "%04d-%02d-%02d %02d:%02d:%02d.%03d %s ",
                           year,
                           month,
                           day,
                           hour,
                           min,
                           sec,
                           us / 1000,
                           plevel);

        loggerAppendMessageFormat(buf, bufsize, &len, fmt, ap);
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
        loggerWriteImpl(logger, buf, len, level == LOG_LEVEL_FATAL);
    }
    else if (handler)
    {
        // serialize custom sink calls so concurrent log lines are not interleaved,
        // without blocking logger configuration or formatting on mutex_.
        mutexLock(&logger->handler_mutex_);
        const bool write_through = s_write_through;
        s_write_through          = level == LOG_LEVEL_FATAL;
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
    loggerWriteImpl(loggerGetDefaultLogger(), buf, len, loglevel == LOG_LEVEL_FATAL || s_write_through);
}
