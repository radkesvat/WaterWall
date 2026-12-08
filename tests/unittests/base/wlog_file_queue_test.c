/*
 * Covers: wlog file sink; a log file that does not accept writes must not block the thread that logs.
 * Setup: the day's log file is a FIFO with no reader, so opening and writing it blocks the way a stalled
 * disk does; opening a reader later lets the queued writes complete.
 * Cases: testStalledFileDoesNotBlockLogging, testStalledFileQueueIsBoundedAndReportsDrops,
 * testSyncFileWritesQueuedLines, testFatalLineReachesTheFileBeforeReturn, testFatalLineIsKeptWhenTheQueueIsFull,
 * testLinesAreWrittenDirectlyWhenTheWriterCannotStart, testFatalDiagnosticSurvivesImmediateAbort,
 * testErrorDiagnosticRemainsAsynchronous, testDirectFatalSurvivesImmediateAbort,
 * testSharedWriterAndRingOrder, testWorkerRingSaturation, testDisabledAndReconfiguredFile,
 * testConcurrentFileReconfiguration, testDeferredClockAndCalendarRotation,
 * testCalendarRetentionAcrossDST, testFileErrorRateLimitAndRecovery,
 * testFullDeviceFlushAndClose, testShortWriteRecovery, testFatalFileErrorFallback,
 * testReturnedBuiltinCallback, testNestedWriteThrough
 * Checks: Assertion labels include: loggerWrite blocked on a log file that does not accept writes;
 * lines reached the file out of order; written plus dropped lines do not add up;
 * a FATAL line returned before it was in the file; a FATAL line waited for the file before the console;
 * a FATAL line was dropped because the queue was full;
 * a line was lost when the writer thread could not start
 * Limits: Linux only (POSIX FIFOs and linker wrappers for thread and clock calls). Does not measure disk throughput or
 * console output. The kStillBlockedMs waits can only make a case miss a regression on a very slow host, never fail a
 * correct build.
 * CTest: waterwall.wlog_file_queue_unit
 */
// The first logger header selects the LOGx() macros for this test.
#include "loggers/network_logger.h"

#include "loggers/core_logger.h"
#include "loggers/dns_logger.h"
#include "loggers/internal_logger.h"
#include "wlog_internal.h"
#include "worker.h"

#include "test_assert.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

enum
{
    kLogCallTimeoutMs = 2000,
    kStillBlockedMs   = 300, // how long a call that must wait for the file is watched
    kLineSize         = 1000,
    kBigLineSize      = 30000, // every 7th flood line, so a dropped big line is followed by small ones that fit
    kFloodLines       = 3000,  // 3 MB, more than the queue and the batch being written together
    kMaxCapture       = 4 << 20
};

typedef struct log_file_fixture_s
{
    char dir[64];
    char base[128];
    char file[192]; // today's file name as wlog derives it from base
} log_file_fixture_t;

typedef struct log_job_s
{
    logger_t       *logger;
    int             lines;
    bool            done;
    pthread_mutex_t mutex;
    pthread_cond_t  cond;
} log_job_t;

typedef struct fifo_reader_s
{
    pthread_t       thread;
    int             fd;
    char           *data;
    size_t          len;
    bool            writer_gone;
    pthread_mutex_t mutex;
} fifo_reader_t;

// removed on every exit, including a failed require()
static log_file_fixture_t *active_fixture = NULL;

// pthread_create is wrapped at link time so a case can make the logger's writer thread fail to start
static bool fail_thread_create = false;

/* Fake wall clock only for focused calendar tests. Count calls on the current
 * producer/consumer independently so unrelated threads cannot affect checks. */
static atomic_bool       fake_error_clock_enabled;
static atomic_ullong     fake_error_clock_us;
static thread_local bool inject_short_write;

unsigned long long __real_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void);
size_t             __real_fwrite(const void *data, size_t size, size_t count, FILE *stream);
size_t             __wrap_fwrite(const void *data, size_t size, size_t count, FILE *stream);

unsigned long long __wrap_getHRTimeUs(void)
{
    return atomic_load(&fake_error_clock_enabled) ? atomic_load(&fake_error_clock_us) : __real_getHRTimeUs();
}

size_t __wrap_fwrite(const void *data, size_t size, size_t count, FILE *stream)
{
    if (inject_short_write && count != 0)
    {
        inject_short_write   = false;
        const size_t written = __real_fwrite(data, size, count - 1, stream);
        errno                = EIO;
        return written;
    }
    return __real_fwrite(data, size, count, stream);
}

static atomic_bool               fake_clock_enabled;
static atomic_ullong             fake_clock_us;
static thread_local unsigned int clock_reads;
static thread_local unsigned int calendar_reads;

int        __real_gettimeofday(struct timeval *tv, void *tz);
int        __wrap_gettimeofday(struct timeval *tv, void *tz);
struct tm *__real_localtime_r(const time_t *seconds, struct tm *result);
struct tm *__wrap_localtime_r(const time_t *seconds, struct tm *result);

int __wrap_gettimeofday(struct timeval *tv, void *tz)
{
    if (! atomic_load(&fake_clock_enabled))
    {
        return __real_gettimeofday(tv, tz);
    }
    ++clock_reads;
    const unsigned long long us = atomic_load(&fake_clock_us);
    tv->tv_sec                  = (time_t) (us / 1000000ULL);
    tv->tv_usec                 = (suseconds_t) (us % 1000000ULL);
    return 0;
}

struct tm *__wrap_localtime_r(const time_t *seconds, struct tm *result)
{
    if (atomic_load(&fake_clock_enabled))
    {
        ++calendar_reads;
    }
    return __real_localtime_r(seconds, result);
}

static void setFakeLocalTime(int year, int month, int day, int hour, int minute, int second, int usec)
{
    struct tm    tm      = {.tm_year  = year - 1900,
                            .tm_mon   = month - 1,
                            .tm_mday  = day,
                            .tm_hour  = hour,
                            .tm_min   = minute,
                            .tm_sec   = second,
                            .tm_isdst = -1};
    const time_t seconds = mktime(&tm);
    require(seconds != (time_t) -1, "could not construct fake local clock");
    atomic_store(&fake_clock_us, (unsigned long long) seconds * 1000000ULL + (unsigned int) usec);
    atomic_store(&fake_clock_enabled, true);
}

static void resetClockCounts(void)
{
    clock_reads    = 0;
    calendar_reads = 0;
}

static atomic_uint thread_create_attempts;
static atomic_bool observe_next_writer;
static atomic_bool writer_entered_unbound;
static atomic_bool writer_exited_unbound;
static void *(*observed_writer_routine)(void *);
static void *observed_writer_arg;

static void *observeWriterIdentity(void *userdata)
{
    discard userdata;
    atomic_store(&writer_entered_unbound, getWID() == kInvalidWID && ! currentThreadIsWorker());
    void *result = observed_writer_routine(observed_writer_arg);
    atomic_store(&writer_exited_unbound, getWID() == kInvalidWID && ! currentThreadIsWorker());
    return result;
}

// Used only in the forked hard-abort test: keep any asynchronous writer from
// consuming its queue before the child exits. The parent never sets this flag.
static bool         hold_child_writer = false;
static unsigned int held_child_writer_starts;

static void *holdWriterUntilExit(void *userdata)
{
    discard userdata;
    for (;;)
    {
        pause();
    }
    return NULL;
}

int __real_pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*routine)(void *), void *arg);
int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*routine)(void *), void *arg);

int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*routine)(void *), void *arg)
{
    atomic_fetch_add(&thread_create_attempts, 1);
    if (fail_thread_create)
    {
        return EAGAIN;
    }
    if (hold_child_writer)
    {
        ++held_child_writer_starts;
        return __real_pthread_create(thread, attr, holdWriterUntilExit, NULL);
    }
    if (atomic_exchange(&observe_next_writer, false))
    {
        observed_writer_routine = routine;
        observed_writer_arg     = arg;
        return __real_pthread_create(thread, attr, observeWriterIdentity, NULL);
    }
    return __real_pthread_create(thread, attr, routine, arg);
}

static void fixtureRemove(log_file_fixture_t *fixture)
{
    unlink(fixture->file);
    rmdir(fixture->dir);
    active_fixture = NULL;
}

static void fixtureRemoveAtExit(void)
{
    if (active_fixture != NULL)
    {
        fixtureRemove(active_fixture);
    }
}

static void fixtureCreate(log_file_fixture_t *fixture)
{
    snprintf(fixture->dir, sizeof(fixture->dir), "/tmp/waterwall-wlog-file-queue-XXXXXX");
    require(mkdtemp(fixture->dir) != NULL, "could not create the fixture directory");
    active_fixture = fixture;
    snprintf(fixture->base, sizeof(fixture->base), "%s/test", fixture->dir);

    // wlog names the file after the local date when it opens it: do not let a case run across midnight
    time_t    now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    if (tm.tm_hour == 23 && tm.tm_min == 59 && tm.tm_sec >= 50)
    {
        sleep((unsigned int) (61 - tm.tm_sec));
        now = time(NULL);
        localtime_r(&now, &tm);
    }
    snprintf(fixture->file,
             sizeof(fixture->file),
             "%s.%04d%02d%02d.log",
             fixture->base,
             tm.tm_year + 1900,
             tm.tm_mon + 1,
             tm.tm_mday);
}

static int floodLineSize(int index)
{
    return index % 7 == 6 ? kBigLineSize : kLineSize;
}

static void renderLine(char *line, int index, int size)
{
    memset(line, 'x', (size_t) size);
    int len        = snprintf(line, (size_t) size, "line %08d ", index);
    line[len]      = 'x';
    line[size - 1] = '\n';
}

static void *logJobMain(void *userdata)
{
    log_job_t  *job = userdata;
    static char line[kBigLineSize];
    for (int i = 0; i < job->lines; ++i)
    {
        int size = floodLineSize(i);
        renderLine(line, i, size);
        loggerWrite(job->logger, line, size);
    }
    pthread_mutex_lock(&job->mutex);
    job->done = true;
    pthread_cond_signal(&job->cond);
    pthread_mutex_unlock(&job->mutex);
    return NULL;
}

/* Runs `lines` loggerWrite() calls on another thread, like a worker that logs, and reports whether
 * they all returned within kLogCallTimeoutMs. */
static bool logFromThreadWithRoutine(logger_t *logger, int lines, pthread_t *thread, log_job_t *job,
                                     void *(*routine)(void *))
{
    *job = (log_job_t) {.logger = logger, .lines = lines};
    pthread_mutex_init(&job->mutex, NULL);
    pthread_cond_init(&job->cond, NULL);
    require(pthread_create(thread, NULL, routine, job) == 0, "could not start the logging thread");

    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += kLogCallTimeoutMs / 1000;

    pthread_mutex_lock(&job->mutex);
    while (! job->done)
    {
        if (pthread_cond_timedwait(&job->cond, &job->mutex, &deadline) == ETIMEDOUT)
        {
            break;
        }
    }
    bool done = job->done;
    pthread_mutex_unlock(&job->mutex);
    return done;
}

static bool logFromThread(logger_t *logger, int lines, pthread_t *thread, log_job_t *job)
{
    return logFromThreadWithRoutine(logger, lines, thread, job, logJobMain);
}

static void logJobJoin(pthread_t thread, log_job_t *job)
{
    pthread_join(thread, NULL);
    pthread_mutex_destroy(&job->mutex);
    pthread_cond_destroy(&job->cond);
}

static void *fifoReaderMain(void *userdata)
{
    fifo_reader_t *reader = userdata;
    while (true)
    {
        ssize_t n = read(reader->fd, reader->data + reader->len, kMaxCapture - reader->len);
        if (n > 0)
        {
            reader->len += (size_t) n;
            continue;
        }
        // 0 means no writer has the FIFO open: either not yet, or the logger closed it
        pthread_mutex_lock(&reader->mutex);
        bool writer_gone = reader->writer_gone;
        pthread_mutex_unlock(&reader->mutex);
        if (writer_gone || n < 0 || reader->len == kMaxCapture)
        {
            return NULL;
        }
        usleep(1000);
    }
}

/* Opens the FIFO for reading, which lets a blocked open in the logger complete, and reads it on a thread. */
static fifo_reader_t *fifoReaderStart(const char *fifo)
{
    fifo_reader_t *reader = calloc(1, sizeof(*reader));
    reader->data          = calloc(1, (size_t) kMaxCapture + 1); // stays NUL-terminated for sscanf
    reader->fd            = open(fifo, O_RDONLY | O_NONBLOCK);
    require(reader->fd >= 0, "could not open the FIFO for reading");
    require(fcntl(reader->fd, F_SETFL, fcntl(reader->fd, F_GETFL) & ~O_NONBLOCK) == 0, "could not clear O_NONBLOCK");
    pthread_mutex_init(&reader->mutex, NULL);
    require(pthread_create(&reader->thread, NULL, fifoReaderMain, reader) == 0, "could not start the FIFO reader");
    return reader;
}

/* Call once the logger has closed the FIFO: reads what is left and stops the reader. */
static void fifoReaderFinish(fifo_reader_t *reader)
{
    pthread_mutex_lock(&reader->mutex);
    reader->writer_gone = true;
    pthread_mutex_unlock(&reader->mutex);
    pthread_join(reader->thread, NULL);
    // the reader may have stopped before the logger's last write: the write end is closed now, so read to EOF
    ssize_t n;
    while (reader->len < kMaxCapture &&
           (n = read(reader->fd, reader->data + reader->len, kMaxCapture - reader->len)) > 0)
    {
        reader->len += (size_t) n;
    }
    close(reader->fd);
}

/* Lets the blocked logger complete, destroys it (it drains its queue and closes the file) and returns
 * everything that reached the FIFO. */
static fifo_reader_t *destroyLoggerAndCollect(logger_t *logger, const char *fifo)
{
    fifo_reader_t *reader = fifoReaderStart(fifo);
    loggerDestroy(logger);
    fifoReaderFinish(reader);
    return reader;
}

static void readerFree(fifo_reader_t *reader)
{
    pthread_mutex_destroy(&reader->mutex);
    free(reader->data);
    free(reader);
}

/* Walks what reached the file. "line N" records must keep their order and size, and every gap in N must be the
 * count of the "Logger: D log lines were dropped" note written at that place. Returns the number of lines, or -1. */
static int checkLinesAndDrops(const char *data, size_t len, int expected_total)
{
    long long next    = 0;
    long long pending = 0; // lines reported dropped since the last line
    int       lines   = 0;
    size_t    pos     = 0;
    while (pos < len)
    {
        if (strncmp(data + pos, "line ", 5) == 0)
        {
            int index = -1;
            if (sscanf(data + pos, "line %d ", &index) != 1 || index != next + pending)
            {
                return -1;
            }
            size_t size = (size_t) floodLineSize(index);
            if (pos + size > len || data[pos + size - 1] != '\n' || memchr(data + pos, '\n', size - 1) != NULL)
            {
                return -1;
            }
            next    = index + 1;
            pending = 0;
            lines += 1;
            pos += size;
            continue;
        }
        unsigned long long dropped  = 0;
        int                consumed = 0;
        if (sscanf(data + pos, "Logger: %llu log lines were dropped%*[^\n]%n", &dropped, &consumed) != 1 ||
            consumed == 0 || data[pos + (size_t) consumed] != '\n')
        {
            return -1;
        }
        pending += (long long) dropped;
        pos += (size_t) consumed + 1;
    }
    return next + pending == expected_total ? lines : -1;
}

static void testStalledFileDoesNotBlockLogging(void)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);
    require(mkfifo(fixture.file, 0600) == 0, "could not create the FIFO");

    logger_t *logger = loggerCreate();
    require(loggerSetFile(logger, fixture.base), "logger refused the file path");

    pthread_t thread;
    log_job_t job;
    require(logFromThread(logger, 1, &thread, &job), "loggerWrite blocked on a log file that does not accept writes");
    logJobJoin(thread, &job);

    fifo_reader_t *reader = destroyLoggerAndCollect(logger, fixture.file);
    require(reader->len == kLineSize, "the queued line did not reach the file once it accepted writes");
    require(checkLinesAndDrops(reader->data, reader->len, 1) == 1, "the queued line reached the file damaged");

    readerFree(reader);
    fixtureRemove(&fixture);
}

static void testStalledFileQueueIsBoundedAndReportsDrops(void)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);
    require(mkfifo(fixture.file, 0600) == 0, "could not create the FIFO");

    logger_t *logger = loggerCreate();
    require(loggerSetFile(logger, fixture.base), "logger refused the file path");

    pthread_t thread;
    log_job_t job;
    require(logFromThread(logger, kFloodLines, &thread, &job), "loggerWrite blocked once the queue was full");
    logJobJoin(thread, &job);

    fifo_reader_t *reader = destroyLoggerAndCollect(logger, fixture.file);
    // at most the batch the writer held while blocked, the queue behind it, and one drop note for each.
    // Every 7th line is big, so without tail-drop a small line would land before the note for a big one
    require(reader->len <= 2 * (size_t) DEFAULT_LOG_FILE_QUEUE_SIZE + 256,
            "more lines were held than the queue and the batch being written can hold");

    int written = checkLinesAndDrops(reader->data, reader->len, kFloodLines);
    require(written > 0, "lines reached the file out of order, or written plus dropped lines do not add up");
    require(written < kFloodLines, "nothing was dropped although the queue was full");

    readerFree(reader);
    fixtureRemove(&fixture);
}

static void testSyncFileWritesQueuedLines(void)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);

    logger_t *logger = loggerCreate();
    require(loggerSetFile(logger, fixture.base), "logger refused the file path");

    // the sync usually runs before the writer thread wakes up; repeat so a sync that does not drain is caught
    char line[kLineSize];
    for (int round = 1; round <= 10; ++round)
    {
        for (int i = 0; i < 100; ++i)
        {
            renderLine(line, i, kLineSize);
            loggerWrite(logger, line, kLineSize);
        }
        loggerSyncFile(logger);

        struct stat st;
        require(stat(fixture.file, &st) == 0, "loggerSyncFile returned before the log file existed");
        require(st.st_size == (off_t) round * 100 * kLineSize,
                "loggerSyncFile returned before every queued line was written");
    }

    loggerDestroy(logger);
    fixtureRemove(&fixture);
}

static logger_t   *fatal_logger = NULL;
static atomic_bool fatal_console_written;

// like the loggers' handlers: the console sink first, then the file
static void fatalLoggerHandler(int loglevel, const char *buf, int len)
{
    if (loglevel == LOG_LEVEL_FATAL)
    {
        atomic_store(&fatal_console_written, true);
    }
    loggerWrite(fatal_logger, buf, len);
}

static void *fatalJobMain(void *userdata)
{
    log_job_t *job = userdata;
    loggerPrint(job->logger, LOG_LEVEL_FATAL, "fatal line");
    pthread_mutex_lock(&job->mutex);
    job->done = true;
    pthread_cond_signal(&job->cond);
    pthread_mutex_unlock(&job->mutex);
    return NULL;
}

/* The process exits right after a FATAL line, so loggerPrint() must not return before the line is in the file,
 * after the lines queued before it. The console must still get it while the file is stalled. */
static void testFatalLineReachesTheFileBeforeReturn(void)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);
    require(mkfifo(fixture.file, 0600) == 0, "could not create the FIFO");

    fatal_logger = loggerCreate();
    require(loggerSetFile(fatal_logger, fixture.base), "logger refused the file path");
    loggerSetHandler(fatal_logger, fatalLoggerHandler);
    atomic_store(&fatal_console_written, false);

    // line 0 sends the writer into the blocked open, holding the file
    char line[kLineSize];
    renderLine(line, 0, kLineSize);
    loggerWrite(fatal_logger, line, kLineSize);
    usleep(50 * 1000);

    pthread_t thread;
    log_job_t job = {.logger = fatal_logger};
    pthread_mutex_init(&job.mutex, NULL);
    pthread_cond_init(&job.cond, NULL);
    require(pthread_create(&thread, NULL, fatalJobMain, &job) == 0, "could not start the FATAL thread");
    usleep(kStillBlockedMs * 1000);
    pthread_mutex_lock(&job.mutex);
    bool returned_early = job.done;
    pthread_mutex_unlock(&job.mutex);
    require(! returned_early, "a FATAL line returned before it was in the file");
    require(atomic_load(&fatal_console_written), "a FATAL line waited for the file before the console");

    // opening a reader lets the logger open the FIFO; once loggerPrint returns, both lines must be in it already
    int fd = open(fixture.file, O_RDONLY | O_NONBLOCK);
    require(fd >= 0, "could not open the FIFO for reading");
    pthread_join(thread, NULL);
    char    data[4096];
    ssize_t n           = read(fd, data, sizeof(data) - 1);
    data[n > 0 ? n : 0] = '\0';
    require(n > kLineSize && strncmp(data, "line 00000000 ", 14) == 0 && strstr(data + kLineSize, "fatal line") != NULL,
            "the FATAL line was not in the file, after the queued line, when loggerPrint returned");

    loggerDestroy(fatal_logger);
    close(fd);
    pthread_mutex_destroy(&job.mutex);
    pthread_cond_destroy(&job.cond);
    fixtureRemove(&fixture);
}

/* A FATAL line logged while the queue is full must still reach the file, not only the count of dropped lines. */
static void testFatalLineIsKeptWhenTheQueueIsFull(void)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);
    require(mkfifo(fixture.file, 0600) == 0, "could not create the FIFO");

    fatal_logger = loggerCreate();
    require(loggerSetFile(fatal_logger, fixture.base), "logger refused the file path");
    loggerSetHandler(fatal_logger, fatalLoggerHandler);

    pthread_t thread;
    log_job_t job;
    require(logFromThread(fatal_logger, kFloodLines, &thread, &job), "loggerWrite blocked once the queue was full");
    logJobJoin(thread, &job);

    log_job_t fatal_job = {.logger = fatal_logger};
    pthread_mutex_init(&fatal_job.mutex, NULL);
    pthread_cond_init(&fatal_job.cond, NULL);
    require(pthread_create(&thread, NULL, fatalJobMain, &fatal_job) == 0, "could not start the FATAL thread");
    usleep(kStillBlockedMs * 1000);

    fifo_reader_t *reader = fifoReaderStart(fixture.file);
    pthread_join(thread, NULL);
    loggerDestroy(fatal_logger);
    fifoReaderFinish(reader);
    require(strstr(reader->data, "fatal line") != NULL, "a FATAL line was dropped because the queue was full");

    pthread_mutex_destroy(&fatal_job.mutex);
    pthread_cond_destroy(&fatal_job.cond);
    readerFree(reader);
    fixtureRemove(&fixture);
}

/* Without a writer thread the line is written on the calling thread, as it was before the queue. */
static void testLinesAreWrittenDirectlyWhenTheWriterCannotStart(void)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);

    logger_t *logger = loggerCreate();
    require(loggerSetFile(logger, fixture.base), "logger refused the file path");

    char line[kLineSize];
    renderLine(line, 0, kLineSize);
    fail_thread_create = true;
    loggerWrite(logger, line, kLineSize);
    fail_thread_create = false;

    struct stat st;
    require(stat(fixture.file, &st) == 0 && st.st_size == kLineSize,
            "a line was lost when the writer thread could not start");

    loggerDestroy(logger);
    fixtureRemove(&fixture);
}

/* Exercise the real application logger and immediate-exit API, not just
 * loggerPrint returning. Even with the writer held back, FATAL must drain the
 * pending line and reach the file before abortProgramNow skips all cleanup.
 * Run before any other test starts a thread, so the parent forks single-threaded. */
static void testFatalDiagnosticSurvivesImmediateAbort(bool file_sync)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);

    pid_t child = fork();
    require(child >= 0, "could not fork the hard-abort test");
    if (child == 0)
    {
        hold_child_writer = true;
        logger_t *logger = createNetworkLogger(fixture.base, false);
        require(logger != NULL, "could not create the network logger");
        loggerEnableFileSync(logger, file_sync);
        LOGE("queued error before fatal");
        LOGF("terminal fatal diagnostic");
        abortProgramNow(7);
    }

    int status = 0;
    require(waitpid(child, &status, 0) == child, "could not wait for hard-abort child");
    require(WIFEXITED(status) && WEXITSTATUS(status) == 7, "hard-abort child returned the wrong exit status");

    FILE *file = fopen(fixture.file, "r");
    require(file != NULL, "hard abort lost the log file");
    char data[1024];
    size_t len = fread(data, 1, sizeof(data) - 1, file);
    data[len] = '\0';
    fclose(file);
    const char *error = strstr(data, "queued error before fatal");
    const char *fatal = strstr(data, "terminal fatal diagnostic");
    require(error != NULL && fatal != NULL && error < fatal, "hard abort lost or reordered the fatal diagnostic");

    fixtureRemove(&fixture);
}

/* A custom handler may forward a FATAL message with a different severity.
 * Keep the enclosing FATAL handler's write-through contract in that case. */
static void fileLoggerAsError(int loglevel, const char *buf, int len)
{
    discard loglevel;
    fileLogger(LOG_LEVEL_ERROR, buf, len);
}

/* Hold the writer so a direct call cannot pass by racing an asynchronous
 * flush. Exercise a cold logger, a pending record, and a saturated queue.
 * No orderly cleanup runs in the child. */
static void testDirectFatalSurvivesImmediateAbort(int pending_lines, bool via_handler, bool worker_local, bool file_sync)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);

    static const char fatal_line[] = "direct fatal diagnostic\n";
    pid_t child = fork();
    require(child >= 0, "could not fork the direct FATAL test");
    if (child == 0)
    {
        hold_child_writer = true;
        logger_t *logger = createInternalLogger(fixture.base, false);
        require(logger != NULL, "could not create the default file logger");
        loggerEnableFileSync(logger, file_sync);
        if (worker_local)
        {
            loggerBindProducer(7);
        }

        char line[kBigLineSize];
        for (int i = 0; i < pending_lines; ++i)
        {
            int size = floodLineSize(i);
            renderLine(line, i, size);
            fileLogger(LOG_LEVEL_ERROR, line, size);
        }

        if (via_handler)
        {
            loggerSetFormat(logger, "%s");
            loggerSetHandler(logger, fileLoggerAsError);
            loggerPrint(logger, LOG_LEVEL_FATAL, "direct fatal diagnostic");
        }
        else
        {
            fileLogger(LOG_LEVEL_FATAL, fatal_line, (int) sizeof(fatal_line) - 1);
        }
        require(held_child_writer_starts == (pending_lines > 0 ? 1U : 0U),
                "direct FATAL unexpectedly started a writer or pending lines were not queued");
        abortProgramNow(7);
    }

    int status = 0;
    require(waitpid(child, &status, 0) == child, "could not wait for the direct FATAL child");
    require(WIFEXITED(status) && WEXITSTATUS(status) == 7, "direct FATAL child returned the wrong exit status");

    FILE *file = fopen(fixture.file, "r");
    require(file != NULL, "direct FATAL was lost before hard abort");
    const size_t capacity = DEFAULT_LOG_FILE_QUEUE_SIZE + 256;
    char *data = calloc(1, capacity);
    require(data != NULL, "could not allocate direct FATAL capture");
    const size_t len = fread(data, 1, capacity - 1, file);
    require(feof(file) && ! ferror(file), "could not read the complete direct FATAL log");
    fclose(file);

    const size_t fatal_len = sizeof(fatal_line) - 1;
    require(len >= fatal_len && memcmp(data + len - fatal_len, fatal_line, fatal_len) == 0,
            "direct FATAL did not reach the file after pending records");
    const int written = checkLinesAndDrops(data, len - fatal_len, pending_lines);
    require(written >= 0, "pending lines or drop counts before direct FATAL were incorrect");
    if (pending_lines == kFloodLines)
    {
        require(written > 0 && written < pending_lines, "direct FATAL test did not saturate the queue");
    }
    else
    {
        require(written == pending_lines, "direct FATAL lost a pending line");
    }

    free(data);
    fixtureRemove(&fixture);
}

static void *errorJobMain(void *userdata)
{
    log_job_t *job = userdata;
    LOGE("recoverable error");
    pthread_mutex_lock(&job->mutex);
    job->done = true;
    pthread_cond_signal(&job->cond);
    pthread_mutex_unlock(&job->mutex);
    return NULL;
}

static void *directErrorJobMain(void *userdata)
{
    log_job_t *job = userdata;
    static const char line[] = "recoverable error\n";
    fileLogger(LOG_LEVEL_ERROR, line, (int) sizeof(line) - 1);
    pthread_mutex_lock(&job->mutex);
    job->done = true;
    pthread_cond_signal(&job->cond);
    pthread_mutex_unlock(&job->mutex);
    return NULL;
}

/* A recoverable ERROR must not stall a worker on the file sink, whether
 * emitted through the network logger or directly through fileLogger(). */
static void testErrorDiagnosticRemainsAsynchronous(bool direct)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);
    require(mkfifo(fixture.file, 0600) == 0, "could not create the FIFO");

    logger_t *logger = direct ? createInternalLogger(fixture.base, false) : createNetworkLogger(fixture.base, false);
    require(logger != NULL, "could not create the file logger");

    pthread_t thread;
    log_job_t job;
    require(logFromThreadWithRoutine(logger, 1, &thread, &job, direct ? directErrorJobMain : errorJobMain),
            "recoverable ERROR blocked on the stalled log file");
    logJobJoin(thread, &job);

    fifo_reader_t *reader = fifoReaderStart(fixture.file);
    if (direct)
    {
        loggerDestroyDefaultLogger();
    }
    else
    {
        networkloggerDestroy();
    }
    fifoReaderFinish(reader);
    require(strstr(reader->data, "recoverable error") != NULL, "recoverable ERROR was lost after draining");
    readerFree(reader);
    fixtureRemove(&fixture);
}

enum
{
    kRingDestinations = 4,
    kRingProducers    = 5, // three worker rings plus two foreign producers
    kRingRounds       = 5,
    kRingRoundRecords = 200
};

typedef struct ring_test_producer_s
{
    logger_t   **destinations;
    unsigned int id;
    unsigned int first;
} ring_test_producer_t;

static void *ringOrderProducer(void *userdata)
{
    ring_test_producer_t *producer = userdata;
    if (producer->id <= 3)
    {
        loggerBindProducer(producer->id);
    }
    resetClockCounts();
    for (unsigned int i = 0; i < kRingRoundRecords; ++i)
    {
        for (unsigned int d = 0; d < kRingDestinations; ++d)
        {
            loggerPrint(producer->destinations[d], LOG_LEVEL_INFO, "%u %u", producer->id, producer->first + i);
        }
    }
    require(clock_reads == 0 && calendar_reads == 0, "concurrent file-only producer performed clock work");
    loggerUnbindProducer();
    return NULL;
}

static void verifyRingOrder(const char *path, bool extra_main_record)
{
    FILE *fp = fopen(path, "r");
    require(fp != NULL, "shared writer did not open a destination");
    unsigned int counts[kRingProducers + 1] = {0};
    char         line[128];
    while (fgets(line, sizeof(line), fp) != NULL)
    {
        unsigned int producer, sequence;
        char         extra;
        require(strlen(line) >= 24 && line[4] == '-' && line[7] == '-' && line[10] == ' ' &&
                    memcmp(line + 11, "12:34:56.789 ", 13) == 0 &&
                    sscanf(line + 24, "%u %u %c", &producer, &sequence, &extra) == 2 && producer <= kRingProducers,
                "shared writer corrupted a wrapped timestamp record or unexpectedly dropped it");
        require(sequence == counts[producer]++, "shared writer reordered or duplicated a producer's record");
    }
    require(! ferror(fp), "could not read shared writer output");
    fclose(fp);
    require(counts[0] == (extra_main_record ? 2U : 1U), "main producer's records were lost");
    for (unsigned int id = 1; id <= kRingProducers; ++id)
    {
        require(counts[id] == kRingRounds * kRingRoundRecords, "shared writer lost a producer's records");
    }
}

/* All four actual built-in loggers share a single native thread. Repeated
 * batches wrap the worker rings, including records split across the end.
 * The two foreign threads share the fallback without becoming workers. */
static void testSharedWriterAndRingOrder(void)
{
    log_file_fixture_t fixtures[kRingDestinations];
    for (unsigned int d = 0; d < kRingDestinations; ++d)
    {
        fixtureCreate(&fixtures[d]);
    }
    const unsigned int before                     = atomic_load(&thread_create_attempts);
    logger_t          *loggers[kRingDestinations] = {createCoreLogger(fixtures[0].base, false),
                                                     createNetworkLogger(fixtures[1].base, false),
                                                     createDnsLogger(fixtures[2].base, false),
                                                     createInternalLogger(fixtures[3].base, false)};
    for (unsigned int d = 0; d < kRingDestinations; ++d)
    {
        require(loggers[d] != NULL, "could not create built-in file logger");
        loggerSetFormat(loggers[d], "%y-%m-%d %H:%M:%S.%z %s");
    }
    time_t    today = time(NULL);
    struct tm local;
    localtime_r(&today, &local);
    setFakeLocalTime(local.tm_year + 1900, local.tm_mon + 1, local.tm_mday, 12, 34, 56, 789123);
    require(atomic_load(&thread_create_attempts) == before, "creating loggers started a writer eagerly");

    atomic_store(&writer_entered_unbound, false);
    atomic_store(&writer_exited_unbound, false);
    atomic_store(&observe_next_writer, true);
    loggerBindProducer(0);
    for (unsigned int d = 0; d < kRingDestinations; ++d)
    {
        loggerPrint(loggers[d], LOG_LEVEL_INFO, "0 0");
    }
    loggerUnbindProducer();
    require(atomic_load(&thread_create_attempts) == before + 1, "four file destinations did not share one writer");

    for (unsigned int round = 0; round < kRingRounds; ++round)
    {
        pthread_t            threads[kRingProducers];
        ring_test_producer_t producers[kRingProducers];
        for (unsigned int i = 0; i < kRingProducers; ++i)
        {
            producers[i] =
                (ring_test_producer_t) {.destinations = loggers, .id = i + 1, .first = round * kRingRoundRecords};
            require(pthread_create(&threads[i], NULL, ringOrderProducer, &producers[i]) == 0,
                    "could not start ring test producer");
        }
        for (unsigned int i = 0; i < kRingProducers; ++i)
        {
            require(pthread_join(threads[i], NULL) == 0, "could not join ring test producer");
        }
        loggerSyncFile(loggers[0]);
    }
    require(atomic_load(&writer_entered_unbound), "the file writer acquired a WaterWall worker identity");

    // Destroy one destination while the others remain live, then reuse a ring.
    coreloggerDestroy();
    loggerBindProducer(0);
    for (unsigned int d = 1; d < kRingDestinations; ++d)
    {
        loggerPrint(loggers[d], LOG_LEVEL_INFO, "0 1");
    }
    loggerUnbindProducer();
    require(atomic_load(&thread_create_attempts) == before + 1 + kRingRounds * kRingProducers,
            "logging created additional writers or restarted a live writer");

    networkloggerDestroy();
    dnsloggerDestroy();
    internaloggerDestroy();
    require(atomic_load(&writer_exited_unbound), "the last logger did not join an unregistered writer");
    atomic_store(&fake_clock_enabled, false);
    for (unsigned int d = 0; d < kRingDestinations; ++d)
    {
        verifyRingOrder(fixtures[d].file, d != 0);
        fixtureRemove(&fixtures[d]);
    }
}

static logger_t *s_second_destination;

static void *workerRingFlood(void *userdata)
{
    log_job_t *job = userdata;
    char       line[kBigLineSize];
    loggerBindProducer(1);
    for (int i = 0; i < job->lines; ++i)
    {
        const int size = floodLineSize(i);
        renderLine(line, i, size);
        loggerWrite(job->logger, line, size);
        loggerWrite(s_second_destination, line, size);
    }
    loggerUnbindProducer();
    pthread_mutex_lock(&job->mutex);
    job->done = true;
    pthread_cond_signal(&job->cond);
    pthread_mutex_unlock(&job->mutex);
    return NULL;
}

static void *independentWorkerLog(void *userdata)
{
    log_job_t        *job       = userdata;
    static const char message[] = "independent worker record\n";
    loggerBindProducer(2);
    loggerWrite(job->logger, message, (int) sizeof(message) - 1);
    loggerUnbindProducer();
    pthread_mutex_lock(&job->mutex);
    job->done = true;
    pthread_cond_signal(&job->cond);
    pthread_mutex_unlock(&job->mutex);
    return NULL;
}

/* One worker floods two destinations while the shared writer is unable to
 * open the first one. The other worker still has its own queue space.
 * Per-destination sequence gaps must account for every dropped record. */
static void testWorkerRingSaturation(void)
{
    log_file_fixture_t blocked, regular, independent;
    fixtureCreate(&blocked);
    fixtureCreate(&regular);
    fixtureCreate(&independent);
    require(mkfifo(blocked.file, 0600) == 0, "could not create the blocked log FIFO");
    logger_t *first  = loggerCreate();
    logger_t *second = loggerCreate();
    logger_t *third  = loggerCreate();
    require(first != NULL && second != NULL && third != NULL, "could not create ring saturation loggers");
    require(loggerSetFile(first, blocked.base) && loggerSetFile(second, regular.base) &&
                loggerSetFile(third, independent.base),
            "could not configure ring saturation destinations");
    s_second_destination = second;

    pthread_t thread;
    log_job_t job;
    require(logFromThreadWithRoutine(first, kFloodLines, &thread, &job, workerRingFlood),
            "worker ring blocked on a stalled shared writer");
    logJobJoin(thread, &job);
    require(logFromThreadWithRoutine(third, 1, &thread, &job, independentWorkerLog),
            "another worker blocked behind a saturated ring");
    logJobJoin(thread, &job);

    fifo_reader_t *reader = fifoReaderStart(blocked.file);
    loggerDestroy(first);
    loggerDestroy(second);
    loggerDestroy(third);
    s_second_destination = NULL;
    fifoReaderFinish(reader);

    char  data[DEFAULT_LOG_WORKER_RING_SIZE + 256];
    FILE *fp = fopen(regular.file, "r");
    require(fp != NULL, "regular destination did not receive its share of the worker ring");
    const size_t len = fread(data, 1, sizeof(data) - 1, fp);
    require(feof(fp) && ! ferror(fp), "regular destination exceeded its ring budget");
    data[len] = '\0';
    fclose(fp);
    const int first_written  = checkLinesAndDrops(reader->data, reader->len, kFloodLines);
    const int second_written = checkLinesAndDrops(data, len, kFloodLines);
    require(first_written > 0 && first_written < kFloodLines && second_written > 0 && second_written < kFloodLines,
            "mixed-destination worker ring lost ordering or drop accounting");
    require(reader->len + len <= DEFAULT_LOG_WORKER_RING_SIZE + 256U, "worker ring exceeded its bounded storage");

    fp = fopen(independent.file, "r");
    require(fp != NULL, "a full worker ring starved another worker");
    require(fgets(data, sizeof(data), fp) != NULL && strcmp(data, "independent worker record\n") == 0 &&
                fgetc(fp) == EOF,
            "independent worker record was lost or damaged");
    fclose(fp);
    readerFree(reader);
    fixtureRemove(&blocked);
    fixtureRemove(&regular);
    fixtureRemove(&independent);
}

static void requireFileContents(const char *path, const char *expected)
{
    FILE *fp = fopen(path, "r");
    require(fp != NULL, "expected log file did not exist");
    char         data[128];
    const size_t len = fread(data, 1, sizeof(data) - 1, fp);
    require(feof(fp) && ! ferror(fp), "unexpected data in log file");
    data[len] = '\0';
    fclose(fp);
    require(strcmp(data, expected) == 0, "file reconfiguration lost, redirected or retained the wrong record");
}

/* Force only the urgent flush, not a permanent change to the file's buffering
 * policy. A forced thread-creation failure makes the ordinary writes synchronous
 * without involving the background writer or relying on scheduling. */
static void testFatalFlushPreservesBuffering(void)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);
    logger_t *logger = createInternalLogger(fixture.base, false);
    require(logger != NULL, "could not create the buffered file logger");
    loggerEnableFileSync(logger, 0);

    static const char before[] = "ordinary before fatal\n";
    static const char fatal[] = "fatal flush\n";
    static const char after[] = "ordinary after fatal\n";

    struct stat st;
    fail_thread_create = true;
    fileLogger(LOG_LEVEL_ERROR, before, (int) sizeof(before) - 1);
    require(stat(fixture.file, &st) == 0 && st.st_size == 0,
            "ordinary synchronous fallback ignored disabled flushing");

    fileLogger(LOG_LEVEL_FATAL, fatal, (int) sizeof(fatal) - 1);
    const off_t flushed = (off_t) (sizeof(before) + sizeof(fatal) - 2);
    require(stat(fixture.file, &st) == 0 && st.st_size == flushed,
            "FATAL did not flush both the pending stdio bytes and its own message");

    fileLogger(LOG_LEVEL_ERROR, after, (int) sizeof(after) - 1);
    fail_thread_create = false;
    require(stat(fixture.file, &st) == 0 && st.st_size == flushed,
            "FATAL permanently enabled ordinary flushing");

    loggerSyncFile(logger);
    requireFileContents(fixture.file, "ordinary before fatal\nfatal flush\nordinary after fatal\n");
    loggerDestroyDefaultLogger();
    fixtureRemove(&fixture);
}

static void testDisabledAndReconfiguredFile(void)
{
    log_file_fixture_t old_file, new_file;
    fixtureCreate(&old_file);
    fixtureCreate(&new_file);
    const unsigned int before = atomic_load(&thread_create_attempts);
    logger_t          *logger = loggerCreate();
    require(logger != NULL, "could not create the disabled logger");

    const char *disabled_paths[] = {NULL, "", "/"};
    for (unsigned int i = 0; i < sizeof(disabled_paths) / sizeof(disabled_paths[0]); ++i)
    {
        require(! loggerSetFile(logger, disabled_paths[i]), "disabled path was enabled");
        loggerBindProducer(0);
        for (unsigned int j = 0; j < 1000; ++j)
        {
            loggerWrite(logger, "disabled\n", 9);
        }
        loggerUnbindProducer();
        loggerWrite(logger, "foreign disabled\n", 17);
    }
    require(atomic_load(&thread_create_attempts) == before, "disabled file sink started a writer");

    require(loggerSetFile(logger, old_file.base), "could not enable the log file");
    loggerBindProducer(0);
    loggerWrite(logger, "old path\n", 9);
    loggerUnbindProducer();
    require(! loggerSetFile(logger, NULL), "could not disable the active log file");
    requireFileContents(old_file.file, "old path\n");
    loggerWrite(logger, "disabled again\n", 15);
    require(loggerSetFile(logger, new_file.base), "could not re-enable the log file");
    loggerBindProducer(0);
    loggerWrite(logger, "new path\n", 9);
    loggerUnbindProducer();
    loggerDestroy(logger);
    require(atomic_load(&thread_create_attempts) == before + 1, "re-enabling a file restarted the writer");
    requireFileContents(new_file.file, "new path\n");
    fixtureRemove(&old_file);
    fixtureRemove(&new_file);
}

enum
{
    kReconfigureProducers = 3,
    kReconfigureRecords   = 2000
};

typedef struct reconfigure_producer_s
{
    logger_t    *logger;
    unsigned int id;
    atomic_uint *ready;
    atomic_bool *go;
} reconfigure_producer_t;

static void *reconfigureProducer(void *userdata)
{
    reconfigure_producer_t *producer = userdata;
    loggerBindProducer(producer->id);
    atomic_fetch_add(producer->ready, 1);
    while (! atomic_load(producer->go))
    {
        usleep(100);
    }
    for (unsigned int i = 0; i < kReconfigureRecords; ++i)
    {
        char      line[32];
        const int len = snprintf(line, sizeof(line), "%u %u\n", producer->id, i);
        loggerWrite(producer->logger, line, len);
        if (i % 16 == 0)
        {
            usleep(100);
        }
    }
    loggerUnbindProducer();
    return NULL;
}

static unsigned int verifyReconfiguredRecords(const char *path, bool seen[kReconfigureProducers][kReconfigureRecords],
                                              const char *marker)
{
    FILE *fp = fopen(path, "r");
    require(fp != NULL, "reconfigured destination was not opened");
    char         line[128];
    bool         marker_seen = false;
    unsigned int count       = 0;
    while (fgets(line, sizeof(line), fp) != NULL)
    {
        if (strcmp(line, marker) == 0)
        {
            require(! marker_seen, "configuration marker was duplicated");
            marker_seen = true;
        }
        else if (strncmp(line, "Logger: ", 8) != 0)
        {
            unsigned int id, sequence;
            char         extra;
            require(sscanf(line, "%u %u %c", &id, &sequence, &extra) == 2 && id < kReconfigureProducers &&
                        sequence < kReconfigureRecords,
                    "file reconfiguration corrupted a producer record");
            require(! seen[id][sequence], "file reconfiguration duplicated a record across destinations");
            seen[id][sequence] = true;
            ++count;
        }
    }
    require(! ferror(fp) && marker_seen, "file reconfiguration lost or redirected a boundary marker");
    fclose(fp);
    return count;
}

/* Race multiple SPSC producers against a control thread changing a live
 * destination. Submissions during closed admission may be refused, but no
 * accepted record may be duplicated, corrupted or access freed storage. */
static void testConcurrentFileReconfiguration(void)
{
    log_file_fixture_t a, b;
    fixtureCreate(&a);
    fixtureCreate(&b);
    logger_t *logger = loggerCreate();
    require(logger != NULL && loggerSetFile(logger, a.base), "could not create reconfiguration logger");

    loggerWrite(logger, "before switch\n", 14);
    atomic_uint            ready = 0;
    atomic_bool            go    = false;
    pthread_t              threads[kReconfigureProducers];
    reconfigure_producer_t producers[kReconfigureProducers];
    for (unsigned int i = 0; i < kReconfigureProducers; ++i)
    {
        producers[i] = (reconfigure_producer_t) {.logger = logger, .id = i, .ready = &ready, .go = &go};
        require(pthread_create(&threads[i], NULL, reconfigureProducer, &producers[i]) == 0,
                "could not create reconfiguration producer");
    }
    while (atomic_load(&ready) != kReconfigureProducers)
    {
        usleep(100);
    }
    atomic_store(&go, true);
    for (unsigned int i = 0; i < 48; ++i)
    {
        require(! loggerSetFile(logger, NULL), "reconfiguration could not close file admission");
        require(loggerSetFile(logger, i % 2 == 0 ? a.base : b.base), "reconfiguration could not open file admission");
        usleep(100);
    }
    for (unsigned int i = 0; i < kReconfigureProducers; ++i)
    {
        require(pthread_join(threads[i], NULL) == 0, "could not join reconfiguration producer");
    }
    require(loggerSetFile(logger, b.base), "could not set final destination");
    loggerWrite(logger, "after switch\n", 13);
    loggerDestroy(logger);

    bool         seen[kReconfigureProducers][kReconfigureRecords] = {{false}};
    unsigned int count = verifyReconfiguredRecords(a.file, seen, "before switch\n");
    count += verifyReconfiguredRecords(b.file, seen, "after switch\n");
    require(count > 0, "reconfiguration test did not exercise any producer records");
    fixtureRemove(&a);
    fixtureRemove(&b);
}

static void calendarFixturePath(const log_file_fixture_t *fixture, int date, char *path, size_t capacity)
{
    const int len = snprintf(path, capacity, "%s.%08d.log", fixture->base, date);
    require(len > 0 && (size_t) len < capacity, "calendar fixture path was truncated");
}

static char s_captured_line[256];
static int  s_captured_length;

static void captureFormattedLine(int level, const char *buf, int len)
{
    discard level;
    require(len >= 0 && (size_t) len < sizeof(s_captured_line), "captured log line too long");
    memoryCopy(s_captured_line, buf, (size_t) len);
    s_captured_line[len] = '\0';
    s_captured_length    = len;
}

/* Freeze the private writer and let the caller become the consumer during
 * loggerSyncFile. This makes the exact number of clock reads, the midnight
 * transition, and the lifetime of the original message deterministic. */
static void testDeferredClockAndCalendarRotation(void)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);
    char old_path[192], new_path[192], fatal_path[192], console_base[192], console_path[224];
    snprintf(console_base, sizeof(console_base), "%s-console", fixture.base);
    snprintf(console_path, sizeof(console_path), "%s.20240229.log", console_base);
    calendarFixturePath(&fixture, 20240228, old_path, sizeof(old_path));
    calendarFixturePath(&fixture, 20240229, new_path, sizeof(new_path));
    calendarFixturePath(&fixture, 20240301, fatal_path, sizeof(fatal_path));

    pid_t child = fork();
    require(child >= 0, "could not fork the deferred-clock test");
    if (child == 0)
    {
        hold_child_writer = true;
        require(setenv("TZ", "IST-5:30", 1) == 0, "could not configure fractional timezone");
        tzset();
        setFakeLocalTime(2024, 2, 28, 23, 59, 59, 123456);
        logger_t *logger = createNetworkLogger(fixture.base, false);
        require(logger != NULL, "could not create deferred timestamp logger");
        loggerSetRemainDays(logger, -1);

        loggerBindProducer(7);
        resetClockCounts();
        static const char old_line[] = "2024-02-28 23:59:59.123 INFO  first\n";
        require(loggerPrint(logger, LOG_LEVEL_INFO, "first") == (int) sizeof(old_line) - 1,
                "deferred default timestamp changed the return length");
        require(clock_reads == 0 && calendar_reads == 0, "ordinary producer read the wall clock");
        loggerSyncFile(logger);
        require(clock_reads == 1 && calendar_reads == 1, "one record did not use one consumer clock sample");
        requireFileContents(old_path, old_line);

        // Every timestamp token, repeated body, literal percent, and immutable
        // format/argument snapshots. The configuration changes before drain.
        loggerSetFormat(logger, "%s|%y/%m/%d %H:%M:%S.%Z %z %l %L %% %s");
        char              message[]   = "original";
        static const char formatted[] = "original|2024/02/29 00:00:01.987654 987 I INFO  % original\n";
        resetClockCounts();
        require(loggerPrint(logger, LOG_LEVEL_INFO, "%s", message) == (int) sizeof(formatted) - 1,
                "custom timestamp layout changed the return length");
        memset(message, 'x', sizeof(message) - 1);

        // Verify partial timestamp fields at the old truncation limit.
        loggerSetFormat(logger, "X%y/%m-%d");
        loggerSetMaxBufSIze(logger, 9);
        require(loggerPrint(logger, LOG_LEVEL_INFO, "unused") == 8, "truncated timestamp changed length");
        loggerSetMaxBufSIze(logger, DEFAULT_LOG_MAX_BUFSIZE);
        loggerSetFormat(logger, NULL);
        loggerEnableColor(logger, 1);
        require(loggerPrint(logger, LOG_LEVEL_INFO, "colored") > 0, "could not queue colored timestamp");
        loggerEnableColor(logger, 0);

        // Queue enough records to force three bounded samples in one drain.
        for (unsigned int i = 0; i < 130; ++i)
        {
            loggerPrint(logger, LOG_LEVEL_INFO, "batch %03u", i);
        }
        require(clock_reads == 0 && calendar_reads == 0,
                "file-only producers performed clock work before the consumer ran");

        setFakeLocalTime(2024, 2, 29, 0, 0, 1, 987654);
        loggerSyncFile(logger);
        require(clock_reads == 3 && calendar_reads == 3, "133 records did not share three clock samples");

        FILE *fp = fopen(new_path, "r");
        require(fp != NULL, "fractional-timezone midnight did not rotate the file");
        char line[256];
        require(fgets(line, sizeof(line), fp) != NULL && strcmp(line, formatted) == 0,
                "deferred fields, original message, or captured format were incorrect");
        require(fgets(line, sizeof(line), fp) != NULL &&
                    strcmp(line, "X2024/02" CLR_GREEN "2024-02-29 00:00:01.987 INFO  colored" CLR_CLR "\n") == 0,
                "truncated/color/default format was not preserved");
        for (unsigned int i = 0; i < 130; ++i)
        {
            char expected[96];
            snprintf(expected, sizeof(expected), "2024-02-29 00:00:01.987 INFO  batch %03u\n", i);
            require(fgets(line, sizeof(line), fp) != NULL && strcmp(line, expected) == 0,
                    "batched timestamp record was missing or incorrectly rendered");
        }
        require(fgetc(fp) == EOF, "unexpected records in the new date's file");
        fclose(fp);

        // A real custom handler must receive complete caller-time bytes, not
        // placeholders. The same caller-time semantics apply to console sinks.
        logger_t *custom = loggerCreate();
        require(custom != NULL, "could not create custom clock logger");
        loggerSetHandler(custom, captureFormattedLine);
        loggerSetFormat(custom, "%H:%M:%S.%Z %s");
        resetClockCounts();
        const int result = loggerPrint(custom, LOG_LEVEL_INFO, "custom");
        require(result == s_captured_length && strcmp(s_captured_line, "00:00:01.987654 custom\n") == 0 &&
                    clock_reads == 1 && calendar_reads == 1,
                "custom handler lost caller-time formatting");
        loggerDestroy(custom);

        // File+console loggers retain identical caller-time bytes in both
        // destinations even when the consumer runs at a different time.
        logger_t *console = createCoreLogger(console_base, true);
        require(console != NULL, "could not create file-plus-console clock logger");
        loggerSetRemainDays(console, -1);
        loggerSetFormat(console, "%H:%M:%S.%Z %s");
        int capture[2];
        require(pipe(capture) == 0, "could not capture console log");
        const int saved_stdout = dup(STDOUT_FILENO);
        require(saved_stdout >= 0 && dup2(capture[1], STDOUT_FILENO) >= 0, "could not redirect stdout");
        close(capture[1]);
        resetClockCounts();
        loggerPrint(console, LOG_LEVEL_INFO, "console");
        require(dup2(saved_stdout, STDOUT_FILENO) >= 0, "could not restore stdout");
        close(saved_stdout);
        const ssize_t n = read(capture[0], line, sizeof(line) - 1);
        close(capture[0]);
        require(n > 0, "console did not receive the line synchronously");
        line[n] = '\0';
        require(strcmp(line, "00:00:01.987654 console\n") == 0 && clock_reads == 1 && calendar_reads == 1,
                "console did not retain caller-time formatting");
        setFakeLocalTime(2024, 2, 29, 0, 0, 2, 111111);
        loggerSyncFile(console);
        requireFileContents(console_path, "00:00:01.987654 console\n");
        coreloggerDestroy();

        // Urgent logging is itself a consumer operation, using a fresh clock
        // and forcing stdio flush even with ordinary flushing disabled.
        loggerEnableFileSync(logger, 0);
        setFakeLocalTime(2024, 3, 1, 0, 0, 0, 654321);
        resetClockCounts();
        loggerPrint(logger, LOG_LEVEL_FATAL, "fatal");
        require(clock_reads == 1 && calendar_reads == 1, "FATAL did not use a fresh consumer clock");
        abortProgramNow(7);
    }

    int status = 0;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 7,
            "deferred-clock child failed");
    requireFileContents(old_path, "2024-02-28 23:59:59.123 INFO  first\n");
    requireFileContents(fatal_path, "2024-03-01 00:00:00.654 FATAL fatal\n");
    unlink(old_path);
    unlink(new_path);
    unlink(fatal_path);
    unlink(console_path);
    fixtureRemove(&fixture);
}

/* Spring-forward day is 23 hours long. At 00:30 on the next day, subtracting
 * 86400 seconds points two calendar dates back, not to yesterday. */
static void testCalendarRetentionAcrossDST(void)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);
    char old_path[192], new_path[192];
    calendarFixturePath(&fixture, 20240310, old_path, sizeof(old_path));
    calendarFixturePath(&fixture, 20240311, new_path, sizeof(new_path));

    pid_t child = fork();
    require(child >= 0, "could not fork the DST rotation test");
    if (child == 0)
    {
        require(setenv("TZ", "EST5EDT,M3.2.0/2,M11.1.0/2", 1) == 0, "could not configure DST timezone");
        tzset();
        setFakeLocalTime(2024, 3, 10, 0, 30, 0, 0);
        logger_t *logger = createNetworkLogger(fixture.base, false);
        require(logger != NULL, "could not create DST logger");
        loggerSetRemainDays(logger, 1);
        fail_thread_create = true;
        resetClockCounts();
        loggerPrint(logger, LOG_LEVEL_INFO, "fallback before DST");
        fail_thread_create = false;
        require(clock_reads == 1 && calendar_reads == 1, "synchronous fallback failed to render deferred timestamp");
        requireFileContents(old_path, "2024-03-10 00:30:00.000 INFO  fallback before DST\n");
        setFakeLocalTime(2024, 3, 11, 0, 30, 0, 0);
        loggerPrint(logger, LOG_LEVEL_FATAL, "after DST");
        require(access(old_path, F_OK) != 0 && errno == ENOENT, "retention did not expire yesterday's civil date");
        loggerDestroy(logger);
        abortProgramNow(7);
    }
    int status = 0;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 7,
            "DST rotation child failed");
    requireFileContents(new_path, "2024-03-11 00:30:00.000 FATAL after DST\n");
    unlink(old_path);
    unlink(new_path);
    fixtureRemove(&fixture);
}

/* Use an unlinked regular file rather than a pipe for emergency stderr
 * capture, so the test cannot block if a regression floods diagnostics. */
static int createErrorCapture(void)
{
    char      path[] = "/tmp/waterwall-log-errors-XXXXXX";
    const int fd     = mkstemp(path);
    require(fd >= 0 && unlink(path) == 0, "could not create stderr capture");
    return fd;
}

static int redirectErrorCapture(int fd)
{
    const int saved = dup(STDERR_FILENO);
    require(saved >= 0 && dup2(fd, STDERR_FILENO) >= 0, "could not redirect stderr");
    return saved;
}

static void restoreErrorCapture(int saved)
{
    require(dup2(saved, STDERR_FILENO) >= 0, "could not restore stderr");
    close(saved);
}

static void readErrorCapture(int fd, char *buf, size_t capacity)
{
    struct stat st;
    require(fstat(fd, &st) == 0 && st.st_size >= 0 && (uint64_t) st.st_size < capacity,
            "stderr failure reports exceeded the capture budget");
    const ssize_t len = pread(fd, buf, capacity - 1, 0);
    require(len == st.st_size, "could not read emergency stderr capture");
    buf[len] = '\0';
}

static unsigned int countErrorText(const char *buf, const char *text)
{
    unsigned int count = 0;
    const size_t len   = strlen(text);
    const char  *p     = buf;
    while ((p = strstr(p, text)) != NULL)
    {
        ++count;
        p += len;
    }
    return count;
}

typedef struct builtin_sink_fixture_s
{
    logger_t *(*create)(const char *path, bool console);
    logger_handler (*get)(void);
} builtin_sink_fixture_t;

static const builtin_sink_fixture_t s_builtin_sinks[] = {
    {createCoreLogger, getCoreLoggerHandle},
    {createDnsLogger, getDnsLoggerHandle},
    {createInternalLogger, getInternalLoggerHandle},
    {createNetworkLogger, getNetworkLoggerHandle},
};

/* Both public getter routes expose the actual sink. With the consumer held,
 * ordinary ERROR must remain queued, a direct FATAL must drain it and force
 * a flush, and a later ERROR must not inherit urgency. Check that the file
 * contains exactly the accepted raw bytes after an immediate exit. */
static void testReturnedBuiltinCallback(const builtin_sink_fixture_t *builtin, bool console, bool file_sync,
                                        bool pending)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);
    const int capture = createErrorCapture();

    static const char before[]        = "callback error before\n";
    static const char fatal[]         = "callback fatal\n";
    static const char after[]         = "callback error after\n";
    static const char warm_expected[] = "callback error before\ncallback fatal\n";

    pid_t child = fork();
    require(child >= 0, "could not fork returned callback test");
    if (child == 0)
    {
        discard redirectErrorCapture(capture);
        hold_child_writer = true;
        logger_t *logger  = builtin->create(fixture.base, console);
        require(logger != NULL, "could not create built-in callback logger");
        loggerEnableFileSync(logger, file_sync);
        loggerSetFormat(logger, "unexpected prefix %s");
        if (pending)
        {
            loggerBindProducer(7);
        }
        logger_handler sink = loggerGetHandle(logger);
        require(sink != NULL && sink == builtin->get(), "built-in callback getters disagreed");

        if (pending)
        {
            sink(LOG_LEVEL_ERROR, before, (int) sizeof(before) - 1);
            require(held_child_writer_starts == 1, "ordinary returned callback did not start the writer");
            require(access(fixture.file, F_OK) != 0 && errno == ENOENT,
                    "ordinary returned callback was not asynchronous");
        }

        sink(LOG_LEVEL_FATAL, fatal, (int) sizeof(fatal) - 1);
        require(held_child_writer_starts == (pending ? 1U : 0U),
                "returned FATAL callback unexpectedly started a writer");
        requireFileContents(fixture.file, pending ? warm_expected : fatal);

        sink(LOG_LEVEL_ERROR, after, (int) sizeof(after) - 1);
        require(held_child_writer_starts == 1, "ordinary callback after FATAL did not use the writer");
        requireFileContents(fixture.file, pending ? warm_expected : fatal);
        abortProgramNow(7);
    }

    int status = 0;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 7,
            "returned built-in FATAL callback failed before immediate exit");
    requireFileContents(fixture.file, pending ? warm_expected : fatal);
    char data[256];
    readErrorCapture(capture, data, sizeof(data));
    if (console)
    {
        require(strcmp(data,
                       pending ? "callback error before\ncallback fatal\ncallback error after\n"
                               : "callback fatal\ncallback error after\n") == 0,
                "returned callback did not preserve synchronous console delivery");
    }
    else
    {
        require(data[0] == '\0', "file-only callback unexpectedly wrote to the console");
    }
    close(capture);
    fixtureRemove(&fixture);
}

static logger_t      *s_nested_target;
static logger_t      *s_nested_inner;
static logger_handler s_nested_sink;
static const char    *s_nested_path;

static void nestedRawHandler(int level, const char *buf, int len)
{
    discard level;
    // The legacy raw API must still inherit the outer handler's urgency.
    loggerWrite(s_nested_target, buf, len);
}

static void nestedOuterHandler(int level, const char *buf, int len)
{
    discard buf;
    discard len;
    if (level == LOG_LEVEL_FATAL)
    {
        loggerPrint(s_nested_inner, LOG_LEVEL_ERROR, "nested raw");
        requireFileContents(s_nested_path, "pending\nnested raw\n");

        // This separately catches a severity-aware helper that checks only
        // the supplied severity, forgetting the enclosing FATAL scope.
        static const char callback[] = "nested callback\n";
        s_nested_sink(LOG_LEVEL_ERROR, callback, (int) sizeof(callback) - 1);
        requireFileContents(s_nested_path, "pending\nnested raw\nnested callback\n");

        loggerPrint(s_nested_target, LOG_LEVEL_ERROR, "nested builtin");
        requireFileContents(s_nested_path, "pending\nnested raw\nnested callback\nnested builtin\n");

        // A nested custom handler must restore the outer scope on return.
        loggerWrite(s_nested_target, "outer raw\n", 10);
        requireFileContents(s_nested_path, "pending\nnested raw\nnested callback\nnested builtin\nouter raw\n");
    }
    else
    {
        // A FATAL nested inside an ordinary handler escalates only for the
        // nested call. The following ordinary callback stays asynchronous.
        loggerPrint(s_nested_inner, LOG_LEVEL_FATAL, "escalated");
        requireFileContents(s_nested_path,
                            "pending\nnested raw\nnested callback\nnested builtin\nouter raw\nordinary\nescalated\n");
        static const char after[] = "after escalation\n";
        s_nested_sink(LOG_LEVEL_ERROR, after, (int) sizeof(after) - 1);
        requireFileContents(s_nested_path,
                            "pending\nnested raw\nnested callback\nnested builtin\nouter raw\nordinary\nescalated\n");
    }
}

/* Nested ERRORs under FATAL must remain urgent through custom handlers,
 * directly invoked callbacks, and the built-in formatting fast path. Test
 * the reverse nesting too, so urgency cannot leak after a FATAL returns. */
static void testNestedWriteThrough(bool console)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);
    const int         capture = createErrorCapture();
    static const char expected[] =
        "pending\nnested raw\nnested callback\nnested builtin\nouter raw\nordinary\nescalated\n";

    pid_t child = fork();
    require(child >= 0, "could not fork nested FATAL test");
    if (child == 0)
    {
        discard redirectErrorCapture(capture);
        hold_child_writer = true;
        s_nested_target   = createNetworkLogger(fixture.base, console);
        s_nested_inner    = loggerCreate();
        logger_t *outer   = loggerCreate();
        require(s_nested_target != NULL && s_nested_inner != NULL && outer != NULL,
                "could not create nested logging fixture");
        s_nested_sink = loggerGetHandle(s_nested_target);
        s_nested_path = fixture.file;
        require(s_nested_sink != NULL, "missing nested built-in callback");

        loggerEnableFileSync(s_nested_target, 0);
        loggerSetFormat(s_nested_target, "%s");
        loggerSetFormat(s_nested_inner, "%s");
        loggerSetFormat(outer, "%s");
        loggerSetHandler(s_nested_inner, nestedRawHandler);
        loggerSetHandler(outer, nestedOuterHandler);

        loggerWrite(s_nested_target, "pending\n", 8);
        require(held_child_writer_starts == 1, "nested FATAL fixture did not start a writer");
        loggerPrint(outer, LOG_LEVEL_FATAL, "outer");
        static const char after_outer[] = "pending\nnested raw\nnested callback\nnested builtin\nouter raw\n";
        requireFileContents(fixture.file, after_outer);

        // The outer FATAL has returned. An ordinary fast-path call must queue.
        loggerPrint(s_nested_target, LOG_LEVEL_ERROR, "ordinary");
        requireFileContents(fixture.file, after_outer);

        loggerPrint(outer, LOG_LEVEL_ERROR, "ordinary outer");
        requireFileContents(fixture.file, expected);
        loggerWrite(s_nested_target, "after outer\n", 12);
        requireFileContents(fixture.file, expected);
        require(held_child_writer_starts == 1, "nested logging started another writer");
        abortProgramNow(7);
    }

    int status = 0;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 7,
            "nested FATAL write-through contract failed");
    requireFileContents(fixture.file, expected);
    close(capture);
    fixtureRemove(&fixture);
}

/* Real open failures on an absent directory, including an exact fake-clock
 * rate-limit boundary. Healthy destinations keep using the same consumer;
 * creating the missing directory lets subsequent records recover. */
static void testFileErrorRateLimitAndRecovery(void)
{
    log_file_fixture_t fixture, healthy;
    fixtureCreate(&fixture);
    fixtureCreate(&healthy);
    char missing[192], bad_base[224], bad_path[256];
    snprintf(missing, sizeof(missing), "%s/missing", fixture.dir);
    snprintf(bad_base, sizeof(bad_base), "%s/test", missing);
    snprintf(bad_path, sizeof(bad_path), "%s%s", bad_base, fixture.file + strlen(fixture.base));

    const int capture = createErrorCapture();
    const int saved   = redirectErrorCapture(capture);
    atomic_store(&fake_error_clock_us, 1000000ULL);
    atomic_store(&fake_error_clock_enabled, true);

    logger_t *bad  = loggerCreate();
    logger_t *good = loggerCreate();
    require(bad != NULL && good != NULL, "could not create file error loggers");
    require(loggerSetFile(bad, bad_base) && loggerSetFile(good, healthy.base), "could not configure failure fixture");
    loggerSetRemainDays(bad, -1);
    for (unsigned int i = 0; i < 11; ++i)
    {
        loggerWrite(bad, "unavailable\n", 12);
    }
    loggerWrite(good, "healthy\n", 8);
    loggerSyncFile(bad);
    loggerSyncFile(good);
    requireFileContents(healthy.file, "healthy\n");

    char data[4096];
    readErrorCapture(capture, data, sizeof(data));
    require(countErrorText(data, "fopen (append) failed") == 1 && strstr(data, bad_path) != NULL,
            "missing directory was not reported once with its destination");

    atomic_store(&fake_error_clock_us, 5999000ULL);
    loggerWrite(bad, "still absent\n", 13);
    loggerSyncFile(bad);
    readErrorCapture(capture, data, sizeof(data));
    require(countErrorText(data, "fopen (append) failed") == 1, "ordinary file errors bypassed the rate limit");

    atomic_store(&fake_error_clock_us, 6000000ULL);
    loggerWrite(bad, "still absent\n", 13);
    loggerSyncFile(bad);
    readErrorCapture(capture, data, sizeof(data));
    require(countErrorText(data, "fopen (append) failed") == 2 &&
                strstr(data, "11 additional file errors suppressed") != NULL,
            "rate-limited error did not report the exact suppressed event count");

    require(mkdir(missing, 0700) == 0, "could not restore missing log directory");
    loggerWrite(bad, "recovered\n", 10);
    loggerSyncFile(bad);
    requireFileContents(bad_path, "recovered\n");
    loggerDestroy(bad);
    loggerDestroy(good);
    atomic_store(&fake_error_clock_enabled, false);
    restoreErrorCapture(saved);
    close(capture);
    unlink(bad_path);
    rmdir(missing);
    fixtureRemove(&fixture);
    fixtureRemove(&healthy);
}

/* /dev/full reports ENOSPC on actual kernel writes. A small buffered write
 * can succeed at fwrite and fail only at fflush or fclose. Test both paths
 * with and without automatic flush, then recover on a replacement file. */
static void testFullDeviceFlushAndClose(void)
{
    for (unsigned int mode = 0; mode < 3; ++mode)
    {
        log_file_fixture_t fixture;
        fixtureCreate(&fixture);
        require(symlink("/dev/full", fixture.file) == 0, "could not create full-device fixture");
        const int capture = createErrorCapture();
        const int saved   = redirectErrorCapture(capture);
        logger_t *logger  = loggerCreate();
        require(logger != NULL && loggerSetFile(logger, fixture.base), "could not configure full-device logger");
        loggerSetRemainDays(logger, -1);
        loggerEnableFileSync(logger, mode == 0);
        loggerWrite(logger, "cannot persist\n", 15);
        if (mode != 2)
        {
            // mode 0: consumer flush, mode 1: explicit synchronization.
            loggerSyncFile(logger);
            require(unlink(fixture.file) == 0, "could not replace failed log destination");
            loggerEnableFileSync(logger, 1);
            loggerWrite(logger, "after full\n", 11);
            loggerSyncFile(logger);
            requireFileContents(fixture.file, "after full\n");
        }
        // mode 2: the first flush occurs during fclose in destruction.
        loggerDestroy(logger);
        restoreErrorCapture(saved);
        char data[2048], error_text[64];
        readErrorCapture(capture, data, sizeof(data));
        snprintf(error_text, sizeof(error_text), "(errno=%d)", ENOSPC);
        require(strstr(data, mode == 2 ? "fclose failed" : "fflush failed") != NULL &&
                    strstr(data, error_text) != NULL && strstr(data, fixture.file) != NULL,
                "real full-device error was not reported with operation, path and errno");
        close(capture);
        fixtureRemove(&fixture);
    }
}

/* Simulate a short fwrite with a real persisted prefix. Do not replay the
 * uncertain record or append a second copy; reopen for the next record. */
static void testShortWriteRecovery(void)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);
    const int capture = createErrorCapture();
    const int saved   = redirectErrorCapture(capture);
    logger_t *logger  = loggerCreate();
    require(logger != NULL && loggerSetFile(logger, fixture.base), "could not configure short-write logger");
    loggerSetRemainDays(logger, -1);
    fail_thread_create = true;
    inject_short_write = true;
    loggerWrite(logger, "partial!", 8);
    require(! inject_short_write, "short write injection was not reached");
    loggerWrite(logger, " recovered\n", 11);
    fail_thread_create = false;
    loggerDestroy(logger);
    restoreErrorCapture(saved);
    char data[2048];
    readErrorCapture(capture, data, sizeof(data));
    require(strstr(data, "fwrite failed") != NULL && strstr(data, fixture.file) != NULL,
            "short fwrite was not reported");
    requireFileContents(fixture.file, "partial recovered\n");
    close(capture);
    fixtureRemove(&fixture);
}

/* Even if ordinary errors used the entire reporting budget, a FATAL file
 * failure must report both the failure and the actual rendered message before
 * the immediate-exit API bypasses cleanup. Exercise built-in and direct sink. */
static void testFatalFileErrorFallback(bool direct, bool missing_path)
{
    log_file_fixture_t fixture;
    fixtureCreate(&fixture);
    char base[224], path[256];
    if (missing_path)
    {
        snprintf(base, sizeof(base), "%s/missing/test", fixture.dir);
        snprintf(path, sizeof(path), "%s%s", base, fixture.file + strlen(fixture.base));
    }
    else
    {
        snprintf(base, sizeof(base), "%s", fixture.base);
        snprintf(path, sizeof(path), "%s", fixture.file);
        require(symlink("/dev/full", fixture.file) == 0, "could not create FATAL full-device fixture");
    }

    const int capture = createErrorCapture();
    pid_t     child   = fork();
    require(child >= 0, "could not fork FATAL file failure test");
    if (child == 0)
    {
        discard redirectErrorCapture(capture);
        atomic_store(&fake_error_clock_us, 1000000ULL);
        atomic_store(&fake_error_clock_enabled, true);
        logger_t *logger = createInternalLogger(base, false);
        require(logger != NULL, "could not create FATAL file failure logger");
        loggerSetRemainDays(logger, -1);
        loggerSetFormat(logger, "%L %s");
        // Drain an ordinary error first so the rate limiter is already active.
        fileLogger(LOG_LEVEL_ERROR, "ordinary file error\n", 20);
        loggerSyncFile(logger);
        loggerEnableFileSync(logger, 0);
        if (direct)
        {
            fileLogger(LOG_LEVEL_FATAL, "direct fatal fallback\n", 22);
        }
        else
        {
            loggerPrint(logger, LOG_LEVEL_FATAL, "rendered fatal fallback");
        }
        abortProgramNow(7);
    }
    int status = 0;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 7,
            "FATAL file error child failed");
    char data[4096];
    readErrorCapture(capture, data, sizeof(data));
    require(countErrorText(data, missing_path ? "fopen (append) failed" : "fflush failed") == 2 &&
                strstr(data, path) != NULL,
            "FATAL failure did not bypass the ordinary rate limit");
    require(strstr(data, direct ? "direct fatal fallback\n" : "FATAL rendered fatal fallback\n") != NULL,
            "FATAL message was lost when the file sink failed");
    close(capture);
    fixtureRemove(&fixture);
}

int main(void)
{
    testCaseSet("wlog_file_queue_test");
    atexit(fixtureRemoveAtExit);
    testDeferredClockAndCalendarRotation();
    testCalendarRetentionAcrossDST();
    // Keep these forked cases before the parent starts native threads.
    for (unsigned int i = 0; i < sizeof(s_builtin_sinks) / sizeof(s_builtin_sinks[0]); ++i)
    {
        for (unsigned int console = 0; console < 2; ++console)
        {
            for (unsigned int sync = 0; sync < 2; ++sync)
            {
                testReturnedBuiltinCallback(&s_builtin_sinks[i], console != 0, sync != 0, false);
                testReturnedBuiltinCallback(&s_builtin_sinks[i], console != 0, sync != 0, true);
            }
        }
    }
    testNestedWriteThrough(false);
    testNestedWriteThrough(true);
    testFatalFileErrorFallback(false, false);
    testFatalFileErrorFallback(true, false);
    testFatalFileErrorFallback(false, true);
    testFatalFileErrorFallback(true, true);
    // The same hard-abort contract must hold with or without ordinary flushing.
    for (unsigned int sync = 0; sync < 2; ++sync)
    {
        const bool file_sync = sync != 0;
        testFatalDiagnosticSurvivesImmediateAbort(file_sync);
        testDirectFatalSurvivesImmediateAbort(0, false, false, file_sync);
        testDirectFatalSurvivesImmediateAbort(1, false, false, file_sync);
        testDirectFatalSurvivesImmediateAbort(kFloodLines, false, false, file_sync);
        testDirectFatalSurvivesImmediateAbort(1, true, false, file_sync);
        testDirectFatalSurvivesImmediateAbort(kFloodLines, false, true, file_sync);
    }
    testErrorDiagnosticRemainsAsynchronous(false);
    testErrorDiagnosticRemainsAsynchronous(true);
    testStalledFileDoesNotBlockLogging();
    testStalledFileQueueIsBoundedAndReportsDrops();
    testSyncFileWritesQueuedLines();
    testFatalLineReachesTheFileBeforeReturn();
    testFatalLineIsKeptWhenTheQueueIsFull();
    testLinesAreWrittenDirectlyWhenTheWriterCannotStart();
    testFatalFlushPreservesBuffering();
    testSharedWriterAndRingOrder();
    testWorkerRingSaturation();
    testDisabledAndReconfiguredFile();
    testConcurrentFileReconfiguration();
    testFileErrorRateLimitAndRecovery();
    testFullDeviceFlushAndClose();
    testShortWriteRecovery();
    return 0;
}
