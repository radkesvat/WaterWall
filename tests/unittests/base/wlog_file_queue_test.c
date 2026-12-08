/*
 * Covers: wlog file sink; a log file that does not accept writes must not block the thread that logs.
 * Setup: the day's log file is a FIFO with no reader, so opening and writing it blocks the way a stalled
 * disk does; opening a reader later lets the queued writes complete.
 * Cases: testStalledFileDoesNotBlockLogging, testStalledFileQueueIsBoundedAndReportsDrops,
 * testSyncFileWritesQueuedLines, testFatalLineReachesTheFileBeforeReturn, testFatalLineIsKeptWhenTheQueueIsFull,
 * testLinesAreWrittenDirectlyWhenTheWriterCannotStart, testFatalDiagnosticSurvivesImmediateAbort,
 * testErrorDiagnosticRemainsAsynchronous, testDirectFatalSurvivesImmediateAbort,
 * testSharedWriterAndRingOrder, testWorkerRingSaturation, testDisabledAndReconfiguredFile,
 * testConcurrentFileReconfiguration
 * Checks: Assertion labels include: loggerWrite blocked on a log file that does not accept writes;
 * lines reached the file out of order; written plus dropped lines do not add up;
 * a FATAL line returned before it was in the file; a FATAL line waited for the file before the console;
 * a FATAL line was dropped because the queue was full;
 * a line was lost when the writer thread could not start
 * Limits: Linux only (POSIX FIFOs, -Wl,--wrap=pthread_create). Does not measure disk throughput or console
 * output. The kStillBlockedMs waits can only make a case miss a regression on a very slow host, never fail a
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
    for (unsigned int i = 0; i < kRingRoundRecords; ++i)
    {
        for (unsigned int d = 0; d < kRingDestinations; ++d)
        {
            loggerPrint(producer->destinations[d], LOG_LEVEL_INFO, "%u %u", producer->id, producer->first + i);
        }
    }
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
        require(sscanf(line, "%u %u %c", &producer, &sequence, &extra) == 2 && producer <= kRingProducers,
                "shared writer corrupted or unexpectedly dropped a record");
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
        loggerSetFormat(loggers[d], "%s");
    }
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

int main(void)
{
    testCaseSet("wlog_file_queue_test");
    atexit(fixtureRemoveAtExit);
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
    return 0;
}
