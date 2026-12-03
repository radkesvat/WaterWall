/*
 * Covers: the logger's day files: a new file starts at local midnight, also in time zones whose offset
 * has minutes (Asia/Tehran is UTC+03:30).
 * Setup: TZ is a fixed POSIX rule (no tzdata needed); time() is wrapped so the logger is created and
 * writes at fixed instants; the log file lives in a fresh /tmp/waterwall-wlog-day-file-XXXXXX directory.
 * Cases: testDayFileChangesAtMidnightWhenCreatedBeforeHalfPast,
 * testDayFileChangesAtMidnightWhenCreatedAfterHalfPast, testDayFileChangesAtMidnightWhenCreatedOnAnotherUtcDate
 * Checks: Assertion labels include: a line logged after midnight is not in the next day's file;
 * a line logged before midnight is not in that day's file
 * Limits: 64-bit Linux only (-Wl,--wrap=time). One offset with minutes; daylight saving changes are not covered.
 * CTest: waterwall.wlog_day_file_unit
 */
#include "wlog.h"

#include "test_assert.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

time_t __real_time(time_t *tloc);
time_t __wrap_time(time_t *tloc);

// 0: the real clock
static time_t fake_now = 0;

time_t __wrap_time(time_t *tloc)
{
    if (fake_now == 0)
    {
        return __real_time(tloc);
    }
    if (tloc)
    {
        *tloc = fake_now;
    }
    return fake_now;
}

// UTC+03:30 without daylight saving, like Asia/Tehran
static const char *kTehranRule = "IRST-3:30";

typedef struct day_file_fixture_s
{
    char dir[64];
    char base[96];
    char day1[128];
    char day2[128];
} day_file_fixture_t;

static void fixtureCreate(day_file_fixture_t *fixture)
{
    snprintf(fixture->dir, sizeof(fixture->dir), "/tmp/waterwall-wlog-day-file-XXXXXX");
    require(mkdtemp(fixture->dir) != NULL, "could not create the temp directory");
    snprintf(fixture->base, sizeof(fixture->base), "%s/network", fixture->dir);
    snprintf(fixture->day1, sizeof(fixture->day1), "%s.20261202.log", fixture->base);
    snprintf(fixture->day2, sizeof(fixture->day2), "%s.20261203.log", fixture->base);
}

static void fixtureRemove(day_file_fixture_t *fixture)
{
    unlink(fixture->day1);
    unlink(fixture->day2);
    rmdir(fixture->dir);
}

static bool fileHolds(const char *path, const char *expected)
{
    char  data[256] = {0};
    FILE *fp        = fopen(path, "r");
    if (fp == NULL)
    {
        return false;
    }
    size_t n = fread(data, 1, sizeof(data) - 1, fp);
    fclose(fp);
    return n == strlen(expected) && memcmp(data, expected, n) == 0;
}

/* Creates a logger at created_at, logs one line at before_midnight (local 2026-12-02) and one at
 * after_midnight (local 2026-12-03), then checks that each line is in its own day's file. */
static void checkDayFiles(time_t created_at, time_t before_midnight, time_t after_midnight)
{
    day_file_fixture_t fixture;
    fixtureCreate(&fixture);

    fake_now         = created_at;
    logger_t *logger = loggerCreate();
    require(logger != NULL, "could not create the logger");
    require(loggerSetFile(logger, fixture.base), "logger refused the file path");
    loggerSetRemainDays(logger, 7); // keep the first day's file when the second one starts

    const char before[] = "logged before midnight\n";
    const char after[]  = "logged after midnight\n";
    fake_now            = before_midnight;
    loggerWrite(logger, before, (int) strlen(before));
    loggerSyncFile(logger);
    fake_now = after_midnight;
    loggerWrite(logger, after, (int) strlen(after));
    loggerSyncFile(logger);
    loggerDestroy(logger);
    fake_now = 0;

    require(fileHolds(fixture.day2, after), "a line logged after midnight is not in the next day's file");
    require(fileHolds(fixture.day1, before), "a line logged before midnight is not in that day's file");

    fixtureRemove(&fixture);
}

/* Created at 17:23 local (13:53 UTC): the hour difference alone made the offset +4h, so the file changed at
 * 23:30 local to the same day's file again, and the next day's lines stayed in it until 23:30. */
static void testDayFileChangesAtMidnightWhenCreatedBeforeHalfPast(void)
{
    checkDayFiles(1796219580,  // 2026-12-02 13:53 UTC = 17:23 local
                  1796242200,  // 2026-12-02 20:10 UTC = 23:40 local
                  1796244000); // 2026-12-02 20:40 UTC = 00:10 local, 2026-12-03
}

/* Created at 17:45 local (14:15 UTC): the hour difference alone made the offset +3h,
 * so the next day's file started at 00:30 local. */
static void testDayFileChangesAtMidnightWhenCreatedAfterHalfPast(void)
{
    checkDayFiles(1796220900,  // 2026-12-02 14:15 UTC = 17:45 local
                  1796242800,  // 2026-12-02 20:20 UTC = 23:50 local
                  1796244600); // 2026-12-02 20:50 UTC = 00:20 local, 2026-12-03
}

/* Created at 01:10 local (21:40 UTC the day before): the two clocks show different dates, so the hour
 * difference is -20h; a whole day apart does not move the day boundary. */
static void testDayFileChangesAtMidnightWhenCreatedOnAnotherUtcDate(void)
{
    checkDayFiles(1796161200,  // 2026-12-01 21:40 UTC = 01:10 local, 2026-12-02
                  1796242200,  // 2026-12-02 20:10 UTC = 23:40 local
                  1796244000); // 2026-12-02 20:40 UTC = 00:10 local, 2026-12-03
}

int main(void)
{
    testCaseSet("wlog_day_file_test");
    require(setenv("TZ", kTehranRule, 1) == 0, "could not set TZ");
    tzset();
    struct tm local_tm;
    time_t    probe = 1796219580; // 2026-12-02 13:53 UTC
    require(localtime_r(&probe, &local_tm) != NULL && local_tm.tm_hour == 17 && local_tm.tm_min == 23,
            "libc did not apply the TZ rule");

    testDayFileChangesAtMidnightWhenCreatedBeforeHalfPast();
    testDayFileChangesAtMidnightWhenCreatedAfterHalfPast();
    testDayFileChangesAtMidnightWhenCreatedOnAnotherUtcDate();
    return 0;
}
