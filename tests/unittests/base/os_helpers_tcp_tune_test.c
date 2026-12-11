/*
 * Covers: native Linux best-effort startup TCP tuning through an isolated sysctl fixture.
 * Cases: tcp_mem host RAM/page conversion independent of RAM profile, 15% high target with
 * exact 3:4:6 rounding, no lowering, invalid/overflow inputs, memory failures, denied writes,
 * failed verification, and mismatched readback. Socket-buffer limits are checked even
 * with splice disabled and only raised when their maximum is below 16 MiB.
 * Setup: shell builtins only with PATH restricted to a temporary fixture; linker-wrapped
 * sysinfo/sysconf provide deterministic host RAM and page sizes. No host sysctl is reachable.
 * Limits: Does not establish throughput improvement or real kernel permission behavior.
 * CTest: waterwall.os_helpers_tcp_tune_unit
 */
#include "loggers/core_logger.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "global_state.h"
#include "os_helpers.h"
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <unistd.h>

static char          test_dir[] = "/tmp/waterwall-tcp-tune-test-XXXXXX";
static char          log_path[PATH_MAX];
static char          state_path[PATH_MAX];
static char          last_warning[2048];
static unsigned      warnings;
static bool          verified_success;
static unsigned long test_totalram;
static unsigned int  test_mem_unit;
static int           test_sysinfo_status;
static long          test_page_size;

static const char *initial_limits = "314571 419428 629142";
static const char  buffer_reads[] = "-n net.core.rmem_max\n"
                                    "-n net.core.wmem_max\n"
                                    "-n net.ipv4.tcp_rmem\n"
                                    "-n net.ipv4.tcp_wmem\n";
static const char *buffer_keys[] = {"net.core.rmem_max", "net.core.wmem_max", "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem"};

int __wrap_sysinfo(struct sysinfo *info);
int __wrap_sysinfo(struct sysinfo *info)
{
    memset(info, 0, sizeof(*info));
    info->totalram = test_totalram;
    info->mem_unit = test_mem_unit;
    errno          = EIO;
    return test_sysinfo_status;
}

long __real_sysconf(int name);
long __wrap_sysconf(int name);
long __wrap_sysconf(int name)
{
    return name == _SC_PAGESIZE ? test_page_size : __real_sysconf(name);
}

static void captureLog(int level, const char *message, int length)
{
    if (level == LOG_LEVEL_WARN)
    {
        ++warnings;
        snprintf(last_warning, sizeof(last_warning), "%.*s", length, message);
    }
    if (strstr(message, "TCP memory limits raised from") != NULL)
    {
        verified_success = true;
    }
}

static void createFakeSysctl(void)
{
    require(mkdtemp(test_dir) != NULL, "could not create TCP tuning fixture directory");
    snprintf(log_path, sizeof(log_path), "%s/commands.log", test_dir);
    snprintf(state_path, sizeof(state_path), "%s/memory-written", test_dir);
    char script_path[PATH_MAX];
    snprintf(script_path, sizeof(script_path), "%s/sysctl", test_dir);
    FILE *script = fopen(script_path, "w");
    require(script != NULL, "could not create fake sysctl");
    fputs("#!/bin/sh\n"
          "[ \"$#\" = 2 ] || exit 64\n"
          "printf '%s\\n' \"$*\" >> \"$WW_TCP_TUNE_TEST_LOG\"\n"
          "case \"$*\" in\n"
          "  '-n net.ipv4.tcp_mem')\n"
          "    if [ -f \"$WW_TCP_TUNE_TEST_STATE\" ]; then\n"
          "      printf '%s' \"$WW_TCP_TUNE_TEST_CONFIRMED\"\n"
          "      exit \"$WW_TCP_TUNE_TEST_VERIFY_EXIT\"\n"
          "    fi\n"
          "    printf '%s' \"$WW_TCP_TUNE_TEST_INITIAL\"\n"
          "    exit \"$WW_TCP_TUNE_TEST_READ_EXIT\";;\n"
          "  '-w net.ipv4.tcp_mem='*)\n"
          "    if [ \"$WW_TCP_TUNE_TEST_WRITE_EXIT\" != 0 ]; then\n"
          "      echo 'permission denied' >&2\n"
          "      exit \"$WW_TCP_TUNE_TEST_WRITE_EXIT\"\n"
          "    fi\n"
          "    : > \"$WW_TCP_TUNE_TEST_STATE\";;\n"
          "  *)\n"
          "    key=${2%%=*}\n"
          "    case \"$key\" in\n"
          "      net.core.rmem_max) initial=$WW_TCP_TUNE_TEST_RMEM_MAX;;\n"
          "      net.core.wmem_max) initial=$WW_TCP_TUNE_TEST_WMEM_MAX;;\n"
          "      net.ipv4.tcp_rmem) initial=$WW_TCP_TUNE_TEST_TCP_RMEM;;\n"
          "      net.ipv4.tcp_wmem) initial=$WW_TCP_TUNE_TEST_TCP_WMEM;;\n"
          "      *) exit 64;;\n"
          "    esac\n"
          "    state=$WW_TCP_TUNE_TEST_STATE.$key\n"
          "    case \"$1\" in\n"
          "      -n)\n"
          "        if [ -f \"$state\" ] && [ \"$key\" != \"$WW_TCP_TUNE_TEST_BAD_READBACK_KEY\" ]; then\n"
          "          IFS= read -r value < \"$state\"\n"
          "          printf '%s\\n' \"$value\"\n"
          "        else\n"
          "          printf '%s\\n' \"$initial\"\n"
          "        fi;;\n"
          "      -w)\n"
          "        if [ \"$key\" = \"$WW_TCP_TUNE_TEST_DENIED_KEY\" ]; then\n"
          "          echo 'permission denied' >&2\n"
          "          exit 1\n"
          "        fi\n"
          "        printf '%s\\n' \"${2#*=}\" > \"$state\";;\n"
          "      *) exit 64;;\n"
          "    esac;;\n"
          "esac\n",
          script);
    require(fclose(script) == 0 && chmod(script_path, 0700) == 0, "could not prepare fake sysctl");
    /* Shell builtins only; the real host sysctl is never reachable. */
    require(setenv("PATH", test_dir, 1) == 0 && setenv("WW_TCP_TUNE_TEST_LOG", log_path, 1) == 0 &&
                setenv("WW_TCP_TUNE_TEST_STATE", state_path, 1) == 0,
            "could not install isolated sysctl fixture");
}

static void selectSetting(const char *key, const char *value)
{
    require(setenv(key, value, 1) == 0, "could not configure TCP tuning scenario");
}

static void resetScenario(void)
{
    unlink(log_path);
    unlink(state_path);
    for (size_t i = 0; i < ARRAY_SIZE(buffer_keys); ++i)
    {
        char buffer_state_path[PATH_MAX];
        snprintf(buffer_state_path, sizeof(buffer_state_path), "%s/memory-written.%s", test_dir, buffer_keys[i]);
        unlink(buffer_state_path);
    }
    warnings            = 0;
    verified_success    = false;
    last_warning[0]     = '\0';
    test_totalram       = 16UL * 1024UL * 1024UL;
    test_mem_unit       = 1024;
    test_sysinfo_status = 0;
    test_page_size      = 4096;
    selectSetting("WW_TCP_TUNE_TEST_INITIAL", initial_limits);
    selectSetting("WW_TCP_TUNE_TEST_CONFIRMED", initial_limits);
    selectSetting("WW_TCP_TUNE_TEST_READ_EXIT", "0");
    selectSetting("WW_TCP_TUNE_TEST_WRITE_EXIT", "0");
    selectSetting("WW_TCP_TUNE_TEST_VERIFY_EXIT", "0");
    selectSetting("WW_TCP_TUNE_TEST_RMEM_MAX", "16777216");
    selectSetting("WW_TCP_TUNE_TEST_WMEM_MAX", "16777217");
    selectSetting("WW_TCP_TUNE_TEST_TCP_RMEM", "4096 87380 16777216");
    selectSetting("WW_TCP_TUNE_TEST_TCP_WMEM", "4096 65536 16777217");
    selectSetting("WW_TCP_TUNE_TEST_DENIED_KEY", "");
    selectSetting("WW_TCP_TUNE_TEST_BAD_READBACK_KEY", "");
}

static void checkCommandLog(const char *expected)
{
    FILE *log = fopen(log_path, "r");
    require(log != NULL, "TCP tuning did not invoke sysctl");
    char         commands[1024] = {0};
    const size_t length         = fread(commands, 1, sizeof(commands) - 1, log);
    require(! ferror(log) && length < sizeof(commands) - 1, "could not read complete command log");
    fclose(log);
    require(strcmp(commands, expected) == 0, "incorrect TCP tuning commands, values or argument quoting");
}

static void checkCommands(const char *target, bool verify)
{
    char expected[1024] = "-n net.ipv4.tcp_mem\n";
    if (target != NULL)
    {
        size_t offset = strlen(expected);
        snprintf(expected + offset, sizeof(expected) - offset, "-w net.ipv4.tcp_mem=%s\n", target);
        if (verify)
        {
            offset = strlen(expected);
            snprintf(expected + offset, sizeof(expected) - offset, "-n net.ipv4.tcp_mem\n");
        }
    }
    const size_t offset = strlen(expected);
    snprintf(expected + offset, sizeof(expected) - offset, "%s", buffer_reads);
    checkCommandLog(expected);
}

static void testProfile(unsigned int profile)
{
    testCaseSet("TCP memory tuning is independent of RAM profile");
    resetScenario();
    selectSetting("WW_TCP_TUNE_TEST_INITIAL", "1 2 3");
    GSTATE.ram_profile = profile;
    tryTuneTcp(true);
    checkCommands(initial_limits, true);
    require(warnings == 0 && verified_success, "RAM profile changed host TCP memory tuning");
}

static void testMemoryArithmetic(void)
{
    const struct
    {
        const char   *name;
        unsigned long totalram;
        unsigned int  mem_unit;
        long          page_size;
        const char   *target;
        bool          valid;
    } cases[] = {
        {"16 GiB / 4 KiB", 16UL * 1024UL * 1024UL, 1024, 4096, "314571 419428 629142", true},
        {"16 GiB / 64 KiB", 16UL * 1024UL * 1024UL, 1024, 65536, "19659 26212 39318", true},
        {"memory unit scaling", 16UL * 1024UL, 1024UL * 1024UL, 4096, "314571 419428 629142", true},
        {"first complete ratio unit", 40UL * 4096UL, 1, 4096, "3 4 6", true},
        {"round incomplete page", 40UL * 4096UL + 4095UL, 1, 4096, "3 4 6", true},
        {"round incomplete ratio unit", 79UL * 4096UL + 4095UL, 1, 4096, "3 4 6", true},
        {"two complete ratio units", 80UL * 4096UL, 1, 4096, "6 8 12", true},
        {"too few pages", 39UL * 4096UL + 4095UL, 1, 4096, NULL, false},
        {"zero host RAM", 0, 1024, 4096, NULL, false},
        {"zero memory unit", 1024, 0, 4096, NULL, false},
        {"page query failure", 1024, 1024, -1, NULL, false},
        {"zero page size", 1024, 1024, 0, NULL, false},
#if ULONG_MAX > UINT32_MAX
        {"host byte multiplication overflow", ULONG_MAX, 2, 4096, NULL, false},
        {"maximum representable host bytes",
         ULONG_MAX,
         1,
         1,
         "1383505805528216370 1844674407370955160 2767011611056432740",
         true},
#else
        {"native signed sysctl overflow", ULONG_MAX, UINT_MAX, 4096, NULL, false},
#endif
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        testCaseSet(cases[i].name);
        resetScenario();
        selectSetting("WW_TCP_TUNE_TEST_INITIAL", "0 0 0");
        if (cases[i].target != NULL)
            selectSetting("WW_TCP_TUNE_TEST_CONFIRMED", cases[i].target);
        test_totalram  = cases[i].totalram;
        test_mem_unit  = cases[i].mem_unit;
        test_page_size = cases[i].page_size;
        tryTuneTcp(true);
        checkCommands(cases[i].target, cases[i].valid);
        require(warnings == (cases[i].valid ? 0U : 1U), "RAM arithmetic produced incorrect warnings");
        require(verified_success == cases[i].valid, "RAM arithmetic incorrectly reported verified tuning");
    }
}

static void testExistingLimits(void)
{
    const char *preserve[] = {
        "314571 419428 629142",    /* Already the target. */
        "1000000 2000000 3000000", /* All higher. */
        "314572 350000 400000",    /* Only minimum higher. */
        "1 419429 500000",         /* Only pressure higher. */
        "1 2 629143",              /* Only maximum higher. */
    };
    for (size_t i = 0; i < ARRAY_SIZE(preserve); ++i)
    {
        testCaseSet("preserve existing thresholds");
        resetScenario();
        selectSetting("WW_TCP_TUNE_TEST_INITIAL", preserve[i]);
        tryTuneTcp(true);
        checkCommands(NULL, false);
        require(warnings == 0 && ! verified_success, "preserved limits attempted tuning or emitted warnings");
    }
    resetScenario();
    selectSetting("WW_TCP_TUNE_TEST_INITIAL", "314571 419428 629141");
    tryTuneTcp(true);
    checkCommands(initial_limits, true);
    require(warnings == 0 && verified_success, "a useful increase with unchanged earlier thresholds was skipped");
}

static void testFailures(void)
{
    const char *invalid[] = {"",
                             "1",
                             "1 2",
                             "-1 2 3",
                             "+1 2 3",
                             "1 -2 3",
                             "1 2 -3",
                             "1 2 3x",
                             "1 2 3 extra",
                             "1 2 3 4",
                             "3 2 1",
                             "1 2 18446744073709551616"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        testCaseSet("malformed initial limits");
        resetScenario();
        selectSetting("WW_TCP_TUNE_TEST_INITIAL", invalid[i]);
        tryTuneTcp(true);
        checkCommands(NULL, false);
        require(warnings == 1 && ! verified_success, "invalid initial limits were not rejected");
    }
    resetScenario();
    char oversized[128];
    snprintf(oversized, sizeof(oversized), "1 2 %lu", (unsigned long) LONG_MAX + 1UL);
    selectSetting("WW_TCP_TUNE_TEST_INITIAL", oversized);
    tryTuneTcp(true);
    checkCommands(NULL, false);
    require(warnings == 1 && ! verified_success, "out-of-range native sysctl threshold was accepted");

    testCaseSet("sysctl read failure");
    resetScenario();
    selectSetting("WW_TCP_TUNE_TEST_READ_EXIT", "1");
    tryTuneTcp(true);
    checkCommands(NULL, false);
    require(warnings == 1 && ! verified_success, "read failure was not nonfatal");

    testCaseSet("host memory query failure");
    resetScenario();
    test_sysinfo_status = -1;
    tryTuneTcp(true);
    checkCommands(NULL, false);
    require(warnings == 1 && ! verified_success, "host memory query failure was not nonfatal");

    testCaseSet("write denial");
    resetScenario();
    selectSetting("WW_TCP_TUNE_TEST_INITIAL", "1 2 3");
    selectSetting("WW_TCP_TUNE_TEST_WRITE_EXIT", "1");
    tryTuneTcp(true);
    checkCommands(initial_limits, false);
    require(warnings == 1 && ! verified_success, "write denial was not nonfatal");

    const char *readbacks[] = {"0 0 0", "1 2", "314571 419428 629142"};
    for (size_t i = 0; i < ARRAY_SIZE(readbacks); ++i)
    {
        testCaseSet("readback failure or mismatch");
        resetScenario();
        selectSetting("WW_TCP_TUNE_TEST_INITIAL", "1 2 3");
        selectSetting("WW_TCP_TUNE_TEST_CONFIRMED", readbacks[i]);
        if (i == 2)
            selectSetting("WW_TCP_TUNE_TEST_VERIFY_EXIT", "1");
        tryTuneTcp(true);
        checkCommands(initial_limits, true);
        require(warnings == 1 && ! verified_success, "unverified tuning incorrectly reported success");
        if (i == 0)
            require(strstr(last_warning, "original 1 2 3, confirmed 0 0 0") != NULL,
                    "mismatched readback omitted original and confirmed thresholds");
    }

    testCaseSet("valid whitespace");
    resetScenario();
    selectSetting("WW_TCP_TUNE_TEST_INITIAL", " \t1\n 2 \t3\n");
    tryTuneTcp(true);
    checkCommands(initial_limits, true);
    require(warnings == 0 && verified_success, "valid whitespace-separated limits were rejected");
}

static void testSpliceDisabled(void)
{
    testCaseSet("disabled splice skips TCP memory tuning");
    resetScenario();
    selectSetting("WW_TCP_TUNE_TEST_READ_EXIT", "1");
    tryTuneTcp(false);

    checkCommandLog(buffer_reads);
    require(warnings == 0 && ! verified_success, "disabled splice ran TCP memory tuning");
}

static void testSocketBufferLimits(void)
{
    testCaseSet("raise all socket-buffer maxima below 16 MiB with splice disabled");
    resetScenario();
    selectSetting("WW_TCP_TUNE_TEST_RMEM_MAX", "16777215");
    selectSetting("WW_TCP_TUNE_TEST_WMEM_MAX", "212992");
    selectSetting("WW_TCP_TUNE_TEST_TCP_RMEM", "4096\t87380\t16777215");
    /* The third field determines eligibility even if the current default is higher. */
    selectSetting("WW_TCP_TUNE_TEST_TCP_WMEM", "4096 16777216 4194304");
    tryTuneTcp(false);
    checkCommandLog("-n net.core.rmem_max\n"
                    "-w net.core.rmem_max=16777216\n"
                    "-n net.core.rmem_max\n"
                    "-n net.core.wmem_max\n"
                    "-w net.core.wmem_max=16777216\n"
                    "-n net.core.wmem_max\n"
                    "-n net.ipv4.tcp_rmem\n"
                    "-w net.ipv4.tcp_rmem=4096 8388608 16777216\n"
                    "-n net.ipv4.tcp_rmem\n"
                    "-n net.ipv4.tcp_wmem\n"
                    "-w net.ipv4.tcp_wmem=4096 8388608 16777216\n"
                    "-n net.ipv4.tcp_wmem\n");
    require(warnings == 0, "successful socket-buffer tuning emitted warnings");
}

static void testSocketBufferFailures(void)
{
    testCaseSet("socket-buffer tuning continues after mismatched readback, write denial and malformed settings");
    resetScenario();
    selectSetting("WW_TCP_TUNE_TEST_RMEM_MAX", "212992");
    selectSetting("WW_TCP_TUNE_TEST_WMEM_MAX", "212992");
    selectSetting("WW_TCP_TUNE_TEST_TCP_RMEM", "4096 87380 bad");
    selectSetting("WW_TCP_TUNE_TEST_TCP_WMEM", "4096 65536 4194304");
    selectSetting("WW_TCP_TUNE_TEST_BAD_READBACK_KEY", "net.core.rmem_max");
    selectSetting("WW_TCP_TUNE_TEST_DENIED_KEY", "net.core.wmem_max");
    tryTuneTcp(false);
    checkCommandLog("-n net.core.rmem_max\n"
                    "-w net.core.rmem_max=16777216\n"
                    "-n net.core.rmem_max\n"
                    "-n net.core.wmem_max\n"
                    "-w net.core.wmem_max=16777216\n"
                    "-n net.ipv4.tcp_rmem\n"
                    "-n net.ipv4.tcp_wmem\n"
                    "-w net.ipv4.tcp_wmem=4096 8388608 16777216\n"
                    "-n net.ipv4.tcp_wmem\n");
    require(warnings == 3, "incorrect warning count for socket-buffer tuning failures");
}

int main(void)
{
    testCaseSet("os_helpers_tcp_tune_test");
    createFakeSysctl();
    logger_t *logger = createCoreLogger(NULL, false);
    require(logger != NULL, "failed to create core logger");
    loggerSetHandler(logger, captureLog);

    testProfile(kRamProfileS1Memory);
    testProfile(kRamProfileS2Memory);
    testProfile(kRamProfileM1Memory);
    testProfile(kRamProfileM2Memory);
    testProfile(kRamProfileL1Memory);
    testProfile(kRamProfileL2Memory);
    testMemoryArithmetic();
    testExistingLimits();
    testFailures();
    testSpliceDisabled();
    testSocketBufferLimits();
    testSocketBufferFailures();

    char script_path[PATH_MAX];
    snprintf(script_path, sizeof(script_path), "%s/sysctl", test_dir);
    require(unlink(script_path) == 0, "could not remove fake sysctl");
    resetScenario();
    tryTuneTcp(true);
    require(warnings > 0 && access(log_path, F_OK) != 0, "missing sysctl was not a nonfatal best-effort failure");
    coreloggerDestroy();
    rmdir(test_dir);
    return 0;
}
