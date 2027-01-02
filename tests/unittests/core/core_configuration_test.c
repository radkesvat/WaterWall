/*
 * Covers: core configuration; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Real implementation entry points with the explicit substituted OS/allocation/timer boundary
 * shown below.
 * Cases: Normal and restricted core parsing, kill-switch opt-in, startup options, logging,
 * TCP receive budget and lwIP capacity.
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.core_configuration_unit
 */
#include "config_policy.h"
#include "core_settings.h"
#include "core_settings_preflight.h"
#include "global_state.h"
#include "lwip/engine.h"
#include "startup.h"
#include "startup_options.h"
#include "wlibc.h"
#include <stdio.h>
#include <string.h>

#ifdef OS_LINUX
int  __wrap_get_nprocs(void);
long __wrap_sysconf(int name);
long __real_sysconf(int name);

/* Model a machine with 16 configured logical CPUs, only three online. */
int __wrap_get_nprocs(void)
{
    return 3;
}

long __wrap_sysconf(int name)
{
    if (name == _SC_NPROCESSORS_CONF)
    {
        return 16;
    }
    return __real_sysconf(name);
}
#endif

/* Suite-owned return 1 preserves its original failure boundary. */

#include "test_assert.h"

#define CHECK(x)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (! TEST_CHECK(x, "requirement failed"))                                                                     \
        {                                                                                                              \
            return 1;                                                                                                  \
        }                                                                                                              \
    } while (0)

static bool testParseWithKillSwitch(const char *json, bool connected)
{
    ww_startup_context_t ctx = {0};
    wwStartupContextBegin(&ctx);
    bool ok = parseCoreSettings(json, strlen(json), connected);
    wwStartupContextEnd(&ctx);
    return ok;
}

static bool testParse(const char *json)
{
    return testParseWithKillSwitch(json, false);
}

static int testKillSwitchSetting(void)
{
    const char *enabled  = "{\"configs\":[\"other.json\",\"nodes.json\"],\"windows-kill-switch\":true}";
    const char *disabled = "{\"configs\":[\"nodes.json\"],\"windows-kill-switch\":false}";
    const char *absent   = "{\"configs\":[\"nodes.json\"]}";

    CHECK(testParseWithKillSwitch(enabled, true));
    CHECK(vec_config_path_t_size(&getCoreSettings()->config_paths) == 2);
    destroyCoreSettings();
    CHECK(! testParse(enabled));
    destroyCoreSettings();
    CHECK(testParse(disabled));
    destroyCoreSettings();
    CHECK(! testParseWithKillSwitch(disabled, true));
    destroyCoreSettings();
    CHECK(testParse(absent));
    destroyCoreSettings();
    CHECK(! testParseWithKillSwitch(absent, true));
    destroyCoreSettings();

    const char *invalid[] = {
        "{\"configs\":[\"n\"],\"windows-kill-switch\":null}",
        "{\"configs\":[\"n\"],\"windows-kill-switch\":1}",
        "{\"configs\":[\"n\"],\"windows-kill-switch\":\"true\"}",
        "{\"configs\":[\"n\"],\"windows-kill-switch\":[]}",
        "{\"configs\":[\"n\"],\"windows-kill-switch\":{\"config\":\"n\"}}",
        "{\"configs\":[\"n\"],\"windows-kill-switch\":false,\"windows-kill-switch\":true}",
        "{\"configs\":[\"n\"],\"windows-kill-switch\":true,\"windows-kill-switc\\u0068\":false}",
        "{\"configs\":[\"n\"],\"windows-kill-switch\":true} trailing",
        "{\"configs\":[\"n\"],\"windows-kill-switch\":false} trailing",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        CHECK(! testParse(invalid[i]));
        destroyCoreSettings();
        CHECK(! testParseWithKillSwitch(invalid[i], true));
        destroyCoreSettings();
    }
    return 0;
}

static int testStartupOptions(void)
{
    char program[]       = "Waterwall";
    char verbose[]       = "--verbose";
    char config[]        = "--config:custom.json";
    char restricted[]    = "--restricted-config";
    char stdin_arg[]     = "--config:stdin";
    char version_arg[]   = "--version";
    char short_version[] = "-v";
    const struct
    {
        int         argc;
        char       *argv[5];
        bool        verbose;
        bool        restricted;
        const char *core_input;
    } cases[] = {
        {1, {program, NULL}, false, false, NULL},
        {2, {program, verbose, NULL}, true, false, NULL},
        {3, {program, verbose, config, NULL}, true, false, "custom.json"},
        {3, {program, config, verbose, NULL}, true, false, "custom.json"},
        {4, {program, verbose, restricted, stdin_arg, NULL}, true, true, "stdin"},
    };
    waterwall_startup_options_t options = {0};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        CHECK(waterwallStartupOptionsParse(cases[i].argc, cases[i].argv, &options) == kWaterwallStartupArgumentsRun);
        CHECK(options.verbose == cases[i].verbose && options.restricted_config == cases[i].restricted);
        if (cases[i].core_input != NULL)
        {
            CHECK(strcmp(options.core_json_input, cases[i].core_input) == 0);
            CHECK(options.core_json_from_stdin == (strcmp(cases[i].core_input, "stdin") == 0));
        }
    }
    CHECK(waterwallStartupOptionsParse(cases[0].argc, cases[0].argv, &options) == kWaterwallStartupArgumentsRun);
    CHECK(! options.verbose && ! options.restricted_config);

    char aliases[][sizeof("--debug-log")] = {
        "--verbose", "--log", "-log", "-verbose", "--showlog", "-showlog", "--debug-log"};
    for (size_t i = 0; i < ARRAY_SIZE(aliases); ++i)
    {
        char *arguments[] = {program, aliases[i], config, NULL};
        CHECK(waterwallStartupOptionsParse(3, arguments, &options) == kWaterwallStartupArgumentsRun);
        CHECK(options.verbose && strcmp(options.core_json_input, "custom.json") == 0);
        char *duplicate[] = {program, verbose, aliases[i], NULL};
        CHECK(waterwallStartupOptionsParse(3, duplicate, &options) == kWaterwallStartupArgumentsExitFailure);
        char *version_verbose[] = {program, version_arg, aliases[i], NULL};
        CHECK(waterwallStartupOptionsParse(3, version_verbose, &options) == kWaterwallStartupArgumentsExitFailure);
    }
    char *version[] = {program, short_version, NULL};
    CHECK(waterwallStartupOptionsParse(2, version, &options) == kWaterwallStartupArgumentsExitSuccess);
    return 0;
}

static int testVerboseLogging(void)
{
    const char *json = "{\"configs\":[\"nodes.json\"],\"misc\":{\"workers\":1},\"log\":{\"path\":\"logs/\","
                       "\"internal\":{\"loglevel\":\"SILENT\",\"console\":false,\"file\":\"\"},"
                       "\"core\":{\"loglevel\":\"WARN\",\"console\":false,\"file\":\"core.log\"},"
                       "\"network\":{\"loglevel\":\"ERROR\",\"console\":false,\"file\":\"network.log\"},"
                       "\"dns\":{\"loglevel\":\"DEBUG\",\"console\":false,\"file\":\"dns.log\"}}}";
    CHECK(testParse(json));
    struct core_settings_s *settings = getCoreSettings();
    CHECK(strcmp(settings->internal_log_level, "SILENT") == 0 && ! settings->internal_log_console);
    CHECK(strcmp(settings->core_log_level, "WARN") == 0 && ! settings->core_log_console);
    CHECK(strcmp(settings->network_log_level, "ERROR") == 0 && ! settings->network_log_console);
    CHECK(strcmp(settings->dns_log_level, "DEBUG") == 0 && ! settings->dns_log_console);

    enableCoreSettingsVerboseLogging();
    CHECK(strcmp(settings->internal_log_level, "VERBOSE") == 0 && settings->internal_log_console);
    CHECK(strcmp(settings->core_log_level, "VERBOSE") == 0 && settings->core_log_console);
    CHECK(strcmp(settings->network_log_level, "VERBOSE") == 0 && settings->network_log_console);
    CHECK(strcmp(settings->dns_log_level, "VERBOSE") == 0 && settings->dns_log_console);
    CHECK(strcmp(settings->internal_log_file_fullpath, "logs/") == 0);
    CHECK(strcmp(settings->core_log_file_fullpath, "logs/core.log") == 0);
    CHECK(strcmp(settings->network_log_file_fullpath, "logs/network.log") == 0);
    CHECK(strcmp(settings->dns_log_file_fullpath, "logs/dns.log") == 0);
    destroyCoreSettings();
    return 0;
}

static bool testPreflight(const char *text)
{
    cJSON *json = cJSON_Parse(text);
    if (! json)
        return false;
    bool valid = waterwallValidateProtectedCore(json);
    cJSON_Delete(json);
    return valid;
}

static int testProfileDefaults(void)
{
    const struct
    {
        const char *profile;
        uint32_t    receive_mib;
        uint32_t    memory_mib;
        uint32_t    ooseq_pbufs;
        uint32_t    timeout_ms;
    } profiles[] = {
        {"0", 2, 512, 32, 60000},
        {"1", 2, 512, 32, 60000},
        {"2", 8, 512, 32, 90000},
        {"3", 16, 512, 32, 150000},
        {"4", 64, 512, 64, 240000},
        {"5", 256, 1024, 64, 390000},
        {"6", 512, 2048, 64, 600000},
        {"\"minimal\"", 2, 512, 32, 60000},
        {"\"ultralow\"", 2, 512, 32, 60000},
        {"\"client\"", 16, 512, 32, 150000},
        {"\"client-larger\"", 64, 512, 64, 240000},
        {"\"server\"", 512, 2048, 64, 600000},
    };
    for (size_t i = 0; i < ARRAY_SIZE(profiles); ++i)
    {
        char      json[128];
        const int length = snprintf(
            json, sizeof(json), "{\"configs\":[\"nodes.json\"],\"misc\":{\"ram-profile\":%s}}", profiles[i].profile);
        CHECK(length > 0 && (size_t) length < sizeof(json));
        CHECK(testParse(json) && testPreflight(json));
        const struct core_settings_s *settings = getCoreSettings();
        CHECK(settings->tcp_stack_receive_budget == profiles[i].receive_mib * 1024U * 1024U);
        CHECK(settings->lwip_capacity.memory_budget == profiles[i].memory_mib * 1024ULL * 1024ULL);
        CHECK(settings->lwip_ooseq_pbufs == profiles[i].ooseq_pbufs);
        CHECK(settings->line_close_timeout_ms == 0);
        CHECK(globalstateLineCloseTimeoutMS(settings->ram_profile, settings->line_close_timeout_ms) ==
              profiles[i].timeout_ms);
        destroyCoreSettings();
    }
    return 0;
}

static int testLineCloseTimeout(void)
{
    const char *defaults[] = {
        "{\"configs\":[\"n\"]}", "{\"configs\":[\"n\"],\"misc\":{}}", "{\"configs\":[\"n\"],\"misc\":{\"workers\":2}}"};
    for (size_t i = 0; i < ARRAY_SIZE(defaults); ++i)
    {
        CHECK(testPreflight(defaults[i]) && testParse(defaults[i]));
        const struct core_settings_s *settings = getCoreSettings();
        CHECK(! settings->line_close_timeout_ms && settings->ram_profile == kRamProfileL2Memory &&
              globalstateLineCloseTimeoutMS(settings->ram_profile, settings->line_close_timeout_ms) == 600000);
        destroyCoreSettings();
    }

    char           json[192];
    const uint32_t overrides[] = {1, 120000, 600001, UINT32_MAX};
    const char    *formats[]   = {"\"line-close-timeout-ms\":%u",
                                  "\"ram-profile\":\"minimal\",\"line-close-timeout-ms\":%u",
                                  "\"line-close-timeout-ms\":%u,\"ram-profile\":0"};
    for (size_t i = 0; i < ARRAY_SIZE(overrides); ++i)
    {
        for (size_t order = 0; order < ARRAY_SIZE(formats); ++order)
        {
            char misc[96];
            int  length = snprintf(misc, sizeof(misc), formats[order], (unsigned) overrides[i]);
            CHECK(length > 0 && (size_t) length < sizeof(misc));
            length = snprintf(json, sizeof(json), "{\"configs\":[\"n\"],\"misc\":{%s}}", misc);
            CHECK(length > 0 && (size_t) length < sizeof(json));
            CHECK(testParse(json) && testPreflight(json));
            const struct core_settings_s *settings = getCoreSettings();
            CHECK(settings->line_close_timeout_ms == overrides[i]);
            CHECK(globalstateLineCloseTimeoutMS(settings->ram_profile, settings->line_close_timeout_ms) ==
                  overrides[i]);
            CHECK(settings->tcp_stack_receive_budget == (order ? 2U : 512U) * 1024U * 1024U);
            CHECK(settings->lwip_ooseq_pbufs == (order ? 32U : 64U));
            destroyCoreSettings();
        }
    }

    const char *invalid[] = {
        "0", "-1", "4294967296", "1.0", "1.5", "123e0", "1e3", "\"120000\"", "true", "false", "null", "[]", "{}"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        int length =
            snprintf(json, sizeof(json), "{\"configs\":[\"n\"],\"misc\":{\"line-close-timeout-ms\":%s}}", invalid[i]);
        CHECK(length > 0 && (size_t) length < sizeof(json));
        CHECK(! testParse(json) && ! testPreflight(json));
        destroyCoreSettings();
    }
    return 0;
}

static int testTcpStackReceiveBudget(void)
{
    const uint32_t server_budget = 512U * 1024U * 1024U;
    const struct
    {
        const char *json;
        uint32_t    budget;
    } valid[] = {
        {"{\"configs\":[\"nodes.json\"]}", server_budget},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{}}", server_budget},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"workers\":1}}", server_budget},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-stack-receive-budget\":0,\"ram-profile\":\"minimal\"}}", 0},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-stack-receive-budget\":65536}}", 65536},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-stack-receive-budget\":524288}}", 524288},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-stack-receive-budget\":16777216}}", 16777216},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"ram-profile\":\"client\",\"tcp-stack-receive-budget\":1073741824}}",
         1073741824},
    };
    for (size_t i = 0; i < ARRAY_SIZE(valid); ++i)
    {
        CHECK(testParse(valid[i].json));
        CHECK(getCoreSettings()->tcp_stack_receive_budget == valid[i].budget);
        destroyCoreSettings();
    }

    const char *invalid[] = {"null",
                             "true",
                             "false",
                             "\"0\"",
                             "\"65536\"",
                             "[]",
                             "{}",
                             "-1",
                             "-65536",
                             "1",
                             "65535",
                             "65536.5",
                             "1073741824.5",
                             "1073741825",
                             "4294967295",
                             "4294967296",
                             "1e100",
                             "1e999"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        char      json[160];
        const int length = snprintf(json,
                                    sizeof(json),
                                    "{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-stack-receive-budget\":%s}}",
                                    invalid[i]);
        CHECK(length > 0 && (size_t) length < sizeof(json));
        CHECK(! testParse(json));
        destroyCoreSettings();
        CHECK(getCoreSettings() == NULL);
    }
    return 0;
}

static int testLwipOoseqPbufs(void)
{
    const struct
    {
        const char *json;
        uint32_t    limit;
    } valid[] = {
        {"{\"configs\":[\"nodes.json\"]}", 64},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{}}", 64},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"workers\":1}}", 64},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"ram-profile\":\"client-larger\",\"lwip-max-ooseq-pbufs\":1}}", 1},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"ram-profile\":\"minimal\",\"lwip-max-ooseq-pbufs\":256}}", 256},
    };
    for (size_t i = 0; i < ARRAY_SIZE(valid); ++i)
    {
        CHECK(testParse(valid[i].json));
        CHECK(getCoreSettings()->lwip_ooseq_pbufs == valid[i].limit);
        destroyCoreSettings();
    }

    const char *invalid[] = {
        "null", "true", "\"32\"", "[]", "{}", "0", "-1", "32.5", "257", "65535", "65536", "4294967296", "1e999"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        char      json[160];
        const int length = snprintf(
            json, sizeof(json), "{\"configs\":[\"nodes.json\"],\"misc\":{\"lwip-max-ooseq-pbufs\":%s}}", invalid[i]);
        CHECK(length > 0 && (size_t) length < sizeof(json));
        CHECK(! testParse(json));
        destroyCoreSettings();
        CHECK(getCoreSettings() == NULL);
    }
    return 0;
}

static int testLwipCapacity(void)
{
    const uint64_t server_budget = UINT64_C(2147483648);
    const struct
    {
        const char *json;
        uint64_t    memory_budget;
    } cases[] = {
        {"{\"configs\":[\"nodes.json\"]}", server_budget},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{}}", server_budget},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"workers\":1,\"ram-profile\":\"minimal\"}}", UINT64_C(536870912)},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"ram-profile\":5,\"lwip-memory-budget\":2147483648}}",
         UINT64_C(2147483648)},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"lwip-memory-budget\":536870912,\"ram-profile\":6}}",
         UINT64_C(536870912)},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        CHECK(testPreflight(cases[i].json) && testParse(cases[i].json));
        const ww_lwip_capacity_config_t *capacity = &getCoreSettings()->lwip_capacity;
        CHECK(capacity->memory_budget == cases[i].memory_budget);
        CHECK(capacity->tcp_flows == WW_LWIP_DEFAULT_TCP_FLOWS);
        CHECK(capacity->udp_flows == WW_LWIP_DEFAULT_UDP_FLOWS);
        CHECK(capacity->tcp_listeners == WW_LWIP_DEFAULT_TCP_LISTENERS);
        CHECK(capacity->tcp_segments == WW_LWIP_DEFAULT_TCP_SEGMENTS);
        CHECK(capacity->rx_wrappers == WW_LWIP_DEFAULT_RX_WRAPPERS);
        destroyCoreSettings();
    }

    CHECK(testParse("{\"configs\":[\"nodes.json\"],\"misc\":{\"lwip-memory-budget\":1073741824,"
                    "\"lwip-max-tcp-flows\":100000,\"lwip-max-udp-flows\":200000,"
                    "\"lwip-max-tcp-listeners\":1025,\"lwip-max-tcp-segments\":5000000,"
                    "\"lwip-max-rx-wrappers\":300000,\"tcp-stack-receive-budget\":0}}"));
    const ww_lwip_capacity_config_t *capacity = &getCoreSettings()->lwip_capacity;
    CHECK(capacity->memory_budget == UINT64_C(1073741824));
    CHECK(capacity->tcp_flows == 100000 && capacity->udp_flows == 200000);
    CHECK(capacity->tcp_listeners == 1025 && capacity->tcp_segments == 5000000 && capacity->rx_wrappers == 300000);
    CHECK(getCoreSettings()->tcp_stack_receive_budget == 0);
    destroyCoreSettings();

    const uint64_t max_memory_budget = (uint64_t) SIZE_MAX > INT64_MAX ? INT64_MAX : (uint64_t) SIZE_MAX;
    const uint64_t budgets[]         = {
        WW_LWIP_MIN_MEMORY_BUDGET,
        UINT64_C(1073741825),
#if SIZE_MAX > UINT32_MAX
        UINT64_C(9007199254740993), /* Plain JSON integer above double's exact range. */
#endif
        max_memory_budget,
    };
    for (size_t i = 0; i < ARRAY_SIZE(budgets); ++i)
    {
        char      json[160];
        const int length = snprintf(json,
                                    sizeof(json),
                                    "{\"configs\":[\"nodes.json\"],\"misc\":{\"lwip-memory-budget\":%llu}}",
                                    (unsigned long long) budgets[i]);
        CHECK(length > 0 && (size_t) length < sizeof(json));
        CHECK(testParse(json));
        CHECK(getCoreSettings()->lwip_capacity.memory_budget == budgets[i]);
        CHECK(getCoreSettings()->lwip_capacity.tcp_flows == WW_LWIP_DEFAULT_TCP_FLOWS);
        CHECK(getCoreSettings()->tcp_stack_receive_budget == WW_LWIP_DEFAULT_RECEIVE_BUDGET);
        destroyCoreSettings();
    }

    const char    *keys[]           = {"lwip-max-tcp-flows",
                                       "lwip-max-udp-flows",
                                       "lwip-max-tcp-listeners",
                                       "lwip-max-tcp-segments",
                                       "lwip-max-rx-wrappers"};
    const uint32_t default_limits[] = {WW_LWIP_DEFAULT_TCP_FLOWS,
                                       WW_LWIP_DEFAULT_UDP_FLOWS,
                                       WW_LWIP_DEFAULT_TCP_LISTENERS,
                                       WW_LWIP_DEFAULT_TCP_SEGMENTS,
                                       WW_LWIP_DEFAULT_RX_WRAPPERS};
    const uint32_t valid_limits[]   = {1, 65536, UINT32_MAX};
    for (size_t key = 0; key < ARRAY_SIZE(keys); ++key)
    {
        for (size_t i = 0; i < ARRAY_SIZE(valid_limits); ++i)
        {
            char      json[160];
            const int length = snprintf(json,
                                        sizeof(json),
                                        "{\"configs\":[\"nodes.json\"],\"misc\":{\"%s\":%llu}}",
                                        keys[key],
                                        (unsigned long long) valid_limits[i]);
            CHECK(length > 0 && (size_t) length < sizeof(json));
            CHECK(testParse(json));
            capacity                = &getCoreSettings()->lwip_capacity;
            const uint32_t actual[] = {capacity->tcp_flows,
                                       capacity->udp_flows,
                                       capacity->tcp_listeners,
                                       capacity->tcp_segments,
                                       capacity->rx_wrappers};
            for (size_t j = 0; j < ARRAY_SIZE(actual); ++j)
            {
                CHECK(actual[j] == (j == key ? valid_limits[i] : default_limits[j]));
            }
            CHECK(capacity->memory_budget == server_budget);
            destroyCoreSettings();
        }
    }

    const char *invalid_limits[] = {"null",
                                    "true",
                                    "false",
                                    "\"65536\"",
                                    "[]",
                                    "{}",
                                    "-1",
                                    "0",
                                    "1.5",
                                    "4294967295.5",
                                    "4294967296",
                                    "1e100",
                                    "1e999"};
    for (size_t key = 0; key < ARRAY_SIZE(keys); ++key)
    {
        for (size_t i = 0; i < ARRAY_SIZE(invalid_limits); ++i)
        {
            char      json[160];
            const int length = snprintf(json,
                                        sizeof(json),
                                        "{\"configs\":[\"nodes.json\"],\"misc\":{\"%s\":%s}}",
                                        keys[key],
                                        invalid_limits[i]);
            CHECK(length > 0 && (size_t) length < sizeof(json));
            CHECK(! testParse(json));
            destroyCoreSettings();
            CHECK(getCoreSettings() == NULL);
        }
    }

    const char *invalid_budgets[] = {
        "null",
        "true",
        "false",
        "\"1048576\"",
        "[]",
        "{}",
        "-1",
        "0",
        "1",
        "1048575",
        "1048576.5",
        "9223372036854775807.5",
        "9223372036854775808",
        "18446744073709551615",
        "1e100",
        "1e999",
#if SIZE_MAX <= UINT32_MAX
        "4294967296",
#endif
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid_budgets); ++i)
    {
        char      json[160];
        const int length = snprintf(json,
                                    sizeof(json),
                                    "{\"configs\":[\"nodes.json\"],\"misc\":{\"lwip-memory-budget\":%s}}",
                                    invalid_budgets[i]);
        CHECK(length > 0 && (size_t) length < sizeof(json));
        CHECK(! testParse(json));
        destroyCoreSettings();
        CHECK(getCoreSettings() == NULL);
    }
    return 0;
}

int main(void)
{
    testCaseSet("core_configuration_test");
    initWLibc();
    CHECK(testStartupOptions() == 0);
    CHECK(testKillSwitchSetting() == 0);
    CHECK(testVerboseLogging() == 0);
    CHECK(testProfileDefaults() == 0);
    CHECK(testLineCloseTimeout() == 0);
    CHECK(testTcpStackReceiveBudget() == 0);
    CHECK(testLwipCapacity() == 0);
    CHECK(testLwipOoseqPbufs() == 0);

    const char *valid = "{\"configs\":[\"nodes.json\"],\"misc\":{\"workers\":2},"
                        "\"dns\":{\"domains\":[\"example.test\"],\"servers\":\"127.0.0.1\"}}";
    CHECK(testParse(valid));
    struct core_settings_s *settings = getCoreSettings();
    CHECK(settings != NULL && settings == getCoreSettings());
    CHECK(settings->workers_count == 2 && settings->mtu_size == 1500);
    CHECK(settings->splice_enabled);
    CHECK(settings->dns_options.timeout_ms == 1000);
    CHECK(settings->dns_options.ndomains == 1);
    CHECK(strcmp(settings->dns_options.domains[0], "example.test") == 0);
    CHECK(strcmp(settings->config_paths.data[0], "nodes.json") == 0);
    destroyCoreSettings();
    CHECK(getCoreSettings() == NULL);
    destroyCoreSettings();
#ifdef OS_LINUX
    const struct
    {
        const char  *json;
        unsigned int workers;
    } worker_cases[] = {
        {"{\"configs\":[\"nodes.json\"]}", 3},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{}}", 3},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"workers\":0}}", 3},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"workers\":-1}}", 3},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"workers\":5}}", 5},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"workers\":300}}", 254},
    };
    for (size_t i = 0; i < sizeof(worker_cases) / sizeof(worker_cases[0]); ++i)
    {
        CHECK(testParse(worker_cases[i].json));
        CHECK(getCoreSettings()->workers_count == worker_cases[i].workers);
        destroyCoreSettings();
    }
#endif
    const struct
    {
        const char *json;
        bool        splice_enabled;
    } splice_cases[] = {
        {"{\"configs\":[\"nodes.json\"]}", true},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{}}", true},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"workers\":1}}", true},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"splice\":true}}", true},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"splice\":false}}", false},
    };
    for (size_t i = 0; i < sizeof(splice_cases) / sizeof(splice_cases[0]); ++i)
    {
        CHECK(testParse(splice_cases[i].json));
        CHECK(getCoreSettings()->splice_enabled == splice_cases[i].splice_enabled);
        destroyCoreSettings();
    }
#if defined(OS_LINUX) && ! defined(OS_ANDROID) && ! defined(OS_CYGWIN)
    const bool default_tcp_tune = true;
#else
    const bool default_tcp_tune = false;
#endif
    const struct
    {
        const char *json;
        bool        enabled;
    } tcp_tune_cases[] = {
        {"{\"configs\":[\"nodes.json\"]}", default_tcp_tune},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{}}", default_tcp_tune},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"workers\":1}}", default_tcp_tune},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"splice\":false}}", default_tcp_tune},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-tune\":true}}", true},
        {"{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-tune\":false}}", false},
    };
    for (size_t i = 0; i < ARRAY_SIZE(tcp_tune_cases); ++i)
    {
        CHECK(testParse(tcp_tune_cases[i].json));
        CHECK(getCoreSettings()->tcp_tune_enabled == tcp_tune_cases[i].enabled);
        destroyCoreSettings();
    }
    const char *invalid[] = {"{",
                             "{\"configs\":[]}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"workers\":4.5}}",
                             "{\"configs\":[\"nodes.json\"],\"dns\":{\"domains\":[\"ok\",1]}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"mtu\":67}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"splice\":null}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"splice\":0}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"splice\":1}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"splice\":\"false\"}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"splice\":[]}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"splice\":{}}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-tune\":null}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-tune\":0}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-tune\":1}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-tune\":\"false\"}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-tune\":[]}}",
                             "{\"configs\":[\"nodes.json\"],\"misc\":{\"tcp-tune\":{}}}"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
    {
        CHECK(! testParse(invalid[i]));
        destroyCoreSettings();
        CHECK(getCoreSettings() == NULL);
    }
    CHECK(testParse(valid));
    destroyCoreSettings();
    configPolicyRestrict();
    CHECK(testKillSwitchSetting() == 0);
    const char           embedded_nul[] = "{}\0hidden";
    ww_startup_context_t ctx            = {0};
    wwStartupContextBegin(&ctx);
    CHECK(! parseCoreSettings(embedded_nul, sizeof(embedded_nul) - 1, false));
    wwStartupContextEnd(&ctx);
    destroyCoreSettings();
    return 0;
}
