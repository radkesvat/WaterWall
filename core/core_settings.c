#include "core_settings.h"
#include "lwip/engine.h"
#ifdef WATERWALL_CORE_SETTINGS_PREFLIGHT
#include "core_settings_preflight.h"
#include "utils/json_primitive.h"

#include <stdio.h>
#include <stdlib.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

/* The standalone launcher shares the parser without linking the runtime.
 * Its temporary parsed settings use the same CRT as its cJSON object tree. */
static bool validation_failed;

static void *preflightAllocate(size_t size, bool zeroed)
{
    void *value = zeroed ? calloc(1, size) : malloc(size);
    if (value == NULL)
        abort();
    return value;
}

static char *preflightDuplicate(const char *value)
{
    size_t size = strlen(value) + 1;
    char  *copy = preflightAllocate(size, false);
    memcpy(copy, value, size);
    return copy;
}

static int getNCPU(void)
{
#ifdef _WIN32
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    return (int) info.dwNumberOfProcessors;
#else
    return (int) sysconf(_SC_NPROCESSORS_ONLN);
#endif
}

#define memoryAllocate(size)         preflightAllocate(size, false)
#define memoryAllocateZero(size)     preflightAllocate(size, true)
#define memoryFree                   free
#define memoryCopy                   memcpy
#define memoryZero(ptr, size)        memset(ptr, 0, size)
#define stringCompare                strcmp
#define stringDuplicate              preflightDuplicate
#define stringLength                 strlen
#define printError(...)              fprintf(stderr, __VA_ARGS__)
#define startupFailureRecord(status) (validation_failed = true)
#define startupFailurePending()      validation_failed
#define ARRAY_SIZE(a)                (sizeof(a) / sizeof(*(a)))

/* These values are only used as valid nonzero parse destinations here. The
 * runtime parser uses the actual values from its pool configuration. */
enum
{
    kRamProfileS1Memory = 1,
    kRamProfileS2Memory,
    kRamProfileM1Memory,
    kRamProfileM2Memory,
    kRamProfileL1Memory,
    kRamProfileL2Memory
};
#else
#include "kill_switch_config.h"
#include "node_builder/config_policy.h"
#include "wplatform.h"
#include "wwapi.h"
#endif

// Default logging configurations
#define DEFAULT_INTERNAL_LOG_LEVEL      "INFO"
#define DEFAULT_INTERNAL_LOG_FILE       "internal.log"
#define DEFAULT_INTERNAL_ENABLE_CONSOLE true
#define DEFAULT_CORE_LOG_LEVEL          "INFO"
#define DEFAULT_CORE_LOG_FILE           "core.log"
#define DEFAULT_CORE_ENABLE_CONSOLE     true
#define DEFAULT_NETWORK_LOG_LEVEL       "INFO"
#define DEFAULT_NETWORK_LOG_FILE        "network.log"
#define DEFAULT_NETWORK_ENABLE_CONSOLE  true
#define DEFAULT_DNS_LOG_LEVEL           "INFO"
#define DEFAULT_DNS_LOG_FILE            "dns.log"
#define DEFAULT_DNS_ENABLE_CONSOLE      true
#define DEFAULT_RAM_PROFILE             kRamProfileServer
#define DEFAULT_SPLICE                  true

#if defined(OS_LINUX) && ! defined(OS_ANDROID) && ! defined(OS_CYGWIN)
#define DEFAULT_TRY_ENABLING_BBR true
#define DEFAULT_TCP_TUNE         true
#else
#define DEFAULT_TRY_ENABLING_BBR false
#define DEFAULT_TCP_TUNE         false
#endif

#define DEFAULT_MTU_PROFILE 1500

/*
 * The MTU range every node may assume.
 *
 * The upper bound is what the uint16_t field can hold, so the value a node reads
 * is always the value that was configured. The lower bound is RFC 791's minimum
 * IPv4 MTU: nodes hand this straight to an lwIP netif, and lwIP sizes fragments
 * as `(mtu - IP_HLEN) / 8`, which is zero below 28 and would make ip4_frag() spin
 * without progress while holding the global core lock.
 */
#define MIN_MTU_PROFILE 68
#define MAX_MTU_PROFILE 65535

#define MIN_TCP_STACK_RECEIVE_BUDGET (64U * 1024U)
#define MAX_TCP_STACK_RECEIVE_BUDGET (1024U * 1024U * 1024U)

/*
 * Legacy numeric ram-profile aliases. 0 and 1 both mean the smallest profile,
 * which predates the named forms and is kept working deliberately.
 */
#define MIN_RAM_PROFILE_INDEX 0
#define MAX_RAM_PROFILE_INDEX 6

enum settings_ram_profiles
{
    kRamProfileServer        = kRamProfileL2Memory,
    kRamProfileClientGeneric = kRamProfileM1Memory,
    kRamProfileClientLarger  = kRamProfileM2Memory,
    kRamProfileMinimal       = kRamProfileS1Memory,
};

#define DEFAULT_LIBS_PATH "libs/"
#define DEFAULT_LOG_PATH  "log/"

static struct core_settings_s *settings = NULL;

static void initCoreSettings(void)
{
    assert(settings == NULL);

    settings = memoryAllocateZero(sizeof(struct core_settings_s));

    /*
     * Seeded here rather than only in the misc parser.
     *
     * parseMiscPartOfJson() has two branches and only the one that sees a
     * non-empty object assigned these. An omitted or empty "misc" block left both
     * at the zero-allocation's zero, and neither is a usable value: a zero MTU
     * either fails a node's own range check or reaches an lwIP netif that derives
     * its fragment size from `(mtu - IP_HLEN) / 8`, and a zero ram-profile sizes
     * every pool in the process to nothing. A present valid value overrides
     * these; a present invalid one is still an error.
     */
    settings->mtu_size    = DEFAULT_MTU_PROFILE;
    settings->ram_profile = DEFAULT_RAM_PROFILE;

    settings->lwip_capacity = (ww_lwip_capacity_config_t) {
        .tcp_flows     = WW_LWIP_DEFAULT_TCP_FLOWS,
        .udp_flows     = WW_LWIP_DEFAULT_UDP_FLOWS,
        .tcp_listeners = WW_LWIP_DEFAULT_TCP_LISTENERS,
        .tcp_segments  = WW_LWIP_DEFAULT_TCP_SEGMENTS,
        .rx_wrappers   = WW_LWIP_DEFAULT_RX_WRAPPERS,
    };

#ifndef WATERWALL_CORE_SETTINGS_PREFLIGHT
    settings->config_paths = vec_config_path_t_with_capacity(2);
#endif
}

static void dnsJsonError(const char *key, const char *message)
{
    if (key == NULL || key[0] == '\0')
    {
        printError("CoreSettings: dns %s\n", message);
    }
    else
    {
        printError("CoreSettings: dns.%s %s\n", key, message);
    }
    startupFailureRecord(1);
}

static bool dnsJsonGetOptionalInt(const cJSON *json_obj, const char *key, int *dest)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(json_obj, key);
    if (item == NULL)
    {
        return false;
    }
    if (! cJSON_IsNumber(item) || item->valuedouble != (double) item->valueint)
    {
        dnsJsonError(key, "must be an integer");
        return false;
    }

    *dest = (int) item->valueint;
    return true;
}

static bool dnsJsonGetOptionalBool(const cJSON *json_obj, const char *key, bool *dest)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(json_obj, key);
    if (item == NULL)
    {
        return false;
    }
    if (! cJSON_IsBool(item))
    {
        dnsJsonError(key, "must be a boolean");
        return false;
    }

    *dest = cJSON_IsTrue(item);
    return true;
}

static bool dnsJsonGetOptionalString(const cJSON *json_obj, const char *key, char **dest)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(json_obj, key);
    if (item == NULL)
    {
        return false;
    }
    if (! cJSON_IsString(item) || item->valuestring == NULL || item->valuestring[0] == '\0')
    {
        dnsJsonError(key, "must be a non-empty string");
        return false;
    }

    *dest = stringDuplicate(item->valuestring);
    return true;
}

static char **dnsJsonParseStringArray(const cJSON *array, const char *key, int *count_out)
{
    if (! cJSON_IsArray(array))
    {
        dnsJsonError(key, "must be an array of non-empty strings");
        return NULL;
    }

    int          count = 0;
    const cJSON *item  = NULL;
    cJSON_ArrayForEach(item, array)
    {
        if (! cJSON_IsString(item) || item->valuestring == NULL || item->valuestring[0] == '\0')
        {
            dnsJsonError(key, "must contain only non-empty strings");
            return NULL;
        }
        ++count;
    }

    if (count <= 0)
    {
        dnsJsonError(key, "must not be empty");
        return NULL;
    }

    char **values = memoryAllocate(sizeof(*values) * (size_t) count);
    int    index  = 0;
    cJSON_ArrayForEach(item, array)
    {
        values[index++] = stringDuplicate(item->valuestring);
    }

    *count_out = count;
    return values;
}

static char *dnsJsonParseStringOrArrayAsCsv(const cJSON *item, const char *key)
{
    if (cJSON_IsString(item) && item->valuestring != NULL && item->valuestring[0] != '\0')
    {
        return stringDuplicate(item->valuestring);
    }

    if (! cJSON_IsArray(item))
    {
        dnsJsonError(key, "must be a non-empty string or an array of non-empty strings");
        return NULL;
    }

    size_t       total = 1;
    int          count = 0;
    const cJSON *child = NULL;
    cJSON_ArrayForEach(child, item)
    {
        if (! cJSON_IsString(child) || child->valuestring == NULL || child->valuestring[0] == '\0')
        {
            dnsJsonError(key, "must contain only non-empty strings");
            return NULL;
        }
        if (strchr(child->valuestring, ',') != NULL)
        {
            dnsJsonError(key, "array items must not contain commas");
            return NULL;
        }
        total += stringLength(child->valuestring) + (count > 0 ? 1U : 0U);
        ++count;
    }

    if (count <= 0)
    {
        dnsJsonError(key, "must not be empty");
        return NULL;
    }

    char  *csv = memoryAllocate(total);
    size_t pos = 0;
    count      = 0;
    cJSON_ArrayForEach(child, item)
    {
        if (count > 0)
        {
            csv[pos++] = ',';
        }
        size_t len = stringLength(child->valuestring);
        memoryCopy(csv + pos, child->valuestring, len);
        pos += len;
        ++count;
    }
    csv[pos] = '\0';

    return csv;
}

static void dnsJsonValidateLookups(const char *lookups)
{
    bool seen_dns   = false;
    bool seen_hosts = false;

    for (const char *ch = lookups; *ch != '\0'; ++ch)
    {
        if (*ch == 'b')
        {
            if (seen_dns)
            {
                dnsJsonError("lookups", "must not repeat lookup source 'b'");
                return;
            }
            seen_dns = true;
        }
        else if (*ch == 'f')
        {
            if (seen_hosts)
            {
                dnsJsonError("lookups", "must not repeat lookup source 'f'");
                return;
            }
            seen_hosts = true;
        }
        else
        {
            dnsJsonError("lookups", "may only contain 'b' for DNS and 'f' for hosts-file");
            return;
        }
    }
}

/* The numeric JSON form uses c-ares' public flag bitmask. Check its ABI
 * when building against c-ares and keep the standalone launcher independent. */
enum
{
    kCoreDnsFlagUsevc           = 1 << 0,
    kCoreDnsFlagPrimary         = 1 << 1,
    kCoreDnsFlagIgntc           = 1 << 2,
    kCoreDnsFlagNoRecurse       = 1 << 3,
    kCoreDnsFlagStayOpen        = 1 << 4,
    kCoreDnsFlagNoSearch        = 1 << 5,
    kCoreDnsFlagNoAliases       = 1 << 6,
    kCoreDnsFlagNoCheckResponse = 1 << 7,
    kCoreDnsFlagEdns            = 1 << 8,
    kCoreDnsFlagNoDefaultServer = 1 << 9,
    kCoreDnsFlagDns0x20         = 1 << 10
};

#ifndef WATERWALL_CORE_SETTINGS_PREFLIGHT
_Static_assert(kCoreDnsFlagUsevc == ARES_FLAG_USEVC && kCoreDnsFlagPrimary == ARES_FLAG_PRIMARY &&
                   kCoreDnsFlagIgntc == ARES_FLAG_IGNTC && kCoreDnsFlagNoRecurse == ARES_FLAG_NORECURSE &&
                   kCoreDnsFlagStayOpen == ARES_FLAG_STAYOPEN && kCoreDnsFlagNoSearch == ARES_FLAG_NOSEARCH &&
                   kCoreDnsFlagNoAliases == ARES_FLAG_NOALIASES &&
                   kCoreDnsFlagNoCheckResponse == ARES_FLAG_NOCHECKRESP && kCoreDnsFlagEdns == ARES_FLAG_EDNS &&
                   kCoreDnsFlagNoDefaultServer == ARES_FLAG_NO_DFLT_SVR && kCoreDnsFlagDns0x20 == ARES_FLAG_DNS0x20,
               "c-ares flag bitmask has changed");
#endif

typedef struct dns_flag_name_s
{
    const char *name;
    int         flag;
} dns_flag_name_t;

static bool dnsJsonFlagFromName(const char *name, int *flag)
{
    static const dns_flag_name_t flag_names[] = {
        {.name = "usevc", .flag = kCoreDnsFlagUsevc},
        {.name = "use-vc", .flag = kCoreDnsFlagUsevc},
        {.name = "tcp", .flag = kCoreDnsFlagUsevc},
        {.name = "primary", .flag = kCoreDnsFlagPrimary},
        {.name = "igntc", .flag = kCoreDnsFlagIgntc},
        {.name = "ignore-truncated", .flag = kCoreDnsFlagIgntc},
        {.name = "norecurse", .flag = kCoreDnsFlagNoRecurse},
        {.name = "no-recurse", .flag = kCoreDnsFlagNoRecurse},
        {.name = "stayopen", .flag = kCoreDnsFlagStayOpen},
        {.name = "stay-open", .flag = kCoreDnsFlagStayOpen},
        {.name = "no-search", .flag = kCoreDnsFlagNoSearch},
        {.name = "no-aliases", .flag = kCoreDnsFlagNoAliases},
        {.name = "nocheckresp", .flag = kCoreDnsFlagNoCheckResponse},
        {.name = "no-check-response", .flag = kCoreDnsFlagNoCheckResponse},
        {.name = "edns", .flag = kCoreDnsFlagEdns},
        {.name = "no-default-server", .flag = kCoreDnsFlagNoDefaultServer},
        {.name = "no-dflt-svr", .flag = kCoreDnsFlagNoDefaultServer},
        {.name = "dns0x20", .flag = kCoreDnsFlagDns0x20},
    };

    for (size_t i = 0; i < sizeof(flag_names) / sizeof(flag_names[0]); ++i)
    {
        if (stringCompare(name, flag_names[i].name) == 0)
        {
            *flag = flag_names[i].flag;
            return true;
        }
    }

    return false;
}

static void dnsJsonParseFlags(const cJSON *dns_obj, asyncdns_options_t *options)
{
    enum
    {
        kSupportedDnsFlags = kCoreDnsFlagUsevc | kCoreDnsFlagPrimary | kCoreDnsFlagIgntc | kCoreDnsFlagNoRecurse |
                             kCoreDnsFlagStayOpen | kCoreDnsFlagNoSearch | kCoreDnsFlagNoAliases |
                             kCoreDnsFlagNoCheckResponse | kCoreDnsFlagEdns | kCoreDnsFlagNoDefaultServer |
                             kCoreDnsFlagDns0x20
    };

    const cJSON *flags_json = cJSON_GetObjectItemCaseSensitive(dns_obj, "flags");
    if (flags_json == NULL)
    {
        return;
    }

    int flags = 0;
    if (cJSON_IsNumber(flags_json))
    {
        if (flags_json->valuedouble != (double) flags_json->valueint || flags_json->valueint < 0 ||
            (flags_json->valueint & ~kSupportedDnsFlags) != 0)
        {
            dnsJsonError("flags", "must be a supported c-ares flag bitmask");
            return;
        }
        flags = (int) flags_json->valueint;
    }
    else if (cJSON_IsString(flags_json) && flags_json->valuestring != NULL && flags_json->valuestring[0] != '\0')
    {
        int flag = 0;
        if (! dnsJsonFlagFromName(flags_json->valuestring, &flag))
        {
            dnsJsonError("flags", "contains an unknown flag name");
            return;
        }
        flags = flag;
    }
    else if (cJSON_IsArray(flags_json))
    {
        const cJSON *item = NULL;
        cJSON_ArrayForEach(item, flags_json)
        {
            if (! cJSON_IsString(item) || item->valuestring == NULL || item->valuestring[0] == '\0')
            {
                dnsJsonError("flags", "array must contain only non-empty flag names");
                return;
            }
            int flag = 0;
            if (! dnsJsonFlagFromName(item->valuestring, &flag))
            {
                dnsJsonError("flags", "contains an unknown flag name");
                return;
            }
            flags |= flag;
        }
    }
    else if (cJSON_IsObject(flags_json))
    {
        const cJSON *item = NULL;
        cJSON_ArrayForEach(item, flags_json)
        {
            if (item->string == NULL || ! cJSON_IsBool(item))
            {
                dnsJsonError("flags", "object values must be booleans");
                return;
            }
            int flag = 0;
            if (! dnsJsonFlagFromName(item->string, &flag))
            {
                dnsJsonError("flags", "contains an unknown flag name");
                return;
            }
            if (cJSON_IsTrue(item))
            {
                flags |= flag;
            }
        }
    }
    else
    {
        dnsJsonError("flags", "must be a bitmask, flag name, flag-name array, or boolean object");
        return;
    }

    options->flags_set = true;
    options->flags     = flags;
}

static void parseDnsPartOfJson(const cJSON *dns_obj)
{
#ifndef WATERWALL_CORE_SETTINGS_PREFLIGHT
    asyncdnsOptionsSetDefaults(&settings->dns_options);
#endif
    settings->domain_strategy = kDsPreferIpV4;

    if (dns_obj == NULL)
    {
        return;
    }
    if (! cJSON_IsObject(dns_obj))
    {
        dnsJsonError("", "block must be an object");
        return;
    }
    if (dns_obj->child == NULL)
    {
        return;
    }

    asyncdns_options_t *options = &settings->dns_options;
    int                 value   = 0;

    const cJSON *domain_strategy_json = cJSON_GetObjectItemCaseSensitive(dns_obj, "domain-strategy");
    if (domain_strategy_json != NULL && ! getDomainStrategyFromJson(domain_strategy_json, &settings->domain_strategy))
    {
        dnsJsonError("domain-strategy",
                     "must be one of \"accept-dns-returned-order\", \"prefer-ipv4\", \"prefer-ipv6\", "
                     "\"only-ipv4\", or \"only-ipv6\"");
        return;
    }

    if (dnsJsonGetOptionalInt(dns_obj, "timeout-ms", &value))
    {
        if (value <= 0)
        {
            dnsJsonError("timeout-ms", "must be greater than 0");
            return;
        }
        options->timeout_ms = value;
    }
    if (dnsJsonGetOptionalInt(dns_obj, "max-timeout-ms", &value))
    {
        if (value <= 0)
        {
            dnsJsonError("max-timeout-ms", "must be greater than 0");
            return;
        }
        options->max_timeout_ms = value;
    }
    if (dnsJsonGetOptionalInt(dns_obj, "tries", &value))
    {
        if (value <= 0)
        {
            dnsJsonError("tries", "must be greater than 0");
            return;
        }
        options->tries = value;
    }
    if (dnsJsonGetOptionalInt(dns_obj, "query-cache-max-ttl", &value))
    {
        if (value < 0)
        {
            dnsJsonError("query-cache-max-ttl", "must be zero or greater");
            return;
        }
        options->query_cache_max_ttl = (unsigned int) value;
    }
    if (dnsJsonGetOptionalInt(dns_obj, "ndots", &value))
    {
        if (value < 0 || value > 15)
        {
            dnsJsonError("ndots", "must be in range [0, 15]");
            return;
        }
        options->ndots_set = true;
        options->ndots     = value;
    }
    if (dnsJsonGetOptionalInt(dns_obj, "udp-port", &value))
    {
        if (value <= 0 || value > 65535)
        {
            dnsJsonError("udp-port", "must be in range [1, 65535]");
            return;
        }
        options->udp_port_set = true;
        options->udp_port     = (unsigned short) value;
    }
    if (dnsJsonGetOptionalInt(dns_obj, "tcp-port", &value))
    {
        if (value <= 0 || value > 65535)
        {
            dnsJsonError("tcp-port", "must be in range [1, 65535]");
            return;
        }
        options->tcp_port_set = true;
        options->tcp_port     = (unsigned short) value;
    }
    if (dnsJsonGetOptionalInt(dns_obj, "socket-send-buffer-size", &value))
    {
        if (value <= 0)
        {
            dnsJsonError("socket-send-buffer-size", "must be greater than 0");
            return;
        }
        options->socket_send_buffer_size_set = true;
        options->socket_send_buffer_size     = value;
    }
    if (dnsJsonGetOptionalInt(dns_obj, "socket-receive-buffer-size", &value))
    {
        if (value <= 0)
        {
            dnsJsonError("socket-receive-buffer-size", "must be greater than 0");
            return;
        }
        options->socket_receive_buffer_size_set = true;
        options->socket_receive_buffer_size     = value;
    }
    if (dnsJsonGetOptionalInt(dns_obj, "edns-packet-size", &value))
    {
        if (value <= 0 || value > 65535)
        {
            dnsJsonError("edns-packet-size", "must be in range [1, 65535]");
            return;
        }
        options->ednspsz_set = true;
        options->ednspsz     = value;
    }
    if (dnsJsonGetOptionalInt(dns_obj, "udp-max-queries", &value))
    {
        if (value < 0)
        {
            dnsJsonError("udp-max-queries", "must be zero or greater");
            return;
        }
        options->udp_max_queries_set = true;
        options->udp_max_queries     = value;
    }

    dnsJsonParseFlags(dns_obj, options);

    if (dnsJsonGetOptionalBool(dns_obj, "rotate", &options->rotate))
    {
        options->rotate_set = true;
    }

    const cJSON *domains_json = cJSON_GetObjectItemCaseSensitive(dns_obj, "domains");
    if (domains_json != NULL)
    {
        options->domains = dnsJsonParseStringArray(domains_json, "domains", &options->ndomains);
    }

    if (dnsJsonGetOptionalString(dns_obj, "lookups", &options->lookups))
    {
        dnsJsonValidateLookups(options->lookups);
    }
    (void) dnsJsonGetOptionalString(dns_obj, "resolvconf-path", &options->resolvconf_path);
    (void) dnsJsonGetOptionalString(dns_obj, "hosts-path", &options->hosts_path);
    (void) dnsJsonGetOptionalString(dns_obj, "sortlist", &options->sortlist);

    const cJSON *servers_json = cJSON_GetObjectItemCaseSensitive(dns_obj, "servers");
    if (servers_json != NULL)
    {
        options->servers_csv = dnsJsonParseStringOrArrayAsCsv(servers_json, "servers");
    }

    const cJSON *failover_json = cJSON_GetObjectItemCaseSensitive(dns_obj, "server-failover");
    if (failover_json != NULL)
    {
        if (! cJSON_IsObject(failover_json))
        {
            dnsJsonError("server-failover", "must be an object");
            return;
        }
        options->server_failover_set = true;

        if (dnsJsonGetOptionalInt(failover_json, "retry-chance", &value))
        {
            if (value < 0 || value > 65535)
            {
                dnsJsonError("server-failover.retry-chance", "must be in range [0, 65535]");
                return;
            }
            options->server_failover_retry_chance = (unsigned short) value;
        }
        if (dnsJsonGetOptionalInt(failover_json, "retry-delay-ms", &value))
        {
            if (value < 0)
            {
                dnsJsonError("server-failover.retry-delay-ms", "must be zero or greater");
                return;
            }
            options->server_failover_retry_delay_ms = (size_t) value;
        }
    }
}

static void destroyDnsOptions(asyncdns_options_t *options)
{
    if (options->domains != NULL)
    {
        for (int i = 0; i < options->ndomains; ++i)
        {
            memoryFree(options->domains[i]);
        }
        memoryFree(options->domains);
    }

    memoryFree(options->lookups);
    memoryFree(options->resolvconf_path);
    memoryFree(options->hosts_path);
    memoryFree(options->servers_csv);
    memoryFree(options->sortlist);
    memoryZero(options, sizeof(*options));
}

#ifndef WATERWALL_CORE_SETTINGS_PREFLIGHT
static void parseLogPartOfJsonNoCheck(const cJSON *log_obj)
{
    getStringFromJsonObjectOrDefault(&(settings->log_path), log_obj, "path", DEFAULT_LOG_PATH);

    const cJSON *internal_obj = cJSON_GetObjectItemCaseSensitive(log_obj, "internal");
    if (cJSON_IsObject(internal_obj) && (internal_obj->child != NULL))
    {
        getStringFromJsonObjectOrDefault(
            &(settings->internal_log_level), internal_obj, "loglevel", DEFAULT_INTERNAL_LOG_LEVEL);
        getStringFromJsonObjectOrDefault(
            &(settings->internal_log_file), internal_obj, "file", DEFAULT_INTERNAL_LOG_FILE);
        getBoolFromJsonObjectOrDefault(
            &(settings->internal_log_console), internal_obj, "console", DEFAULT_INTERNAL_ENABLE_CONSOLE);
    }
    else
    {
        settings->internal_log_level   = stringDuplicate(DEFAULT_INTERNAL_LOG_LEVEL);
        settings->internal_log_file    = stringDuplicate(DEFAULT_INTERNAL_LOG_FILE);
        settings->internal_log_console = DEFAULT_INTERNAL_ENABLE_CONSOLE;
    }

    const cJSON *core_obj = cJSON_GetObjectItemCaseSensitive(log_obj, "core");
    if (cJSON_IsObject(core_obj) && (core_obj->child != NULL))
    {
        getStringFromJsonObjectOrDefault(&(settings->core_log_level), core_obj, "loglevel", DEFAULT_CORE_LOG_LEVEL);
        getStringFromJsonObjectOrDefault(&(settings->core_log_file), core_obj, "file", DEFAULT_CORE_LOG_FILE);
        getBoolFromJsonObjectOrDefault(&(settings->core_log_console), core_obj, "console", DEFAULT_CORE_ENABLE_CONSOLE);
    }
    else
    {
        settings->core_log_level   = stringDuplicate(DEFAULT_CORE_LOG_LEVEL);
        settings->core_log_file    = stringDuplicate(DEFAULT_CORE_LOG_FILE);
        settings->core_log_console = DEFAULT_CORE_ENABLE_CONSOLE;
    }

    const cJSON *network_obj = cJSON_GetObjectItemCaseSensitive(log_obj, "network");
    if (cJSON_IsObject(network_obj) && (network_obj->child != NULL))
    {
        getStringFromJsonObjectOrDefault(
            &(settings->network_log_level), network_obj, "loglevel", DEFAULT_NETWORK_LOG_LEVEL);
        getStringFromJsonObjectOrDefault(&(settings->network_log_file), network_obj, "file", DEFAULT_NETWORK_LOG_FILE);
        getBoolFromJsonObjectOrDefault(
            &(settings->network_log_console), network_obj, "console", DEFAULT_NETWORK_ENABLE_CONSOLE);
    }
    else
    {
        settings->network_log_level   = stringDuplicate(DEFAULT_NETWORK_LOG_LEVEL);
        settings->network_log_file    = stringDuplicate(DEFAULT_NETWORK_LOG_FILE);
        settings->network_log_console = DEFAULT_NETWORK_ENABLE_CONSOLE;
    }

    const cJSON *dns_obj = cJSON_GetObjectItemCaseSensitive(log_obj, "dns");
    if (cJSON_IsObject(dns_obj) && (dns_obj->child != NULL))
    {
        getStringFromJsonObjectOrDefault(&(settings->dns_log_level), dns_obj, "loglevel", DEFAULT_DNS_LOG_LEVEL);
        getStringFromJsonObjectOrDefault(&(settings->dns_log_file), dns_obj, "file", DEFAULT_DNS_LOG_FILE);
        getBoolFromJsonObjectOrDefault(&(settings->dns_log_console), dns_obj, "console", DEFAULT_DNS_ENABLE_CONSOLE);
    }
    else
    {
        settings->dns_log_level   = stringDuplicate(DEFAULT_DNS_LOG_LEVEL);
        settings->dns_log_file    = stringDuplicate(DEFAULT_DNS_LOG_FILE);
        settings->dns_log_console = DEFAULT_DNS_ENABLE_CONSOLE;
    }
}

static void parseLogPartOfJson(cJSON *log_obj)
{
    if (cJSON_IsObject(log_obj) && (log_obj->child != NULL))
    {
        parseLogPartOfJsonNoCheck(log_obj);
    }
    else
    {
        // Set default values when log object is invalid
        settings->log_path           = stringDuplicate(DEFAULT_LOG_PATH);
        settings->core_log_file      = stringDuplicate(DEFAULT_CORE_LOG_FILE);
        settings->core_log_level     = stringDuplicate(DEFAULT_CORE_LOG_LEVEL);
        settings->network_log_file   = stringDuplicate(DEFAULT_NETWORK_LOG_FILE);
        settings->network_log_level  = stringDuplicate(DEFAULT_NETWORK_LOG_LEVEL);
        settings->dns_log_file       = stringDuplicate(DEFAULT_DNS_LOG_FILE);
        settings->dns_log_level      = stringDuplicate(DEFAULT_DNS_LOG_LEVEL);
        settings->internal_log_file  = stringDuplicate(DEFAULT_INTERNAL_LOG_FILE);
        settings->internal_log_level = stringDuplicate(DEFAULT_INTERNAL_LOG_LEVEL);

        settings->core_log_console     = DEFAULT_CORE_ENABLE_CONSOLE;
        settings->network_log_console  = DEFAULT_NETWORK_ENABLE_CONSOLE;
        settings->dns_log_console      = DEFAULT_DNS_ENABLE_CONSOLE;
        settings->internal_log_console = DEFAULT_INTERNAL_ENABLE_CONSOLE;
    }

    // Construct full paths
    settings->core_log_file_fullpath     = stringConcat(settings->log_path, settings->core_log_file);
    settings->network_log_file_fullpath  = stringConcat(settings->log_path, settings->network_log_file);
    settings->dns_log_file_fullpath      = stringConcat(settings->log_path, settings->dns_log_file);
    settings->internal_log_file_fullpath = stringConcat(settings->log_path, settings->internal_log_file);
}

#endif

static void parseConfigPartOfJson(const cJSON *config_array)
{
    if (! cJSON_IsArray(config_array) || (config_array->child == NULL))
    {
        printError("Error: \"configs\" array in core json is empty or invalid \n");
        startupFailureRecord(1);
        return;
    }
    const cJSON *path      = NULL;
    bool         had_child = false;
    cJSON_ArrayForEach(path, config_array)
    {
        if (cJSON_IsString(path) && path->valuestring != NULL)
        {
            had_child = true;
#ifndef WATERWALL_CORE_SETTINGS_PREFLIGHT
            unsigned long size = stringLength(path->valuestring) + 1;
            char         *buf  = memoryAllocate(size);
#if defined(OS_UNIX)
            strcpy(buf, path->valuestring);
#else
            strcpy_s(buf, size, path->valuestring);
#endif
            vec_config_path_t_push(&settings->config_paths, buf);
#endif
        }
    }

    if (! had_child)
    {
        printError("Error: \"configs\" array in core json is empty or invalid \n");
        startupFailureRecord(1);
    }
}

/*
 * Validated as a wide integer before it is narrowed. The field is a uint16_t, so
 * a plain cast turned 70000 into 4464 and 65536 into 0, and both reached lwIP
 * netifs: nodes assign this value directly, and lwIP derives its fragment size
 * from `(mtu - IP_HLEN) / 8`, which is zero for an MTU of 20..27 and makes
 * ip4_frag() loop without progress while holding the global core lock. An
 * out-of-range value is refused rather than replaced by the default, because
 * silently running a topology at an MTU nobody asked for is the failure this
 * guards against. An absent key keeps the default seeded in initCoreSettings().
 */
static void parseMtuOfMiscJson(const cJSON *misc_obj)
{
    int64_t                   mtu_size = DEFAULT_MTU_PROFILE;
    const json_value_status_t mtu_status =
        jsonGetObjectIntegerInRange(misc_obj, "mtu", MIN_MTU_PROFILE, MAX_MTU_PROFILE, &mtu_size);

    if (mtu_status == kJsonValueInvalid)
    {
        printError(
            "CoreSettings: \"mtu\" must be a whole number between %d and %d\n", MIN_MTU_PROFILE, MAX_MTU_PROFILE);
        startupFailureRecord(1);
        return;
    }

    settings->mtu_size = (uint16_t) mtu_size;
}

/*
 * The documented rule for every `misc` field that is not `mtu` or `ram-profile`:
 * absent means the default, present means it has to be the documented type.
 *
 * These used to read through the defaulting helpers, which answer a wrong type
 * exactly like an absent key. `"workers": 4.5` became four workers and
 * `"try-enabling-bbr": "yes"` became false, both silently - the same class of
 * substitution the mtu and ram-profile validation already refuses, and the
 * opposite of what core/readme.md promises.
 */
static void parseWorkersOfMiscJson(const cJSON *misc_obj)
{
    int64_t                   workers = 0;
    const json_value_status_t worker_status =
        jsonGetObjectIntegerInRange(misc_obj, "workers", INT32_MIN, INT32_MAX, &workers);

    if (worker_status == kJsonValueInvalid)
    {
        printError("CoreSettings: \"workers\" must be a whole number\n");
        startupFailureRecord(1);
        return;
    }

    if (worker_status == kJsonValueMissing)
    {
        settings->workers_count = (unsigned int) getNCPU();
#ifndef WATERWALL_CORE_SETTINGS_PREFLIGHT
        printf("workers unspecified in json (misc), fallback to cpu cores: %d\n", settings->workers_count);
#endif
        return;
    }

    // Documented behaviour, not a substitution: "use as many as this machine
    // has" is what a non-positive count is defined to mean.
    settings->workers_count = (workers <= 0) ? (unsigned int) getNCPU() : (unsigned int) workers;
}

static void parseRamProfileOfMiscJson(const cJSON *misc_obj)
{
    const cJSON *json_ram_profile = cJSON_GetObjectItemCaseSensitive(misc_obj, "ram-profile");
    if (cJSON_IsNumber(json_ram_profile))
    {
        /*
         * Validated as a whole number in range before it is switched on.
         * cJSON's `valueint` is already truncated, so reading it directly
         * turned 1.9 into profile 1 - a process sized for a target the
         * operator did not ask for, and the exact class of silent
         * substitution the MTU validation above exists to prevent.
         */
        int64_t                   wide = 0;
        const json_value_status_t ram_status =
            jsonGetObjectIntegerInRange(misc_obj, "ram-profile", MIN_RAM_PROFILE_INDEX, MAX_RAM_PROFILE_INDEX, &wide);

        if (ram_status != kJsonValuePresent)
        {
            printError("CoreSettings: ram-profile must be a whole number between %d and %d, "
                       "or one of \"server\", \"client\", \"client-larger\", \"minimal\", \"ultralow\"\n",
                       MIN_RAM_PROFILE_INDEX,
                       MAX_RAM_PROFILE_INDEX);
            startupFailureRecord(1);
            return;
        }

        int profile = (int) wide;

        switch (profile)
        {
        case 0:
        case 1:
            settings->ram_profile = kRamProfileS1Memory;
            break;
        case 2:
            settings->ram_profile = kRamProfileS2Memory;
            break;
        case 3:
            settings->ram_profile = kRamProfileM1Memory;
            break;
        case 4:
            settings->ram_profile = kRamProfileM2Memory;
            break;
        case 5:
            settings->ram_profile = kRamProfileL1Memory;
            break;
        case 6:
            settings->ram_profile = kRamProfileL2Memory;
            break;
        default:
            printError("CoreSettings: ram-profile must be a whole number between %d and %d\n",
                       MIN_RAM_PROFILE_INDEX,
                       MAX_RAM_PROFILE_INDEX);
            startupFailureRecord(1);
            return;
        }
    }
    else if (cJSON_IsString(json_ram_profile))
    {
        const char *string_ram_profile = json_ram_profile->valuestring;
        int         parsed_ram_profile = 0;

        if (0 == jsonCompareCaseInsensitive(string_ram_profile, "server"))
        {
            parsed_ram_profile = kRamProfileServer;
        }
        else if (0 == jsonCompareCaseInsensitive(string_ram_profile, "client"))
        {
            parsed_ram_profile = kRamProfileClientGeneric;
        }
        else if (0 == jsonCompareCaseInsensitive(string_ram_profile, "client-larger"))
        {
            parsed_ram_profile = kRamProfileClientLarger;
        }
        else if (0 == jsonCompareCaseInsensitive(string_ram_profile, "ultralow") ||
                 0 == jsonCompareCaseInsensitive(string_ram_profile, "minimal"))
        {
            parsed_ram_profile = kRamProfileMinimal;
        }

        if (parsed_ram_profile <= 0)
        {
            printError("CoreSettings: ram-profile can hold \"server\" or \"client\" "
                       "or \"client-larger\" or \"minimal\" or \"ultralow\" \n");

            startupFailureRecord(1);
            return;
        }
        settings->ram_profile = (unsigned int) parsed_ram_profile;
    }
    else if (json_ram_profile == NULL)
    {
        settings->ram_profile = DEFAULT_RAM_PROFILE;
    }
    else
    {
        printError("CoreSettings: ram-profile must be a string alias or an integer in range [0 - 6]\n");
        startupFailureRecord(1);
        return;
    }
}

static uint64_t defaultLwipMemoryBudget(unsigned int ram_profile)
{
    switch (ram_profile)
    {
    case kRamProfileL1Memory:
        return 2 * WW_LWIP_DEFAULT_MEMORY_BUDGET;
    case kRamProfileL2Memory:
        return 4 * WW_LWIP_DEFAULT_MEMORY_BUDGET;
    default:
        return WW_LWIP_DEFAULT_MEMORY_BUDGET;
    }
}

static bool parseResourceLimits(const cJSON *misc_obj)
{
    /* The JSON reader preserves signed 64-bit integer tokens exactly. Allocation
     * accounting also has to fit the target's address-size domain. */
    const int64_t             max_memory_budget = (uint64_t) SIZE_MAX > INT64_MAX ? INT64_MAX : (int64_t) SIZE_MAX;
    int64_t                   memory_budget     = 0;
    const json_value_status_t memory_status     = jsonGetObjectIntegerInRange(
        misc_obj, "lwip-memory-budget", WW_LWIP_MIN_MEMORY_BUDGET, max_memory_budget, &memory_budget);
    if (memory_status == kJsonValueInvalid)
    {
        printError("CoreSettings: \"misc.lwip-memory-budget\" must be a whole number in range [%llu, %llu]\n",
                   (unsigned long long) WW_LWIP_MIN_MEMORY_BUDGET,
                   (unsigned long long) max_memory_budget);
        startupFailureRecord(1);
        return false;
    }
    settings->lwip_capacity.memory_budget =
        memory_status == kJsonValuePresent ? (uint64_t) memory_budget : defaultLwipMemoryBudget(settings->ram_profile);

    const struct
    {
        const char *key;
        uint32_t   *value;
    } limits[] = {
        {"line-close-timeout-ms", &settings->line_close_timeout_ms},
        {"lwip-max-tcp-flows", &settings->lwip_capacity.tcp_flows},
        {"lwip-max-udp-flows", &settings->lwip_capacity.udp_flows},
        {"lwip-max-tcp-listeners", &settings->lwip_capacity.tcp_listeners},
        {"lwip-max-tcp-segments", &settings->lwip_capacity.tcp_segments},
        {"lwip-max-rx-wrappers", &settings->lwip_capacity.rx_wrappers},
    };
    for (size_t i = 0; i < ARRAY_SIZE(limits); ++i)
    {
        int64_t                   value  = 0;
        const json_value_status_t status = jsonGetObjectIntegerInRange(misc_obj, limits[i].key, 1, UINT32_MAX, &value);
        if (status == kJsonValueInvalid)
        {
            printError("CoreSettings: \"misc.%s\" must be a whole number in range [1, %llu]\n",
                       limits[i].key,
                       (unsigned long long) UINT32_MAX);
            startupFailureRecord(1);
            return false;
        }
        if (status == kJsonValuePresent)
        {
            *limits[i].value = (uint32_t) value;
        }
    }

    return true;
}

static uint32_t defaultTcpStackReceiveBudget(unsigned int ram_profile)
{
    const uint32_t mib = 1024U * 1024U;
    /* The launcher preflight build uses different enum values for the same profiles. */
    switch (ram_profile)
    {
    case kRamProfileS1Memory:
        return 2U * mib;
    case kRamProfileS2Memory:
        return 8U * mib;
    case kRamProfileM1Memory:
        return 16U * mib;
    case kRamProfileM2Memory:
        return 64U * mib;
    case kRamProfileL1Memory:
        return 256U * mib;
    default:
        assert(ram_profile == kRamProfileL2Memory);
        return WW_LWIP_DEFAULT_RECEIVE_BUDGET;
    }
}

static void parseMiscPartOfJson(cJSON *misc_obj)
{
    /*
     * An absent block means defaults. A block that is present but is not an
     * object is a configuration mistake - `"misc": []` used to be indistinguishable
     * from omitting it, so every field it was meant to carry silently reverted.
     */
    if (misc_obj != NULL && ! cJSON_IsObject(misc_obj))
    {
        printError("CoreSettings: \"misc\" must be an object\n");
        startupFailureRecord(1);
        return;
    }

    const cJSON *json_splice = cJSON_GetObjectItemCaseSensitive(misc_obj, "splice");
    if (json_splice != NULL && ! cJSON_IsBool(json_splice))
    {
        printError("CoreSettings: \"misc.splice\" must be true or false\n");
        startupFailureRecord(1);
        return;
    }
    getBoolFromJsonObjectOrDefault(&settings->splice_enabled, misc_obj, "splice", DEFAULT_SPLICE);

    const cJSON *json_tcp_tune = cJSON_GetObjectItemCaseSensitive(misc_obj, "tcp-tune");
    if (json_tcp_tune != NULL && ! cJSON_IsBool(json_tcp_tune))
    {
        printError("CoreSettings: \"misc.tcp-tune\" must be true or false\n");
        startupFailureRecord(1);
        return;
    }
    getBoolFromJsonObjectOrDefault(&settings->tcp_tune_enabled, misc_obj, "tcp-tune", DEFAULT_TCP_TUNE);

    int64_t                   receive_budget        = 0;
    const json_value_status_t receive_budget_status = jsonGetObjectIntegerInRange(
        misc_obj, "tcp-stack-receive-budget", 0, MAX_TCP_STACK_RECEIVE_BUDGET, &receive_budget);
    if (receive_budget_status == kJsonValueInvalid ||
        (receive_budget_status == kJsonValuePresent && receive_budget != 0 &&
         receive_budget < MIN_TCP_STACK_RECEIVE_BUDGET))
    {
        printError("CoreSettings: \"misc.tcp-stack-receive-budget\" must be 0 or a whole number in range [%u, %u]\n",
                   MIN_TCP_STACK_RECEIVE_BUDGET,
                   MAX_TCP_STACK_RECEIVE_BUDGET);
        startupFailureRecord(1);
        return;
    }

    int64_t                   ooseq_pbufs = 0;
    const json_value_status_t ooseq_status =
        jsonGetObjectIntegerInRange(misc_obj, "lwip-max-ooseq-pbufs", 1, WW_LWIP_MAX_OOSEQ_PBUFS, &ooseq_pbufs);
    if (ooseq_status == kJsonValueInvalid)
    {
        printError("CoreSettings: \"misc.lwip-max-ooseq-pbufs\" must be a whole number in range [1, %u]\n",
                   WW_LWIP_MAX_OOSEQ_PBUFS);
        startupFailureRecord(1);
        return;
    }

    if (cJSON_IsObject(misc_obj) && (misc_obj->child != NULL))
    {
        parseMtuOfMiscJson(misc_obj);

        const cJSON *json_bbr = cJSON_GetObjectItemCaseSensitive(misc_obj, "try-enabling-bbr");
        if (json_bbr != NULL && ! cJSON_IsBool(json_bbr))
        {
            printError("CoreSettings: \"try-enabling-bbr\" must be true or false\n");
            startupFailureRecord(1);
            return;
        }
        getBoolFromJsonObjectOrDefault(
            &settings->try_enabling_bbr, misc_obj, "try-enabling-bbr", DEFAULT_TRY_ENABLING_BBR);

        const cJSON *json_libs_path = cJSON_GetObjectItemCaseSensitive(misc_obj, "libs-path");
        if (json_libs_path != NULL && ! cJSON_IsString(json_libs_path))
        {
            printError("CoreSettings: \"libs-path\" must be a string\n");
            startupFailureRecord(1);
            return;
        }
#ifndef WATERWALL_CORE_SETTINGS_PREFLIGHT
        getStringFromJsonObjectOrDefault(&(settings->libs_path), misc_obj, "libs-path", DEFAULT_LIBS_PATH);
#endif

        parseWorkersOfMiscJson(misc_obj);

        parseRamProfileOfMiscJson(misc_obj);
    }
    else
    {
        // mtu_size and ram_profile are not repeated here: initCoreSettings()
        // already seeded them, and this branch has no object to override from.
        settings->try_enabling_bbr = DEFAULT_TRY_ENABLING_BBR;
#ifndef WATERWALL_CORE_SETTINGS_PREFLIGHT
        settings->libs_path = stringDuplicate(DEFAULT_LIBS_PATH);
#endif
        settings->workers_count = (unsigned int) getNCPU();
#ifndef WATERWALL_CORE_SETTINGS_PREFLIGHT
        printf("misc block unspecified in json, using defaults. cpu cores: %d\n", settings->workers_count);
#endif
    }
    if (! parseResourceLimits(misc_obj))
    {
        return;
    }
    settings->tcp_stack_receive_budget = receive_budget_status == kJsonValuePresent
                                             ? (uint32_t) receive_budget
                                             : defaultTcpStackReceiveBudget(settings->ram_profile);

    const uint32_t default_ooseq_pbufs =
        settings->ram_profile >= kRamProfileClientLarger ? 64U : WW_LWIP_DEFAULT_OOSEQ_PBUFS;
    settings->lwip_ooseq_pbufs = ooseq_status == kJsonValuePresent ? (uint32_t) ooseq_pbufs : default_ooseq_pbufs;
}

static bool parseCoreObject(const cJSON *json)
{
    if (cJSON_GetObjectItemCaseSensitive(json, "domain-strategy") != NULL)
    {
        printError("CoreSettings: domain-strategy must be configured inside the dns object as dns.domain-strategy\n");
        startupFailureRecord(1);
        return false;
    }

#ifndef WATERWALL_CORE_SETTINGS_PREFLIGHT
    parseLogPartOfJson(cJSON_GetObjectItemCaseSensitive(json, "log"));
#endif
    parseConfigPartOfJson(cJSON_GetObjectItemCaseSensitive(json, "configs"));
    parseMiscPartOfJson(cJSON_GetObjectItemCaseSensitive(json, "misc"));
    parseDnsPartOfJson(cJSON_GetObjectItemCaseSensitive(json, "dns"));
    if (startupFailurePending())
    {
        return false;
    }

    if (settings->workers_count == 0)
    {
        printError("CoreSettings: workers count is invalid (workers=%u, supported_range=1..254)",
                   settings->workers_count);
        startupFailureRecord(1);
        return false;
    }
#ifndef WATERWALL_CORE_SETTINGS_PREFLIGHT
    if (settings->workers_count > 254)
    {
        printError("CoreSettings: reducing workers count to the supported maximum "
                   "(requested_workers=%u, effective_workers=254)",
                   settings->workers_count);
        settings->workers_count = 254;
    }
#endif
    return true;
}

#ifdef WATERWALL_CORE_SETTINGS_PREFLIGHT
bool waterwallValidateProtectedCore(const cJSON *json)
{
    assert(cJSON_IsObject(json));
    validation_failed = false;
    initCoreSettings();
    bool valid = parseCoreObject(json);
    destroyDnsOptions(&settings->dns_options);
    memoryFree(settings);
    settings = NULL;
    return valid;
}
#else
bool parseCoreSettings(const char *data_json, size_t length, bool windows_kill_switch_connected)
{
    if (settings == NULL)
    {
        initCoreSettings();
    }

    const bool restricted = configPolicyIsRestricted();
    cJSON     *json       = restricted ? configPolicyParse(data_json, length) : cJSON_Parse(data_json);
    if (json == NULL)
    {
        const char *error_ptr = cJSON_GetErrorPtr();
        if (error_ptr != NULL && ! restricted)
        {
            printError("JSON Error at byte %zu\n", (size_t) (error_ptr - data_json));
        }
        startupFailureRecord(1);
        return false;
    }

    bool requested = false;
    if (! waterwallParseKillSwitch(json, data_json, length, restricted, &requested))
    {
        cJSON_Delete(json);
        startupFailureRecord(1);
        return false;
    }
    if (requested != windows_kill_switch_connected)
    {
        printError(requested ? "Windows kill switch: protection requires the packed public Windows executable\n"
                             : "Windows kill switch: protected launch requires windows-kill-switch to be true\n");
        cJSON_Delete(json);
        startupFailureRecord(1);
        return false;
    }

    bool valid = parseCoreObject(json);
    cJSON_Delete(json);
    return valid;
}

struct core_settings_s *getCoreSettings(void)
{
    return settings;
}

void enableCoreSettingsVerboseLogging(void)
{
    assert(settings != NULL);

    char **log_levels[] = {&settings->internal_log_level,
                           &settings->core_log_level,
                           &settings->network_log_level,
                           &settings->dns_log_level};
    for (size_t i = 0; i < ARRAY_SIZE(log_levels); ++i)
    {
        memoryFree(*log_levels[i]);
        *log_levels[i] = stringDuplicate("VERBOSE");
    }
    settings->internal_log_console = true;
    settings->core_log_console     = true;
    settings->network_log_console  = true;
    settings->dns_log_console      = true;
}

void destroyCoreSettings(void)
{
    if (settings == NULL)
    {
        return;
    }
    c_foreach(k, vec_config_path_t, settings->config_paths)
    {
        memoryFree(*k.ref);
    }

    // Free all strings
    memoryFree(settings->log_path);
    memoryFree(settings->internal_log_file);
    memoryFree(settings->internal_log_level);
    memoryFree(settings->core_log_file);
    memoryFree(settings->core_log_level);
    memoryFree(settings->network_log_file);
    memoryFree(settings->network_log_level);
    memoryFree(settings->dns_log_file);
    memoryFree(settings->dns_log_level);
    memoryFree(settings->libs_path);
    destroyDnsOptions(&settings->dns_options);

    // Free full paths
    memoryFree(settings->internal_log_file_fullpath);
    memoryFree(settings->core_log_file_fullpath);
    memoryFree(settings->network_log_file_fullpath);
    memoryFree(settings->dns_log_file_fullpath);

    vec_config_path_t_drop(&settings->config_paths);

    // Free the settings structure itself
    memoryFree(settings);
    settings = NULL;
}
#endif
