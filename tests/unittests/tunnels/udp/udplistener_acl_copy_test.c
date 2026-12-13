/*
 * Covers: UdpListener ACL copying and socket listener port configuration.
 * Cases: testEmptyAclCopiesKeepInitializedStorage, testAclCopiesGrowAndPreserveMatching,
 * testAclCopyRejectsUnrepresentableGeometry,
 * testCreateDestroyEmptyAndPopulatedAcls, testListenerFilterSettings
 * CTest: waterwall.udplistener_acl_copy_unit
 */
#include "UdpListener/structure.h"

#if defined(LISTENER_PORT_TEST_WITH_TCP)
#include "TcpListener/interface.h"
#endif

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#include "managers/socket_manager.h"
#include "socket_filter_option.h"

enum
{
    kAclCopyItems = 12,
};

#if defined(OS_LINUX)
typedef struct listener_port_case_s
{
    const char         *json;
    uint16_t            min;
    uint16_t            max;
    multiport_backend_t backend;
    isize_t             port_count;
    uint16_t            ports[3];
} listener_port_case_t;

static uint32_t                    g_registration_calls;
static uint32_t                    g_option_deinit_calls;
static uint32_t                    g_tunnel_destroy_calls;
static uint32_t                    g_registered_whitelist_size;
static uint32_t                    g_registered_blacklist_size;
static bool                        g_registered_has_interface;
static const listener_port_case_t *g_expected_ports;
static uint8_t                     g_expected_protocol;

void __real_socketfilteroptionDeInit(socket_filter_option_t *option);
void __real_tunnelDestroy(tunnel_t *t);
void __wrap_socketfilteroptionDeInit(socket_filter_option_t *option);
void __wrap_tunnelDestroy(tunnel_t *t);
void __wrap_socketacceptorRegister(tunnel_t *tunnel, socket_filter_option_t option, onAccept callback);

void __wrap_socketfilteroptionDeInit(socket_filter_option_t *option)
{
    ++g_option_deinit_calls;
    __real_socketfilteroptionDeInit(option);
}

void __wrap_tunnelDestroy(tunnel_t *t)
{
    ++g_tunnel_destroy_calls;
    __real_tunnelDestroy(t);
}

void __wrap_socketacceptorRegister(tunnel_t *tunnel, socket_filter_option_t option, onAccept callback)
{
    discard tunnel;
    discard callback;

    ++g_registration_calls;
    g_registered_whitelist_size = (uint32_t) vec_ipmask_t_size(&option.white_list);
    g_registered_blacklist_size = (uint32_t) vec_ipmask_t_size(&option.black_list);
    g_registered_has_interface  = option.interface_name != NULL;

    if (g_expected_ports != NULL)
    {
        require(option.protocol == g_expected_protocol, "registered filter has the wrong protocol");
        require(option.port_min == g_expected_ports->min && option.port_max == g_expected_ports->max,
                "registered filter has the wrong port bounds");
        require(option.multiport_backend == g_expected_ports->backend, "registered filter has the wrong backend");
        require(vec_listener_port_t_size(&option.ports) == g_expected_ports->port_count,
                "registered filter has the wrong explicit port count");
        for (isize_t i = 0; i < g_expected_ports->port_count; ++i)
        {
            require(*vec_listener_port_t_at(&option.ports, i) == g_expected_ports->ports[i],
                    "registered filter changed the order of explicit ports");
        }
    }

    /* The real SocketManager consumes these fields after registration. This
     * narrow replacement mirrors that transfer without publishing a global
     * filter during a constructor-only unit test. */
    socketfilteroptionDeInit(&option);
}
#endif

static ipmask_t parseMask(const char *text)
{
    ipmask_t mask = {0};
    require(parseIPWithSubnetMask(text, &mask.ip, &mask.mask) == 4, "failed to parse IPv4 ACL mask");
    return mask;
}

static ip_addr_t parseIp(const char *text)
{
    ip_addr_t ip = {.type = IPADDR_TYPE_V4};
    require(ip4AddrAddressToNetwork(text, &ip.u_addr.ip4) != 0, "failed to parse IPv4 address");
    return ip;
}

static void appendMasks(vec_ipmask_t *list, const char *prefix)
{
    for (uint32_t i = 0; i < kAclCopyItems; ++i)
    {
        char text[32] = {0};
        snprintf(text, sizeof(text), "%s.%u.0/24", prefix, (unsigned int) i);
        require(vec_ipmask_t_push(list, parseMask(text)) != NULL, "failed to populate ACL source vector");
    }
}

static void requireMasksEqual(const vec_ipmask_t *actual, const vec_ipmask_t *expected, const char *message)
{
    require(vec_ipmask_t_size(actual) == vec_ipmask_t_size(expected), message);
    for (isize_t i = 0; i < vec_ipmask_t_size(expected); ++i)
    {
        require(memoryCompare(vec_ipmask_t_at(actual, i), vec_ipmask_t_at(expected, i), sizeof(ipmask_t)) == 0,
                message);
    }
}

static cJSON *createListenerSettings(bool populate_white, bool populate_black)
{
    cJSON *settings = cJSON_CreateObject();
    require(settings != NULL, "failed to allocate listener settings JSON");
    cJSON_AddStringToObject(settings, "address", "127.0.0.1");
    cJSON_AddNumberToObject(settings, "port", 25123);
    cJSON_AddStringToObject(settings, "interface", "acl-copy-test");

    const char *names[]    = {"whitelist", "blacklist"};
    const char *prefixes[] = {"192.0", "198.51"};
    const bool  enabled[]  = {populate_white, populate_black};
    for (size_t list_index = 0; list_index < ARRAY_SIZE(names); ++list_index)
    {
        if (! enabled[list_index])
        {
            continue;
        }

        cJSON *list = cJSON_AddArrayToObject(settings, names[list_index]);
        require(list != NULL, "failed to allocate ACL settings list");
        for (uint32_t item = 0; item < kAclCopyItems; ++item)
        {
            char text[32] = {0};
            snprintf(text, sizeof(text), "%s.%u.0/24", prefixes[list_index], (unsigned int) item);
            cJSON_AddItemToArray(list, cJSON_CreateString(text));
        }
    }

    return settings;
}

static void testEmptyAclCopiesKeepInitializedStorage(void)
{
    socket_filter_option_t option;
    socketfilteroptionInit(&option);
    ipmask_t *const original_white = option.white_list.data;
    ipmask_t *const original_black = option.black_list.data;

    vec_ipmask_t empty = vec_ipmask_t_init();
    require(udplistenerTestCopyIpMaskList(&option.white_list, &empty), "empty whitelist copy failed");
    require(udplistenerTestCopyIpMaskList(&option.black_list, &empty), "empty blacklist copy failed");

    require(option.white_list.data == original_white, "empty whitelist copy replaced initialized storage");
    require(option.black_list.data == original_black, "empty blacklist copy replaced initialized storage");
    require(vec_ipmask_t_size(&option.white_list) == 0, "empty whitelist copy changed size");
    require(vec_ipmask_t_size(&option.black_list) == 0, "empty blacklist copy changed size");

    vec_ipmask_t_drop(&empty);
    socketfilteroptionDeInit(&option);
}

static void testAclCopiesGrowAndPreserveMatching(void)
{
    socket_filter_option_t option;
    socketfilteroptionInit(&option);

    vec_ipmask_t white = vec_ipmask_t_init();
    vec_ipmask_t black = vec_ipmask_t_init();
    appendMasks(&white, "192.0");
    appendMasks(&black, "198.51");

    require(udplistenerTestCopyIpMaskList(&option.white_list, &white), "grown whitelist copy failed");
    require(udplistenerTestCopyIpMaskList(&option.black_list, &black), "grown blacklist copy failed");
    require(vec_ipmask_t_capacity(&option.white_list) >= kAclCopyItems,
            "grown whitelist did not reserve complete source capacity");
    require(vec_ipmask_t_capacity(&option.black_list) >= kAclCopyItems,
            "grown blacklist did not reserve complete source capacity");
    requireMasksEqual(&option.white_list, &white, "grown whitelist content changed during copy");
    requireMasksEqual(&option.black_list, &black, "grown blacklist content changed during copy");
    require(socketManagerIpMatchesAcl(parseIp("192.0.7.1"), &option.white_list),
            "grown copied whitelist no longer matches its later entry");
    require(socketManagerIpMatchesAcl(parseIp("198.51.11.1"), &option.black_list),
            "grown copied blacklist no longer matches its later entry");

    socketfilteroptionDeInit(&option);
    vec_ipmask_t_drop(&white);
    vec_ipmask_t_drop(&black);
}

static void testAclCopyRejectsUnrepresentableGeometry(void)
{
    socket_filter_option_t option;
    socketfilteroptionInit(&option);
    ipmask_t *const original = option.white_list.data;
    vec_ipmask_t    source   = {.size = PTRDIFF_MAX / (isize_t) sizeof(ipmask_t) + 1};

    require(! udplistenerTestCopyIpMaskList(&option.white_list, &source), "unrepresentable ACL byte size was accepted");
    require(option.white_list.data == original && vec_ipmask_t_size(&option.white_list) == 0,
            "rejected ACL geometry changed the destination");

    source.size            = PTRDIFF_MAX;
    option.white_list.size = 1;
    require(! udplistenerTestCopyIpMaskList(&option.white_list, &source), "overflowing ACL entry count was accepted");
    require(option.white_list.data == original && vec_ipmask_t_size(&option.white_list) == 1,
            "rejected ACL entry count changed the destination");
    option.white_list.size = 0;
    socketfilteroptionDeInit(&option);
}

#if defined(OS_LINUX)
static worker_t g_workers[2];

static void installCreateWorkerContext(void)
{
    memoryZero(g_workers, sizeof(g_workers));
    g_workers[0].wid            = 0;
    g_workers[1].wid            = 1;

    GSTATE.flag_initialized = true;
    GSTATE.workers          = g_workers;
    GSTATE.workers_count    = ARRAY_SIZE(g_workers) - 1U;
    testWorkerBindWID(0);
}

static void uninstallCreateWorkerContext(void)
{
    testWorkerUnbindWID();
    GSTATE.flag_initialized = false;
    GSTATE.workers          = NULL;
    GSTATE.workers_count    = 0;
}

static void resetCreateCounters(void)
{
    g_registration_calls        = 0;
    g_option_deinit_calls       = 0;
    g_tunnel_destroy_calls      = 0;
    g_registered_whitelist_size = 0;
    g_registered_blacklist_size = 0;
    g_registered_has_interface  = false;
}

static void testCreateDestroyEmptyAndPopulatedAcls(void)
{
    installCreateWorkerContext();

    for (uint32_t populated = 0; populated <= 1; ++populated)
    {
        resetCreateCounters();

        cJSON    *settings = createListenerSettings(populated != 0, populated != 0);
        node_t    node     = {.node_settings_json = settings};
        tunnel_t *t        = udplistenerTunnelCreate(&node);
        require(t != NULL, "valid ACL settings failed to construct UdpListener");
        require(g_registration_calls == 1, "valid ACL settings did not transfer one SocketManager option");
        require(g_option_deinit_calls == 1,
                "registered SocketManager option was not released exactly once by test owner");
        require(g_registered_has_interface, "registered option lost its duplicated interface string");
        require(g_registered_whitelist_size == (populated ? kAclCopyItems : 0),
                "registered whitelist count is incomplete");
        require(g_registered_blacklist_size == (populated ? kAclCopyItems : 0),
                "registered blacklist count is incomplete");

        udplistenerTunnelDestroy(t, wwLifecycleStartupRollback());
        require(g_tunnel_destroy_calls == 1, "valid listener destroy did not release its tunnel once");
        cJSON_Delete(settings);
    }

    uninstallCreateWorkerContext();
}

static void testListenerFilterSettings(node_t node, uint8_t protocol)
{
    const listener_port_case_t valid[] = {
        {"{\"port\":1}", 1, 1, kMultiportBackendNone, 0, {0}},
        {"{\"port\":[65535,1,65535,3],\"multiport-backend\":\"iptables\"}",
         1,
         65535,
         kMultiportBackendSockets,
         3,
         {65535, 1, 3}},
        {"{\"port\":[53,53]}", 53, 53, kMultiportBackendNone, 1, {53}},
        {"{\"port-range\":[53,53]}", 53, 53, kMultiportBackendNone, 0, {0}},
        {"{\"port-range\":[65534,65535]}", 65534, 65535, kMultiportBackendDefault, 0, {0}},
        {"{\"port-range\":[53,54],\"multiport-backend\":\"unknown\"}", 53, 54, kMultiportBackendDefault, 0, {0}},
        {"{\"port-range\":[65534,65535],\"multiport-backend\":\"iptables\"}",
         65534,
         65535,
         kMultiportBackendIptables,
         0,
         {0}},
        {"{\"port-range\":[65534,65535],\"multiport-backend\":\"socket\"}",
         65534,
         65535,
         kMultiportBackendSockets,
         0,
         {0}},
    };
    const char *invalid[] = {
        "{}",
        "{\"port\":53.5}",
        "{\"port\":[]}",
        "{\"port\":[51,52,53,54,55,0]}",
        "{\"port-range\":[53]}",
        "{\"port-range\":[54,53]}",
        "{\"port\":53,\"port-range\":[53,54]}",
        "{\"port\":53,\"whitelist\":[\"192.0.2.1\",\"192.0.2.0/33\"]}",
        "{\"port\":53,\"whitelist\":[\"192.0.2.0/24\"],\"blacklist\":[\"2001:db8::/129\"]}",
        "{\"port\":53,\"whitelist\":[\"192.0.2.1\\u0000/24\"]}",
        "{\"port\":53,\"blacklist\":[42]}",
    };

    installCreateWorkerContext();
    g_expected_protocol = protocol;
    for (size_t i = 0; i < ARRAY_SIZE(valid); ++i)
    {
        resetCreateCounters();
        g_expected_ports = &valid[i];

        cJSON *settings = cJSON_Parse(valid[i].json);
        require(settings != NULL && cJSON_AddStringToObject(settings, "address", "127.0.0.1") != NULL,
                "failed to create port settings fixture");
        node.node_settings_json = settings;

        tunnel_t *t = node.createHandle(&node);
        require(t != NULL, "valid port settings failed to construct listener");
        require(g_registration_calls == 1, "valid port settings did not register a filter exactly once");
        t->onDestroy(t, wwLifecycleStartupRollback());
        cJSON_Delete(settings);
    }

    g_expected_ports = NULL;
    resetCreateCounters();
    cJSON *host_settings = cJSON_Parse("{\"address\":\"127.0.0.1\",\"port\":53,\"whitelist\":[\"192.0.2.1\"],"
                                       "\"blacklist\":[\"2001:db8::1\"]}");
    require(host_settings != NULL, "failed to create host ACL fixture");
    node.node_settings_json = host_settings;
    tunnel_t *listener      = node.createHandle(&node);
    require(listener != NULL && g_registration_calls == 1, "bare IPs failed listener startup");
    require(g_registered_whitelist_size == 1 && g_registered_blacklist_size == 1, "bare IPs missing from filter");
    listener->onDestroy(listener, wwLifecycleStartupRollback());
    cJSON_Delete(host_settings);

    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        resetCreateCounters();

        cJSON *settings = cJSON_Parse(invalid[i]);
        require(settings != NULL && cJSON_AddStringToObject(settings, "address", "127.0.0.1") != NULL,
                "failed to create invalid filter settings fixture");
        node.node_settings_json = settings;

        ww_startup_context_t startup = {0};
        wwStartupContextBegin(&startup);
        tunnel_t *t = node.createHandle(&node);
        discard   wwStartupContextEnd(&startup);
        require(t == NULL, "invalid filter settings constructed a listener");
        require(g_registration_calls == 0, "invalid filter settings registered a filter");
        require(g_option_deinit_calls == 1, "invalid filter settings did not release filter storage exactly once");
        require(g_tunnel_destroy_calls == 1,
                "invalid filter settings did not destroy the partial listener exactly once");
        cJSON_Delete(settings);
    }
    uninstallCreateWorkerContext();
}
#endif

int main(void)
{
    testCaseSet("udplistener_acl_copy_test");
    testEmptyAclCopiesKeepInitializedStorage();
    testAclCopiesGrowAndPreserveMatching();
    testAclCopyRejectsUnrepresentableGeometry();
#if defined(OS_LINUX)
    testCreateDestroyEmptyAndPopulatedAcls();
    testListenerFilterSettings(nodeUdpListenerGet(), IPPROTO_UDP);
#if defined(LISTENER_PORT_TEST_WITH_TCP)
    testListenerFilterSettings(nodeTcpListenerGet(), IPPROTO_TCP);
#endif
#endif

    puts("udplistener_acl_copy_test: all cases passed");
    return 0;
}
