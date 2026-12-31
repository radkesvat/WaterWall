/*
 * Covers: TcpConnector destination parsing, selection and socket defaults with and without Mux.
 * CTest: waterwall.tcpconnector_mux_buffers_unit
 */
#include "TcpConnector/structure.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#ifdef TCP_CONNECTOR_TEST_RANDOM_WRAP
static uint32_t random32_value;
static uint64_t random64_value;
static unsigned random64_calls;

uint32_t __wrap_fastRand32(void);
uint64_t __wrap_fastRand64(void);

uint32_t __wrap_fastRand32(void)
{
    return random32_value;
}

uint64_t __wrap_fastRand64(void)
{
    ++random64_calls;
    return random64_value;
}
#endif

static tunnel_t *construct(node_t *node, cJSON *settings, bool accepted)
{
    require(settings != NULL, "invalid connector fixture");
    *node = (node_t) {
        .name = (char *) "tcp-constructor-test", .type = (char *) "TcpConnector", .node_settings_json = settings};
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    node->instance                   = tcpconnectorTunnelCreate(node);
    const ww_startup_result_t result = wwStartupContextEnd(&startup);
    require((node->instance != NULL) == accepted, "unexpected destination acceptance");
    require(! accepted || wwStartupSucceeded(result), "valid destination recorded a startup failure");
    return node->instance;
}

static void destroy(node_t *node)
{
    if (node->instance != NULL)
        tcpconnectorTunnelDestroy(node->instance, wwLifecycleStartupRollback());
    cJSON_Delete(node->node_settings_json);
}

static cJSON *addDestination(cJSON *array)
{
    cJSON *entry = cJSON_CreateObject();
    require(cJSON_AddItemToArray(array, entry), "add destination fixture");
    require(jsonAddUint64ToObject(entry, "weight", 1), "add weight");
    return entry;
}

static void testAddressSetting(const char *address, bool accepted, uint64_t expected_range, size_t domain_length)
{
    for (unsigned weighted = 0; weighted < 2; ++weighted)
    {
        cJSON *settings    = cJSON_CreateObject();
        cJSON *destination = weighted ? addDestination(cJSON_AddArrayToObject(settings, "addresses")) : settings;
        cJSON_AddStringToObject(destination, "address", address);
        cJSON_AddStringToObject(destination, "port", "dest_context->port");
        node_t    node;
        tunnel_t *t = construct(&node, settings, accepted);
        if (t != NULL)
        {
            require(t->startup.needs == kStartupDestinationPort, "wrong startup requirement for an inherited port");
            line_t             line    = {0};
            address_context_t *context = lineGetDestinationAddressContext(&line);
            addresscontextSetOnlyProtocol(context, IP_PROTO_TCP);
            addresscontextSetPort(context, 8443);
            tcpconnector_prepared_connection_t prepared = {0};
#ifdef TCP_CONNECTOR_TEST_RANDOM_WRAP
            random64_calls = 0;
#endif
            require(tcpconnectorDomainResolverPrepare(NULL, t, &line, &prepared), "destination preparation failed");
#ifdef TCP_CONNECTOR_TEST_RANDOM_WRAP
            require(random64_calls == 0, "selection drew a random number for a single destination");
#endif
            require(context->port == 8443, "replacing the address lost the inherited port");
            require(prepared.outbound_ip_range == expected_range, "CIDR produced an incorrect randomization range");
            if (domain_length != 0)
                require(addresscontextIsDomain(context) && context->domain_len == domain_length &&
                            memcmp(context->domain, address, domain_length) == 0,
                        "domain length was narrowed or domain bytes changed");
            addresscontextReset(context);
        }
        destroy(&node);
    }
}

static void testAddressSettings(void)
{
    const char *invalid[] = {"",
                             "192.0.2.1/not-a-prefix",
                             "192.0.2.1/24tail",
                             "192.0.2.1/",
                             "192.0.2.1/-1",
                             "192.0.2.1/33",
                             "2001:db8::1/63",
                             "2001:db8::1/129",
                             "2001:db8::1/999999999999999999999"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        testCaseSet(invalid[i][0] == '\0' ? "TcpConnector empty address" : invalid[i]);
        testAddressSetting(invalid[i], false, 0, 0);
    }
    const struct
    {
        const char *address;
        uint64_t    range;
    } valid[] = {{"192.0.2.1/0", UINT64_C(1) << 32},
                 {"192.0.2.1/24", UINT64_C(1) << 8},
                 {"192.0.2.1/32", 0},
                 {"2001:db8::1/64", UINT64_MAX},
                 {"2001:db8::1/65", UINT64_C(1) << 63},
                 {"2001:db8::1/128", 1}};
    for (size_t i = 0; i < ARRAY_SIZE(valid); ++i)
    {
        testCaseSet(valid[i].address);
        testAddressSetting(valid[i].address, true, valid[i].range, 0);
    }
    char domain[258];
    memset(domain, 'a', sizeof(domain));
    for (size_t length = 255; length <= 257; ++length)
    {
        testCaseSet("TcpConnector domain length boundary");
        domain[length] = '\0';
        testAddressSetting(domain, length == 255, 0, length);
        domain[length] = 'a';
    }
}

static void testMixedSelectors(void)
{
    const struct
    {
        const char *settings;
        const char *domain;
        uint16_t    port;
    } cases[] = {
        {"{\"address\":\"src_context->address\",\"port\":\"dest_context->port\"}", "source.test", 8443},
        {"{\"addresses\":[{\"address\":\"dest_context->address\",\"port\":\"src_context->port\",\"weight\":2}]}",
         "destination.test",
         1234},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        testCaseSet(cases[i].settings);
        node_t             node;
        tunnel_t          *connector = construct(&node, cJSON_Parse(cases[i].settings), true);
        line_t             line      = {0};
        address_context_t *source    = lineGetSourceAddressContext(&line);
        address_context_t *dest      = lineGetDestinationAddressContext(&line);
        addresscontextDomainSetByString(source, "source.test");
        addresscontextSetPort(source, 1234);
        addresscontextSetOnlyProtocol(source, IP_PROTO_TCP);
        addresscontextDomainSetByString(dest, "destination.test");
        addresscontextSetPort(dest, 8443);
        addresscontextSetTransportOffer(dest, kAddressContextTransportBoth);

        tcpconnector_prepared_connection_t prepared = {0};
        require(tcpconnectorDomainResolverPrepare(NULL, connector, &line, &prepared), "mixed selectors refused");
        addresscontextReset(source);
        require(addresscontextIsDomain(dest) && strcmp(dest->domain, cases[i].domain) == 0 &&
                    dest->port == cases[i].port && dest->proto_tcp && ! dest->proto_udp,
                "mixed selectors lost the original address or port");
        addresscontextReset(dest);
        destroy(&node);
    }
}

static void testDestinationNumbers(void)
{
    static const struct
    {
        const char *port;
        const char *weight;
        uint32_t    expected_status;
    } cases[] = {
        {"1", NULL, kDvsConstant},
        {"65535", "4294967295", kDvsConstant},
        {"443", "4294967296", kDvsEmpty},
        {"443", "4294967297", kDvsEmpty},
        {"443", "0", kDvsEmpty},
        {"443", "-1", kDvsEmpty},
        {"443", "1.0", kDvsEmpty},
        {"443", "1e2", kDvsEmpty},
        {"0", NULL, kDvsEmpty},
        {"-1", NULL, kDvsEmpty},
        {"65536", NULL, kDvsEmpty},
        {"4294967297", NULL, kDvsEmpty},
        {"443.5", "1", kDvsEmpty},
        {"443.0", NULL, kDvsEmpty},
        {"1e2", "1", kDvsEmpty},
        {"\"443\"", NULL, kDvsEmpty},
        {"\"src_context->port\"", NULL, kDvsFirstOption},
        {"\"dest_context->port\"", "1", kDvsSecondOption},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        const bool  weighted = cases[i].weight != NULL;
        static char json[128];
        if (weighted)
            snprintf(json,
                     sizeof(json),
                     "{\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":%s,\"weight\":%s}]}",
                     cases[i].port,
                     cases[i].weight);
        else
            snprintf(json, sizeof(json), "{\"address\":\"127.0.0.1\",\"port\":%s}", cases[i].port);
        testCaseSet(json);
        node_t    node;
        tunnel_t *connector = construct(&node, cJSON_Parse(json), cases[i].expected_status != kDvsEmpty);
        if (connector != NULL)
        {
            const tcpconnector_tstate_t      *state       = tunnelGetConstState(connector);
            const tcpconnector_destination_t *destination = state->destinations;
            require(state->destinations_count == 1 && destination != NULL, "expected one destination");
            const dynamic_value_t port = destination->dest_port_selected;
            require(port.status == cases[i].expected_status, "port selection changed");
            if (port.status == kDvsConstant)
                require(destination->constant_dest_addr.port == strtoul(cases[i].port, NULL, 10),
                        "constant port was narrowed");
            const uint64_t weight = weighted ? strtoul(cases[i].weight, NULL, 10) : 1;
            require(destination->weight == weight && state->destinations_weight_total == weight,
                    "wrong weight or total");
        }
        destroy(&node);
    }
    testCaseSet("TcpConnector weight total exceeds 32 bits");
    cJSON *settings = cJSON_Parse(
        "{\"dns-behaviour\":{\"resolve\":true,\"strategy\":\"only-ipv4\"},"
        "\"nodelay\":false,\"fastopen\":true,\"fwmark\":5,\"interface\":\"eth0\",\"source-ip\":\"192.0.2.1\","
        "\"large-send-buffer\":65536,\"large-recv-buffer\":131072,"
        "\"addresses\":[{\"address\":\"first.test\",\"port\":443,\"weight\":4294967295},"
        "{\"address\":\"second.test\",\"port\":444,\"weight\":1,"
        "\"nodelay\":true,\"fastopen\":false,\"fwmark\":8,\"interface\":null,\"source-ip\":null,"
        "\"large-send-buffer\":false,\"large-recv-buffer\":true,"
        "\"dns-behaviour\":{\"strategy\":\"only-ipv6\"}}]}");
    node_t                       node;
    tunnel_t                    *connector = construct(&node, settings, true);
    const tcpconnector_tstate_t *state     = tunnelGetConstState(connector);
    require(state->destinations_weight_total == UINT64_C(4294967296), "weight total wrapped");
#ifdef TCP_CONNECTOR_TEST_RANDOM_WRAP
    // The last draw for the first destination and the sole draw for the second.
    const struct
    {
        uint64_t             draw;
        const char          *domain;
        uint16_t             port;
        enum domain_strategy strategy;
    } boundary[] = {{UINT32_MAX - 1, "first.test", 443, kDsOnlyIpV4}, {UINT32_MAX, "second.test", 444, kDsOnlyIpV6}};
    for (size_t i = 0; i < ARRAY_SIZE(boundary); ++i)
    {
        line_t                             line     = {0};
        tcpconnector_prepared_connection_t prepared = {0};
        address_context_t                 *dest     = lineGetDestinationAddressContext(&line);
        addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
        random64_calls = 0;
        random64_value = boundary[i].draw;
        require(tcpconnectorDomainResolverPrepare(NULL, connector, &line, &prepared), "weighted preparation failed");
        require(random64_calls == 1, "expected one weighted selection per line");
        require(dest->port == boundary[i].port && addresscontextIsDomain(dest) &&
                    strcmp(dest->domain, boundary[i].domain) == 0,
                "weighted draw selected the wrong destination");
        const tcpconnector_socket_options_t *options = &prepared.socket_options;
        require(dest->domain_strategy == boundary[i].strategy && options->domain_strategy == boundary[i].strategy,
                "selected destination lost its inherited or overridden DNS strategy");
        if (i == 0)
        {
            require(! options->option_tcp_no_delay && options->option_tcp_fast_open && options->fwmark == 5 &&
                        options->send_buffer_size == 65536 && options->recv_buffer_size == 131072,
                    "first destination lost inherited socket options");
            require(options->interface_name && strcmp(options->interface_name, "eth0") == 0 && options->source_ip &&
                        strcmp(options->source_ip, "192.0.2.1") == 0,
                    "first destination lost inherited bindings");
        }
        else
        {
            require(options->option_tcp_no_delay && ! options->option_tcp_fast_open && options->fwmark == 8 &&
                        options->send_buffer_size == 0 && options->recv_buffer_size == kDefaultLargeSocketBufferSize,
                    "second destination lost socket overrides");
            require(options->interface_name == NULL && options->source_ip == NULL,
                    "null did not clear inherited bindings");
        }
        addresscontextReset(dest);
    }
#endif
    destroy(&node);
}

#ifdef TCP_CONNECTOR_TEST_RANDOM_WRAP
static void testFreeBindBoundaries(void)
{
    testCaseSet("TcpConnector IPv4 full host range");
    address_context_t context = {0};
    require(addresscontextSetIpAddress(&context, "192.0.2.1"), "set IPv4 fixture");
    random32_value = UINT32_MAX;
    require(tcpconnectorApplyFreeBindRandomDestIp(&context, UINT64_C(1) << 32), "apply IPv4 /0 range");
    require(ntohl(context.ip_address.u_addr.ip4.addr) == UINT32_MAX, "IPv4 /0 did not include the highest host");

    testCaseSet("TcpConnector IPv6 full host range");
    const uint64_t values[] = {0, UINT64_MAX};
    for (size_t i = 0; i < ARRAY_SIZE(values); ++i)
    {
        require(addresscontextSetIpAddress(&context, "2001:db8::1"), "set IPv6 fixture");
        uint8_t prefix[8];
        memoryCopy(prefix, &context.ip_address.u_addr.ip6, sizeof(prefix));
        random64_value = values[i];
        require(tcpconnectorApplyFreeBindRandomDestIp(&context, UINT64_MAX), "apply IPv6 /64 range");
        uint64_t host;
        memoryCopy(&host, (const uint8_t *) &context.ip_address.u_addr.ip6 + 8, sizeof(host));
        require(ntohll(host) == values[i], "IPv6 /64 retained a base host bit or excluded the highest host");
        require(memcmp(prefix, &context.ip_address.u_addr.ip6, sizeof(prefix)) == 0, "IPv6 /64 changed its prefix");
    }

    testCaseSet("TcpConnector IPv6 single host");
    require(addresscontextSetIpAddress(&context, "2001:db8::1"), "set IPv6 /128 fixture");
    ip_addr_t original = context.ip_address;
    require(tcpconnectorApplyFreeBindRandomDestIp(&context, 1), "apply IPv6 /128 range");
    require(memcmp(&original, &context.ip_address, sizeof(original)) == 0, "IPv6 /128 changed its only host");
}
#endif

static void addBufferOption(cJSON *object, const char *key, unsigned option, uint64_t size)
{
    if (option == 3)
        require(jsonAddUint64ToObject(object, key, size), "add buffer size");
    else if (option != 0)
        cJSON_AddBoolToObject(object, key, option == 2);
}

static void testBuffers(bool tune_enabled, bool prefer_large, unsigned send_option, unsigned recv_option)
{
    GSTATE.tcp_tune_enabled = tune_enabled;
    const int default_size  = prefer_large ? kDefaultLargeSocketBufferSize : 0;
    /* Omitted, explicit false, true and a custom size. */
    const int configured_sizes[]  = {default_size, 0, kDefaultLargeSocketBufferSize, 131072};
    const int destination_sizes[] = {0, 0, kDefaultLargeSocketBufferSize, 65536};
    for (unsigned weighted = 0; weighted < 2; ++weighted)
    {
        cJSON *settings = cJSON_CreateObject();
        addBufferOption(settings, "large-send-buffer", send_option, 131072);
        addBufferOption(settings, "large-recv-buffer", recv_option, 131072);
        const unsigned count   = weighted ? 16 : 1;
        cJSON         *entries = weighted ? cJSON_AddArrayToObject(settings, "addresses") : NULL;
        for (unsigned i = 0; i < count; ++i)
        {
            cJSON *entry = weighted ? addDestination(entries) : settings;
            if (weighted)
            {
                addBufferOption(entry, "large-send-buffer", i / 4, 65536);
                addBufferOption(entry, "large-recv-buffer", i % 4, 65536);
            }
            cJSON_AddStringToObject(entry, "address", "127.0.0.1");
            require(jsonAddUint64ToObject(entry, "port", 443), "add port");
        }

        node_t         node;
        tunnel_chain_t chain = {.prefer_large_tcp_buffers = prefer_large};
        tunnel_t      *t     = construct(&node, settings, true);
        t->chain             = &chain;
        tcpconnectorTunnelOnStart(t);

        const tcpconnector_tstate_t *state = tunnelGetConstState(t);
        require(state->destinations_count == count, "incorrect destination count");
        for (unsigned i = 0; i < count; ++i)
        {
            const unsigned                       send    = i / 4;
            const unsigned                       recv    = i % 4;
            const tcpconnector_socket_options_t *options = &state->destinations[i].socket_options;
            require(options->send_buffer_size == (send ? destination_sizes[send] : configured_sizes[send_option]),
                    "incorrect destination send-buffer size");
            require(options->recv_buffer_size == (recv ? destination_sizes[recv] : configured_sizes[recv_option]),
                    "incorrect destination receive-buffer size");
        }
        destroy(&node);
    }
}

static void testPinnedDnsDestination(void)
{
    testCaseSet("TcpConnector preserves a pinned DNS peer and rejects UDP");
    for (unsigned weighted = 0; weighted < 2; ++weighted)
    {
        const char *settings =
            weighted
                ? "{\"large-send-buffer\":65536,\"adresses\":[{\"address\":\"192.0.2.1/25\",\"port\":443,\"weight\":1,"
                  "\"large-send-buffer\":131072,\"dns-behaviour\":{\"strategy\":\"prefer-ipv6\"}}]}"
                : "{\"address\":\"192.0.2.1/24\",\"port\":443,\"large-send-buffer\":65536}";
        node_t             node;
        tunnel_t          *connector = construct(&node, cJSON_Parse(settings), true);
        line_t             line      = {0};
        address_context_t *peer      = lineGetDestinationAddressContext(&line);
        require(addresscontextSetIpAddress(peer, "203.0.113.53"), "DNS target setup failed");
        const ip_addr_t expected = peer->ip_address;
        addresscontextSetPort(peer, 5353);
        addresscontextSetOnlyProtocol(peer, IP_PROTO_TCP);
        addresscontextSetResolverDns(peer, true);
        addresscontextSetDestinationPinned(peer, true);
        tcpconnector_prepared_connection_t prepared = {0};
        require(tcpconnectorDomainResolverPrepare(NULL, connector, &line, &prepared), "pinned TCP target refused");
        require(ip_addr_cmp(&peer->ip_address, &expected) && peer->port == 5353 && peer->proto_tcp && ! peer->proto_udp,
                "static connector settings replaced the pinned DNS endpoint");
        require(! addresscontextDestinationIsPinned(peer) && addresscontextIsResolverDns(peer),
                "TCP pin was not consumed or DNS origin was erased");
        require(prepared.outbound_ip_range == 0, "CIDR randomization still applies to the pinned DNS endpoint");
        require(prepared.socket_options.send_buffer_size == (weighted ? 131072 : 65536) &&
                    prepared.socket_options.domain_strategy == (weighted ? kDsPreferIpV6 : kDsPreferIpV4),
                "pinned DNS target lost the selected socket options");
        addresscontextSetOnlyProtocol(peer, IP_PROTO_UDP);
        addresscontextSetDestinationPinned(peer, true);
        require(! tcpconnectorDomainResolverPrepare(NULL, connector, &line, &prepared),
                "TCP connector silently converted pinned UDP DNS to TCP");
        require(peer->proto_udp && ! peer->proto_tcp && peer->port == 5353 && ip_addr_cmp(&peer->ip_address, &expected),
                "refused UDP peer was rewritten");
        addresscontextReset(peer);
        destroy(&node);
    }
}

static void testDnsPolicyDestinations(void)
{
    const struct
    {
        const char          *settings;
        bool                 accepted;
        bool                 resolve;
        enum domain_strategy strategy;
    } cases[] = {
        {"{\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":443,\"weight\":1,"
         "\"domain-strategy\":\"only-ipv6\"}]}",
         false,
         false,
         kDsInvalid},
        {"{\"destinations\":[{\"address\":\"127.0.0.1\",\"port\":443,\"weight\":1,"
         "\"dns-behaviour\":{\"strategy\":\"only-ipv6\"}}]}",
         true,
         true,
         kDsOnlyIpV6},
        {"{\"dns-behaviour\":{\"resolve\":true,\"strategy\":\"only-ipv6\"},"
         "\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":443,\"weight\":1,"
         "\"dns-behaviour\":{\"strategy\":\"core-settings\"}}]}",
         true,
         true,
         kDsPreferIpV4},
        {"{\"dns-behaviour\":{\"resolve\":false},"
         "\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":443,\"weight\":1}]}",
         true,
         false,
         kDsPreferIpV4},
        {"{\"dns-behaviour\":{\"resolve\":false},"
         "\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":443,\"weight\":1,"
         "\"dns-behaviour\":{\"strategy\":\"only-ipv4\"}}]}",
         false,
         false,
         kDsInvalid},
        {"{\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":443,\"weight\":1,"
         "\"domain-strategy\":\"ipv4\",\"dns-behaviour\":{\"strategy\":\"only-ipv4\"}}]}",
         false,
         false,
         kDsInvalid},
        {"{\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":443,\"weight\":1,"
         "\"dns-behaviour\":{\"resolve\":true,\"strategy\":\"only-ipv4\"}}]}",
         false,
         false,
         kDsInvalid},
        {"{\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":443,\"weight\":1,"
         "\"dns-behaviour\":{\"strategy\":3}}]}",
         false,
         false,
         kDsInvalid},
        {"{\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":443,\"weight\":1,"
         "\"dns-behaviour\":{}}]}",
         false,
         false,
         kDsInvalid},
        {"{\"address\":\"127.0.0.1\",\"port\":443,"
         "\"dns-behaviour\":{\"resolve\":true,\"mode\":\"chain\",\"servers\":[\"127.0.0.1:53\"]}}",
         false,
         false,
         kDsInvalid},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        testCaseSet(cases[i].settings);
        node_t    node;
        tunnel_t *connector = construct(&node, cJSON_Parse(cases[i].settings), cases[i].accepted);
        if (connector != NULL)
        {
            const tcpconnector_tstate_t *state = tunnelGetConstState(connector);
            require(state->dns_policy.resolve == cases[i].resolve, "resolve flag was lost");
            require(state->destinations_count == 1 &&
                        state->destinations[0].socket_options.domain_strategy == cases[i].strategy,
                    "weighted destination lost its effective DNS strategy");
            require(domainresolverTunnelResolutionEnabled(state->domain_resolver.instance) == cases[i].resolve,
                    "preparation helper did not retain disabled DNS policy");
        }
        destroy(&node);
    }
}

static void testInvalidDestinations(void)
{
    const char *invalid[] = {
        "{\"addresses\":[]}",
        "{\"addresses\":[{\"address\":\"a.test\",\"port\":443}]}",
        "{\"addresses\":[{\"address\":\"a.test\",\"port\":443,\"weight\":1,\"source-ip\":\"invalid\"}]}",
        "{\"address\":\"a.test\",\"port\":443,\"addresses\":[{\"address\":\"b.test\",\"port\":80,\"weight\":1}]}",
        "{\"addresses\":[{\"address\":\"a.test\",\"port\":443,\"weight\":1}],\"destinations\":[]}",
        // Roll back the first entry and the partially parsed second entry.
        "{\"interface\":\"eth0\",\"source-ip\":\"192.0.2.1\",\"addresses\":["
        "{\"address\":\"a.test\",\"port\":443,\"weight\":1},"
        "{\"address\":\"b.test\",\"port\":0,\"weight\":2,\"interface\":\"eth1\"}]}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        testCaseSet(invalid[i]);
        node_t node;
        construct(&node, cJSON_Parse(invalid[i]), false);
        destroy(&node);
    }
}

int main(void)
{
    GSTATE.workers_count   = 1;
    GSTATE.domain_strategy = kDsPreferIpV4;
    testCaseSet("tcpconnector_mux_buffers_test");
    for (unsigned tune = 0; tune < 2; ++tune)
    {
        for (unsigned prefer_large = 0; prefer_large < 2; ++prefer_large)
        {
            for (unsigned send_option = 0; send_option < 4; ++send_option)
            {
                for (unsigned recv_option = 0; recv_option < 4; ++recv_option)
                {
                    testBuffers(tune != 0, prefer_large != 0, send_option, recv_option);
                }
            }
        }
    }
    GSTATE.tcp_tune_enabled = false;
    testAddressSettings();
    testInvalidDestinations();
    testMixedSelectors();
    testDestinationNumbers();
    testDnsPolicyDestinations();
    testPinnedDnsDestination();
#ifdef TCP_CONNECTOR_TEST_RANDOM_WRAP
    testFreeBindBoundaries();
#endif
    return 0;
}
