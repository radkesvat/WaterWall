/*
 * Covers: lwip pretend udp dispatch; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: The included implementation/API and the deterministic inputs shown below; no integration
 * topology is implied.
 * Cases: runFixture, runBoundaryFixture
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.lwip_pretend_udp_dispatch_unit
 */
#include "ww_lwip.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "wwapi.h"

#include "fixtures/lwip/lwip_test_runtime.h"

typedef struct input_pbuf_s
{
    struct pbuf_custom custom;
    uint8_t            bytes[20 + UDP_HLEN + 64];
    uint32_t           free_count;
} input_pbuf_t;

typedef struct udp_flow_probe_s
{
    ip_addr_t       source;
    ip_addr_t       destination;
    uint16_t        source_port;
    uint16_t        destination_port;
    const uint8_t  *payload;
    uint16_t        payload_length;
    struct udp_pcb *child;
    uint32_t        accept_count;
    uint32_t        receive_count;
} udp_flow_probe_t;

typedef struct udp_dispatch_fixture_s
{
    struct netif     netif;
    struct udp_pcb  *listener;
    udp_flow_probe_t flows[2];
    const char      *failure;
    atomic_bool      completed;
} udp_dispatch_fixture_t;

typedef struct udp_datagram_case_s
{
    const char *name;
    uint16_t    declared_length;
    uint16_t    wire_payload_length;
    uint16_t    delivered_length;
    bool        accepted;
    bool        chained;
    bool        corrupt_checksum;
} udp_datagram_case_t;

static void fixtureFail(udp_dispatch_fixture_t *fixture, const char *message)
{
    if (fixture->failure == NULL)
    {
        fixture->failure = message;
    }
}

static bool fixtureExpect(udp_dispatch_fixture_t *fixture, bool condition, const char *message)
{
    if (! condition)
    {
        fixtureFail(fixture, message);
        return false;
    }
    return true;
}

static void inputPbufFree(struct pbuf *p)
{
    input_pbuf_t *input = (input_pbuf_t *) ((uint8_t *) p - offsetof(input_pbuf_t, custom.pbuf));
    ++input->free_count;
}

static err_t pretendNetifInit(struct netif *netif)
{
    netif->name[0] = 'p';
    netif->name[1] = 'u';
    netif->mtu     = 1500;
    netif->flags   = NETIF_FLAG_PRETEND;
    return ERR_OK;
}

static udp_flow_probe_t *findFlowForChild(udp_dispatch_fixture_t *fixture, const struct udp_pcb *child)
{
    for (size_t i = 0; i < ARRAY_SIZE(fixture->flows); ++i)
    {
        udp_flow_probe_t *flow = &fixture->flows[i];
        if (child->remote_port == flow->source_port && child->local_port == flow->destination_port &&
            ip_addr_cmp(&child->remote_ip, &flow->source) && ip_addr_cmp(&child->local_ip, &flow->destination))
        {
            return flow;
        }
    }
    return NULL;
}

static udp_flow_probe_t *findFlowForReceivedPacket(udp_dispatch_fixture_t *fixture, const struct udp_pcb *child,
                                                   const ip_addr_t *source, uint16_t source_port)
{
    udp_flow_probe_t *flow = findFlowForChild(fixture, child);
    if (flow != NULL && source_port == flow->source_port && ip_addr_cmp(source, &flow->source))
    {
        return flow;
    }
    return NULL;
}

static void discardUnexpectedChildDatagram(void *argument, struct udp_pcb *child, struct pbuf *p,
                                           const ip_addr_t *source, u16_t source_port)
{
    discard child;
    discard source;
    discard source_port;

    fixtureFail(argument, "listener scan could not install the connected child receive callback");
    if (p != NULL)
    {
        pbuf_free(p);
    }
}

static void receiveChildDatagram(void *argument, struct udp_pcb *child, struct pbuf *p, const ip_addr_t *source,
                                 u16_t source_port)
{
    udp_dispatch_fixture_t *fixture = argument;
    udp_flow_probe_t       *flow =
        child != NULL && source != NULL ? findFlowForReceivedPacket(fixture, child, source, source_port) : NULL;

    if (flow == NULL)
    {
        fixtureFail(fixture, "received datagram did not match a connected child tuple");
    }
    else
    {
        uint8_t received[64];

        ++flow->receive_count;
        if (p == NULL)
        {
            fixtureFail(fixture, "connected child received a NULL datagram");
        }
        else if (p->tot_len != flow->payload_length || p->tot_len > sizeof(received) ||
                 pbuf_copy_partial(p, received, p->tot_len, 0) != p->tot_len ||
                 ! memoryEqual(received, flow->payload, flow->payload_length))
        {
            fixtureFail(fixture, "connected child did not receive exactly the UDP application payload");
        }
    }

    if (p != NULL)
    {
        pbuf_free(p);
    }
}

static void acceptPretendChild(void *argument, struct udp_pcb *child, struct pbuf *p, const ip_addr_t *address,
                               u16_t port)
{
    discard address;
    discard port;

    udp_dispatch_fixture_t *fixture = argument;
    if (child == fixture->listener)
    {
        fixtureFail(fixture, "wildcard listener reached the ordinary UDP callback path");
        if (p != NULL)
        {
            pbuf_free(p);
        }
        return;
    }

    udp_flow_probe_t *flow = child != NULL ? findFlowForChild(fixture, child) : NULL;
    if (flow == NULL)
    {
        fixtureFail(fixture, "listener scan did not allocate the expected connected child");
        if (child != NULL)
        {
            udp_recv(child, discardUnexpectedChildDatagram, fixture);
        }
        return;
    }
    if (flow->child != NULL)
    {
        fixtureFail(fixture, "listener scan created more than one child for one tuple");
        udp_recv(child, discardUnexpectedChildDatagram, fixture);
        return;
    }

    ++flow->accept_count;
    flow->child = child;
    if (! fixtureExpect(
            fixture, (child->flags & UDP_FLAGS_CONNECTED) != 0, "listener scan created an unconnected child") ||
        ! fixtureExpect(fixture,
                        udp_bind_netif_checked(child, &fixture->netif) == ERR_OK,
                        "could not retain the child on the pretend netif"))
    {
        udp_recv(child, discardUnexpectedChildDatagram, fixture);
        return;
    }

    /* The listener scan still owns p and will redispatch it through this callback. */
    udp_recv(child, receiveChildDatagram, fixture);
}

static void writeIpv4Checksum(uint8_t *packet)
{
    uint32_t sum = 0;

    PUT_BE16(packet + 10, 0);
    for (uint32_t offset = 0; offset < 20; offset += 2)
    {
        sum += GET_BE16(packet + offset);
    }
    while ((sum >> 16U) != 0)
    {
        sum = (sum & UINT32_C(0xFFFF)) + (sum >> 16U);
    }
    PUT_BE16(packet + 10, (uint16_t) ~sum);
}

static uint16_t udpChecksum(const uint8_t *packet, uint16_t length)
{
    uint32_t sum = IP_PROTO_UDP + length;

    for (uint32_t offset = 12; offset < 20; offset += 2)
    {
        sum += GET_BE16(packet + offset);
    }
    for (uint32_t offset = 0; offset < length; offset += 2)
    {
        sum += (uint32_t) packet[20 + offset] << 8U;
        if (offset + 1U < length)
        {
            sum += packet[20 + offset + 1U];
        }
    }
    while ((sum >> 16U) != 0)
    {
        sum = (sum & UINT32_C(0xFFFF)) + (sum >> 16U);
    }
    return (uint16_t) ~sum;
}

static bool injectIpv4UdpBoundary(udp_dispatch_fixture_t *fixture, const udp_flow_probe_t *flow,
                                  uint16_t identification, const udp_datagram_case_t *test_case, bool checksum)
{
    input_pbuf_t   input         = {0};
    input_pbuf_t   tail          = {0};
    const uint16_t packet_length = (uint16_t) (20U + UDP_HLEN + test_case->wire_payload_length);
    const uint16_t first_length  = test_case->chained ? 20U + UDP_HLEN + 2U : packet_length;

    input.custom.custom_free_function = inputPbufFree;
    tail.custom.custom_free_function  = inputPbufFree;
    input.bytes[0]                    = 0x45;
    input.bytes[8]                    = 64;
    input.bytes[9]                    = IP_PROTO_UDP;
    PUT_BE16(input.bytes + 2, packet_length);
    PUT_BE16(input.bytes + 4, identification);
    memoryCopy(input.bytes + 12, &ip_2_ip4(&flow->source)->addr, sizeof(ip_2_ip4(&flow->source)->addr));
    memoryCopy(input.bytes + 16, &ip_2_ip4(&flow->destination)->addr, sizeof(ip_2_ip4(&flow->destination)->addr));
    PUT_BE16(input.bytes + 20, flow->source_port);
    PUT_BE16(input.bytes + 22, flow->destination_port);
    PUT_BE16(input.bytes + 24, test_case->declared_length);
    PUT_BE16(input.bytes + 26, 0);
    memoryCopy(input.bytes + 20 + UDP_HLEN, flow->payload, test_case->wire_payload_length);
    if (checksum)
    {
        uint16_t checksum_value = UINT16_C(0x1234);
        if (test_case->declared_length >= UDP_HLEN && test_case->declared_length <= packet_length - 20U)
        {
            checksum_value = udpChecksum(input.bytes, test_case->declared_length);
            if (checksum_value == 0)
            {
                checksum_value = UINT16_MAX;
            }
            if (test_case->corrupt_checksum)
            {
                checksum_value ^= UINT16_C(0x8000);
                if (checksum_value == 0)
                {
                    checksum_value = 1;
                }
            }
        }
        PUT_BE16(input.bytes + 26, checksum_value);
        if (test_case->accepted && test_case->declared_length < packet_length - 20U &&
            ! fixtureExpect(fixture,
                            udpChecksum(input.bytes, (uint16_t) (packet_length - 20U)) != 0,
                            "trailing bytes did not distinguish the declared UDP checksum span"))
        {
            return false;
        }
    }
    writeIpv4Checksum(input.bytes);

    struct pbuf *p = pbuf_alloced_custom(PBUF_RAW, first_length, PBUF_REF, &input.custom, input.bytes, first_length);
    if (! fixtureExpect(fixture, p != NULL, "failed to allocate a custom ingress pbuf"))
    {
        return false;
    }
    if (test_case->chained)
    {
        const uint16_t tail_length = packet_length - first_length;
        memoryCopy(tail.bytes, input.bytes + first_length, tail_length);
        struct pbuf *q = pbuf_alloced_custom(PBUF_RAW, tail_length, PBUF_REF, &tail.custom, tail.bytes, tail_length);
        if (! fixtureExpect(fixture, q != NULL, "failed to allocate a custom chained ingress pbuf"))
        {
            pbuf_free(p);
            return false;
        }
        pbuf_cat(p, q);
    }

    if (! fixtureExpect(fixture, ip_input(p, &fixture->netif) == ERR_OK, "IPv4 input failed to consume a UDP datagram"))
    {
        return false;
    }
    return fixtureExpect(fixture, input.free_count == 1, "ingress pbuf was not released exactly once") &&
           fixtureExpect(fixture,
                         tail.free_count == (test_case->chained ? 1U : 0U),
                         "chained ingress pbuf was not released exactly once");
}

static bool injectIpv4UdpDatagram(udp_dispatch_fixture_t *fixture, const udp_flow_probe_t *flow,
                                  uint16_t identification)
{
    const udp_datagram_case_t test_case = {
        .declared_length     = (uint16_t) (UDP_HLEN + flow->payload_length),
        .wire_payload_length = flow->payload_length,
        .delivered_length    = flow->payload_length,
        .accepted            = true,
    };
    return injectIpv4UdpBoundary(fixture, flow, identification, &test_case, false);
}

static bool setupFixture(udp_dispatch_fixture_t *fixture)
{
    ip4_addr_t local;
    ip4_addr_t netmask;
    ip4_addr_t gateway;

    IP4_ADDR(&local, 192, 0, 2, 1);
    IP4_ADDR(&netmask, 255, 255, 255, 0);
    IP4_ADDR(&gateway, 0, 0, 0, 0);
    if (! fixtureExpect(fixture,
                        netif_add(&fixture->netif, &local, &netmask, &gateway, NULL, pretendNetifInit, ip_input) !=
                            NULL,
                        "failed to add the pretend netif"))
    {
        return false;
    }
    netif_set_up(&fixture->netif);
    netif_set_link_up(&fixture->netif);

    fixture->listener = udp_new_ip_type(IPADDR_TYPE_ANY);
    if (! fixtureExpect(fixture, fixture->listener != NULL, "failed to allocate the wildcard pretend listener") ||
        ! fixtureExpect(fixture,
                        udp_bind_netif_checked(fixture->listener, &fixture->netif) == ERR_OK,
                        "failed to bind the listener to the pretend netif") ||
        ! fixtureExpect(
            fixture, udp_bind(fixture->listener, NULL, 0) == ERR_OK, "failed to bind the wildcard pretend listener"))
    {
        return false;
    }

    udp_recv(fixture->listener, acceptPretendChild, fixture);
    return fixtureExpect(fixture,
                         fixture->listener->local_port == 0,
                         "pretend listener unexpectedly acquired an ephemeral port") &&
           fixtureExpect(fixture,
                         IP_IS_ANY_TYPE_VAL(fixture->listener->local_ip),
                         "pretend listener did not retain its ANY local address") &&
           fixtureExpect(fixture,
                         (fixture->listener->flags & UDP_FLAGS_CONNECTED) == 0,
                         "pretend listener unexpectedly became connected");
}

static void cleanupFixture(udp_dispatch_fixture_t *fixture)
{
    for (size_t i = 0; i < ARRAY_SIZE(fixture->flows); ++i)
    {
        if (fixture->flows[i].child != NULL)
        {
            udp_recv(fixture->flows[i].child, NULL, NULL);
            udp_remove(fixture->flows[i].child);
            fixture->flows[i].child = NULL;
        }
    }
    if (fixture->listener != NULL)
    {
        udp_recv(fixture->listener, NULL, NULL);
        udp_remove(fixture->listener);
        fixture->listener = NULL;
    }
    fixtureExpect(fixture, udp_pcbs == NULL, "fixture cleanup left UDP PCBs attached");
    if (fixture->netif.generation != 0)
    {
        const u8_t netif_index = netif_get_index(&fixture->netif);

        netif_remove(&fixture->netif);
        fixtureExpect(fixture, netif_get_by_index(netif_index) == NULL, "fixture cleanup left the netif attached");
        fixture->netif.generation = 0;
    }
}

static bool verifyFixture(udp_dispatch_fixture_t *fixture)
{
    if (! fixtureExpect(
            fixture, fixture->listener->recv == acceptPretendChild, "wildcard listener callback was replaced") ||
        ! fixtureExpect(
            fixture, fixture->listener->recv_arg == fixture, "wildcard listener callback argument changed") ||
        ! fixtureExpect(fixture, fixture->listener->local_port == 0, "wildcard listener local port was rewritten") ||
        ! fixtureExpect(fixture,
                        IP_IS_ANY_TYPE_VAL(fixture->listener->local_ip),
                        "wildcard listener local address was rewritten") ||
        ! fixtureExpect(
            fixture, (fixture->listener->flags & UDP_FLAGS_CONNECTED) == 0, "wildcard listener became connected"))
    {
        return false;
    }

    for (size_t i = 0; i < ARRAY_SIZE(fixture->flows); ++i)
    {
        udp_flow_probe_t *flow = &fixture->flows[i];
        if (! fixtureExpect(fixture, flow->accept_count == 1, "fresh UDP tuple was not accepted exactly once") ||
            ! fixtureExpect(fixture, flow->receive_count == 1, "fresh UDP tuple was not delivered exactly once") ||
            ! fixtureExpect(fixture, flow->child != NULL, "listener scan did not retain its connected child"))
        {
            return false;
        }
    }
    return fixtureExpect(
        fixture, fixture->flows[0].child != fixture->flows[1].child, "separate UDP tuples shared one connected child");
}

static void runFixture(void *argument)
{
    static const uint8_t    first_payload[]  = "port-zero";
    static const uint8_t    second_payload[] = "second-flow";
    udp_dispatch_fixture_t *fixture          = argument;

    IP4_ADDR(ip_2_ip4(&fixture->flows[0].source), 198, 51, 100, 20);
    IP_SET_TYPE(&fixture->flows[0].source, IPADDR_TYPE_V4);
    IP4_ADDR(ip_2_ip4(&fixture->flows[0].destination), 203, 0, 113, 30);
    IP_SET_TYPE(&fixture->flows[0].destination, IPADDR_TYPE_V4);
    fixture->flows[0].source_port      = 41000;
    fixture->flows[0].destination_port = 0;
    fixture->flows[0].payload          = first_payload;
    fixture->flows[0].payload_length   = sizeof(first_payload) - 1U;

    IP4_ADDR(ip_2_ip4(&fixture->flows[1].source), 198, 51, 100, 21);
    IP_SET_TYPE(&fixture->flows[1].source, IPADDR_TYPE_V4);
    IP4_ADDR(ip_2_ip4(&fixture->flows[1].destination), 203, 0, 113, 31);
    IP_SET_TYPE(&fixture->flows[1].destination, IPADDR_TYPE_V4);
    fixture->flows[1].source_port      = 41001;
    fixture->flows[1].destination_port = 53000;
    fixture->flows[1].payload          = second_payload;
    fixture->flows[1].payload_length   = sizeof(second_payload) - 1U;

    if (setupFixture(fixture))
    {
        discard injectIpv4UdpDatagram(fixture, &fixture->flows[0], 1);
        if (fixture->failure == NULL)
        {
            discard injectIpv4UdpDatagram(fixture, &fixture->flows[1], 2);
        }
        if (fixture->failure == NULL)
        {
            discard verifyFixture(fixture);
        }
    }

    cleanupFixture(fixture);
    atomicStoreExplicit(&fixture->completed, true, memory_order_release);
}

static void runBoundaryFixture(const udp_datagram_case_t *test_case, bool checksum)
{
    static const uint8_t   payload[] = "prefix-trailer";
    udp_dispatch_fixture_t fixture   = {0};
    udp_flow_probe_t      *flow      = &fixture.flows[0];
    char                   name[128];

    snprintf(name, sizeof(name), "lwip_udp_length_%s_%s", test_case->name, checksum ? "checksum" : "zero_checksum");
    testCaseSet(name);
    IP4_ADDR(ip_2_ip4(&flow->source), 198, 51, 100, 40);
    IP_SET_TYPE(&flow->source, IPADDR_TYPE_V4);
    IP4_ADDR(ip_2_ip4(&flow->destination), 203, 0, 113, 50);
    IP_SET_TYPE(&flow->destination, IPADDR_TYPE_V4);
    flow->source_port      = 41002;
    flow->destination_port = 53001;
    flow->payload          = payload;
    flow->payload_length   = test_case->delivered_length;

    if (setupFixture(&fixture))
    {
        discard        injectIpv4UdpBoundary(&fixture, flow, 3, test_case, checksum);
        const uint32_t expected_callbacks = test_case->accepted ? 1U : 0U;
        fixtureExpect(
            &fixture, flow->accept_count == expected_callbacks, "UDP length admission created an unexpected child");
        fixtureExpect(&fixture,
                      flow->receive_count == expected_callbacks,
                      "UDP length admission delivered an unexpected datagram count");
        if (! test_case->accepted)
        {
            fixtureExpect(&fixture,
                          flow->child == NULL && udp_pcbs == fixture.listener && fixture.listener->next == NULL,
                          "rejected UDP input published a connected PCB");
        }
    }
    cleanupFixture(&fixture);
    require(fixture.failure == NULL,
            fixture.failure != NULL ? fixture.failure : "boundary fixture failed without a diagnostic");
}

int main(void)
{
    testCaseSet("lwip_pretend_udp_dispatch_test");
    udp_dispatch_fixture_t fixture = {0};

    require(lwipTestRuntimeInitialize(), "failed to initialize the lwIP random runtime");
    lwipTestEngineBegin(1);
    atomic_init(&fixture.completed, false);
    runFixture(&fixture);
    require(fixture.failure == NULL, fixture.failure != NULL ? fixture.failure : "fixture failed without a diagnostic");
    static const udp_datagram_case_t cases[] = {
        {.name = "zero", .declared_length = 0, .wire_payload_length = 13},
        {.name = "short_header", .declared_length = 7, .wire_payload_length = 13},
        {.name = "oversized", .declared_length = 22, .wire_payload_length = 13},
        {.name = "empty", .declared_length = 8, .accepted = true},
        {.name = "empty_with_trailer", .declared_length = 8, .wire_payload_length = 13, .accepted = true},
        {.name = "full", .declared_length = 21, .wire_payload_length = 13, .delivered_length = 13, .accepted = true},
        {.name = "prefix", .declared_length = 13, .wire_payload_length = 13, .delivered_length = 5, .accepted = true},
        {.name                = "chained_prefix",
         .declared_length     = 13,
         .wire_payload_length = 13,
         .delivered_length    = 5,
         .accepted            = true,
         .chained             = true},
        {.name = "chained_empty", .declared_length = 8, .wire_payload_length = 13, .accepted = true, .chained = true},
        {.name                = "invalid_checksum",
         .declared_length     = 21,
         .wire_payload_length = 13,
         .delivered_length    = 13,
         .corrupt_checksum    = true},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        if (! cases[i].corrupt_checksum)
        {
            runBoundaryFixture(&cases[i], false);
        }
        runBoundaryFixture(&cases[i], true);
    }
    lwipTestEngineEnd();
    lwipTestRuntimeCleanup();
    puts("lwIP pretend UDP dispatch tests passed");
    return 0;
}
