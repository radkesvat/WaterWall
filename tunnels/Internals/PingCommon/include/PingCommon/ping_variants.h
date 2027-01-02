#pragma once

#include "PingCommon/ping6_wire.h"
#include "PingCommon/ping_ipv4.h"
#include "lwip/icmp.h"

// PacketGenerator and PacketCounter use the same ordered set of test frames.
typedef struct ping_variant_s
{
    uint8_t     protocol;
    uint8_t     type;
    uint8_t     code;
    bool        bad_checksum;
    const char *name;
} ping_variant_t;

static const ping_variant_t kPingVariants[] = {
    {IP_PROTO_ICMP, ICMP_ECHO, 0, false, "ping-echo-request"},
    {IP_PROTO_ICMP, ICMP_ER, 0, false, "ping-echo-reply"},
    {IP_PROTO_ICMP, ICMP_DUR, ICMP_DUR_PORT, false, "ping-port-unreachable"},
    {IP_PROTO_ICMP, ICMP_ECHO, 0, true, "ping-echo-request-bad-checksum"},
    {kPing6WireProtocol, kPing6WireEchoRequest, 0, false, "ping6-direct-echo-request"},
    {kPing6WireProtocol, kPing6WireEchoReply, 0, false, "ping6-direct-echo-reply"},
    {kPing6WireProtocol, kPing6WireEchoRequest, 0, true, "ping6-direct-echo-request-bad-checksum"},
    {kPing6WireIpv6InIpv4Protocol, kPing6WireEchoRequest, 0, false, "ping6-in-ipv4-echo-request"},
    {kPing6WireIpv6InIpv4Protocol, kPing6WireEchoReply, 0, false, "ping6-in-ipv4-echo-reply"},
    {kPing6WireIpv6InIpv4Protocol, kPing6WireEchoRequest, 0, true, "ping6-in-ipv4-echo-request-bad-checksum"},
};

static inline uint16_t pingvariantOverhead(uint8_t protocol)
{
    if (protocol == IP_PROTO_ICMP)
        return kPingIpv4Overhead;
    return protocol == kPing6WireProtocol ? kPing6WireEncapsulationOverhead : kPing6WireIpv6InIpv4Overhead;
}

static inline ping6_wire_config_t pingvariantPing6Config(bool nested, bool receiver)
{
    ping6_wire_config_t config = {.identifier = 1, .mode = nested ? kPing6WireIpv6InIpv4 : kPing6WireDirect};
    if (nested)
    {
        IP6_ADDR(&config.local_ipv6, PP_HTONL(0x20010db8), 0, 0, lwip_htonl(receiver ? 2U : 1U));
        IP6_ADDR(&config.peer_ipv6, PP_HTONL(0x20010db8), 0, 0, lwip_htonl(receiver ? 1U : 2U));
    }
    return config;
}
