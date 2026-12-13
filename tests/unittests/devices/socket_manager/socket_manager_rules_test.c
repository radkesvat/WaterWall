/*
 * Covers: socket manager rules.
 * Cases: testRuleRanks, testSpecificSinglePort, testWildcardRange, testSpecificWithInterface,
 * testWildcardWithInterface, testIpv6Tool, testEmptyDestTreatedAsWildcard, testOwnedChainCommands; the
 * driver lists the remaining cases
 * CTest: waterwall.socket_manager_rules_unit
 */
#include "wwapi.h"

#include "test_assert.h"

#define require(condition, message)             TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#define requireEqStr(actual, expected, message) TEST_EQUAL_TEXT(TEST_FAILURE_EXIT, actual, expected, message)

// Every generated iptables/ip6tables command must carry exactly one numeric
// xtables-lock wait "-w 5" positioned immediately before "-t nat", and must
// never use a bare "-w" that could wait indefinitely for the xtables lock.
static void requireSingleNumericWait(const char *cmd, const char *message)
{
    const char *wait = strstr(cmd, " -w 5 -t nat ");
    require(wait != NULL, message);
    require(strstr(wait + 1, " -w 5 -t nat ") == NULL, message);
    require(strstr(cmd, " -w -t ") == NULL, message);
}

// Rule ranks must order specific-before-wildcard, with interface-scoped rules first inside each tier so that
// a wildcard listener never steals traffic before a more specific listener's redirect rule is installed.
static void testRuleRanks(void)
{
    int specific_iface = socketManagerComputeRedirectRuleRank(true, true);
    int specific       = socketManagerComputeRedirectRuleRank(true, false);
    int wildcard_iface = socketManagerComputeRedirectRuleRank(false, true);
    int wildcard       = socketManagerComputeRedirectRuleRank(false, false);

    require(specific_iface == 0, "rank: specific+interface should be 0");
    require(specific == 1, "rank: specific should be 1");
    require(wildcard_iface == 2, "rank: wildcard+interface should be 2");
    require(wildcard == 3, "rank: wildcard should be 3");

    // Strict specificity ordering.
    require(specific_iface < specific, "rank: specific+iface must precede specific");
    require(specific < wildcard_iface, "rank: specific must precede wildcard+iface");
    require(wildcard_iface < wildcard, "rank: wildcard+iface must precede wildcard");
}

static void testSpecificSinglePort(void)
{
    char cmd[256];
    socketManagerBuildRedirectCommand(
        cmd, sizeof(cmd), "iptables", "WW_TEST_4", "TCP", true, "10.0.0.1", NULL, 443, 443, 12345);
    requireEqStr(cmd,
                 "iptables -w 5 -t nat -A WW_TEST_4 -p TCP -d 10.0.0.1 --dport 443 -j REDIRECT --to-port 12345",
                 "specific single-port TCP command mismatch");
    requireSingleNumericWait(cmd, "specific single-port command must carry exactly one -w 5 before -t nat");
    require(strstr(cmd, "-A PREROUTING") == NULL, "redirect rules must not be installed directly in PREROUTING");
}

static void testWildcardRange(void)
{
    char cmd[256];
    // Wildcard means: omit -d entirely. Never emit -d 0.0.0.0.
    socketManagerBuildRedirectCommand(
        cmd, sizeof(cmd), "iptables", "WW_TEST_4", "UDP", false, "0.0.0.0", NULL, 1000, 2000, 500);
    requireEqStr(cmd,
                 "iptables -w 5 -t nat -A WW_TEST_4 -p UDP --dport 1000:2000 -j REDIRECT --to-port 500",
                 "wildcard range UDP command mismatch");
    requireSingleNumericWait(cmd, "wildcard range command must carry exactly one -w 5 before -t nat");
    require(strstr(cmd, "-d ") == NULL, "wildcard command must not contain a -d match");
}

static void testSpecificWithInterface(void)
{
    char cmd[256];
    socketManagerBuildRedirectCommand(
        cmd, sizeof(cmd), "iptables", "WW_TEST_4", "TCP", true, "10.0.0.1", "eth0", 80, 80, 8080);
    requireEqStr(cmd,
                 "iptables -w 5 -t nat -A WW_TEST_4 -p TCP -i eth0 -d 10.0.0.1 --dport 80 -j REDIRECT --to-port 8080",
                 "specific+interface TCP command mismatch");
    requireSingleNumericWait(cmd, "specific+interface command must carry exactly one -w 5 before -t nat");
}

static void testWildcardWithInterface(void)
{
    char cmd[256];
    socketManagerBuildRedirectCommand(
        cmd, sizeof(cmd), "iptables", "WW_TEST_4", "UDP", false, NULL, "wg0", 53, 53, 5300);
    requireEqStr(cmd,
                 "iptables -w 5 -t nat -A WW_TEST_4 -p UDP -i wg0 --dport 53 -j REDIRECT --to-port 5300",
                 "wildcard+interface UDP command mismatch");
    requireSingleNumericWait(cmd, "wildcard+interface command must carry exactly one -w 5 before -t nat");
    require(strstr(cmd, "-d ") == NULL, "wildcard+interface command must not contain a -d match");
    require(strstr(cmd, "-i wg0") != NULL, "wildcard+interface command must contain -i match");
}

static void testIpv6Tool(void)
{
    char cmd[256];
    socketManagerBuildRedirectCommand(
        cmd, sizeof(cmd), "ip6tables", "WW_TEST_6", "TCP", true, "fd00::1", NULL, 443, 443, 9);
    requireEqStr(cmd,
                 "ip6tables -w 5 -t nat -A WW_TEST_6 -p TCP -d fd00::1 --dport 443 -j REDIRECT --to-port 9",
                 "ipv6 specific TCP command mismatch");
    requireSingleNumericWait(cmd, "ipv6 redirect command must carry exactly one -w 5 before -t nat");
}

static void testEmptyDestTreatedAsWildcard(void)
{
    char cmd[256];
    // has_dest true but empty string must still omit -d (defensive).
    socketManagerBuildRedirectCommand(cmd, sizeof(cmd), "iptables", "WW_TEST_4", "TCP", true, "", NULL, 22, 22, 2200);
    requireEqStr(cmd,
                 "iptables -w 5 -t nat -A WW_TEST_4 -p TCP --dport 22 -j REDIRECT --to-port 2200",
                 "empty-dest command should omit -d");
    requireSingleNumericWait(cmd, "empty-dest command must carry exactly one -w 5 before -t nat");
}

static void testOwnedChainCommands(void)
{
    char cmd[256];

    socketManagerBuildOwnedChainCommand(cmd, sizeof(cmd), "iptables", kSocketManagerIptablesCreateChain, "WW_TEST_4");
    requireEqStr(cmd, "iptables -w 5 -t nat -N WW_TEST_4", "owned chain create command mismatch");
    requireSingleNumericWait(cmd, "owned chain create command must carry exactly one -w 5 before -t nat");

    socketManagerBuildOwnedChainCommand(cmd, sizeof(cmd), "iptables", kSocketManagerIptablesAddJump, "WW_TEST_4");
    requireEqStr(cmd, "iptables -w 5 -t nat -A PREROUTING -j WW_TEST_4", "owned chain jump command mismatch");
    requireSingleNumericWait(cmd, "owned chain jump command must carry exactly one -w 5 before -t nat");

    socketManagerBuildOwnedChainCommand(cmd, sizeof(cmd), "iptables", kSocketManagerIptablesDeleteJump, "WW_TEST_4");
    requireEqStr(cmd, "iptables -w 5 -t nat -D PREROUTING -j WW_TEST_4", "owned chain jump deletion mismatch");
    requireSingleNumericWait(cmd, "owned chain jump deletion must carry exactly one -w 5 before -t nat");

    socketManagerBuildOwnedChainCommand(cmd, sizeof(cmd), "iptables", kSocketManagerIptablesFlushChain, "WW_TEST_4");
    requireEqStr(cmd, "iptables -w 5 -t nat -F WW_TEST_4", "owned chain flush must name only WaterWall's chain");
    requireSingleNumericWait(cmd, "owned chain flush command must carry exactly one -w 5 before -t nat");

    socketManagerBuildOwnedChainCommand(cmd, sizeof(cmd), "iptables", kSocketManagerIptablesDeleteChain, "WW_TEST_4");
    requireEqStr(cmd, "iptables -w 5 -t nat -X WW_TEST_4", "owned chain deletion must name only WaterWall's chain");
    requireSingleNumericWait(cmd, "owned chain deletion command must carry exactly one -w 5 before -t nat");
}

static ip_addr_t ipv4Addr(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
    ip_addr_t ip;
    memoryZero(&ip, sizeof(ip));
    ip.type = IPADDR_TYPE_V4;
    IP4_ADDR(&ip.u_addr.ip4, a, b, c, d);
    return ip;
}

static ip_addr_t parsedAddr(const char *text)
{
    ip_addr_t ip;
    memoryZero(&ip, sizeof(ip));
    require(ipaddr_aton(text, &ip) != 0, "test address should parse");
    return ip;
}

static void testCidrParser(void)
{
    static const char *const ipv6_cases[] = {
        "::/0", "2001:db8::/32", "2001:db8::/33", "2001:db8:abcd:1234::/64", "2001:db8::1/128"};

    ip_addr_t ip;
    ip_addr_t mask;

    require(parseIPWithSubnetMask("192.0.2.0/24", &ip, &mask) == 4, "IPv4 CIDR should parse as IPv4");
    require(ip.type == IPADDR_TYPE_V4 && mask.type == IPADDR_TYPE_V4,
            "IPv4 CIDR should produce an IPv4 address and mask");
    require(checkIPRange4(ipv4Addr(192, 0, 2, 99).u_addr.ip4, ip.u_addr.ip4, mask.u_addr.ip4),
            "IPv4 /24 should include an address in the subnet");
    require(! checkIPRange4(ipv4Addr(192, 0, 3, 1).u_addr.ip4, ip.u_addr.ip4, mask.u_addr.ip4),
            "IPv4 /24 should exclude an address outside the subnet");

    for (size_t i = 0; i < sizeof(ipv6_cases) / sizeof(ipv6_cases[0]); ++i)
    {
        require(parseIPWithSubnetMask(ipv6_cases[i], &ip, &mask) == 6, "IPv6 CIDR should parse as IPv6");
        require(ip.type == IPADDR_TYPE_V6 && mask.type == IPADDR_TYPE_V6,
                "IPv6 CIDR should produce an IPv6 address and mask");
    }

    require(parseIPWithSubnetMask("2001:db8::/33", &ip, &mask) == 6, "IPv6 /33 should parse");
    require(checkIPRange6(parsedAddr("2001:db8:7fff::1").u_addr.ip6, ip.u_addr.ip6, mask.u_addr.ip6),
            "IPv6 /33 should include an address with the matching prefix bit");
    require(! checkIPRange6(parsedAddr("2001:db8:8000::1").u_addr.ip6, ip.u_addr.ip6, mask.u_addr.ip6),
            "IPv6 /33 should exclude an address with a different prefix bit");

    require(parseIPWithSubnetMask("2001:db8:abcd:1234::/64", &ip, &mask) == 6, "IPv6 /64 should parse");
    require(checkIPRange6(parsedAddr("2001:db8:abcd:1234::99").u_addr.ip6, ip.u_addr.ip6, mask.u_addr.ip6),
            "IPv6 /64 should include an address in the subnet");
    require(! checkIPRange6(parsedAddr("2001:db8:abcd:1235::1").u_addr.ip6, ip.u_addr.ip6, mask.u_addr.ip6),
            "IPv6 /64 should exclude an address outside the subnet");

    require(parseIPWithSubnetMask("2001:db8::1/128", &ip, &mask) == 6, "IPv6 /128 should parse");
    require(checkIPRange6(parsedAddr("2001:db8::1").u_addr.ip6, ip.u_addr.ip6, mask.u_addr.ip6),
            "IPv6 /128 should match the exact address");
    require(! checkIPRange6(parsedAddr("2001:db8::2").u_addr.ip6, ip.u_addr.ip6, mask.u_addr.ip6),
            "IPv6 /128 should reject a different address");

    require(parseIPWithSubnetMask("192.0.2.1/33", &ip, &mask) == ERR_ARG,
            "IPv4 prefixes longer than 32 should be rejected");
    require(parseIPWithSubnetMask("2001:db8::/129", &ip, &mask) == ERR_ARG,
            "IPv6 prefixes longer than 128 should be rejected");
}

static void testIpOrCidr(void)
{
    static const struct
    {
        const char *address;
        const char *host_route;
    } cases[] = {
        {"192.0.2.5", "192.0.2.5/32"},
        {"2001:db8::5", "2001:db8::5/128"},
        {"::ffff:192.0.2.5", "::ffff:192.0.2.5/128"},
    };

    ipmask_t range;
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        ipmask_t expected;
        require(parseIPWithSubnetMask(cases[i].host_route, &expected.ip, &expected.mask) != ERR_ARG,
                "test host route did not parse");
        require(parseIpOrCidr(cases[i].address, &range), "bare IP did not parse");
        require(ipAddrEqualsExact(&range.ip, &expected.ip) && ipAddrEqualsExact(&range.mask, &expected.mask),
                "bare IP changed family, address or host mask");
    }
    require(! parseIpOrCidr("example.test", &range), "numeric rule accepted a hostname");
    require(! parseIpOrCidr("192.0.2.5/", &range), "empty prefix became a host route");
}

static void testCidrParserRejectsMalformedInput(void)
{
    static const char *const malformed_cases[] = {"",
                                                  "192.0.2.0",
                                                  "/24",
                                                  "192.0.2.0/",
                                                  "192.0.2.0/foo",
                                                  "192.0.2.0/8junk",
                                                  "192.0.2.0/+8",
                                                  "192.0.2.0/-0",
                                                  "192.0.2.0/ 8",
                                                  "192.0.2.0/8 ",
                                                  "192.0.2.0/8/9",
                                                  "192.0.2.0/999999999999999999999",
                                                  "2001:db8::/64junk",
                                                  "not-an-ip/24"};

    ip_addr_t ip;
    ip_addr_t mask;
    uint8_t   prefix = UINT8_MAX;

    require(parseIPWithSubnetMaskAndPrefix("192.0.2.0/24", &ip, &mask, &prefix) == 4 && prefix == 24,
            "strict CIDR parser should return the parsed prefix");
    require(parseIPWithSubnetMaskAndPrefix(NULL, &ip, &mask, &prefix) == ERR_ARG,
            "strict CIDR parser should reject a null input");

    for (size_t i = 0; i < sizeof(malformed_cases) / sizeof(malformed_cases[0]); ++i)
    {
        require(parseIPWithSubnetMask(malformed_cases[i], &ip, &mask) == ERR_ARG,
                "strict CIDR parser should reject malformed input");
        require(! verifyIPCdir(malformed_cases[i]), "CIDR verifier should reject malformed input");
    }

    char valid_input[]   = "192.0.2.0/24";
    char invalid_input[] = "not-an-ip/24";

    require(verifyIPCdir(valid_input), "CIDR verifier should accept valid input");
    requireEqStr(valid_input, "192.0.2.0/24", "CIDR verifier must not modify valid input");
    require(! verifyIPCdir(invalid_input), "CIDR verifier should reject invalid input");
    requireEqStr(invalid_input, "not-an-ip/24", "CIDR verifier must not modify invalid input");
    require(verifyIPCdir("2001:db8::/64"), "CIDR verifier should safely accept read-only input");
}

static void testAclAddressFamilies(void)
{
    ipmask_t range;

    vec_ipmask_t acl = vec_ipmask_t_with_capacity(1);
    require(parseIPWithSubnetMask("::/0", &range.ip, &range.mask) == 6, "IPv6 any-address ACL should parse");
    vec_ipmask_t_push(&acl, range);

    require(socketManagerIpMatchesAcl(parsedAddr("2001:db8::1"), &acl), "IPv6 ::/0 ACL should match IPv6 peers");
    require(! socketManagerIpMatchesAcl(parsedAddr("192.0.2.1"), &acl), "IPv6 ::/0 ACL must not match IPv4 peers");
    vec_ipmask_t_drop(&acl);

    acl = vec_ipmask_t_with_capacity(1);
    require(parseIPWithSubnetMask("10.0.0.0/8", &range.ip, &range.mask) == 4, "IPv4 ACL should parse");
    vec_ipmask_t_push(&acl, range);

    require(socketManagerIpMatchesAcl(parsedAddr("10.1.2.3"), &acl), "IPv4 ACL should match IPv4 peers");
    require(! socketManagerIpMatchesAcl(parsedAddr("2001:db8::1"), &acl), "IPv4 ACL must not match native IPv6 peers");
    require(socketManagerIpMatchesAcl(parsedAddr("::ffff:10.1.2.3"), &acl),
            "IPv4-mapped IPv6 peers should retain IPv4 ACL behavior");
    vec_ipmask_t_drop(&acl);

    acl = vec_ipmask_t_with_capacity(1);
    require(parseIPWithSubnetMask("::ffff:10.0.0.0/104", &range.ip, &range.mask) == 6,
            "IPv4-mapped IPv6 ACL should parse as IPv6");
    vec_ipmask_t_push(&acl, range);

    require(socketManagerIpMatchesAcl(parsedAddr("10.1.2.3"), &acl),
            "IPv4-mapped IPv6 ACL should match its native IPv4 range");
    require(socketManagerIpMatchesAcl(parsedAddr("::ffff:10.1.2.3"), &acl),
            "IPv4-mapped IPv6 ACL should match mapped IPv6 peers");
    require(! socketManagerIpMatchesAcl(parsedAddr("11.1.2.3"), &acl),
            "IPv4-mapped IPv6 ACL should reject IPv4 peers outside its range");
    require(! socketManagerIpMatchesAcl(parsedAddr("2001:db8::1"), &acl),
            "IPv4-mapped IPv6 ACL must not match native IPv6 peers");
    vec_ipmask_t_drop(&acl);

    acl = vec_ipmask_t_with_capacity(1);
    require(parseIPWithSubnetMask("::ffff:0.0.0.0/95", &range.ip, &range.mask) == 6,
            "broad IPv4-mapped IPv6 ACL should parse as IPv6");
    vec_ipmask_t_push(&acl, range);

    require(! socketManagerIpMatchesAcl(parsedAddr("192.0.2.1"), &acl),
            "IPv4-mapped IPv6 ACLs broader than /96 must retain IPv6-only behavior");
    vec_ipmask_t_drop(&acl);
}

// The balance hash must keep stickiness separate per local-endpoint class: a source pinned via a wildcard
// listener must not collide with the same source reaching a specific local address (and vice versa), while
// the same (source, specific local addr) must remain stable.
static void testBalanceLocalHash(void)
{
    const hash_t    src = 0xDEADBEEFCAFEBABEULL;
    const ip_addr_t a1  = ipv4Addr(10, 0, 0, 1);
    const ip_addr_t a2  = ipv4Addr(10, 0, 0, 2);

    // Scope = (local addr, local port, tier). Same scope must be stable.
    hash_t base  = socketManagerCombineBalanceLocalHash(src, &a1, 443, 0);
    hash_t base2 = socketManagerCombineBalanceLocalHash(src, &a1, 443, 0);
    require(base == base2, "balance hash: same source+scope must be stable");

    // Every scope component must change the key so a balance group reused across non-identical listeners
    // cannot reuse a pin from a different scope.
    require(base != socketManagerCombineBalanceLocalHash(src, &a2, 443, 0),
            "balance hash: different local address must differ");
    require(base != socketManagerCombineBalanceLocalHash(src, &a1, 8443, 0),
            "balance hash: different local port must differ");
    require(base != socketManagerCombineBalanceLocalHash(src, &a1, 443, 1),
            "balance hash: different dispatch tier must differ");
    require(base != socketManagerCombineBalanceLocalHash(src ^ 0x1ULL, &a1, 443, 0),
            "balance hash: different source must differ");

    // Wildcard tiers 1 and 2 for the same destination must be distinct keys.
    require(socketManagerCombineBalanceLocalHash(src, &a1, 443, 1) !=
                socketManagerCombineBalanceLocalHash(src, &a1, 443, 2),
            "balance hash: wildcard family vs dual-stack tier must differ");
}

// Returns the wildcard dispatch tier (1 or 2) at which a wildcard of the given family serves the destination,
// or -1 if it never does. Mirrors how distribute*Payload/Socket iterate tiers 0..2 in order.
static int wildcardServeTier(bool bind_is_v6_wildcard, bool dest_is_v4)
{
    for (int tier = 1; tier <= 2; ++tier)
    {
        if (socketManagerWildcardMatchesTier(bind_is_v6_wildcard, dest_is_v4, tier))
        {
            return tier;
        }
    }
    return -1;
}

// Wildcard specificity: for IPv4 destinations a 0.0.0.0 wildcard must be preferred over a :: dual-stack
// wildcard regardless of registration order; for IPv6 destinations only :: serves.
static void testWildcardTierSpecificity(void)
{
    const bool kV6 = true, kV4Wild = false;

    // IPv4 destination.
    require(socketManagerWildcardMatchesTier(kV4Wild, true, 1), "v4 dest: 0.0.0.0 must match family tier");
    require(! socketManagerWildcardMatchesTier(kV6, true, 1), "v4 dest: :: must not match family tier");
    require(socketManagerWildcardMatchesTier(kV6, true, 2), "v4 dest: :: must match dual-stack fallback tier");
    require(! socketManagerWildcardMatchesTier(kV4Wild, true, 2), "v4 dest: 0.0.0.0 must not match fallback tier");

    // IPv6 destination.
    require(socketManagerWildcardMatchesTier(kV6, false, 1), "v6 dest: :: must match family tier");
    require(! socketManagerWildcardMatchesTier(kV4Wild, false, 1), "v6 dest: 0.0.0.0 must not serve IPv6");
    require(! socketManagerWildcardMatchesTier(kV4Wild, false, 2), "v6 dest: 0.0.0.0 must never serve IPv6");
    require(! socketManagerWildcardMatchesTier(kV6, false, 2), "v6 dest: :: fallback tier is IPv4-only");

    // Tier 0 (exact) is never a wildcard match.
    require(! socketManagerWildcardMatchesTier(kV6, true, 0), "tier 0 is exact, not wildcard");
    require(! socketManagerWildcardMatchesTier(kV4Wild, true, 0), "tier 0 is exact, not wildcard");

    // The decisive property: 0.0.0.0 outranks :: for IPv4 (lower tier wins) irrespective of order.
    require(wildcardServeTier(kV4Wild, true) == 1, "v4 dest: 0.0.0.0 serves at tier 1");
    require(wildcardServeTier(kV6, true) == 2, "v4 dest: :: serves at tier 2");
    require(wildcardServeTier(kV4Wild, true) < wildcardServeTier(kV6, true),
            "v4 dest: 0.0.0.0 must be preferred over :: dual-stack");

    // IPv6 destination: only :: serves.
    require(wildcardServeTier(kV6, false) == 1, "v6 dest: :: serves at tier 1");
    require(wildcardServeTier(kV4Wild, false) == -1, "v6 dest: 0.0.0.0 never serves");
}

int main(void)
{
    testCaseSet("socket_manager_rules_test");
    testCidrParser();
    testIpOrCidr();
    testCidrParserRejectsMalformedInput();
    testAclAddressFamilies();
    testRuleRanks();
    testBalanceLocalHash();
    testWildcardTierSpecificity();
    testSpecificSinglePort();
    testWildcardRange();
    testSpecificWithInterface();
    testWildcardWithInterface();
    testIpv6Tool();
    testEmptyDestTreatedAsWildcard();
    testOwnedChainCommands();

    printf("socket_manager_rules_test: all tests passed\n");
    return 0;
}
