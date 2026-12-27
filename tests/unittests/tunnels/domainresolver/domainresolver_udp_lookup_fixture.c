#include "domainresolver_udp_routes_fixture.h"
#include "fixtures/assertions.h"
#include "net/tunnel_dispatch.h"
#include "wwapi.h"

static const char initial_domain[] = "initial.test";
static const char second_domain[]  = "second.test";
enum
{
    kRoutePort = 20001,
    kInitialIp = 0x7f000001,
    kSecondIp  = 0x7f000002
};

static LineDnsResolveFn initial_callback;
static line_t          *initial_line;
static tunnel_t        *initial_resolver;
static void            *initial_userdata;
static dns_resolve_cb   second_callback;
static void            *second_userdata;
static bool             changed_domain;
static unsigned         established;
static const char       settings[] = "{\"balance-mode\":\"packet\",\"address\":\"dest_context->address\","
                                     "\"port\":\"dest_context->port\",\"dns-behaviour\":{\"resolve\":true,"
                                     "\"mode\":\"native\",\"strategy\":\"accept-dns-returned-order\"}}";

int __wrap_lineResolveDomainServiceAsync(line_t *line, const char *domain, const char *service, int socktype,
                                         LineDnsResolveFn callback, tunnel_t *resolver, void *userdata);
int __wrap_lineResolveDomainServiceAsync(line_t *line, const char *domain, const char *service, int socktype,
                                         LineDnsResolveFn callback, tunnel_t *resolver, void *userdata)
{
    twfRequire(initial_callback == NULL && strcmp(domain, initial_domain) == 0 && service == NULL &&
                   socktype == SOCK_DGRAM,
               "expected one native UDP query for the initial domain");
    initial_callback = callback;
    initial_line     = line;
    initial_resolver = resolver;
    initial_userdata = userdata;
    lineRef(line);
    return ARES_SUCCESS;
}

int __wrap_workerResolveDomainServiceAsync(wid_t wid, const char *domain, const char *service, int socktype,
                                           dns_resolve_cb callback, void *userdata);
int __wrap_workerResolveDomainServiceAsync(wid_t wid, const char *domain, const char *service, int socktype,
                                           dns_resolve_cb callback, void *userdata)
{
    twfRequire(changed_domain && second_callback == NULL && currentThreadOwnsWorker(wid) &&
                   strcmp(domain, second_domain) == 0 && strcmp(service, "20001") == 0 && socktype == SOCK_DGRAM,
               "the queued datagram requested DNS for the wrong endpoint");
    second_callback = callback;
    second_userdata = userdata;
    return ARES_SUCCESS;
}

static dns_resolved_addr_t ipv4Answer(uint32_t ip)
{
    dns_resolved_addr_t answer  = {.family = AF_INET, .addrlen = sizeof(struct sockaddr_in)};
    struct sockaddr_in *address = (struct sockaddr_in *) &answer.addr;
    address->sin_family         = AF_INET;
    address->sin_addr.s_addr    = htonl(ip);
    return answer;
}

static void setDomain(line_t *line, const char *name)
{
    address_context_t *destination = lineGetDestinationAddressContext(line);
    addresscontextDomainSetByString(destination, name);
    addresscontextSetPort(destination, kRoutePort);
    addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
}

void routeFixtureBeginLookup(tunnel_t *source, line_t *line)
{
    setDomain(line, initial_domain);
    tunnelNextUpstreamInit(source, line);
    twfRequire(initial_callback != NULL && initial_line == line, "initial DNS did not wait");
}

void routeFixtureSettleLookup(line_t *line)
{
    twfRequire(initial_callback != NULL && initial_line == line, "wrong DNS completion");
    dns_resolved_addr_t answer = ipv4Answer(kInitialIp);
    LineDnsResolveFn    finish = initial_callback;
    initial_callback           = NULL;
    initial_line               = NULL;
    /* Match lineDnsResolveResult when a close beats the answer. */
    if (tunnelDispatchAdmitCallback(line, initial_resolver))
        finish(initial_resolver, line, initial_userdata, ARES_SUCCESS, NULL, &answer, 1);
    lineUnref(line);
}

static void sendMarker(tunnel_t *source, line_t *line, char marker)
{
    // Keep this mutable-peer collision below the DNS pressure watermark.
    // A larger first datagram closes the connector gate until settlement.
    sbuf_t *buf = sbufCreate(1);
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = (uint8_t) marker;
    tunnelNextUpstreamPayload(source, line, buf);
}

static void observeEstablished(tunnel_t *source, line_t *line)
{
    discard source;
    ++established;
    if (changed_domain)
    {
        const address_context_t *destination = lineGetDestinationAddressContext(line);
        twfRequire(addresscontextIsDomain(destination) && strcmp(destination->domain, second_domain) == 0 &&
                       ! addresscontextCanConvertToSockAddr(destination) && destination->port == kRoutePort,
                   "the initial DNS answer overwrote the current datagram destination before Est");
    }
}

void testMutableRouteDuringLookup(void)
{
    for (unsigned change = 0; change < 2; ++change)
    {
        twfSetCase(change ? "later datagram resolves its own domain after initial lookup"
                          : "datagram queued for the initial domain reuses the initial lookup");
        changed_domain   = change != 0;
        established      = 0;
        tunnel_t *source = routeFixtureOpen(false, observeEstablished, settings);
        line_t   *line   = routeFixtureCreateLine(source);
        routeFixtureBeginLookup(source, line);
        twfRequire(established == 0, "UDP established before initial DNS");
        if (changed_domain)
            setDomain(line, second_domain);
        sendMarker(source, line, '1');
        twfRequire(route_write_count == 0, "the queued datagram escaped before DNS completion");

        routeFixtureSettleLookup(line);
        twfRequire(established == 1, "initial lookup did not establish the UDP path exactly once");
        if (changed_domain)
        {
            twfRequire(second_callback != NULL && route_write_count == 0,
                       "datagram used the initial domain's DNS answer");
            dns_resolved_addr_t answer   = ipv4Answer(kSecondIp);
            dns_resolve_cb      complete = second_callback;
            second_callback              = NULL;
            complete(second_userdata, ARES_SUCCESS, NULL, &answer, 1);
        }
        const uint32_t expected = htonl(changed_domain ? kSecondIp : kInitialIp);
        twfRequire(route_write_count == 1 && route_bytes[0] == '1' && route_addresses[0] == expected &&
                       route_ports[0] == kRoutePort,
                   "the queued datagram went to a different DNS endpoint");
        sendMarker(source, line, '2');
        twfRequire(route_write_count == 2 && route_bytes[1] == '2' && route_addresses[1] == expected &&
                       route_ports[1] == kRoutePort && second_callback == NULL,
                   "initial DNS completion changed routing of the next datagram");
        routeFixtureClose(source, line);
    }
}

typedef enum
{
    kChangedName,
    kSourceClose,
    kSocketLoss,
    kProviderShutdown
} packet_answer_case_t;

void testPendingPacketAnswers(void)
{
    static const char *names[] = {"queued DNS owns the borrowed peer name",
                                  "source close precedes raw DNS",
                                  "socket loss precedes raw DNS",
                                  "provider cancellation precedes application stop"};
    for (unsigned mode = 0; mode < ARRAY_SIZE(names); ++mode)
    {
        twfSetCase(names[mode]);
        changed_domain   = false;
        established      = 0;
        tunnel_t *source = routeFixtureOpen(mode == kSocketLoss, observeEstablished, settings);
        line_t   *line   = routeFixtureCreateLine(source);
        routeFixtureBeginLookup(source, line);
        routeFixtureSettleLookup(line);
        sendMarker(source, line, 'A');
        twfRequire(established == 1 && route_write_count == 1 && route_output != NULL,
                   "failed to establish initial UDP binding");

        changed_domain                 = true;
        char               name[]      = "second.test";
        address_context_t *destination = lineGetDestinationAddressContext(line);
        addresscontextDomainSetConstMem(destination, name, sizeof(name) - 1);
        addresscontextSetPort(destination, kRoutePort);
        addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
        sendMarker(source, line, 'B');
        twfRequire(second_callback != NULL && route_write_count == 1, "raw DNS did not retain the datagram");
        if (mode == kChangedName)
        {
            // A different peer cannot use the only slot while its lookup is pending.
            name[0] = 'x';
            sendMarker(source, line, 'C');
        }
        else if (mode == kSourceClose)
            tunnelCloseFrom(source, line);
        else if (mode == kSocketLoss)
            wioClose(route_output);

        bool alive = mode == kChangedName || mode == kProviderShutdown;
        twfRequire(lineIsAlive(line) == alive, "socket or source close failed to retire the application line");
        dns_resolved_addr_t answer   = ipv4Answer(kSecondIp);
        dns_resolve_cb      complete = second_callback;
        second_callback              = NULL;
        complete(second_userdata, mode == kProviderShutdown ? ARES_ECANCELLED : ARES_SUCCESS, NULL, &answer, 1);
        twfRequire(lineIsAlive(line) == alive && second_callback == NULL, "raw DNS reopened the line or lookup");
        if (mode == kChangedName)
            twfRequire(route_write_count == 2 && route_bytes[1] == 'B' && route_addresses[1] == htonl(kSecondIp) &&
                           route_ports[1] == kRoutePort,
                       "stale name corrupted the original datagram peer");
        else
            twfRequire(route_write_count == 1, "late raw DNS produced output");
        routeFixtureClose(source, line);
    }
}
