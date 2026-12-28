/* One line-bound native query may be outstanding. Keep its allocation
 * reference through late completion just like lineDnsResolveResult(). */
#include "domainresolver_udp_setup_fixture.h"

#include "fixtures/assertions.h"
#include "net/tunnel_dispatch.h"

static LineDnsResolveFn on_result;
static line_t          *query_line;
static tunnel_t        *query_resolver;
static void            *query_userdata;
static char             query_name[256];
static unsigned         queries;
static bool             submitting;

void resetLookups(void)
{
    twfRequire(! on_result && ! submitting, "outstanding lookup survived cleanup");
    queries = 0;
}

void expectLookupCount(unsigned count)
{
    twfRequire(queries == count && ! on_result, "unexpected UDP lookup or outstanding request");
}

void expectLookup(line_t *line, const char *name)
{
    twfRequire(on_result && query_line == line && strcmp(query_name, name) == 0,
               "UDP setup looked up the wrong destination");
}

void settleLookup(line_t *line, int status, uint32_t ip)
{
    twfRequire(on_result && query_line == line, "wrong DNS completion");
    dns_resolved_addr_t answers[] = {{.family = AF_INET, .addrlen = sizeof(struct sockaddr_in)},
                                     {.family = AF_INET6, .addrlen = sizeof(struct sockaddr_in6)}};
    struct sockaddr_in *v4        = (struct sockaddr_in *) &answers[0].addr;
    v4->sin_family                = AF_INET;
    v4->sin_addr.s_addr           = htonl(ip);
    struct sockaddr_in6 *v6       = (struct sockaddr_in6 *) &answers[1].addr;
    v6->sin6_family               = AF_INET6;
    v6->sin6_addr                 = in6addr_loopback;
    LineDnsResolveFn finish       = on_result;
    on_result                     = NULL;
    query_line                    = NULL;
    if (! asyncdnsStatusIsShutdown(status) && tunnelDispatchAdmitCallback(line, query_resolver))
        finish(query_resolver,
               line,
               query_userdata,
               status,
               NULL,
               answers,
               status == ARES_SUCCESS ? ARRAY_SIZE(answers) : 0);
    lineUnref(line);
}

int __wrap_lineResolveDomainServiceAsync(line_t *line, const char *domain, const char *service, int socktype,
                                         LineDnsResolveFn callback, tunnel_t *resolver, void *userdata);
int __wrap_lineResolveDomainServiceAsync(line_t *line, const char *domain, const char *service, int socktype,
                                         LineDnsResolveFn callback, tunnel_t *resolver, void *userdata)
{
    twfRequire(! submitting && ! on_result && service == NULL && socktype == SOCK_DGRAM,
               "recursive or concurrent UDP setup queries");
    twfRequire(tunnelDispatchAdmitCallback(line, resolver), "DNS submitted after loss of admission");
    ++queries;
    if (strcmp(domain, "refused.test") == 0)
        return ARES_ECANCELLED;

    submitting = true;
    stringCopyN(query_name, domain, sizeof(query_name));
    on_result      = callback;
    query_line     = line;
    query_resolver = resolver;
    query_userdata = userdata;
    lineRef(line);
    if (strcmp(domain, "cached.test") == 0 || strcmp(domain, "cached2.test") == 0)
        settleLookup(line, ARES_SUCCESS, 0x7f000002U);
    submitting = false;
    return ARES_SUCCESS;
}
