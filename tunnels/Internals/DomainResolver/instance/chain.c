#include "structure.h"

#include "loggers/network_logger.h"

typedef struct domainresolver_dns_head_s
{
    tunnel_t *owner;
} domainresolver_dns_head_t;

tunnel_t *domainresolverDnsHeadOwner(tunnel_t *head)
{
    return ((domainresolver_dns_head_t *) tunnelGetState(head))->owner;
}

/* The head is the creator on this branch. Its private virtual socket
 * belongs to the resolver and never enters the application callback path. */
static void domainresolverDnsHeadProgress(tunnel_t *head, line_t *line)
{
    domainresolverTransportWritable(domainresolverDnsHeadOwner(head), line);
}

static void domainresolverDnsHeadEst(tunnel_t *head, line_t *line)
{
    domainresolverTransportEst(domainresolverDnsHeadOwner(head), line);
}

static void domainresolverDnsHeadCleanup(tunnel_t *head, line_t *line, line_cleanup_reason_t reason)
{
    domainresolverTransportCleanup(domainresolverDnsHeadOwner(head), line, reason);
}

static input_result_t domainresolverDnsHeadPayload(tunnel_t *head, line_t *line, input_t *input)
{
    domainresolverTransportPayload(domainresolverDnsHeadOwner(head), line, inputTake(input));
    return kInputReady;
}

bool domainresolverCreateDnsHead(tunnel_t *owner)
{
    domainresolver_tstate_t *ts = tunnelGetState(owner);
    ts->dns_head_node           = (node_t) {
                  .name                  = nodeMakeChildName(owner->node, ".dns-head"),
                  .type                  = stringDuplicate("DomainResolverDnsHead"),
                  .flags                 = kNodeFlagChainHead | kNodeFlagSupportsSplice,
                  .layer_group           = kNodeLayer4,
                  .layer_group_next_node = kNodeLayer4,
                  .layer_group_prev_node = kNodeLayerNone,
    };
    tunnel_t *head = tunnelCreate(&ts->dns_head_node, sizeof(domainresolver_dns_head_t), 0);
    if (head == NULL)
        return false;
    ((domainresolver_dns_head_t *) tunnelGetState(head))->owner = owner;
    head->fnEstD                                                = domainresolverDnsHeadEst;
    head->onProtocolProgress                                    = domainresolverDnsHeadProgress;
    head->onLineCleanup                                         = domainresolverDnsHeadCleanup;
    head->fnPayloadD                                            = domainresolverDnsHeadPayload;
    ts->dns_head_node.instance                                  = head;
    return true;
}

static bool domainresolverDnsEntrySupportsTransport(const tunnel_t *entry)
{
    const node_t  *node  = entry->node;
    const unsigned kinds = nodeLayerDeclaredL4Kinds(node, kTunnelLayerSidePrev);
    if (kinds == kNodeLayer4QualifierMask && (node->flags & kNodeFlagDnsTransportUnsupported) == 0)
        return true;

    const char *name = configPolicyDiagnostic(node->name != NULL ? node->name : "<unnamed>");
    const char *type = configPolicyDiagnostic(node->type != NULL ? node->type : "<unnamed>");
    if (kinds == kNodeLayer4QualifierMask)
    {
        LOGF("DomainResolver: DNS entry %s (%s) declares both TCP streams and UDP datagrams, but its framing does "
             "not support both sending UDP queries and retrying truncated replies over TCP",
             name,
             type);
        return false;
    }
    const char *limitation = "accepts neither UDP datagrams nor TCP streams; cannot send UDP queries or retry a "
                             "truncated reply over TCP";
    if ((kinds & kNodeLayer4Stream) != 0)
        limitation = "accepts TCP streams only; cannot send UDP queries";
    else if ((kinds & kNodeLayer4Datagram) != 0)
        limitation = "accepts UDP datagrams only; cannot retry a truncated reply over TCP";
    const char *hint = node->type != NULL && strcmp(node->type, "UserController") == 0
                           ? "; set payload-mode to \"dest_context->protocol\" to accept both"
                           : "";
    LOGF("DomainResolver: DNS entry %s (%s) %s%s", name, type, limitation, hint);
    return false;
}

bool domainresolverDescribeEmbedded(topology_t *graph, tunnel_t *resolver, tunnel_t *owner, tunnel_t *shared_entry)
{
    assert(resolver != NULL && owner != NULL && resolver != owner);
    assert(shared_entry == NULL || shared_entry == owner);
    domainresolver_tstate_t *ts = tunnelGetState(resolver);
    ts->embedded_owner          = owner;
    ts->shared_entry            = shared_entry;

    // A provider for a combined connector serves both children. It has no
    // application neighbors, but a DNS route back to its owner is still a cycle.
    if (resolver->node->flags & kNodeFlagNoChain)
        return topologyDependency(graph, owner, resolver);
    return topologyBefore(graph, owner, resolver);
}

static bool describeDnsEgress(tunnel_t *t, topology_t *graph, domainresolver_tstate_t *ts)
{
    tunnel_t *head = ts->dns_head_node.instance;
    if (head == NULL)
    {
        // Reuse the ordinary route. An embedded resolver enters its owner
        // directly, after the preparation helper that initiated this lookup.
        if (ts->embedded_owner != NULL)
        {
            if (ts->shared_entry == NULL)
            {
                LOGF("DomainResolver: this embedded owner requires an explicit dns-next branch in chain mode");
                return false;
            }
            if (! domainresolverDnsEntrySupportsTransport(ts->shared_entry))
                return false;
            ts->dns_egress = ts->shared_entry;
            return true;
        }

        tunnel_t *next = topologyNext(graph, t);
        if (next == NULL)
        {
            LOGF("DomainResolver: chain mode requires a next node for shared DNS");
            return false;
        }
        return domainresolverDnsEntrySupportsTransport(next) && topologyConnect(graph, t, next, &ts->dns_egress);
    }

    tunnel_t *target = ts->dns_connector_node.instance;
    if (ts->mode == kDomainResolverModeChain)
    {
        const node_t *node = nodemanagerGetConfigNodeByName(t->node->node_manager_config, ts->dns_next);
        if (node == NULL)
        {
            LOGF("DomainResolver: DNS egress node is unavailable");
            return false;
        }
        target = node->instance;
        if (target == ts->embedded_owner)
        {
            LOGF("DomainResolver: dns-next cannot name its embedding owner");
            return false;
        }
    }

    // Validate the DNS route separately from the application's solved layer.
    return domainresolverDnsEntrySupportsTransport(target) && topologyDependency(graph, t, head) &&
           topologyConnect(graph, head, target, &ts->dns_egress);
}

bool domainresolverTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    domainresolver_tstate_t *ts = tunnelGetState(t);
    // An embedded prepare hook declares its own inputs on the owner.
    t->startup.needs = ts->resolve && ! ts->prepare && ! ts->allow_missing_destination ? kStartupDestinationAddress : 0;
    if (! ts->resolve || ts->provider != NULL || ts->mode == kDomainResolverModeNative)
        return true;
    if (describeDnsEgress(t, graph, ts))
        return true;

    if (ts->embedded_owner != NULL)
    {
        const node_t *owner = ts->embedded_owner->node;
        LOGF("%s: failed to describe settings.dns-behaviour DNS egress for node %s",
             configPolicyDiagnostic(owner->type),
             configPolicyDiagnostic(owner->name));
    }
    return false;
}

bool domainresolverTunnelValidateTopology(const tunnel_t *t)
{
    const domainresolver_tstate_t *ts = tunnelGetConstState(t);
    if (! ts->resolve)
        return true;

    const tunnel_chain_t *chain = t->chain;
    assert(chain->layer_solution_ready);
    if (ts->mode != kDomainResolverModeNative)
    {
        assert(ts->dns_egress != NULL && ts->dns_egress->chain == chain);
        if (tunnelchainGetResolvedPrevLayer(chain, ts->dns_egress->chain_index) != kLayerDomainL4)
        {
            LOGF("DomainResolver: DNS egress must provide a layer-4 transport edge");
            return false;
        }
    }

    // A shared packet line has no per-flow destination. Even a seeded lookup
    // can fail and send Finish to a permanent packet endpoint.
    if (ts->embedded_owner == NULL && tunnelchainGetResolvedPrevLayer(chain, t->chain_index) == kLayerDomainL3)
    {
        LOGF("DomainResolver: standalone resolution requires a layer-4 application edge at node \"%s\"",
             configPolicyDiagnostic(t->node->name));
        return false;
    }
    return true;
}
