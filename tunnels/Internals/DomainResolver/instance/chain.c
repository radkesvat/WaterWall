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
static void domainresolverDnsHeadEst(tunnel_t *head, line_t *line)
{
    domainresolverTransportEst(domainresolverDnsHeadOwner(head), line);
}

static void domainresolverDnsHeadCleanup(tunnel_t *head, line_t *line, line_cleanup_reason_t reason)
{
    domainresolverTransportCleanup(domainresolverDnsHeadOwner(head), line, reason);
}

static void domainresolverDnsHeadPayload(tunnel_t *head, line_t *line, sbuf_t *buffer)
{
    domainresolverTransportPayload(domainresolverDnsHeadOwner(head), line, buffer);
}

static void domainresolverDnsHeadPause(tunnel_t *head, line_t *line)
{
    domainresolverTransportPause(domainresolverDnsHeadOwner(head), line);
}

static void domainresolverDnsHeadResume(tunnel_t *head, line_t *line)
{
    domainresolverTransportResume(domainresolverDnsHeadOwner(head), line);
}

static bool domainresolverDnsPathReturnsToOwner(tunnel_t *t, node_t *target)
{
    // Detect configured structural next cycles before invoking nested onChain.
    for (unsigned depth = 0; target != NULL && depth <= kMaxChainLen; ++depth)
    {
        if (target == t->node || target->instance == t ||
            target->instance == ((domainresolver_tstate_t *) tunnelGetState(t))->embedded_owner)
            return true;
        if (target->hash_next == 0)
            return false;
        target = nodemanagerGetConfigNodeByHash(t->node->node_manager_config, target->hash_next);
    }
    return true;
}

static tunnel_t *domainresolverCreateDnsHead(tunnel_t *owner)
{
    domainresolver_tstate_t *ts = tunnelGetState(owner);
    ts->dns_head_node           = (node_t) {
                  .name                  = nodeMakeChildName(owner->node, ".dns-head"),
                  .type                  = stringDuplicate("DomainResolverDnsHead"),
                  .flags                 = kNodeFlagChainHead | kNodeFlagSupportsSplice,
                  .layer_group           = kNodeLayer4,
                  .layer_group_next_node = kNodeLayer4,
                  .layer_group_prev_node = kNodeLayerNone,
                  .can_have_next         = true,
    };
    tunnel_t *head = tunnelCreate(&ts->dns_head_node, sizeof(domainresolver_dns_head_t), 0);
    if (head == NULL)
        return NULL;
    ((domainresolver_dns_head_t *) tunnelGetState(head))->owner = owner;
    head->fnEstD                                                = domainresolverDnsHeadEst;
    head->onLineCleanup                                         = domainresolverDnsHeadCleanup;
    head->fnPayloadD                                            = domainresolverDnsHeadPayload;
    head->fnPauseD                                              = domainresolverDnsHeadPause;
    head->fnResumeD                                             = domainresolverDnsHeadResume;
    ts->dns_head_node.instance                                  = head;
    return head;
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

static bool domainresolverAttachDnsEgress(tunnel_t *t, tunnel_chain_t *chain)
{
    domainresolver_tstate_t *ts = tunnelGetState(t);
    assert(tunnelGetChain(t) == chain);
    if (ts->dns_attached)
        return ! startupFailurePending();
    ts->dns_attached = true;
    if (! ts->resolve || ts->provider != NULL || ts->mode == kDomainResolverModeNative)
        return true;

    if (ts->mode == kDomainResolverModeChain && ts->dns_next == NULL && ts->embedded_owner != NULL)
    {
        if (ts->shared_entry == NULL)
        {
            LOGF("DomainResolver: this embedded owner requires an explicit dns-next branch in chain mode");
            goto failure;
        }
        if (! domainresolverDnsEntrySupportsTransport(ts->shared_entry))
            goto failure;
        ts->dns_egress = ts->shared_entry;
        return true;
    }

    node_t *target;
    if (ts->mode == kDomainResolverModeDirect)
        target = &ts->dns_connector_node;
    else if (ts->dns_next != NULL)
        target = nodemanagerGetConfigNodeByName(t->node->node_manager_config, ts->dns_next);
    else
    {
        if (t->node->hash_next == 0)
        {
            LOGF("DomainResolver: chain mode requires next when dns-next is omitted");
            goto failure;
        }
        target = nodemanagerGetConfigNodeByHash(t->node->node_manager_config, t->node->hash_next);
    }
    if (target == NULL || target->instance == NULL)
    {
        LOGF("DomainResolver: DNS egress node is unavailable");
        goto failure;
    }
    if (ts->embedded_owner != NULL && (target->instance == ts->embedded_owner || target == ts->embedded_owner->node))
    {
        LOGF("DomainResolver: dns-next cannot name its embedding owner; omit it for a supported shared entry or use a "
             "separate branch");
        goto failure;
    }
    if (domainresolverDnsPathReturnsToOwner(t, target))
    {
        LOGF("DomainResolver: DNS egress contains a structural cycle through its resolver");
        goto failure;
    }
    if (! domainresolverDnsEntrySupportsTransport(target->instance))
        goto failure;
    if (ts->embedded_owner == NULL && ts->mode == kDomainResolverModeChain && t->node->hash_next == target->hash_name)
    {
        ts->dns_egress = tunnelGetBranchEntry(t, target->instance);
        if (ts->dns_egress == NULL)
        {
            LOGF("DomainResolver: ordinary next node has no callable DNS branch entry");
            goto failure;
        }
        return true;
    }
    if (target->instance->prev != NULL || target->instance->chain == chain)
    {
        LOGF("DomainResolver: DNS egress already belongs to another predecessor or branch; use the supported shared "
             "default or a separate DNS branch");
        goto failure;
    }

    ts->dns_head = domainresolverCreateDnsHead(t);
    if (ts->dns_head == NULL)
        goto failure;
    /* The dedicated L4 root does not constrain the application-side edge. */
    tunnelBind(ts->dns_head, target->instance);
    tunnelchainInsert(chain, ts->dns_head);
    if (startupFailurePending())
        return false;
    if (target->instance->chain != NULL)
        tunnelchainCombine(chain, target->instance->chain);
    else
        target->instance->onChain(target->instance, chain);
    if (startupFailurePending())
        return false;
    /* Nested chaining may have combined and destroyed the original chain. */
    assert(tunnelGetChain(t) == tunnelGetChain(target->instance));
    ts->dns_egress = tunnelGetBranchEntry(ts->dns_head, target->instance);
    if (ts->dns_egress == NULL)
    {
        LOGF("DomainResolver: DNS egress has no callable branch entry");
        goto failure;
    }
    return true;

failure:
    startupFailureRecord(1);
    return false;
}

bool domainresolverTunnelAttachEmbedded(tunnel_t *resolver, tunnel_t *owner, tunnel_t *shared_entry)
{
    assert(resolver != NULL && owner != NULL && resolver != owner && resolver->chain != NULL);
    domainresolver_tstate_t *ts = tunnelGetState(resolver);
    assert(ts->embedded_owner == NULL || ts->embedded_owner == owner);
    ts->embedded_owner = owner;
    ts->shared_entry   = shared_entry;
    if (! domainresolverAttachDnsEgress(resolver, tunnelGetChain(resolver)))
    {
        LOGF("%s: failed to attach settings.dns-behaviour DNS egress for node %s",
             configPolicyDiagnostic(owner->node->type != NULL ? owner->node->type : "DNS policy owner"),
             configPolicyDiagnostic(owner->node->name != NULL ? owner->node->name : "<unnamed>"));
        return false;
    }
    return true;
}

void domainresolverTunnelChainOwner(tunnel_t *owner, tunnel_chain_t *chain, tunnel_t *resolver, tunnel_t *shared_entry)
{
    const node_t *node       = tunnelGetNode(owner);
    const char   *owner_type = node->type != NULL ? node->type : "Proxy client";

    if (owner->prev == NULL)
    {
        if (chain->tunnels.len != 0)
        {
            LOGF("%s: cannot defer chaining without a previous tunnel on a non-empty chain", owner_type);
            startupFailureRecord(1);
            return;
        }
        tunnelchainDestroy(chain);
        return;
    }

    if (node->hash_next == 0)
    {
        LOGF("%s: a next node is required", owner_type);
        goto failure;
    }

    const node_t *next_node = nodemanagerGetConfigNodeByHash(node->node_manager_config, node->hash_next);
    if (next_node == NULL)
    {
        LOGF("Node Map Failure: node (\"%s\")->next (\"%s\") not found", node->name, node->next);
        goto failure;
    }

    tunnel_t *next_tunnel = next_node->instance;
    if (next_tunnel == NULL)
    {
        LOGF("%s: next node \"%s\" has no tunnel instance", owner_type, next_node->name);
        goto failure;
    }
    if (resolver != NULL && (resolver->prev != NULL || resolver->next != NULL))
    {
        LOGF("%s: internal DomainResolver tunnel is already bound", owner_type);
        goto failure;
    }
    if (next_tunnel->prev != NULL && next_tunnel->prev != owner)
    {
        LOGF("Node Map Failure: Node (%s) wanted to bind to (%s) which is already bounded by %s",
             node->name,
             next_tunnel->node->name,
             next_tunnel->prev->node->name);
        goto failure;
    }

    if (resolver != NULL && ! tunnelInsertBefore(owner, resolver, chain))
    {
        return;
    }

    tunnelBind(owner, next_tunnel);
    tunnelchainInsert(chain, owner);
    if (startupFailurePending())
    {
        return;
    }

    if (next_tunnel->chain != NULL)
    {
        tunnelchainCombine(next_tunnel->chain, chain);
    }
    else
    {
        next_tunnel->onChain(next_tunnel, chain);
    }

    /* Onward chaining can consume chain. Attachment reads the resolver's current chain. */
    if (! startupFailurePending() && resolver != NULL &&
        ! domainresolverTunnelAttachEmbedded(resolver, owner, shared_entry))
    {
        goto failure;
    }
    return;

failure:
    startupFailureRecord(1);
}

void domainresolverTunnelOnChain(tunnel_t *t, tunnel_chain_t *chain)
{
    tunnelDefaultOnChain(t, chain);
    if (! startupFailurePending())
        discard domainresolverAttachDnsEgress(t, tunnelGetChain(t));
}

void domainresolverTunnelOnIndex(tunnel_t *t, uint16_t index, uint32_t *mem_offset)
{
    tunnelDefaultOnIndex(t, index, mem_offset);
    domainresolver_tstate_t *ts = tunnelGetState(t);
    if (! ts->resolve || ts->provider != NULL || ts->mode == kDomainResolverModeNative)
        return;
    tunnel_chain_t *chain = tunnelGetChain(t);
    assert(chain->layer_solution_ready);
    for (uint16_t i = 0; i < chain->tunnels.len; ++i)
    {
        if (chain->tunnels.tuns[i] != ts->dns_egress)
            continue;
        if (tunnelchainGetResolvedPrevLayer(chain, i) != kLayerDomainL4)
        {
            LOGF("DomainResolver: DNS egress must provide a layer-4 transport edge");
            startupFailureRecord(1);
        }
        return;
    }
    LOGF("DomainResolver: DNS egress is missing from its assembled chain");
    startupFailureRecord(1);
}
