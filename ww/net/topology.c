#include "topology.h"

#include "loggers/internal_logger.h"
#include "node_builder/config_policy.h"
#include "node_layer_solver.h"
#include "startup.h"

/*
 * A vertex is an instance, not a node descriptor. For example, a PipeTunnel
 * and its child use the same descriptor but need different dispatch slots.
 * Keep proposed links here until every group has passed the layout checks.
 */
typedef struct vertex_s vertex_t;
struct vertex_s
{
    tunnel_t *tunnel;
    vertex_t *before, *after;
    vertex_t *prev, *next;
    size_t    incoming;
    bool      configured, grouped;
};

typedef enum
{
    kBefore,     // Last hop of the helper -> owner
    kAfter,      // Owner -> first hop of the helper
    kConnect,    // Ordinary exit -> entry
    kBranch,     // Owner -> alternate entry, preserving owner's ordinary next
    kInput,      // One of several inputs, preserving receiver's prev
    kDependency, // Directed cycle check without a callback link
    kShare       // Shared storage only
} link_kind_t;

typedef struct
{
    // Keep the declared route even when helpers change the physical hop.
    tunnel_t                    *source, *target;
    vertex_t                    *from, *to;
    link_kind_t                  kind;
    tunnel_t                   **entry;
    tunnel_t                    *saved_entry;
    tunnel_layer_relation_kind_t relation;
    tunnel_layer_side_t          left, right;
} topology_link_t;

#define i_type       topology_vertices_t
#define i_key        vertex_t *
#define i_opt        c_no_clone
#define i_keydrop(p) memoryFree(*(p))
#include "stc/vec.h"

#define i_type topology_links_t
#define i_key  topology_link_t
#include "stc/vec.h"

struct topology_s
{
    tunnel_t *const    *roots;
    size_t              root_count;
    topology_vertices_t vertices;
    topology_links_t    links;
};

static const char *vertexName(const vertex_t *v)
{
    const node_t *node = v->tunnel->node;
    return configPolicyDiagnostic(node->name != NULL ? node->name : node->type);
}

static vertex_t *getVertex(topology_t *graph, tunnel_t *t)
{
    assert(t != NULL && t->node != NULL);
    assert(t->chain == NULL && t->prev == NULL && t->next == NULL);
    c_foreach(it, topology_vertices_t, graph->vertices)
    {
        if ((*it.ref)->tunnel == t)
            return *it.ref;
    }

    vertex_t *v = memoryAllocateZero(sizeof(*v));
    v->tunnel   = t;
    if (topology_vertices_t_push(&graph->vertices, v) == NULL)
    {
        memoryFree(v);
        LOGF("Topology: cannot register tunnel");
        return NULL;
    }
    return v;
}

tunnel_t *topologyNext(const topology_t *graph, const tunnel_t *owner)
{
    const hash_t next = owner->node->hash_next;
    if (next != 0)
    {
        for (size_t i = 0; i < graph->root_count; ++i)
            if (graph->roots[i]->node->hash_name == next)
                return graph->roots[i];
    }
    return NULL;
}

static bool addLink(topology_t *graph, tunnel_t *from, tunnel_t *to, topology_link_t link)
{
    if (from == NULL || to == NULL || from == to)
    {
        LOGF("Topology: a link requires two distinct tunnels");
        return false;
    }

    link.source = from;
    link.target = to;
    link.from   = getVertex(graph, from);
    link.to     = getVertex(graph, to);
    if (! link.from || ! link.to)
        return false;
    if (link.kind == kBefore || link.kind == kAfter)
    {
        vertex_t **slot = link.kind == kBefore ? &link.to->before : &link.from->after;
        if (*slot != NULL)
        {
            LOGF("Topology: duplicate helper placement between %s and %s", vertexName(link.from), vertexName(link.to));
            return false;
        }
        *slot = link.kind == kBefore ? link.from : link.to;
    }
    if (topology_links_t_push(&graph->links, link) == NULL)
    {
        LOGF("Topology: cannot register link");
        return false;
    }
    return true;
}

bool topologyBefore(topology_t *graph, tunnel_t *owner, tunnel_t *helper)
{
    return addLink(graph, helper, owner, (topology_link_t) {.kind = kBefore});
}

bool topologyAfter(topology_t *graph, tunnel_t *owner, tunnel_t *helper)
{
    return addLink(graph, owner, helper, (topology_link_t) {.kind = kAfter});
}

bool topologyConnect(topology_t *graph, tunnel_t *from, tunnel_t *to, tunnel_t **entry)
{
    return addLink(graph, from, to, (topology_link_t) {.kind = kConnect, .entry = entry});
}

bool topologyInput(topology_t *graph, tunnel_t *from, tunnel_t *to)
{
    return addLink(graph, from, to, (topology_link_t) {.kind = kInput});
}

bool topologyShare(topology_t *graph, tunnel_t *a, tunnel_t *b)
{
    return addLink(graph, a, b, (topology_link_t) {.kind = kShare});
}

bool topologyDependency(topology_t *graph, tunnel_t *from, tunnel_t *to)
{
    return addLink(graph, from, to, (topology_link_t) {.kind = kDependency});
}

bool topologyRelate(topology_t *graph, tunnel_t *a, tunnel_layer_side_t side_a, tunnel_t *b, tunnel_layer_side_t side_b,
                    tunnel_layer_relation_kind_t kind)
{
    return addLink(graph, a, b, (topology_link_t) {.kind = kShare, .left = side_a, .right = side_b, .relation = kind});
}

bool topologyBranch(topology_t *graph, tunnel_t *from, tunnel_layer_side_t side, tunnel_t *target, tunnel_t **entry)
{
    return addLink(graph,
                   from,
                   target,
                   (topology_link_t) {.kind     = kBranch,
                                      .entry    = entry,
                                      .left     = side,
                                      .right    = kTunnelLayerSidePrev,
                                      .relation = kTunnelLayerRelationSame});
}

static bool describeTopology(topology_t *graph)
{
    for (size_t i = 0; i < graph->root_count; ++i)
    {
        tunnel_t *root   = graph->roots[i];
        vertex_t *vertex = getVertex(graph, root);
        if (vertex == NULL)
            return false;
        vertex->configured = true;
        if (root->node->hash_next && ! topologyConnect(graph, root, topologyNext(graph, root), NULL))
            return false;
    }

    // Declarations can append more instances. Never hold a vector iterator
    // across a callback or recurse into another tunnel's description.
    for (isize_t i = 0; i < topology_vertices_t_size(&graph->vertices); ++i)
    {
        tunnel_t *t = graph->vertices.data[i]->tunnel;
        if (t->onDescribe && (! t->onDescribe(t, graph) || startupFailurePending()))
            return false;
    }
    return true;
}

static vertex_t *endpoint(vertex_t *v, bool entry)
{
    for (unsigned i = 0; i < kMaxChainLen; ++i)
    {
        vertex_t *helper = entry ? v->before : v->after;
        if (helper == NULL)
            return v;
        v = helper;
    }
    LOGF("Topology: helper cycle or path exceeds the maximum of %d nodes per chain", kMaxChainLen);
    return NULL;
}

static bool resolveLinks(topology_t *graph)
{
    c_foreach(it, topology_links_t, graph->links)
    {
        topology_link_t *link = it.ref;
        if (link->kind == kShare)
            continue;
        if (link->kind == kDependency)
        {
            ++link->to->incoming;
            continue;
        }

        // A branch belongs to the selector itself, even if its ordinary
        // output passes through a private helper such as UserController.
        if (link->kind != kAfter && link->kind != kBranch)
            link->from = endpoint(link->from, false);
        if (link->kind != kBefore)
            link->to = endpoint(link->to, true);
        vertex_t *from = link->from, *to = link->to;
        if (! from || ! to)
            return false;

        if (link->kind != kBranch)
        {
            if (from->next != NULL && from->next != to)
            {
                LOGF("Topology: %s has conflicting next targets %s and %s",
                     vertexName(from),
                     vertexName(from->next),
                     vertexName(to));
                return false;
            }
            from->next = to;
        }
        if (link->kind != kInput)
        {
            if (to->prev != NULL && to->prev != from)
            {
                LOGF("Topology: %s has conflicting predecessors %s and %s",
                     vertexName(to),
                     vertexName(to->prev),
                     vertexName(from));
                return false;
            }
            to->prev = from;
        }
        ++to->incoming;
    }
    return true;
}

/* Follow every connection in both directions for membership. A storage-only
 * peer or independent DNS head shares the same line layout as its owner. */
static bool collectGroup(topology_t *graph, vertex_t *seed, vertex_t **group, size_t *count)
{
    seed->grouped = true;
    group[0]      = seed;
    *count        = 1;
    for (size_t i = 0; i < *count; ++i)
    {
        c_foreach(it, topology_links_t, graph->links)
        {
            const topology_link_t *link = it.ref;
            if (link->from != group[i] && link->to != group[i])
                continue;
            vertex_t *other = link->from == group[i] ? link->to : link->from;
            if (other->grouped)
                continue;
            if (*count == kMaxChainLen)
            {
                LOGF("Topology: tunnel chain exceeds the maximum of %d nodes per chain", kMaxChainLen);
                return false;
            }
            other->grouped    = true;
            group[(*count)++] = other;
        }
    }
    return true;
}

/* Remove directed dependencies in order. Reciprocal storage and layer
 * relations, e.g. Bridge pairs, never participate in this cycle check. */
static bool checkCycles(topology_t *graph, vertex_t *const *group, size_t count)
{
    vertex_t *ready[kMaxChainLen];
    size_t    end = 0;
    for (size_t i = 0; i < count; ++i)
        if (! group[i]->incoming)
            ready[end++] = group[i];

    for (size_t i = 0; i < end; ++i)
    {
        c_foreach(it, topology_links_t, graph->links)
        {
            const topology_link_t *link = it.ref;
            if (link->from != ready[i] || link->kind == kShare)
                continue;
            --link->to->incoming;
            if (link->to->incoming == 0)
                ready[end++] = link->to;
        }
    }
    for (size_t i = 0; i < count; ++i)
    {
        if (group[i]->incoming)
        {
            LOGF("Topology: cyclic dependency reaching %s", vertexName(group[i]));
            return false;
        }
    }
    return true;
}

static bool buildGroups(topology_t *graph, wid_t workers, tunnel_chain_t **chains, size_t *chain_count)
{
    c_foreach(it, topology_vertices_t, graph->vertices)
    {
        vertex_t *seed = *it.ref;
        if (seed->grouped)
            continue;
        vertex_t *group[kMaxChainLen];
        size_t    count;
        if (! collectGroup(graph, seed, group, &count) || ! checkCycles(graph, group, count))
            return false;
        // All configured roots precede private helpers in the work list.
        if (! seed->configured)
        {
            LOGF("Topology: private group has no configured owner");
            return false;
        }
        tunnel_chain_t *chain    = tunnelchainCreate(workers);
        chains[(*chain_count)++] = chain;
        for (size_t i = 0; i < count; ++i)
            if (! tunnelchainInsert(chain, group[i]->tunnel))
                return false;
    }
    c_foreach(it, topology_links_t, graph->links)
    {
        const topology_link_t *link = it.ref;
        if (! link->relation)
            continue;
        // Reusing next already shares that edge. A fallback carrying prev
        // still needs its own constraint, even if it names the same target.
        if (link->kind == kBranch && link->left == kTunnelLayerSideNext && link->from->next == link->to)
            continue;
        tunnel_t *from = link->from->tunnel;
        if (! tunnelchainRegisterLayerRelation(
                from->chain, from, link->left, link->to->tunnel, link->right, link->relation))
            return false;
    }
    return true;
}

static bool validateLinks(const topology_t *graph)
{
    node_layer_solver_status_t status = {0};
    c_foreach(it, topology_links_t, graph->links)
    {
        const topology_link_t *link = it.ref;
        if (link->kind == kShare || link->kind == kDependency || link->kind == kInput)
            continue;

        // A neutral helper such as DomainResolver accepts both TCP and UDP.
        // Check the named endpoints too, so it cannot hide a mismatch.
        const tunnel_layer_side_t side = link->kind == kBranch ? link->left : kTunnelLayerSideNext;
        const tunnel_t           *from = link->from->tunnel, *to = link->to->tunnel;
        if ((link->kind == kBranch || link->kind == kConnect) && (from != link->source || to != link->target) &&
            ! nodeLayerValidateL4Link(link->source, side, link->target, &status))
        {
            LOGF("Topology: %s", status.message);
            return false;
        }
        if (! nodeLayerValidateL4Link(from, side, to, &status))
        {
            LOGF("Topology: %s", status.message);
            return false;
        }
    }
    return true;
}

static bool validateTopology(topology_t *graph, tunnel_chain_t *const *chains, size_t count)
{
    c_foreach(it, topology_vertices_t, graph->vertices)
    {
        vertex_t *v     = *it.ref;
        v->tunnel->prev = v->prev ? v->prev->tunnel : NULL;
        v->tunnel->next = v->next ? v->next->tunnel : NULL;
    }

    for (size_t i = 0; i < count; ++i)
    {
        node_layer_solver_status_t status = {0};
        if (! nodeLayerSolveChain(chains[i], &status))
        {
            LOGF("Topology: %s", configPolicyDiagnostic(status.message));
            return false;
        }
    }
    if (! validateLinks(graph))
        return false;

    // Read-only validators can inspect the complete route, including the
    // resolved entries in their own instance state.
    c_foreach(it, topology_links_t, graph->links)
    {
        topology_link_t *link = it.ref;
        if (link->entry)
        {
            link->saved_entry = *link->entry;
            *link->entry      = link->to->tunnel;
        }
    }
    c_foreach(it, topology_vertices_t, graph->vertices)
    {
        tunnel_t *t = (*it.ref)->tunnel;
        if (t->onValidateTopology && (! t->onValidateTopology(t) || startupFailurePending()))
        {
            for (isize_t i = topology_links_t_size(&graph->links); i > 0; --i)
            {
                const topology_link_t *link = &graph->links.data[i - 1];
                if (link->entry)
                    *link->entry = link->saved_entry;
            }
            return false;
        }
    }
    return true;
}

bool topologyBuild(tunnel_t *const *roots, size_t root_count, wid_t workers, tunnel_chain_t **chains,
                   size_t *chain_count)
{
    *chain_count = 0;
    if (startupFailurePending())
        return false;

    topology_t graph = {.roots = roots, .root_count = root_count};
    bool ok = describeTopology(&graph) && resolveLinks(&graph) && buildGroups(&graph, workers, chains, chain_count) &&
              validateTopology(&graph, chains, *chain_count);
    if (ok)
    {
        /* A fallback can select the same first hop as a companion's
         * ordinary output. The merged edge must cover both choices. */
        c_foreach(it, topology_links_t, graph.links)
        {
            const topology_link_t *link = it.ref;
            if (link->kind == kBranch && link->from->next == link->to && ! link->from->tunnel->separate_branch_lines)
                link->from->tunnel->separate_input_lines = false;
        }
    }
    else
    {
        startupFailureRecord(1);
        while (*chain_count)
        {
            tunnel_chain_t *chain = chains[--*chain_count];
            for (uint16_t i = 0; i < chain->tunnels.len; ++i)
            {
                tunnel_t *t      = chain->tunnels.tuns[i];
                t->prev          = NULL;
                t->next          = NULL;
                t->chain         = NULL;
                t->chain_index   = 0;
                t->lstate_offset = 0;
            }
            tunnelchainDestroy(chain);
        }
    }
    topology_links_t_drop(&graph.links);
    topology_vertices_t_drop(&graph.vertices);
    return ok;
}
