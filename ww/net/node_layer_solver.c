#include "net/node_layer_solver.h"

/*
 * Implementation of node layer graph construction, constraint propagation,
 * and topology validation.
 */

#include "loggers/internal_logger.h"
#include "net/chain.h"
#include "net/tunnel.h"
#include "node_builder/config_policy.h"
#include "objects/node.h"

typedef struct node_layer_edge_s
{
    tunnel_t           *from;
    tunnel_t           *to;
    bool                from_participates;
    bool                to_participates;
    bool                visited;
    bool                opposite_to_seed;
    node_layer_domain_t domain;

} node_layer_edge_t;

typedef struct node_layer_relation_s
{
    tunnel_layer_relation_kind_t kind;
    node_layer_edge_t   *e_left;
    node_layer_edge_t   *e_right;
    const tunnel_t      *tunnel;
    const tunnel_t      *secondary_tunnel;
    tunnel_layer_side_t  left_side;
    tunnel_layer_side_t  right_side;

} node_layer_relation_t;

static bool tunnelIsInChain(const tunnel_chain_t *chain, const tunnel_t *t)
{
    if (t == NULL)
    {
        return false;
    }
    for (uint16_t i = 0; i < chain->tunnels.len; i++)
    {
        if (chain->tunnels.tuns[i] == t)
        {
            return true;
        }
    }
    return false;
}

static node_layer_edge_t *findEdge(node_layer_edge_t *edges, int edge_count, const tunnel_t *from, const tunnel_t *to)
{
    for (int i = 0; i < edge_count; i++)
    {
        if (edges[i].from == from && edges[i].to == to)
        {
            return &edges[i];
        }
    }
    return NULL;
}

static node_layer_edge_t *findOrAddEdge(node_layer_edge_t *edges, int *edge_count, tunnel_t *from, tunnel_t *to)
{
    node_layer_edge_t *existing = findEdge(edges, *edge_count, from, to);
    if (existing != NULL)
    {
        return existing;
    }
    node_layer_edge_t *e = &edges[(*edge_count)++];
    *e                   = (node_layer_edge_t) {.from = from, .to = to, .domain = kLayerDomainAny};
    return e;
}

static void addRelation(node_layer_relation_t *relations, int *relation_count, tunnel_layer_relation_kind_t kind,
                        node_layer_edge_t *e_left, node_layer_edge_t *e_right, const tunnel_t *tunnel,
                        const tunnel_t *secondary_tunnel, tunnel_layer_side_t left_side, tunnel_layer_side_t right_side)
{
    for (int i = 0; i < *relation_count; i++)
    {
        if (relations[i].kind == kind)
        {
            if (relations[i].e_left == e_left && relations[i].e_right == e_right)
            {
                return;
            }
            if (relations[i].e_left == e_right && relations[i].e_right == e_left)
            {
                return;
            }
        }
    }
    node_layer_relation_t *r = &relations[(*relation_count)++];
    r->kind                  = kind;
    r->e_left                = e_left;
    r->e_right               = e_right;
    r->tunnel                = tunnel;
    r->secondary_tunnel      = secondary_tunnel;
    r->left_side             = left_side;
    r->right_side            = right_side;
}

static node_layer_edge_t *edgeForSide(node_layer_edge_t *edges, int count, const tunnel_t *t, tunnel_layer_side_t side)
{
    if (side == kTunnelLayerSidePrev)
        return t->prev ? findEdge(edges, count, t->prev, t) : NULL;
    return t->next ? findEdge(edges, count, t, t->next) : NULL;
}

static void reportRelationConflict(node_layer_solver_status_t *status, const node_layer_relation_t *rel,
                                   node_layer_domain_t left, node_layer_domain_t right, bool cycle)
{
    if (status == NULL)
        return;

    status->code             = kNodeLayerSolverErrConflict;
    status->primary_tunnel   = rel->tunnel;
    status->secondary_tunnel = rel->secondary_tunnel;
    const node_t *first      = rel->tunnel->node;
    const node_t *second     = rel->secondary_tunnel ? rel->secondary_tunnel->node : first;
    const char   *a          = first->name ? first->name : first->type;
    const char   *b          = second->name ? second->name : second->type;
    const char   *side_a     = rel->left_side == kTunnelLayerSidePrev ? "previous" : "next";
    const char   *side_b     = rel->right_side == kTunnelLayerSidePrev ? "previous" : "next";
    const char   *required   = rel->kind == kTunnelLayerRelationSame ? "same layer" : "opposite layers";
    if (cycle)
        snprintf(status->message,
                 sizeof(status->message),
                 "conflicting paths require both equal and opposite layers for %s.%s and %s.%s",
                 a,
                 side_a,
                 b,
                 side_b);
    else if (rel->secondary_tunnel)
        snprintf(status->message,
                 sizeof(status->message),
                 "registered layer relation between node (\"%s\") %s side and node (\"%s\") %s side requires %s, "
                 "but resolved to incompatible domains (%s and %s)",
                 a,
                 side_a,
                 b,
                 side_b,
                 required,
                 nodeLayerDomainToString(left),
                 nodeLayerDomainToString(right));
    else
        snprintf(status->message,
                 sizeof(status->message),
                 "node (\"%s\") (layer %s) requires %s on both sides, but sides resolved to incompatible domains (%s "
                 "and %s)",
                 a,
                 nodeLayerGroupToString(first->layer_group),
                 required,
                 nodeLayerDomainToString(left),
                 nodeLayerDomainToString(right));
}

// Within a connected set of relations, every edge must either match the
// first edge or be its opposite. Track that fact even if both layers are
// possible. Intersecting {L3,L4} alone cannot detect contradictory paths.
static bool solveLayerGroup(node_layer_edge_t *seed, const node_layer_relation_t *relations, int count,
                            node_layer_solver_status_t *status)
{
    node_layer_edge_t *group[kMaxChainLen * 2] = {seed};
    int                size                    = 1;
    seed->visited                              = true;
    node_layer_domain_t allowed                = seed->domain;

    for (int i = 0; i < size; ++i)
    {
        const node_layer_edge_t *edge = group[i];
        for (int j = 0; j < count; ++j)
        {
            const node_layer_relation_t *rel = &relations[j];
            if (edge != rel->e_left && edge != rel->e_right)
                continue;
            const bool         left     = edge == rel->e_left;
            node_layer_edge_t *other    = left ? rel->e_right : rel->e_left;
            const bool         opposite = edge->opposite_to_seed != (rel->kind == kTunnelLayerRelationOpposite);
            if (other->visited)
            {
                if (other->opposite_to_seed != opposite)
                {
                    reportRelationConflict(status, rel, edge->domain, other->domain, true);
                    return false;
                }
                continue;
            }

            // Express every requirement in the seed's orientation.
            const node_layer_domain_t requirement = opposite ? nodeLayerDomainFlip(other->domain) : other->domain;
            if ((allowed & requirement) == kLayerDomainEmpty)
            {
                const node_layer_domain_t here = edge->opposite_to_seed ? nodeLayerDomainFlip(allowed) : allowed;
                reportRelationConflict(status, rel, left ? here : other->domain, left ? other->domain : here, false);
                return false;
            }
            allowed &= requirement;
            other->visited          = true;
            other->opposite_to_seed = opposite;
            group[size++]           = other;
        }
    }

    for (int i = 0; i < size; ++i)
        group[i]->domain = group[i]->opposite_to_seed ? nodeLayerDomainFlip(allowed) : allowed;
    return true;
}

static bool validLayerBase(enum node_layer_group group)
{
    return (group & ~(kNodeLayerAnything | kNodeLayer4QualifierMask)) == 0 && (group & kNodeLayerAnything) != 0 &&
           ((group & kNodeLayer4QualifierMask) == 0 || (group & kNodeLayer4) != 0);
}

static bool validSideMask(enum node_layer_group group, enum node_layer_group same, enum node_layer_group opposite)
{
    if (group == kNodeLayerNone || group == same)
    {
        return true;
    }
    if ((group & same) != 0)
    {
        return (group & kNodeLayer4QualifierMask) != 0 && validLayerBase(group & ~same);
    }
    return validLayerBase(group & ~opposite);
}

bool nodeLayerValidateNodeMetadata(const node_t *node, node_layer_solver_status_t *status)
{
    if (node == NULL)
    {
        if (status != NULL)
        {
            status->code = kNodeLayerSolverErrMetadataShape;
            snprintf(status->message, sizeof(status->message), "node pointer is NULL");
        }
        return false;
    }

    const char *name = node->name != NULL ? node->name : (node->type != NULL ? node->type : "unnamed");

    const enum node_layer_group lg = node->layer_group;
    if (lg != kNodeLayerNone && ! validLayerBase(lg))
    {
        if (status != NULL)
        {
            status->code           = kNodeLayerSolverErrMetadataShape;
            status->primary_tunnel = node->instance;
            if ((lg & (kNodeLayerSameAsPrev | kNodeLayerSameAsNext | kNodeLayerOppositeNext | kNodeLayerOppositePrev)) != 0)
            {
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") specifies layer_group with forbidden relative layer flags (SameAs/Opposite)",
                         name);
            }
            else
            {
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") specifies invalid layer_group (0x%x)",
                         name, (unsigned int) lg);
            }
        }
        return false;
    }

    const enum node_layer_group req_next = node->layer_group_next_node;
    const bool                  next_legal = validSideMask(req_next, kNodeLayerSameAsPrev, kNodeLayerOppositePrev);

    if (! next_legal)
    {
        if (status != NULL)
        {
            status->code           = kNodeLayerSolverErrMetadataShape;
            status->primary_tunnel = node->instance;
            if ((req_next & (kNodeLayerSameAsNext | kNodeLayerOppositeNext)) != 0)
            {
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") specifies layer_group_next_node with forbidden forward-referencing relative flag",
                         name);
            }
            else if ((req_next & kNodeLayerOppositePrev) != 0 && (req_next & kNodeLayerAnything) == 0)
            {
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") specifies layer_group_next_node with Opposite flag without base layer group",
                         name);
            }
            else
            {
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") specifies invalid layer_group_next_node mask (0x%x)",
                         name, (unsigned int) req_next);
            }
        }
        return false;
    }

    const enum node_layer_group req_prev = node->layer_group_prev_node;
    const bool                  prev_legal = validSideMask(req_prev, kNodeLayerSameAsNext, kNodeLayerOppositeNext);

    if (! prev_legal)
    {
        if (status != NULL)
        {
            status->code           = kNodeLayerSolverErrMetadataShape;
            status->primary_tunnel = node->instance;
            if ((req_prev & (kNodeLayerSameAsPrev | kNodeLayerOppositePrev)) != 0)
            {
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") specifies layer_group_prev_node with forbidden backward-referencing relative flag",
                         name);
            }
            else if ((req_prev & kNodeLayerOppositeNext) != 0 && (req_prev & kNodeLayerAnything) == 0)
            {
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") specifies layer_group_prev_node with Opposite flag without base layer group",
                         name);
            }
            else
            {
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") specifies invalid layer_group_prev_node mask (0x%x)",
                         name, (unsigned int) req_prev);
            }
        }
        return false;
    }

    // 4. Capability / mask consistency
    if (! node->can_have_next && req_next != kNodeLayerNone)
    {
        if (status != NULL)
        {
            status->code           = kNodeLayerSolverErrMetadataShape;
            status->primary_tunnel = node->instance;
            snprintf(status->message, sizeof(status->message),
                     "node (\"%s\") specifies can_have_next = false but specifies layer_group_next_node != kNodeLayerNone",
                     name);
        }
        return false;
    }

    if (! node->can_have_prev && req_prev != kNodeLayerNone)
    {
        if (status != NULL)
        {
            status->code           = kNodeLayerSolverErrMetadataShape;
            status->primary_tunnel = node->instance;
            snprintf(status->message, sizeof(status->message),
                     "node (\"%s\") specifies can_have_prev = false but specifies layer_group_prev_node != kNodeLayerNone",
                     name);
        }
        return false;
    }

    return true;
}

bool nodeLayerSolveChain(tunnel_chain_t *chain, node_layer_solver_status_t *status)
{
    if (chain == NULL)
    {
        if (status != NULL)
        {
            status->code = kNodeLayerSolverErrStructural;
            snprintf(status->message, sizeof(status->message), "chain pointer is NULL");
        }
        return false;
    }

    chain->layer_solution_ready = false;
    chain->contains_packet_node = false;
    memoryZero(chain->resolved_prev_layer, sizeof(chain->resolved_prev_layer));
    memoryZero(chain->resolved_next_layer, sizeof(chain->resolved_next_layer));

    const uint16_t n = chain->tunnels.len;
    if (n == 0)
    {
        chain->layer_solution_ready = true;
        chain->contains_packet_node = false;
        return true;
    }

    // Step 1: Validate metadata shape and structural consistency of each tunnel
    for (uint16_t i = 0; i < n; i++)
    {
        tunnel_t *t = chain->tunnels.tuns[i];
        if (t == NULL || t->node == NULL)
        {
            if (status != NULL)
            {
                status->code = kNodeLayerSolverErrStructural;
                snprintf(status->message, sizeof(status->message),
                         "chain contains NULL tunnel or node at index %u", (unsigned int) i);
            }
            return false;
        }

        if (! nodeLayerValidateNodeMetadata(t->node, status))
        {
            return false;
        }

        const char *name = t->node->name != NULL ? t->node->name : t->node->type;

        if (t->next == NULL && t->prev == NULL && ! (t->node->flags & kNodeFlagNoChain))
        {
            if (status != NULL)
            {
                status->code           = kNodeLayerSolverErrStructural;
                status->primary_tunnel = t;
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") is not chained", name);
            }
            return false;
        }

        if ((t->node->flags & (kNodeFlagChainHead | kNodeFlagChainEnd)) == 0 &&
            (t->node->flags & kNodeFlagNoChain) != 0 && (t->next != NULL || t->prev != NULL))
        {
            if (status != NULL)
            {
                status->code           = kNodeLayerSolverErrStructural;
                status->primary_tunnel = t;
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") has flag kNodeFlagNoChain but is chained", name);
            }
            return false;
        }

        if (t->next != NULL && ! t->node->can_have_next)
        {
            if (status != NULL)
            {
                status->code             = kNodeLayerSolverErrStructural;
                status->primary_tunnel   = t;
                status->secondary_tunnel = t->next;
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") has next node (\"%s\") but specifies can_have_next = false",
                         name, t->next->node != NULL ? t->next->node->name : "unnamed");
            }
            return false;
        }

        if (t->prev != NULL && ! t->node->can_have_prev)
        {
            if (status != NULL)
            {
                status->code             = kNodeLayerSolverErrStructural;
                status->primary_tunnel   = t;
                status->secondary_tunnel = t->prev;
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") has previous node (\"%s\") but specifies can_have_prev = false",
                         name, t->prev->node != NULL ? t->prev->node->name : "unnamed");
            }
            return false;
        }

        if (t->next == NULL && ! (t->node->flags & kNodeFlagChainEnd) && ! (t->node->flags & kNodeFlagNoChain))
        {
            if (status != NULL)
            {
                status->code           = kNodeLayerSolverErrStructural;
                status->primary_tunnel = t;
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") at the end of the chain but does not have flag kNodeFlagChainEnd", name);
            }
            return false;
        }

        if (t->prev == NULL && ! (t->node->flags & kNodeFlagChainHead) && ! (t->node->flags & kNodeFlagNoChain))
        {
            if (status != NULL)
            {
                status->code           = kNodeLayerSolverErrStructural;
                status->primary_tunnel = t;
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") at the start of the chain but does not have flag kNodeFlagChainHead", name);
            }
            return false;
        }

        // Check next/prev pointers belong to this chain
        if (t->next != NULL && ! tunnelIsInChain(chain, t->next))
        {
            if (status != NULL)
            {
                status->code             = kNodeLayerSolverErrStructural;
                status->primary_tunnel   = t;
                status->secondary_tunnel = t->next;
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") next node (\"%s\") is not in the same assembled chain",
                         name, t->next->node != NULL ? t->next->node->name : "unnamed");
            }
            return false;
        }

        if (t->prev != NULL && ! tunnelIsInChain(chain, t->prev))
        {
            if (status != NULL)
            {
                status->code             = kNodeLayerSolverErrStructural;
                status->primary_tunnel   = t;
                status->secondary_tunnel = t->prev;
                snprintf(status->message, sizeof(status->message),
                         "node (\"%s\") previous node (\"%s\") is not in the same assembled chain",
                         name, t->prev->node != NULL ? t->prev->node->name : "unnamed");
            }
            return false;
        }

        // Linked side cannot use kNodeLayerNone
        if (t->next != NULL && t->node->layer_group_next_node == kNodeLayerNone)
        {
            if (status != NULL)
            {
                status->code             = kNodeLayerSolverErrStructural;
                status->primary_tunnel   = t;
                status->secondary_tunnel = t->next;
                snprintf(status->message,
                         sizeof(status->message),
                         "node (\"%s\") is linked to next node (\"%s\") but specifies layer_group_next_node = "
                         "kNodeLayerNone",
                         name,
                         t->next->node->name);
            }
            return false;
        }

        if (t->prev != NULL && t->node->layer_group_prev_node == kNodeLayerNone)
        {
            if (status != NULL)
            {
                status->code             = kNodeLayerSolverErrStructural;
                status->primary_tunnel   = t;
                status->secondary_tunnel = t->prev;
                snprintf(status->message,
                         sizeof(status->message),
                         "node (\"%s\") is linked to previous node (\"%s\") but specifies layer_group_prev_node = "
                         "kNodeLayerNone",
                         name,
                         t->prev->node->name);
            }
            return false;
        }

        // Relative constraints:
        // SameAs is conditional: if either side is missing, it adds no constraint;
        // boundary flags determine if the placement is legal.
        // Opposite is strict: requires BOTH sides present.
        if ((t->node->layer_group_next_node & kNodeLayerOppositePrev) != 0)
        {
            if (t->next == NULL)
            {
                if (status != NULL)
                {
                    status->code           = kNodeLayerSolverErrRelativeMissingSide;
                    status->primary_tunnel = t;
                    snprintf(status->message,
                             sizeof(status->message),
                             "node (\"%s\") specifies layer_group_next_node as %s but has no next node",
                             name,
                             nodeLayerGroupToString(t->node->layer_group_next_node));
                }
                return false;
            }
            if (t->prev == NULL)
            {
                if (status != NULL)
                {
                    status->code           = kNodeLayerSolverErrRelativeMissingSide;
                    status->primary_tunnel = t;
                    snprintf(status->message, sizeof(status->message),
                             "node (\"%s\") specifies layer_group_next_node as %s but has no previous node",
                             name, nodeLayerGroupToString(t->node->layer_group_next_node));
                }
                return false;
            }
        }

        if ((t->node->layer_group_prev_node & kNodeLayerOppositeNext) != 0)
        {
            if (t->prev == NULL)
            {
                if (status != NULL)
                {
                    status->code           = kNodeLayerSolverErrRelativeMissingSide;
                    status->primary_tunnel = t;
                    snprintf(status->message, sizeof(status->message),
                             "node (\"%s\") specifies layer_group_prev_node as %s but has no previous node",
                             name, nodeLayerGroupToString(t->node->layer_group_prev_node));
                }
                return false;
            }
            if (t->next == NULL)
            {
                if (status != NULL)
                {
                    status->code           = kNodeLayerSolverErrRelativeMissingSide;
                    status->primary_tunnel = t;
                    snprintf(status->message, sizeof(status->message),
                             "node (\"%s\") specifies layer_group_prev_node as %s but has no next node",
                             name, nodeLayerGroupToString(t->node->layer_group_prev_node));
                }
                return false;
            }
        }
    }

    // Step 2: Build callback edge graph
    node_layer_edge_t edges[kMaxChainLen * 2];
    int               edge_count = 0;

    for (uint16_t i = 0; i < n; i++)
    {
        tunnel_t *t = chain->tunnels.tuns[i];
        if (t->next != NULL)
        {
            node_layer_edge_t *e = findOrAddEdge(edges, &edge_count, t, t->next);
            e->from_participates = true;
        }
        if (t->prev != NULL)
        {
            node_layer_edge_t *e = findOrAddEdge(edges, &edge_count, t->prev, t);
            e->to_participates   = true;
        }
    }

    // Step 3: Seed edge domains
    for (int e = 0; e < edge_count; e++)
    {
        node_layer_edge_t *edge = &edges[e];

        if (edge->from_participates)
        {
            tunnel_t *from = edge->from;
            edge->domain &= nodeLayerGroupToDomain(from->node->layer_group);
            if ((from->node->layer_group_next_node & kNodeLayerAnything) != 0)
            {
                edge->domain &= nodeLayerGroupToDomain(from->node->layer_group_next_node & kNodeLayerAnything);
            }
            if (edge->domain == kLayerDomainEmpty)
            {
                if (status != NULL)
                {
                    status->code             = kNodeLayerSolverErrConflict;
                    status->primary_tunnel   = from;
                    status->secondary_tunnel = edge->to;
                    snprintf(status->message, sizeof(status->message),
                             "node (\"%s\") (layer %s) requires next node layer %s, but edge domain resolved to empty",
                             from->node->name,
                             nodeLayerGroupToString(from->node->layer_group),
                             nodeLayerGroupToString(from->node->layer_group_next_node));
                }
                return false;
            }
        }

        if (edge->to_participates)
        {
            tunnel_t *to = edge->to;
            node_layer_domain_t to_dom = nodeLayerGroupToDomain(to->node->layer_group);
            if ((edge->domain & to_dom) == kLayerDomainEmpty)
            {
                if (status != NULL)
                {
                    status->code             = kNodeLayerSolverErrConflict;
                    status->primary_tunnel   = edge->from;
                    status->secondary_tunnel = to;
                    if (edge->from_participates)
                    {
                        snprintf(status->message, sizeof(status->message),
                                 "node (\"%s\") (layer %s) is adjacent to next node (\"%s\") with incompatible layer %s",
                                 edge->from->node->name,
                                 nodeLayerGroupToString(edge->from->node->layer_group),
                                 to->node->name,
                                 nodeLayerGroupToString(to->node->layer_group));
                    }
                    else
                    {
                        snprintf(status->message, sizeof(status->message),
                                 "node (\"%s\") (layer %s) requires previous node layer %s, but previous node (\"%s\") has incompatible layer %s",
                                 to->node->name,
                                 nodeLayerGroupToString(to->node->layer_group),
                                 nodeLayerGroupToString(to->node->layer_group_prev_node),
                                 edge->from->node->name,
                                 nodeLayerGroupToString(edge->from->node->layer_group));
                    }
                }
                return false;
            }
            edge->domain &= to_dom;

            if ((to->node->layer_group_prev_node & kNodeLayerAnything) != 0)
            {
                node_layer_domain_t prev_req_dom = nodeLayerGroupToDomain(to->node->layer_group_prev_node & kNodeLayerAnything);
                if ((edge->domain & prev_req_dom) == kLayerDomainEmpty)
                {
                    if (status != NULL)
                    {
                        status->code             = kNodeLayerSolverErrConflict;
                        status->primary_tunnel   = to;
                        status->secondary_tunnel = edge->from;
                        snprintf(status->message, sizeof(status->message),
                                 "node (\"%s\") (layer %s) requires previous node layer %s, but previous node (\"%s\") has incompatible layer %s",
                                 to->node->name,
                                 nodeLayerGroupToString(to->node->layer_group),
                                 nodeLayerGroupToString(to->node->layer_group_prev_node),
                                 edge->from->node->name,
                                 nodeLayerGroupToString(edge->from->node->layer_group));
                    }
                    return false;
                }
                edge->domain &= prev_req_dom;
            }
        }
    }

    // Step 4: Add relations
    node_layer_relation_t relations[kMaxChainLen * 4];
    int                   relation_count = 0;

    for (uint16_t i = 0; i < n; i++)
    {
        const tunnel_t *t = chain->tunnels.tuns[i];
        if (! t->prev || ! t->next)
            continue;
        node_layer_edge_t          *prev   = edgeForSide(edges, edge_count, t, kTunnelLayerSidePrev);
        node_layer_edge_t          *next   = edgeForSide(edges, edge_count, t, kTunnelLayerSideNext);
        const enum node_layer_group input  = t->node->layer_group_prev_node;
        const enum node_layer_group output = t->node->layer_group_next_node;
        if ((input & kNodeLayerSameAsNext) || (output & kNodeLayerSameAsPrev))
            addRelation(relations,
                        &relation_count,
                        kTunnelLayerRelationSame,
                        prev,
                        next,
                        t,
                        NULL,
                        kTunnelLayerSidePrev,
                        kTunnelLayerSideNext);
        if ((input & kNodeLayerOppositeNext) || (output & kNodeLayerOppositePrev))
            addRelation(relations,
                        &relation_count,
                        kTunnelLayerRelationOpposite,
                        prev,
                        next,
                        t,
                        NULL,
                        kTunnelLayerSidePrev,
                        kTunnelLayerSideNext);
    }

    // Step 4b: Add registered layer relations
    for (uint16_t k = 0; k < chain->layer_relations_count; k++)
    {
        const tunnel_layer_relation_registration_t *reg = &chain->layer_relations[k];

        if (! tunnelIsInChain(chain, reg->left_tunnel))
        {
            if (status != NULL)
            {
                status->code           = kNodeLayerSolverErrStructural;
                status->primary_tunnel = reg->left_tunnel;
                snprintf(status->message, sizeof(status->message),
                         "registered layer relation references tunnel (\"%s\") which is not in chain",
                         reg->left_tunnel->node != NULL ? reg->left_tunnel->node->name : "unnamed");
            }
            return false;
        }

        if (! tunnelIsInChain(chain, reg->right_tunnel))
        {
            if (status != NULL)
            {
                status->code           = kNodeLayerSolverErrStructural;
                status->primary_tunnel = reg->right_tunnel;
                snprintf(status->message, sizeof(status->message),
                         "registered layer relation references tunnel (\"%s\") which is not in chain",
                         reg->right_tunnel->node != NULL ? reg->right_tunnel->node->name : "unnamed");
            }
            return false;
        }

        node_layer_edge_t *e_left  = edgeForSide(edges, edge_count, reg->left_tunnel, reg->left_side);
        node_layer_edge_t *e_right = edgeForSide(edges, edge_count, reg->right_tunnel, reg->right_side);

        if (e_left == NULL && e_right == NULL)
        {
            continue;
        }

        if (e_left == NULL)
        {
            if (status != NULL)
            {
                status->code           = kNodeLayerSolverErrStructural;
                status->primary_tunnel = reg->left_tunnel;
                snprintf(status->message, sizeof(status->message),
                         "registered layer relation for tunnel (\"%s\") %s side has no participating edge",
                         reg->left_tunnel->node != NULL ? reg->left_tunnel->node->name : "unnamed",
                         reg->left_side == kTunnelLayerSidePrev ? "previous" : "next");
            }
            return false;
        }

        if (e_right == NULL)
        {
            if (status != NULL)
            {
                status->code           = kNodeLayerSolverErrStructural;
                status->primary_tunnel = reg->right_tunnel;
                snprintf(status->message, sizeof(status->message),
                         "registered layer relation for tunnel (\"%s\") %s side has no participating edge",
                         reg->right_tunnel->node != NULL ? reg->right_tunnel->node->name : "unnamed",
                         reg->right_side == kTunnelLayerSidePrev ? "previous" : "next");
            }
            return false;
        }

        addRelation(relations,
                    &relation_count,
                    reg->kind,
                    e_left,
                    e_right,
                    reg->left_tunnel,
                    reg->right_tunnel,
                    reg->left_side,
                    reg->right_side);
    }

    // Step 5: Resolve each connected set of layer restrictions once.
    for (int i = 0; i < edge_count; ++i)
        if (! edges[i].visited && ! solveLayerGroup(&edges[i], relations, relation_count, status))
            return false;

    // Step 6: Cache resolved layers and classification into chain
    for (uint16_t i = 0; i < n; i++)
    {
        const tunnel_t          *t    = chain->tunnels.tuns[i];
        const node_layer_edge_t *prev = edgeForSide(edges, edge_count, t, kTunnelLayerSidePrev);
        const node_layer_edge_t *next = edgeForSide(edges, edge_count, t, kTunnelLayerSideNext);
        chain->resolved_prev_layer[i] = prev ? (uint8_t) prev->domain : kLayerDomainEmpty;
        chain->resolved_next_layer[i] = next ? (uint8_t) next->domain : kLayerDomainEmpty;
    }

    // Determine contains_packet_node based on the 3 conditions:
    bool is_packet_chain = false;

    // 1. At least one participating edge is forced to {L3}
    for (int e = 0; e < edge_count; e++)
    {
        if (edges[e].domain == kLayerDomainL3)
        {
            is_packet_chain = true;
            break;
        }
    }

    // 2. A node/side is fixed to L3
    if (! is_packet_chain)
    {
        for (uint16_t i = 0; i < n; i++)
        {
            tunnel_t *t = chain->tunnels.tuns[i];
            if (t->node->layer_group == kNodeLayer3 ||
                (t->next != NULL && (t->node->layer_group_next_node & kNodeLayer3) == kNodeLayer3 && (t->node->layer_group_next_node & kNodeLayer4) == 0) ||
                (t->prev != NULL && (t->node->layer_group_prev_node & kNodeLayer3) == kNodeLayer3 && (t->node->layer_group_prev_node & kNodeLayer4) == 0))
            {
                is_packet_chain = true;
                break;
            }
        }
    }

    // 3. An Opposite relation guarantees that one of its two sides is L3 even if its orientation remains unresolved
    if (! is_packet_chain)
    {
        for (int r = 0; r < relation_count; r++)
        {
            if (relations[r].kind == kTunnelLayerRelationOpposite)
            {
                is_packet_chain = true;
                break;
            }
        }
    }

    chain->contains_packet_node = is_packet_chain;
    chain->layer_solution_ready = true;

    return true;
}

static uint8_t resolvedSideLayer(const tunnel_t *t, tunnel_layer_side_t side)
{
    const tunnel_chain_t *chain = t->chain;
    assert(chain != NULL && chain->layer_solution_ready);
    const uint16_t index = t->chain_index;
    if (UNLIKELY(index >= chain->tunnels.len || chain->tunnels.tuns[index] != t))
    {
        LOGF("Layer solver: configured node '%s' is absent from its chain", configPolicyDiagnostic(t->node->name));
        abortProgramNow(1);
    }
    return side == kTunnelLayerSideNext ? tunnelchainGetResolvedNextLayer(chain, index)
                                        : tunnelchainGetResolvedPrevLayer(chain, index);
}

static unsigned l4Kinds(enum node_layer_group group)
{
    if (group == kNodeLayerNone || (group & kNodeLayerAnything) == kNodeLayer3)
        return 0;
    const unsigned qualifiers = group & kNodeLayer4QualifierMask;
    return qualifiers == 0 ? kNodeLayer4QualifierMask : qualifiers;
}

unsigned nodeLayerDeclaredL4Kinds(const node_t *node, tunnel_layer_side_t side)
{
    const enum node_layer_group face =
        side == kTunnelLayerSidePrev ? node->layer_group_prev_node : node->layer_group_next_node;
    return l4Kinds(node->layer_group) & l4Kinds(face);
}

static const char *l4KindsName(unsigned kinds)
{
    switch (kinds)
    {
    case kNodeLayer4Stream &kNodeLayer4QualifierMask:
        return "stream";
    case kNodeLayer4Datagram &kNodeLayer4QualifierMask:
        return "datagram";
    case kNodeLayer4QualifierMask:
        return "stream or datagram";
    default:
        return "no L4 payload kind";
    }
}

bool nodeLayerValidateL4Link(const tunnel_t *from, tunnel_layer_side_t side, const tunnel_t *to,
                             node_layer_solver_status_t *status)
{
    const uint8_t domain = resolvedSideLayer(from, side) & resolvedSideLayer(to, kTunnelLayerSidePrev);
    if (domain != kLayerDomainL4)
    {
        return true;
    }

    const node_t  *source     = from->node;
    const node_t  *target     = to->node;
    const unsigned from_kinds = nodeLayerDeclaredL4Kinds(source, side);
    const unsigned to_kinds   = nodeLayerDeclaredL4Kinds(target, kTunnelLayerSidePrev);
    if ((from_kinds & to_kinds) != 0)
    {
        return true;
    }
    if (status != NULL)
    {
        status->code             = kNodeLayerSolverErrConflict;
        status->primary_tunnel   = from;
        status->secondary_tunnel = to;
        snprintf(status->message,
                 sizeof(status->message),
                 "L4 payload conflict: %s.%s supports %s, but %s.prev supports %s",
                 configPolicyDiagnostic(source->name != NULL ? source->name : source->type),
                 side == kTunnelLayerSideNext ? "next" : "prev",
                 l4KindsName(from_kinds),
                 configPolicyDiagnostic(target->name != NULL ? target->name : target->type),
                 l4KindsName(to_kinds));
    }
    return false;
}
