#pragma once

#include "chain.h"

/* Opaque, temporary description of one configuration. All configured instances
 * exist before description starts. Each declared helper is visited once too.
 * Only configured roots contribute implicit node->next links. */
typedef struct topology_s topology_t;

/* Raw configured next, before expanding the target's private helpers. */
tunnel_t *topologyNext(const topology_t *graph, const tunnel_t *owner);

/* A local helper wraps its owner's input or ordinary output. Nest helpers by
 * attaching each to its neighbor. Each tunnel has at most one before/after. */
WW_MUST_USE bool topologyBefore(topology_t *graph, tunnel_t *owner, tunnel_t *helper);
WW_MUST_USE bool topologyAfter(topology_t *graph, tunnel_t *owner, tunnel_t *helper);

/* Ordinary output (also used for a named primary instead of configured next),
 * or one of several inputs without a unique prev.
 * Supply an initialized instance field for each optional entry. Validators see
 * the resolved first hop. A failed build restores the original value. */
WW_MUST_USE bool topologyConnect(topology_t *graph, tunnel_t *from, tunnel_t *to, tunnel_t **entry);
WW_MUST_USE bool topologyInput(topology_t *graph, tunnel_t *from, tunnel_t *to);

/* Include an independent instance without wiring a flow link. A dependency
 * additionally participates in directed cycle checks (e.g. a secondary's primary). */
WW_MUST_USE bool topologyShare(topology_t *graph, tunnel_t *a, tunnel_t *b);
WW_MUST_USE bool topologyDependency(topology_t *graph, tunnel_t *from, tunnel_t *to);

/* Relate exact instance sides. */
WW_MUST_USE bool topologyRelate(topology_t *graph, tunnel_t *a, tunnel_layer_side_t side_a, tunnel_t *b,
                                tunnel_layer_side_t side_b, tunnel_layer_relation_kind_t kind);
/* Selectable alternative. Its resolved first hop must accept the layer on
 * the supplied side of the selector. The ordinary next stays unchanged. */
WW_MUST_USE bool topologyBranch(topology_t *graph, tunnel_t *from, tunnel_layer_side_t side, tunnel_t *target,
                                tunnel_t **entry);

/* Assemble, index and validate all groups before allocating any pools.
 * Supply room for root_count chains. On success the caller owns chains[0..*chain_count).
 * On failure the count is zero and all instances are unlinked and unassigned. */
WW_MUST_USE bool topologyBuild(tunnel_t *const *roots, size_t root_count, wid_t workers, tunnel_chain_t **chains,
                               size_t *chain_count);
