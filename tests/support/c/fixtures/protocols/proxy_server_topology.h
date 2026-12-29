#pragma once

#include "UserController/interface.h"
#include "net/node_layer_solver.h"

static bool describeFallbackInlet(tunnel_t *target, topology_t *graph)
{
    tunnel_t **helper = tunnelGetState(target);
    return topologyBefore(graph, target, *helper);
}

/* The Trojan, VLESS and VMess fixtures supply proxy_server_state_t and their
 * actual description hook. Allocate only the metadata needed for assembly.
 * The controller and a resolver on the fallback count as two private slots.
 * Present both outbound nodes before the server and the source last. */
static void testProxyServerTopology(node_t server_node, TunnelDescribeFn describe)
{
    enum
    {
        kOutbound,
        kFallback,
        kServer,
        kRoots = kMaxChainLen - 1
    };
    node_t          nodes[kRoots] = {0};
    char            names[kRoots][24];
    tunnel_t       *roots[kRoots];
    tunnel_chain_t *chains[kRoots];
    twfSetCase("private controller and independent fallback at the expanded chain limit");
    for (unsigned i = 0; i < kRoots; ++i)
    {
        snprintf(names[i], sizeof(names[i]), "hop-%u", i);
        const bool end   = i == kOutbound || i == kFallback;
        const bool first = i == kRoots - 1;
        node_t    *node  = &nodes[i];
        if (i == kServer)
            *node = server_node;
        else
            *node = (node_t) {
                .type                  = (char *) "TestHop",
                .flags                 = first ? kNodeFlagChainHead
                                         : end ? kNodeFlagChainEnd
                                               : kNodeFlagNone,
                .layer_group           = kNodeLayer4,
                .layer_group_prev_node = first ? kNodeLayerNone : kNodeLayer4,
                .layer_group_next_node = end ? kNodeLayerNone : kNodeLayer4,
                .can_have_prev         = ! first,
                .can_have_next         = ! end,
            };
        node->name      = names[i];
        node->hash_name = calcHashBytes(node->name, stringLength(node->name));
        if (! end)
        {
            node_t *next    = &nodes[i == kServer ? kOutbound : i - 1];
            node->next      = next->name;
            node->hash_next = next->hash_name;
        }
        const size_t size = i == kServer ? kTunnelStateSize : i == kFallback ? sizeof(tunnel_t *) : 0;
        roots[i] = node->instance = tunnelCreate(node, size, i == kServer ? kLineStateSize : 0);
        twfRequire(roots[i] != NULL, "server topology allocation");
    }

    node_t controller_node    = nodeUserControllerGet();
    controller_node.name      = (char *) "private-controller";
    controller_node.hash_name = calcHashBytes(controller_node.name, stringLength(controller_node.name));
    tunnel_t *controller = controller_node.instance = tunnelCreate(&controller_node, 0, 0);
    twfRequire(controller != NULL, "controller allocation");
    /* Only the server's fallback relation can narrow the helper's input to L4. */
    node_t    inlet_node = {.name                  = (char *) "resolver",
                            .type                  = (char *) "TestResolver",
                            .layer_group           = kNodeLayerAnything,
                            .layer_group_prev_node = kNodeLayerAnything,
                            .layer_group_next_node = kNodeLayer4,
                            .can_have_prev         = true,
                            .can_have_next         = true};
    tunnel_t *inlet = inlet_node.instance = tunnelCreate(&inlet_node, 0, 0);
    twfRequire(inlet != NULL, "fallback inlet allocation");
    roots[kFallback]->onDescribe                    = describeFallbackInlet;
    *(tunnel_t **) tunnelGetState(roots[kFallback]) = inlet;
    tunnel_t *server                                = roots[kServer];
    server->onDescribe                              = describe;
    proxy_server_state_t *ts                        = tunnelGetState(server);
    ts->user_controller_tunnel                      = controller;
    ts->fallback_node                               = &nodes[kFallback];

    ww_startup_context_t startup = {0};
    size_t               count   = 0;
    wwStartupContextBegin(&startup);
    twfRequire(! topologyBuild(roots, ARRAY_SIZE(roots), 0, chains, &count), "private controller escaped chain limit");
    twfRequire(! wwStartupSucceeded(wwStartupContextEnd(&startup)) && count == 0, "oversized chain published");
    twfRequire(server->chain == NULL && server->next == NULL && controller->chain == NULL && controller->prev == NULL &&
                   controller->next == NULL && roots[kOutbound]->prev == NULL && inlet->prev == NULL &&
                   roots[kFallback]->prev == NULL && ts->fallback_tunnel == NULL,
               "failed assembly published server links");

    /* Removing just one hop must admit the same protected and fallback paths. */
    node_t *head                = &nodes[kRoots - 2];
    head->flags                 = kNodeFlagChainHead;
    head->can_have_prev         = false;
    head->layer_group_prev_node = kNodeLayerNone;
    nodes[kOutbound].type       = (char *) "UserController";
    wwStartupContextBegin(&startup);
    twfRequire(! topologyBuild(roots, ARRAY_SIZE(roots) - 1, 0, chains, &count), "duplicate UserController accepted");
    twfRequire(! wwStartupSucceeded(wwStartupContextEnd(&startup)) && count == 0, "duplicate controller published");
    nodes[kOutbound].type = (char *) "TestHop";

    ts->fallback_node = &nodes[kOutbound];
    wwStartupContextBegin(&startup);
    twfRequire(! topologyBuild(roots, ARRAY_SIZE(roots) - 1, 0, chains, &count), "fallback bypassed controller");
    twfRequire(! wwStartupSucceeded(wwStartupContextEnd(&startup)) && count == 0, "protected fallback published");
    ts->fallback_node = &nodes[kFallback];

    wwStartupContextBegin(&startup);
    twfRequire(topologyBuild(roots, ARRAY_SIZE(roots) - 1, 0, chains, &count) && count == 1 &&
                   chains[0]->tunnels.len == kMaxChainLen && chains[0]->layer_solution_ready,
               "valid server topology rejected");
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "server startup failed");
    twfRequire(server->next == controller && controller->prev == server && controller->next == roots[kOutbound] &&
                   roots[kOutbound]->prev == controller && ts->fallback_tunnel == inlet && inlet->prev == server &&
                   inlet->next == roots[kFallback] && roots[kFallback]->prev == inlet,
               "controller must cover only the protected output");
    twfRequire(tunnelchainGetResolvedPrevLayer(chains[0], inlet->chain_index) == kLayerDomainL4,
               "fallback layer relation skipped the inlet");

    tunnelchainDestroy(chains[0]);
    tunnelDestroy(inlet);
    tunnelDestroy(controller);
    for (unsigned i = 0; i < kRoots; ++i)
        tunnelDestroy(roots[i]);
    memoryFree(controller_node.type);
    memoryFree(server_node.type);
}
