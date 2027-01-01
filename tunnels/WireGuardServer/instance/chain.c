#include "PacketsToConnection/interface.h"
#include "WireGuardServer/structure.h"

bool wireguardserverCreatePipeline(server_t *state, node_t *node)
{
    nodeConfigureChild(&state->ptc_node, nodePacketsToConnectionGet(), node, ".packets", node->node_settings_json);
    if (! nodemanagerCreateTunnelInstance(&state->ptc_node))
        return false;
    /* Padding stops at this MTU, but WireGuard cannot shrink an oversized reply from the netif. */
    ptcSetChildMtu(state->ptc_node.instance, state->engine.padding_mtu);
    ptcSetSourceEpochProvider(state->ptc_node.instance, state, wireguardserverSourceEpoch);

    const char  *type             = "WireGuardUserBinding";
    const node_t binding_template = {.type                  = stringDuplicate(type),
                                     .hash_type             = calcHashBytes(type, stringLength(type)),
                                     .required_padding_left = 0,
                                     .layer_group           = kNodeLayer4,
                                     .layer_group_prev_node = kNodeLayer4,
                                     .layer_group_next_node = kNodeLayer4};
    nodeConfigureChild(&state->binding_node, binding_template, node, ".binding", NULL);
    state->binding_node.instance = tunnelCreate(&state->binding_node, sizeof(server_t *), 0);
    if (state->binding_node.instance == NULL)
        return false;
    *(server_t **) tunnelGetState(state->binding_node.instance) = state;
    state->binding_node.instance->fnInitU                       = wireguardserverBindingInit;

    // The controller follows the L4 binding helper, while the server itself outputs L3 packets.
    nodeConfigureChild(&state->controller_node, nodeUserControllerGet(), node, ".users", node->node_settings_json);
    if (! nodemanagerCreateTunnelInstance(&state->controller_node))
        return false;
    usercontrollerSetPayloadModeResolver(state->controller_node.instance, state->tunnel, wireguardserverPayloadMode);
    return true;
}

bool wireguardserverTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    server_t *state = tunnelGetState(t);
    return topologyAfter(graph, t, state->ptc_node.instance) &&
           topologyAfter(graph, state->ptc_node.instance, state->binding_node.instance) &&
           topologyAfter(graph, state->binding_node.instance, state->controller_node.instance);
}
