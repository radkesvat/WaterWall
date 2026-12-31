#include "internal.h"

#include "UserController/interface.h"

bool socks5serverTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    socks5server_tstate_t *ts = tunnelGetState(t);
    return usercontrollerDescribeOutput(graph, t, ts->user_controller.instance);
}
