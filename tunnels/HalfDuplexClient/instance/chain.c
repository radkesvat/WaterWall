#include "structure.h"

bool halfduplexclientTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    halfduplexclient_tstate_t *ts       = tunnelGetState(t);
    tunnel_t                  *download = ts->download_node ? ts->download_node->instance : topologyNext(graph, t);
    tunnel_t                  *upload   = ts->upload_node ? ts->upload_node->instance : download;

    // Download uses the ordinary output. A separate upload must accept the same layer.
    if (! topologyConnect(graph, t, download, &ts->download_tunnel))
        return false;
    return topologyBranch(graph, t, kTunnelLayerSideNext, upload, &ts->upload_tunnel);
}
