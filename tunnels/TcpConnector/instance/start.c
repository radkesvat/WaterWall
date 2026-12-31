#include "structure.h"

void tcpconnectorTunnelOnStart(tunnel_t *t)
{
    if (! tunnelGetChain(t)->prefer_large_tcp_buffers)
        return;

    const tcpconnector_tstate_t *state = tunnelGetConstState(t);
    for (uint32_t i = 0; i < state->destinations_count; ++i)
    {
        tcpconnector_socket_options_t *options = &state->destinations[i].socket_options;
        if (! options->send_buffer_size_set)
            options->send_buffer_size = kDefaultLargeSocketBufferSize;
        if (! options->recv_buffer_size_set)
            options->recv_buffer_size = kDefaultLargeSocketBufferSize;
    }
}
