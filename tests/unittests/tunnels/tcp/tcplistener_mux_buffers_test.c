/*
 * Covers: tcplistener mux buffers.
 * Cases: testBuffers
 * CTest: waterwall.tcplistener_mux_buffers_unit
 */
#include "TcpListener/structure.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static unsigned  update_calls;
static tunnel_t *updated_tunnel;
static int       updated_send_size;
static int       updated_recv_size;

void __wrap_socketacceptorUpdateBufferOptions(tunnel_t *tunnel, int send_buffer_size, int recv_buffer_size);


void __wrap_socketacceptorUpdateBufferOptions(tunnel_t *tunnel, int send_buffer_size, int recv_buffer_size)
{
    ++update_calls;
    updated_tunnel    = tunnel;
    updated_send_size = send_buffer_size;
    updated_recv_size = recv_buffer_size;
}

static void testBuffers(bool tune_enabled, bool prefer_large, unsigned send_option, unsigned recv_option)
{
    GSTATE.tcp_tune_enabled = tune_enabled;
    const int default_size  = prefer_large ? kDefaultLargeSocketBufferSize : 0;
    /* Zero is omitted; the remaining values model explicit false, true and an integer. */
    const int      configured_sizes[] = {0, 0, kDefaultLargeSocketBufferSize, 131072};
    node_t         node               = {.type = (char *) "TcpListener"};
    tunnel_chain_t chain              = {.prefer_large_tcp_buffers = prefer_large};
    tunnel_t      *t                  = tunnelCreate(&node, sizeof(tcplistener_tstate_t), 0);
    require(t != NULL, "failed to allocate listener fixture");
    t->chain                    = &chain;
    tcplistener_tstate_t *state = tunnelGetState(t);
    state->send_buffer_size     = configured_sizes[send_option];
    state->recv_buffer_size     = configured_sizes[recv_option];
    state->send_buffer_size_set = send_option != 0;
    state->recv_buffer_size_set = recv_option != 0;
    update_calls                = 0;

    tcplistenerTunnelOnStart(t);

    const int  expected_send   = send_option != 0 ? configured_sizes[send_option] : default_size;
    const int  expected_recv   = recv_option != 0 ? configured_sizes[recv_option] : default_size;
    const bool expected_update = prefer_large && (send_option == 0 || recv_option == 0);
    require(state->send_buffer_size == expected_send, "incorrect listener send-buffer size");
    require(state->recv_buffer_size == expected_recv, "incorrect listener receive-buffer size");
    require(update_calls == (unsigned) expected_update, "incorrect socket-filter update count");
    if (expected_update)
    {
        require(updated_tunnel == t, "socket-filter update targeted the wrong listener");
        require(updated_send_size == expected_send && updated_recv_size == expected_recv,
                "socket-filter update used incorrect buffer sizes");
    }
    tunnelDestroy(t);
}

int main(void)
{
    testCaseSet("tcplistener_mux_buffers_test");
    for (unsigned tune = 0; tune < 2; ++tune)
    {
        for (unsigned prefer_large = 0; prefer_large < 2; ++prefer_large)
        {
            for (unsigned send_option = 0; send_option < 4; ++send_option)
            {
                for (unsigned recv_option = 0; recv_option < 4; ++recv_option)
                {
                    testBuffers(tune != 0, prefer_large != 0, send_option, recv_option);
                }
            }
        }
    }
    GSTATE.tcp_tune_enabled = false;
    return 0;
}
