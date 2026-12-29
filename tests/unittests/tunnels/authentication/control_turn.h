#pragma once

#include "../../../../tunnels/AuthenticationClient/common/internal.h"

/* Exercise the client's normal send path under the same protection as
 * its timer. The peer may reject the request and retire the control line. */
typedef struct
{
    tunnel_t      *client;
    const uint8_t *data;
    uint32_t       length;
    bool           sent;
} auth_test_ping_t;

static inline void authTestPingTurn(void *context)
{
    auth_test_ping_t *ping = context;
    ping->sent             = ping->length ? authenticationclientSendRequest(
                                    ping->client, kAuthenticationClientRequestTypePing, ping->data, ping->length)
                                          : authenticationclientSendPing(ping->client);
}

static inline bool authTestSendPingData(tunnel_t *client, const uint8_t *data, uint32_t length)
{
    authenticationclient_tstate_t *ts   = tunnelGetState(client);
    auth_test_ping_t               ping = {.client = client, .data = data, .length = length};
    return tunnelRunRoot(client, ts->control_line, authTestPingTurn, &ping) && ping.sent;
}

static inline bool authTestSendPing(tunnel_t *client)
{
    return authTestSendPingData(client, NULL, 0);
}
