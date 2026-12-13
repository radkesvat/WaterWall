#pragma once

#include "wwapi.h"

typedef enum fec_role_e
{
    kFecClient,
    kFecServer,
} fec_role_t;

tunnel_t *fecTunnelCreate(node_t *node, fec_role_t role);
