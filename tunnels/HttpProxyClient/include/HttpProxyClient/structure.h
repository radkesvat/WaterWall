#pragma once
#include "HttpProxyCommon/parser.h"
#include "tunnel_startup.h"
#include "wwapi.h"

enum
{
    kHpcRequiredPaddingLeft = 10,
};
typedef enum
{
    kHpcBodyNone,
    kHpcBodyFixed,
    kHpcBodyChunked
} hpc_upload_t;
typedef struct hpc_lstate_s hpc_lstate_t;
typedef struct
{
    char                *target, *path, *headers;
    char                 method[8], authorization[685];
    uint64_t             content_length;
    uint32_t             max_header, header_timeout, connect_timeout, idle_timeout;
    uint16_t             port;
    hpc_upload_t         upload;
    bool                 connect, dynamic_address, dynamic_port, verbose;
    dns_policy_t         dns_policy;
    node_t               domain_resolver;
} hpc_tstate_t;
struct hpc_lstate_s
{
    tunnel_t                   *t;
    line_t                     *line;
    tunnel_wake_t               timer;
    char                       *saved_header;
    size_t                      header_scanned;
    hps_header_t                response;
    hps_body_t                  body;
    uint64_t                    upload_remaining, progress_at, header_at, connect_at;
    unsigned                    informational;
    bool                        header_started : 1;
    bool                        accepted : 1;
};
