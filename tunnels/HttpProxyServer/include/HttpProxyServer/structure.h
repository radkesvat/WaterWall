#pragma once
#include "parser.h"

typedef struct hps_session_s hps_session_t;

typedef enum hps_auth_mode_e
{
    kHpsAuthNone,
    kHpsAuthLocal,
    kHpsAuthTracked
} hps_auth_mode_t;

typedef struct hps_local_user_s
{
    char username[256];
    char password[256];
} hps_local_user_t;


typedef struct hps_tstate_s
{
    node_t           *fallback_node;
    tunnel_t         *fallback;
    node_t           *auth_node;
    tunnel_t         *auth;
    node_t            user_controller;
    uint32_t          max_header;
    uint32_t          max_pending;
    uint32_t          header_timeout;
    uint32_t          connect_timeout;
    uint32_t          idle_timeout;
    hps_auth_mode_t   auth_mode;
    hps_local_user_t *users;
    size_t            user_count;
    bool              verbose;
} hps_tstate_t;

typedef enum hps_direction_e
{
    kHpsUpstream,
    kHpsDownstream,
    kHpsNoDelivery
} hps_direction_t;

typedef enum hps_phase_e
{
    kHpsRequest,
    kHpsAwaitFinal,
    kHpsResponse,
    kHpsConnect,
    kHpsRelay,
    kHpsFallback,
    kHpsError,
    kHpsClosed,
    kHpsAbort
} hps_phase_t;

/* A partial upload and an informational response can overlap. */
typedef struct hps_direction_state_s
{
    sbuf_t  *output;  /* One generated local or rewritten HTTP header. */
    size_t   scanned; /* Incomplete metadata remaining at the WW cursor. */
    uint64_t header_at;
} hps_direction_state_t;

/* One exchange or one raw stream on the borrowed normal line. */
struct hps_session_s
{
    tunnel_t             *t;
    line_t               *line;
    tunnel_wake_t         timer;
    hps_direction_state_t directions[2];
    /* The final response ends the upload before taking over the body parser. */
    hps_body_t  body;
    char       *trailer_names;
    hps_phase_t phase;
    uint64_t    progress_at;
    uint64_t    connect_at;
    unsigned    informationals;
    bool        established : 1;
    bool        http10 : 1;
    bool        head : 1;
    bool        final_committed : 1;
    bool        upload_stopped : 1;
    bool        finishing_upload : 1;
};
