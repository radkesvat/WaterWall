#pragma once

#include "nghttp2/nghttp2.h"
#include "wwapi.h"

typedef struct h2_limits_s
{
    uint32_t data_limit;
    uint32_t stream_window;
    int32_t  connection_window;
} h2_limits_t;

bool h2ParseLimits(const cJSON *settings, const char *node_name, h2_limits_t *limits, uint32_t stream_default,
                   int32_t connection_default);

typedef struct h2_field_s
{
    const char *name;
    const char *value;
} h2_field_t;

typedef struct h2_headers_s
{
    nghttp2_nv *fields;
    size_t      count;
} h2_headers_t;

/* Build once before workers start. The array borrows immutable strings from
 * the instance and its node settings. NULL values omit optional fields. */
bool h2BuildHeaders(h2_headers_t *out, const h2_field_t *builtins, size_t count, const cJSON *extra,
                    bool (*skip)(const char *name, bool websocket), bool websocket);
