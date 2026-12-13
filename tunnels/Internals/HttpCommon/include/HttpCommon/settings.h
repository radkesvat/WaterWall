#pragma once

#include "wwapi.h"

typedef enum http_version_mode_e
{
    kHttpVersionModeHttp1 = 1,
    kHttpVersionModeHttp2 = 2,
    kHttpVersionModeBoth  = 3
} http_version_mode_t;

typedef enum http_h1_transport_mode_e
{
    kHttpH1TransportSingle = 0,
    kHttpH1TransportSplit  = 1
} http_h1_transport_mode_t;

typedef enum http_split_placement_e
{
    kHttpSplitPlacementQuery  = 0,
    kHttpSplitPlacementHeader = 1,
    kHttpSplitPlacementCookie = 2,
    kHttpSplitPlacementPath   = 3
} http_split_placement_t;

enum
{
    kHttpDefaultCloseDrainTimeoutMs = 30000,
    kHttpMaxCloseDrainTimeoutMs     = 86400000
};

bool httpParseVersion(const cJSON *settings, const char *node, http_version_mode_t fallback, http_version_mode_t *out);
bool httpParseHttp1Mode(const cJSON *settings, const char *node, http_h1_transport_mode_t *out);
bool httpParseDrainTimeout(const cJSON *settings, const char *node, uint32_t *out);
bool httpParsePlacement(const cJSON *split, const char *node, const char *key, http_split_placement_t fallback,
                        http_split_placement_t *out);
