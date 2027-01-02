#pragma once

#include "lwip/opt.h"
#include "utils/json_helpers.h"

/* Both bridge roles select a local sender once at construction. An embedded
 * bridge can share the settings object with its parent. */
static inline bool wwLwipBridgeReadCongestionControl(const cJSON *settings, uint8_t *algorithm)
{
    const char *key = "tcp-congestion-control";
    if (! jsonObjectFieldStringsAreExact(settings, key))
        return false;

    *algorithm         = TCP_DEFAULT_CC;
    const cJSON *field = cJSON_GetObjectItemCaseSensitive(settings, key);
    if (field == NULL)
        return true;
    if (! cJSON_IsString(field))
        return false;
    for (const cJSON *other = field->next; other != NULL; other = other->next)
        if (other->string != NULL && strcmp(other->string, key) == 0)
            return false;

    if (strcmp(field->valuestring, "classic") == 0)
        *algorithm = TCP_CC_CLASSIC;
    else if (strcmp(field->valuestring, "bbr") == 0)
        *algorithm = TCP_CC_BBR;
    else if (strcmp(field->valuestring, "bbr3") == 0)
        *algorithm = TCP_CC_BBR3;
    else
        return false;
    return true;
}
