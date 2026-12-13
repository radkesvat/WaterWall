#pragma once

#include "wwapi.h"

enum
{
    kHttp1MaxHeaderBytes = 64 * 1024
};

typedef struct http1_header_s
{
    char  *data;
    size_t length;
    size_t capacity;
} http1_header_t;

/* Build the entire header before calling out. Release data with memoryFree. */
http1_header_t http1HeaderCreate(void);
bool           http1Append(http1_header_t *header, const char *format, ...);
bool           httpFindHeaderValue(const char *headers, const char *name, char *out, size_t out_cap);
bool           httpParseContentLength(const char *value, int64_t *out);
bool           httpShouldSkipUpgradeExtraHeader(const char *name);
bool           httpValidateRequiredHeaders(const char *headers, const cJSON *required);
void           httpBuildWebSocketAccept(const char *key, char *out, size_t out_cap);
