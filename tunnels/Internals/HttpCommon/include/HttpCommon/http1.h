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

/* Inspect the first complete header without consuming any bytes. Split
 * requests need the original bytes until their worker has been selected.
 * False rejects the message. True with NULL text needs more input. Otherwise
 * the caller owns the validated text and consumes exactly length wire bytes. */
bool http1PeekHeader(const buffer_stream_t *stream, char **text, size_t *length);

/* Build the entire header before calling out. Release data with memoryFree. */
http1_header_t http1HeaderCreate(void);
bool           http1Append(http1_header_t *header, const char *format, ...);
bool           httpFindHeaderValue(const char *headers, const char *name, char *out, size_t out_cap);
bool           httpParseContentLength(const char *value, int64_t *out);
bool           httpShouldSkipUpgradeExtraHeader(const char *name);
bool           httpValidateRequiredHeaders(const char *headers, const cJSON *required);
void           httpBuildWebSocketAccept(const char *key, char *out, size_t out_cap);
