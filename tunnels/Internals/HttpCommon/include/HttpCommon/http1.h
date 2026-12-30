#pragma once

#include "wwapi.h"

enum
{
    kHttp1MaxHeaderBytes = 64 * 1024,
    kHttp1ChunkPrefix    = 10, // Eight hex digits and CRLF
    kHttp1ChunkBody      = 16 * 1024 - kHttp1ChunkPrefix - 2
};

typedef struct http1_header_s
{
    char  *data;
    size_t length;
    size_t capacity;
} http1_header_t;

typedef struct http1_span_s
{
    const char *data;
    size_t      length;
} http1_span_t;

/* Inspect the first complete header without consuming any bytes. Split
 * requests need the original bytes until their worker has been selected.
 * False rejects the message. True with NULL text needs more input. Otherwise
 * the caller owns the validated text and consumes exactly length wire bytes. */
bool http1PeekHeader(stream_input_t *stream, char **text, size_t *length);

/* Borrow the complete trimmed field from the header. A missing field has
 * NULL data. A present field can be empty or lack a trailing NUL. */
http1_span_t httpFindHeaderSpan(const char *headers, const char *name);

/* Build the entire header before calling out. Release data with memoryFree. */
http1_header_t http1HeaderCreate(void);
bool           http1Append(http1_header_t *header, const char *format, ...);
bool           httpFindHeaderValue(const char *headers, const char *name, char *out, size_t out_cap);
bool           httpParseContentLength(const char *value, int64_t *out);
bool           httpShouldSkipUpgradeExtraHeader(const char *name);
bool           httpValidateRequiredHeaders(const char *headers, const cJSON *required);
void           httpBuildWebSocketAccept(const char *key, char *out, size_t out_cap);

/* Take a complete HTTP/1 chunk including both delimiters. Publish any
 * suffix before handing the result off. Clients keep the 16 KiB wire cap.
 * A server can prepend to a larger ready body within one handoff. */
sbuf_t *http1TakeChunk(buffer_pool_t *pool, sbuf_t **source, bool cross_line, bool client);
