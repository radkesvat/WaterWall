#pragma once

#include "wwapi.h"

enum
{
    kHpsRequestLineLimit   = 8192,
    kHpsFieldLimit         = 128,
    kHpsChunkLineLimit     = 1024,
    kHpsTrailerLimit       = 16384,
    kHpsTrailerFields      = 64,
    kHpsInformationalLimit = 32
};

typedef struct hps_authority_s
{
    char      host[256];
    char      wire[264];
    ip_addr_t ip;
    uint16_t  port;
    bool      literal;
} hps_authority_t;

typedef enum hps_body_kind_e
{
    kHpsBodyDone,
    kHpsBodyFixed,
    kHpsBodyChunked,
    kHpsBodyEof
} hps_body_kind_t;

typedef struct hps_body_s
{
    hps_body_kind_t kind;
    uint64_t        remaining;
    unsigned        chunk_phase;
    unsigned        trailer_bytes;
    unsigned        trailer_fields;
    bool            reject_data;
} hps_body_t;

typedef struct hps_field_s
{
    char *name;
    char *value;
} hps_field_t;

/* Pointers borrow the caller's complete, NUL-terminated header block;
 * a normalized request target may also refer to a string literal. */
typedef struct hps_header_s
{
    hps_field_t     fields[kHpsFieldLimit];
    unsigned        count;
    char           *method;
    const char     *target;
    char           *reason;
    char           *credentials;
    hps_authority_t authority;
    hps_body_t      body;
    uint64_t        length;
    uint64_t        max_forwards;
    unsigned        status;
    bool            http10 : 1;
    bool            connect : 1;
    bool            head : 1;
    bool            options : 1;
    bool            local_options : 1;
    bool            has_length : 1;
    bool            chunked : 1;
    bool            has_max_forwards : 1;
} hps_header_t;

/* One temporary allocation per complete header. The parsed view borrows
 * text until the caller has finished rewriting or accepting the header. */
typedef struct hp_header_block_s
{
    hps_header_t parsed;
    char         text[];
} hp_header_block_t;

bool hpsAuthority(const char *text, size_t len, bool explicit_port, hps_authority_t *out);
/* 0 means valid; otherwise an HTTP refusal status. */
unsigned hpsParseHeader(char *block, size_t len, bool response, bool response_to_head, hps_header_t *out);

/* Only an effective chunked body with Connection nominations needs a copy.
 * The owner keeps it separate from the body cursor staged for a pending write. */
WW_MUST_USE char *hpCopyTrailerNames(const hps_header_t *header);
void              hpClearTrailerNames(char **names);

/* Borrow trailer_names for one step. With decode, discard chunk framing
 * but still validate every trailer, including the fixed prohibitions. */
int hpsBodyStep(hps_body_t *body, const unsigned char *data, size_t len, bool decode, const char *trailer_names,
                size_t *consumed, bool *emit);

bool hpHeaderIsHop(const hps_header_t *header, const char *name);

/* Client admission is HTTP/1.1 only; the server entry retains HTTP/1.0. */
typedef enum hp_response_context_e
{
    kHpResponseOrdinary,
    kHpResponseToHead,
    kHpResponseToConnect
} hp_response_context_t;
unsigned hpParseResponse(char *block, size_t len, hp_response_context_t context, hps_header_t *out);

/* Find the next complete header in the delivered bytes. Keep only the
 * scan offset across calls. A positive result transfers a block with
 * NUL-terminated text. Release it using the returned byte count.
 * The original stays at the cursor until the caller chooses between
 * rewriting, consuming and raw fallback.
 * Zero needs another fragment, a negative HTTP status is a size refusal,
 * and kHpStreamFailed means WW has already failed the line. */
enum
{
    kHpStreamFailed = -2,
    kHpBodyInvalid  = -1
};
int  hpStreamHeader(stream_input_t *stream, size_t *scanned, size_t limit, hp_header_block_t **block);
void hpReleaseHeader(hp_header_block_t *block, size_t length);

/* As hpsBodyStep, with the same unadvanced cursor and a bounded prefix.
 * A failed peek returns kHpStreamFailed. A successful body step can leave
 * pipe-backed data opaque until the caller consumes or transfers it. */
int hpStreamBodyStep(stream_input_t *stream, size_t limit, hps_body_t *body, bool decode, const char *trailer_names,
                     size_t *used, bool *emit);
