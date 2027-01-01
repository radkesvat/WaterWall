#pragma once

#include "wwapi.h"

/*
 * Incremental TPKT / X.224 prelude handling.
 *
 * TPKT's length is big-endian; the RDP negotiation structures inside are
 * little-endian. Parsing is strictly cursor based: no untrusted bytes are cast
 * to packed structures, every declared length is validated before use, and the
 * result is independent of how the input was split across reads.
 */

enum
{
    kRdpTpktHeaderSize   = 4,
    kRdpX224FixedSize    = 7,                                /* LI + code + dst + src + class */
    kRdpMinPreludeUnit   = kRdpTpktHeaderSize + kRdpX224FixedSize,
    kRdpMaxPreludeUnit   = 65535,                            /* whole TPKT unit, header included */
    kRdpNegBlockSize     = 8,
    kRdpCorrelationSize  = 36,
    kRdpConnectionConfirmSize = 19                           /* TPKT + X.224 CC + negotiation block */
};

enum
{
    kRdpProtocolRdp      = 0x00000000,
    kRdpProtocolSsl      = 0x00000001,
    kRdpProtocolHybrid   = 0x00000002,
    kRdpProtocolRdstls   = 0x00000004,
    kRdpProtocolHybridEx = 0x00000008,
    /* SSL | HYBRID | HYBRID_EX: the private client's default offer. */
    kRdpDefaultOffer = 0x0000000b
};

enum
{
    kRdpNegTypeRequest  = 0x01,
    kRdpNegTypeResponse = 0x02,
    kRdpNegTypeFailure  = 0x03,
    kRdpNegFlagCorrelationInfoPresent = 0x08,
    kRdpNegFailureHybridRequiredByServer = 0x00000005
};

typedef enum rdp_prelude_status_e
{
    kRdpPreludeNeedMore = 0,
    kRdpPreludeComplete = 1,
    kRdpPreludeError    = -1
} rdp_prelude_status_t;

/* Reassembles exactly one TPKT unit. The 4-byte header is validated before the
 * unit buffer (at most 65535 bytes) is allocated. */
typedef struct rdp_prelude_reader_s
{
    uint8_t  header[kRdpTpktHeaderSize];
    uint8_t *unit;
    uint32_t unit_length; /* declared total length, valid once header_have == 4 */
    uint32_t have;        /* bytes of the unit received, header included */
    uint32_t max_unit;    /* retention bound checked before allocation */
    bool     failed;
} rdp_prelude_reader_t;

/* max_unit bounds the retained unit (at most kRdpMaxPreludeUnit); a larger declared TPKT is an error. */
void rdpPreludeReaderInit(rdp_prelude_reader_t *reader, uint32_t max_unit);
void rdpPreludeReaderDestroy(rdp_prelude_reader_t *reader);

/* Consumes at most one unit. On Complete, *consumed marks the exact end of the
 * unit, so the caller can hand the unread suffix to the next stage once. On
 * NeedMore all input was consumed. Error is terminal (sticky). */
rdp_prelude_status_t rdpPreludeReaderFeed(rdp_prelude_reader_t *reader, const uint8_t *data, size_t length,
                                          size_t *consumed);

/* Valid after Complete. Ownership of the buffer transfers to the caller
 * (release with memoryFree) and the reader returns to its initial state. */
uint8_t *rdpPreludeReaderTake(rdp_prelude_reader_t *reader, size_t *length);

typedef struct rdp_connection_request_s
{
    bool     has_cookie;
    bool     has_neg_request;
    bool     has_correlation_info;
    uint8_t  neg_flags;
    uint32_t requested_protocols; /* 0 (PROTOCOL_RDP) when no negotiation block is present */
} rdp_connection_request_t;

typedef struct rdp_connection_confirm_s
{
    bool     has_neg_block;
    bool     is_failure;
    uint8_t  flags;
    uint32_t selected_protocol; /* response */
    uint32_t failure_code;      /* failure */
} rdp_connection_confirm_t;

/* Both parse one complete TPKT unit (as produced by the reader). */
bool rdpParseConnectionRequest(const uint8_t *unit, size_t length, rdp_connection_request_t *out);
bool rdpParseConnectionConfirm(const uint8_t *unit, size_t length, rdp_connection_confirm_t *out);

/* Prefers HYBRID_EX, then HYBRID. Returns 0 when the offer has no supported mode. */
uint32_t rdpSelectStandaloneProtocol(uint32_t requested_protocols);
bool     rdpProtocolIsIntercepted(uint32_t selected_protocol);

/* Fixed 19-byte units (no cookie). Return the written size. */
size_t rdpBuildConnectionRequest(uint8_t out[kRdpConnectionConfirmSize], uint32_t requested_protocols);
size_t rdpBuildConnectionConfirmSelect(uint8_t out[kRdpConnectionConfirmSize], uint32_t selected_protocol);
size_t rdpBuildConnectionConfirmFailure(uint8_t out[kRdpConnectionConfirmSize], uint32_t failure_code);
