#pragma once

#include "wwapi.h"

/*
 * Private WaterWall authentication protocol carried inside genuine TLS
 *. Everything here is byte oriented and provider neutral.
 */

enum
{
    kRdpEnvelopeMax           = 4096,
    kRdpClientAuthTokenBase   = 86,
    kRdpServerAcceptTokenBase = 118,
    kRdpMaxHandshakePadding   = 2048,
    kRdpDigestSize            = 32,
    kRdpProofSize             = 32,
    kRdpNonceSize             = 32,
    kRdpPskSize               = 32,
    kRdpExporterSize          = 32,
    kRdpMinFrameBody          = 4096,
    kRdpMaxFrameBody          = 16384,
    kRdpMsgClientAuth         = 1,
    kRdpMsgServerAccept       = 2,
    kRdpPrivateVersion        = 1
};

typedef struct rdp_digest_s
{
    uint8_t bytes[kRdpDigestSize];
} rdp_digest_t;

/* HMAC-SHA256 built on wCryptoSHA256. msg_length is bounded by the caller
 * (private messages are at most a few KiB). Returns false on a crypto failure. */
bool rdpHmacSha256(uint8_t out[kRdpDigestSize], const uint8_t *key, size_t key_length, const uint8_t *message,
                   size_t message_length);

/* P = SHA256(U32BE(len(CR)) || CR || U32BE(len(CC)) || CC). */
bool rdpPreludeHash(rdp_digest_t *out, const uint8_t *cr, size_t cr_length, const uint8_t *cc, size_t cc_length);

bool rdpSha256(rdp_digest_t *out, const uint8_t *data, size_t length);

/* ---- DER envelope --------------------------------------------------------- */

typedef enum rdp_envelope_result_e
{
    kRdpEnvelopeNeedMore,
    kRdpEnvelopeCompleteCandidate,
    kRdpEnvelopeNotPrivate
} rdp_envelope_result_t;

typedef struct rdp_envelope_view_s
{
    size_t         envelope_length; /* exact length of the complete envelope */
    const uint8_t *token;           /* points into the caller's buffer */
    size_t         token_length;
} rdp_envelope_view_t;

/* Classifies the accumulated prefix `data` against the exact private envelope
 * shape (canonical DER, [0] INTEGER 6, [1] one NegoData item holding one
 * OCTET STRING). expected_type selects the token message type (1 ClientAuth,
 * 2 ServerAccept). The decision depends only on the bytes, never on how they
 * were chunked. Bytes after envelope_length are not examined. Declared sizes
 * above kRdpEnvelopeMax are rejected without allocating. */
rdp_envelope_result_t rdpEnvelopeRecognize(const uint8_t *data, size_t length, uint8_t expected_type,
                                           rdp_envelope_view_t *view);

size_t rdpEnvelopeSize(size_t token_length);
/* Writes the envelope around a token; returns its size, or 0 when out is too small / token too long. */
size_t rdpEnvelopeWrap(uint8_t *out, size_t capacity, const uint8_t *token, size_t token_length);

/* ---- ClientAuth ------------------------------------------------------------- */

typedef struct rdp_client_auth_s
{
    uint32_t key_id;
    uint8_t  nonce[kRdpNonceSize];
    uint32_t max_frame_body;
    uint16_t padding_length;
    uint8_t  proof[kRdpProofSize];
} rdp_client_auth_t;

typedef struct rdp_client_auth_params_s
{
    uint32_t       key_id;
    uint8_t        nonce[kRdpNonceSize];
    uint32_t       max_frame_body;
    uint16_t       padding_length;
    const uint8_t *padding; /* padding_length bytes, independent of payload */
} rdp_client_auth_params_t;

/* Builds the complete transmitted envelope including its proof. Returns the
 * size or 0 on invalid parameters / crypto failure. */
size_t rdpClientAuthBuild(uint8_t *out, size_t capacity, const rdp_client_auth_params_t *params,
                          const uint8_t psk[kRdpPskSize], const uint8_t exporter[kRdpExporterSize],
                          const rdp_digest_t *prelude_hash);

/* Structural validation of the token only; no key lookup, no proof check. */
bool rdpClientAuthDecode(const uint8_t *token, size_t token_length, rdp_client_auth_t *out);

/* Recomputes the proof over the zeroed-proof envelope and compares in constant time. */
bool rdpClientAuthVerify(const uint8_t *envelope, size_t envelope_length, const rdp_client_auth_t *decoded,
                         const uint8_t psk[kRdpPskSize], const uint8_t exporter[kRdpExporterSize],
                         const rdp_digest_t *prelude_hash);

/* ---- ServerAccept ----------------------------------------------------------- */

typedef struct rdp_server_accept_s
{
    uint32_t     key_id;
    rdp_digest_t client_hash;
    uint8_t      nonce[kRdpNonceSize];
    uint32_t     selected_max_frame_body;
    uint16_t     padding_length;
    uint8_t      proof[kRdpProofSize];
} rdp_server_accept_t;

typedef struct rdp_server_accept_params_s
{
    uint32_t       key_id;
    rdp_digest_t   client_hash;
    uint8_t        nonce[kRdpNonceSize];
    uint32_t       selected_max_frame_body;
    uint16_t       padding_length;
    const uint8_t *padding;
} rdp_server_accept_params_t;

size_t rdpServerAcceptBuild(uint8_t *out, size_t capacity, const rdp_server_accept_params_t *params,
                            const uint8_t psk[kRdpPskSize], const uint8_t exporter[kRdpExporterSize],
                            const rdp_digest_t *prelude_hash);
bool   rdpServerAcceptDecode(const uint8_t *token, size_t token_length, rdp_server_accept_t *out);
bool   rdpServerAcceptVerify(const uint8_t *envelope, size_t envelope_length, const rdp_server_accept_t *decoded,
                             const uint8_t psk[kRdpPskSize], const uint8_t exporter[kRdpExporterSize],
                             const rdp_digest_t *prelude_hash);

/* Client side: full acceptance check. Requires key id equality, the hash of
 * the exact ClientAuth envelope that was sent, 4096 <= selected <= offered <=
 * 16384, and a valid proof. */
bool rdpServerAcceptCheckAgainstOffer(const rdp_server_accept_t *accept, uint32_t expected_key_id,
                                      const rdp_digest_t *sent_client_hash, uint32_t offered_max_frame_body);

/* Server side: picks min(client offer, server maximum) and validates the range. */
uint32_t rdpSelectFrameBody(uint32_t client_offer, uint32_t server_maximum);
