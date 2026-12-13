#pragma once

#include "RealityCommon/reality_v2.h"

/* Borrowed for one record. The endpoint checks readiness and sequence availability
 * before the call and advances its counters only on success. */
typedef struct reality_v2_record_context_s
{
    uint32_t       algorithm;
    uint8_t        direction;
    uint64_t       sequence;
    const uint8_t *session_id;
    const uint8_t *key;
    const uint8_t *iv;
} reality_v2_record_context_t;

/* Returns an owned frame or NULL. Only TLS 1.2 GCM can supply an explicit nonce.
 * With NULL, any visible prefix is filled with random bytes. */
sbuf_t *realityV2SealRecord(const reality_v2_record_context_t    *context,
                            const reality_v2_record_descriptor_t *descriptor, buffer_pool_t *pool,
                            const uint64_t *explicit_nonce, const uint8_t *plaintext, uint32_t len);

/* Pass the descriptor from realityV2ClassifyRecord and its complete, exclusively
 * owned frame. On success buf exposes only the payload and alert is either a
 * parsed alert or kRealityV2AlertInvalid for data. On failure discard buf, as
 * in-place decryption can have changed its contents. Ownership stays with the caller. */
bool realityV2OpenRecord(const reality_v2_record_context_t *context, reality_v2_record_descriptor_t descriptor,
                         sbuf_t *buf, uint8_t *alert);

/* A client must distinguish an ordinary TLS record from a successfully
 * decrypted ACK with invalid contents. A server preserves both for fallback. */
typedef enum reality_v2_control_result_e
{
    kRealityV2ControlUnmatched,
    kRealityV2ControlMalformed,
    kRealityV2ControlAccepted,
} reality_v2_control_result_t;

reality_v2_control_result_t realityV2CheckControl(const reality_v2_record_context_t *context,
                                                  const reality_v2_record_profile_t *profile, uint8_t expected_kind,
                                                  const sbuf_t *record);
