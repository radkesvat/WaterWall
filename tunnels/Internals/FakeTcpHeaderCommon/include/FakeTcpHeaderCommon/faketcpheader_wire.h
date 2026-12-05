#ifndef FAKE_TCP_HEADER_COMMON_FAKETCPHEADER_WIRE_H_
#define FAKE_TCP_HEADER_COMMON_FAKETCPHEADER_WIRE_H_

/*
 * Shared fake-TCP codec for FakeTcpHeaderClient and FakeTcpHeaderServer:
 *
 *   existing IPv4 (actual IHL) | fake TCP (20 B + options) | protocol byte | native body
 *
 * The IPv4 header is reused, including its addresses and options. The native
 * TCP/UDP checksum carries zero address contributions while encoded. Nodes
 * retain callback direction, buffer ownership and diagnostics; helpers use no line.
 */

#include "wwapi.h"

enum
{
    kFakeTcpHeaderWireTcpHeaderLength  = TCP_HLEN,
    kFakeTcpHeaderWireMaxOptionsLength = 40,
    kFakeTcpHeaderWireProtocolLength   = 1,
    kFakeTcpHeaderWireRequiredPaddingLeft =
        TCP_HLEN + kFakeTcpHeaderWireMaxOptionsLength + kFakeTcpHeaderWireProtocolLength,
    kFakeTcpHeaderWireMaxCarrierLength   = kMaxAllowedPacketLength,
    kFakeTcpHeaderWireEncryptionOverhead = WCRYPTO_XCHACHA20POLY1305_NONCE_SIZE + WCRYPTO_AEAD_TAG_SIZE,
    kFakeTcpHeaderWireTcpFlags           = TCP_ACK | TCP_PSH,
    kFakeTcpHeaderWireMaxClientPortCount = 1024,
    kFakeTcpHeaderWireMaxFlagCount       = 32,
};

_Static_assert(kFakeTcpHeaderWireRequiredPaddingLeft == 61, "FakeTcpHeader padding contract changed unexpectedly");
_Static_assert(kFakeTcpHeaderWireTcpFlags == 0x18, "FakeTcpHeader default flags are ACK|PSH");
_Static_assert(kFakeTcpHeaderWireEncryptionOverhead == 40, "FakeTcpHeader packet encryption format changed");

/* Which endpoint of the carrier pair is encoding or decoding. */
typedef enum faketcpheader_wire_side_e
{
    kFakeTcpHeaderWireClient = 0,
    kFakeTcpHeaderWireServer,
} faketcpheader_wire_side_t;

typedef enum faketcpheader_field_mode_e
{
    kFakeTcpHeaderFieldNumeric = 0,
    kFakeTcpHeaderFieldRandomNode,
    kFakeTcpHeaderFieldRandomPort,
    kFakeTcpHeaderFieldRandomPacket,
} faketcpheader_field_mode_t;

/* Host-order outgoing TCP template. Peers must agree on ports; their outgoing
 * TCP templates and options lengths can differ. Each packet carries its protocol. */
typedef struct faketcpheader_wire_config_s
{
    faketcpheader_field_mode_t sequence_mode;
    faketcpheader_field_mode_t acknowledgment_mode;
    uint32_t                   sequence;
    uint32_t                   acknowledgment;
    uint16_t                   window;
    uint16_t                   urgent_pointer;
    uint16_t                   server_port;
    uint16_t                   client_port;
    uint16_t                   client_port_count;
    bool                       increment_sequence;
    bool                       increment_acknowledgment;
    bool                       encryption_enabled;
    uint8_t                    flags_count;
    uint8_t                    flags[kFakeTcpHeaderWireMaxFlagCount];
    uint8_t                    options_length;
    uint8_t                    options[kFakeTcpHeaderWireMaxOptionsLength];
} faketcpheader_wire_config_t;

/* Per-port random seeds remain stored even when increments are disabled. */
static inline bool faketcpheaderWireNeedsSequences(const faketcpheader_wire_config_t *config)
{
    return config->increment_sequence || config->sequence_mode == kFakeTcpHeaderFieldRandomPort;
}

static inline bool faketcpheaderWireNeedsAcknowledgments(const faketcpheader_wire_config_t *config)
{
    return config->increment_acknowledgment || config->acknowledgment_mode == kFakeTcpHeaderFieldRandomPort;
}

static inline bool faketcpheaderWireNeedsFlagPositions(const faketcpheader_wire_config_t *config)
{
    return config->flags_count > 1;
}

/* Optional sequence, ACK, then flag-position blocks share the node allocation;
 * at most three 32-bit values per selected port. Single flags need no position. */
static inline size_t faketcpheaderWireStateCount(const faketcpheader_wire_config_t *config)
{
    return (size_t) config->client_port_count *
           ((size_t) faketcpheaderWireNeedsSequences(config) + (size_t) faketcpheaderWireNeedsAcknowledgments(config) +
            (size_t) faketcpheaderWireNeedsFlagPositions(config));
}

/* Every non-Ok value leaves all bytes (including headroom), cursor, length and
 * checksum-repair intent unchanged. The caller retains buffer ownership. */
typedef enum faketcpheader_wire_result_e
{
    kFakeTcpHeaderWireOk = 0,
    kFakeTcpHeaderWireMalformedNative,
    kFakeTcpHeaderWireFragmented,
    kFakeTcpHeaderWireOversizedNative,
    kFakeTcpHeaderWireMissingHeadroom,
    kFakeTcpHeaderWireNativeRepairFailed,
    kFakeTcpHeaderWireMalformedCarrier,
    kFakeTcpHeaderWireCarrierPorts,
    kFakeTcpHeaderWireCarrierChecksum,
    kFakeTcpHeaderWireNativeFraming,
} faketcpheader_wire_result_t;

static inline uint16_t faketcpheaderWireTcpHeaderLength(const faketcpheader_wire_config_t *config)
{
    assert(config->options_length <= kFakeTcpHeaderWireMaxOptionsLength && config->options_length % 4U == 0);
    return (uint16_t) (kFakeTcpHeaderWireTcpHeaderLength + config->options_length);
}

static inline uint16_t faketcpheaderWireOverhead(const faketcpheader_wire_config_t *config)
{
    return (uint16_t) (faketcpheaderWireTcpHeaderLength(config) + kFakeTcpHeaderWireProtocolLength);
}

/* The private XChaCha20-Poly1305 packet helper runs after fake TCP encoding.
 * Its bytes affect size admission and sequence reservation, not this prepend. */
static inline uint16_t faketcpheaderWireEncryptionOverhead(const faketcpheader_wire_config_t *config)
{
    return config->encryption_enabled ? kFakeTcpHeaderWireEncryptionOverhead : 0;
}

static inline uint16_t faketcpheaderWireTotalOverhead(const faketcpheader_wire_config_t *config)
{
    return (uint16_t) (faketcpheaderWireOverhead(config) + faketcpheaderWireEncryptionOverhead(config));
}

static inline uint16_t faketcpheaderWireMaxNativeLength(const faketcpheader_wire_config_t *config)
{
    return (uint16_t) (kFakeTcpHeaderWireMaxCarrierLength - faketcpheaderWireTotalOverhead(config));
}

/* Short static description of a result, for drop diagnostics. */
WW_EXPORT const char *faketcpheaderWireResultName(faketcpheader_wire_result_t result);

/* deviceFlowWorkerHash() of the native packet modulo the selected client port count, or 0
 * when unhashable. Reversed native tuples select the same client port; address
 * rewrites can change that tuple and each encoder must see a stable flow. */
WW_EXPORT uint16_t faketcpheaderWirePortIndex(const faketcpheader_wire_config_t *config, const uint8_t *native,
                                              uint32_t native_length);

/* Initialize once before publishing the node, after runtime RNG initialization.
 * Resolve random_node fields, independently seed random_port fields, and start
 * each flag position at zero. flags_count must be in 1..MaxFlagCount. values
 * has StateCount atomic entries, or may be NULL when that count is zero.
 * Config is immutable after initialization; do not copy live counters. */
WW_EXPORT void faketcpheaderWireInitState(faketcpheader_wire_config_t *config, atomic_u32_t *values);

/* Insert fake TCP and a protocol byte into one complete unfragmented IPv4 packet.
 * Honor native repair intent before normalizing TCP/UDP checksum addresses to zero.
 * Otherwise retain native checksum residuals. Sequence incrementing reserves the
 * selected port's fake TCP payload bytes, including enabled encryption overhead,
 * plus one each for SYN/FIN from values;
 * ACK incrementing uses its current value then adds one per accepted encoding.
 * Flags advance per port through their list, then stay at the final entry.
 * Refusals advance no state. Flags never control packet or node lifetime.
 * Fixed random_port fields read their stored values without advancing. ACK
 * random_packet draws only after every expected refusal, before checksumming.
 * Requires initialized field state and an ordinary buffer. */
WW_EXPORT faketcpheader_wire_result_t faketcpheaderWireEncode(const faketcpheader_wire_config_t *config,
                                                              atomic_u32_t *values, faketcpheader_wire_side_t side,
                                                              sbuf_t *buf);

/* Verify and remove fake TCP and the tag, restore its protocol and TCP/UDP checksum
 * current address contributions. A pending request waives visible checksums only
 * and is consumed on success; it never repairs hidden native corruption.
 * The private Encryption helper must have removed its nonce and tag first when
 * enabled; size admission includes those removed bytes. Requires an ordinary buffer. */
WW_EXPORT faketcpheader_wire_result_t faketcpheaderWireDecode(const faketcpheader_wire_config_t *config,
                                                              faketcpheader_wire_side_t side, sbuf_t *buf);

/* Strict settings loader: client-port selects one port; client-port-range selects
 * inclusive endpoints. These settings are mutually exclusive. Omitting both
 * selects 40001..40016; omitted settings and {} select ordinary defaults.
 * A nonempty password enables private packet encryption; config retains only
 * the enabled flag, never the password. Unknown or duplicate settings are refused. Failures
 * name the node/settings key and leave *out unchanged. */
WW_EXPORT bool faketcpheaderWireLoadSettings(const cJSON *settings, const char *node_name,
                                             faketcpheader_wire_config_t *out);

#endif /* FAKE_TCP_HEADER_COMMON_FAKETCPHEADER_WIRE_H_ */
