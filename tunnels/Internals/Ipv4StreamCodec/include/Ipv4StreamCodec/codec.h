#pragma once

#include "tunnel_input.h"

typedef enum ipv4stream_validation_level_e
{
    kIpv4StreamValidationNone = 0,
    kIpv4StreamValidationLoose,
    kIpv4StreamValidationHard
} ipv4stream_validation_level_t;

const char *ipv4streamValidationLevelName(ipv4stream_validation_level_t level);

/* Ordinary, exclusively owned packet. Returns NULL on acceptance, otherwise a
 * static diagnostic reason. Inspection restores all checksum bytes before returning;
 * ownership stays with the caller. No logging, callbacks or checksum-request changes.
 * None accepts unchanged; loose checks complete IPv4 geometry; hard additionally
 * checks IPv4 and unfragmented TCP/UDP/ICMP checksums. */
const char *ipv4streamValidatePacket(ipv4stream_validation_level_t level, sbuf_t *packet);

/* Framing is always IPv4-only, independently of optional packet validation.
 * The complete packet must fit kMaxAllowedPacketLength and its declared length. */
bool ipv4streamIsForwardablePacket(const sbuf_t *packet);

/* Inspect up to one bounded resynchronization window with at least
 * IP_HLEN bytes. A zero return gives the candidate's declared length.
 * A positive result is the number of unframeable bytes to discard. */
enum
{
    kIpv4StreamScanWindow = 256
};
size_t ipv4streamScan(const uint8_t *header, size_t length, uint16_t *packet_length);

/* Skip malformed prefixes and report the next complete packet's length
 * without taking it. Zero means incomplete input or a terminal peek failure. */
uint16_t ipv4streamNextLength(stream_input_t *stream);

/* Extract at most one complete packet. Incomplete input remains in WW.
 * NULL also follows a terminal WW peek or extraction failure. */
sbuf_t *ipv4streamReadPacket(stream_input_t *stream);
