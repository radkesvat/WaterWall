#pragma once

#include "SocksAddress/address_codec.h"
#include "wwapi.h"

enum
{
    kTrojanCmdConnect      = 0x01,
    kTrojanCmdUdpAssociate = 0x03,

    /* Password hex, CRLF, command, SOCKS address and CRLF. */
    kTrojanPasswordHexLen = SHA224_DIGEST_SIZE * 2,
    kTrojanCrlfLen        = 2,
    kTrojanCommandOffset  = kTrojanPasswordHexLen + kTrojanCrlfLen,
    kTrojanAddressOffset  = kTrojanCommandOffset + 1,
    kTrojanMaxRequestLen  = kTrojanAddressOffset + kSocksAddressMaxEncoded + kTrojanCrlfLen,
    kTrojanUdpRequestLen  = kTrojanAddressOffset + (1 + 4 + 2) + kTrojanCrlfLen, // 0.0.0.0:0

    /* Each datagram carries its own SOCKS address, body length and CRLF. */
    kTrojanUdpTrailerLen   = 2 + kTrojanCrlfLen,
    kTrojanMaxUdpHeaderLen = kSocksAddressMaxEncoded + kTrojanUdpTrailerLen,
    kTrojanMaxUdpBody      = UINT16_MAX,
    kTrojanMaxUdpFrame     = kTrojanMaxUdpHeaderLen + kTrojanMaxUdpBody,

    /* Keep a large wire batch in its reader across worker turns. */
    kTrojanUdpBurst = 64
};
