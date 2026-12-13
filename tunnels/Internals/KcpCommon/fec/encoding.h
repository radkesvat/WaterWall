//
// Created by 理 傅 on 2017/1/6.
//

#ifndef KCP_ENCODING_H
#define KCP_ENCODING_H

#include "galois.h"
#include <stdint.h>

// FEC headers use little-endian fields. The wire buffer can start at any byte.
inline byte *encode16u(byte *p, uint16_t value)
{
    p[0] = static_cast<byte>(value);
    p[1] = static_cast<byte>(value >> 8);
    return p + 2;
}

inline const byte *decode16u(const byte *p, uint16_t *value)
{
    *value = static_cast<uint16_t>(p[0] | (p[1] << 8));
    return p + 2;
}

inline byte *encode32u(byte *p, uint32_t value)
{
    p[0] = static_cast<byte>(value);
    p[1] = static_cast<byte>(value >> 8);
    p[2] = static_cast<byte>(value >> 16);
    p[3] = static_cast<byte>(value >> 24);
    return p + 4;
}

inline const byte *decode32u(const byte *p, uint32_t *value)
{
    *value = uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
    return p + 4;
}

#endif // KCP_ENCODING_H
