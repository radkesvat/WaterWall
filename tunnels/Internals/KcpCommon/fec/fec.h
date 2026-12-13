//
// Created by 理 傅 on 2017/1/2.
//

#ifndef KCP_FEC_H
#define KCP_FEC_H

#include "reedsolomon.h"
#include <stdint.h>

const size_t   fecHeaderSize      = 6;
const size_t   fecHeaderSizePlus2 = fecHeaderSize + 2;
const uint16_t typeData           = 0xf1;
const uint16_t typeFEC            = 0xf2;
const int      fecExpire          = 30000;

struct fecPacket
{
    uint32_t seqid;
    uint16_t flag;
    row_type data;
    uint32_t ts;
};

class FEC
{
  public:
    FEC() = default;
    explicit FEC(ReedSolomon enc);

    static FEC New(int rxlimit, int dataShards, int parityShards);
    bool       isEnabled() const { return dataShards > 0 && parityShards > 0; }

    static fecPacket    Decode(const byte *data, size_t sz);
    FecVector<row_type> Input(const fecPacket &pkt);

    void Encode(FecVector<row_type> &shards);
    void MarkData(byte *data, uint16_t sz);
    void MarkFEC(byte *data);

  private:
    FecVector<row_type> Recover(FecVector<row_type> &shards);

    ReedSolomon enc;
    int         dataShards{0};
    int         parityShards{0};
    uint32_t    totalShards{0};

    uint32_t next{0};
    uint32_t paws{0}; // Block-aligned wrap point

    FecVector<fecPacket> rx;        // Incomplete blocks in arrival order
    FecVector<uint32_t>  completed; // Ring of recent block IDs, without payloads
    size_t               nextCompleted{0};
    size_t               rxlimit{0};
    uint32_t             lastCheck{0};
};

#endif // KCP_FEC_H
