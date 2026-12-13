//
// Created by 理 傅 on 2017/1/2.
//

#include "fec.h"
#include "encoding.h"

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <utility>

static uint32_t currentMs(void)
{
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

FEC::FEC(ReedSolomon enc) : enc(std::move(enc))
{
}

FEC FEC::New(int rxlimit, int dataShards, int parityShards)
{
    if (dataShards <= 0 || parityShards <= 0 || rxlimit < dataShards + parityShards)
        throw std::invalid_argument("invalid arguments");

    FEC fec(ReedSolomon::New(dataShards, parityShards));
    fec.rxlimit      = rxlimit;
    fec.dataShards   = dataShards;
    fec.parityShards = parityShards;
    fec.totalShards  = dataShards + parityShards;
    fec.paws         = (UINT32_MAX / fec.totalShards - 1) * fec.totalShards;
    return fec;
}

fecPacket FEC::Decode(const byte *data, size_t sz)
{
    fecPacket pkt;
    data     = decode32u(data, &pkt.seqid);
    data     = decode16u(data, &pkt.flag);
    pkt.ts   = currentMs();
    pkt.data = fecMakeShared<FecVector<byte>>(data, data + (sz - fecHeaderSize));
    return pkt;
}

void FEC::MarkData(byte *data, uint16_t sz)
{
    data = encode32u(data, next++);
    data = encode16u(data, typeData);
    encode16u(data, static_cast<uint16_t>(sz + 2)); // Including size itself
}

void FEC::MarkFEC(byte *data)
{
    data = encode32u(data, next++);
    encode16u(data, typeFEC);
    if (next >= paws)
        next = 0;
}

FecVector<row_type> FEC::Input(const fecPacket &pkt)
{
    const uint32_t block = pkt.seqid - pkt.seqid % totalShards;
    // The adapter already delivered direct data, including duplicates, to KCP.
    // Late parity must not reconstruct those same packets a second time.
    if (std::find(completed.begin(), completed.end(), block) != completed.end())
        return {};

    if (pkt.ts - lastCheck >= fecExpire)
    {
        const auto expired = [&](const fecPacket &p) { return pkt.ts - p.ts > fecExpire; };
        rx.erase(std::remove_if(rx.begin(), rx.end(), expired), rx.end());
        lastCheck = pkt.ts;
    }

    // Blocks never straddle the wrap point. Compare only within this block,
    // and evict by arrival age so new low sequence numbers survive wrap.
    const auto inBlock   = [&](const fecPacket &p) { return p.seqid - block < totalShards; };
    int        count     = 1;
    bool       hasParity = pkt.flag == typeFEC;
    for (const fecPacket &p : rx)
    {
        if (p.seqid == pkt.seqid)
            return {};
        if (inBlock(p))
        {
            ++count;
            hasParity |= p.flag == typeFEC;
        }
    }

    if (count < dataShards)
    {
        if (rx.size() == rxlimit)
            rx.erase(rx.begin());
        rx.push_back(pkt);
        return {};
    }

    // Drop the block before reconstruction, even if malformed parity makes
    // the codec reject it. A lossless block never needs a reconstruction table.
    FecVector<row_type> shards;
    if (hasParity)
    {
        shards.resize(totalShards);
        shards[pkt.seqid - block] = pkt.data;
        for (const fecPacket &p : rx)
            if (inBlock(p))
                shards[p.seqid - block] = p.data;
    }
    rx.erase(std::remove_if(rx.begin(), rx.end(), inBlock), rx.end());

    FecVector<row_type> recovered;
    if (hasParity)
        recovered = Recover(shards);

    if (completed.size() < rxlimit)
        completed.push_back(block);
    else
    {
        completed[nextCompleted] = block;
        nextCompleted            = (nextCompleted + 1) % rxlimit;
    }
    return recovered;
}

FecVector<row_type> FEC::Recover(FecVector<row_type> &shards)
{
    size_t maxlen = 0;
    for (const auto &shard : shards)
        if (shard != nullptr)
            maxlen = std::max(maxlen, shard->size());

    FecVector<int> missing;
    for (int i = 0; i < dataShards; ++i)
    {
        if (shards[i] == nullptr)
            missing.push_back(i);
        else
            shards[i]->resize(maxlen, 0);
    }
    enc.ReconstructData(shards);

    FecVector<row_type> recovered;
    for (int index : missing)
        recovered.push_back(shards[index]);
    return recovered;
}

void FEC::Encode(FecVector<row_type> &shards)
{
    size_t maxlen = 0;
    for (int i = 0; i < dataShards; ++i)
        maxlen = std::max(maxlen, shards[i]->size());

    for (auto &s : shards)
    {
        if (s == nullptr)
            s = fecMakeShared<FecVector<byte>>(maxlen);
        else
            s->resize(maxlen, 0);
    }
    enc.Encode(shards);
}
