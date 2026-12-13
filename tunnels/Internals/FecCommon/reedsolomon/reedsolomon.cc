//
// Created by 理 傅 on 2017/1/1.
//

#include <vector>
#include <stdexcept>
#include <iostream>
#include "reedsolomon.h"
#include "galois_noasm.h"

ReedSolomon::ReedSolomon(int dataShards, int parityShards)
    : m_dataShards(dataShards), m_parityShards(parityShards), m_totalShards(dataShards + parityShards)
{
}

ReedSolomon
ReedSolomon::New(int dataShards, int parityShards) {
    if (dataShards <= 0 || parityShards <= 0) {
        throw std::invalid_argument("cannot create Encoder with zero or less data/parity shards");
    }

    if (dataShards > 255 - parityShards)
    {
        throw std::invalid_argument("FEC requires at most 255 total shards");
    }

    ReedSolomon r(dataShards, parityShards);

    // Start with a Vandermonde matrix.  This matrix would work,
    // in theory, but doesn't have the property that the data
    // shards are unchanged after encoding.
    rs_matrix vm = rs_matrix::vandermonde(r.m_totalShards, r.m_dataShards);

    // Multiply by the inverse of the top square of the matrix.
    // This will make the top square be the identity matrix, but
    // preserve the property that any square subset of rows  is
    // invertible.
    auto top = vm.SubMatrix(0, 0, dataShards, dataShards);
    top = top.Invert();
    r.m = vm.Multiply(top);

    r.parity = FecVector<row_type>(parityShards);
    for (int i = 0; i < parityShards; i++) {
        r.parity[i] = r.m.data[dataShards + i];
    }
    return r;
}

void ReedSolomon::Encode(FecVector<row_type> &shards)
{
    if (shards.size() != m_totalShards) {
        throw std::invalid_argument("too few shards given");
    }

    checkShards(shards, false);

    // Get the slice of output buffers.
    FecVector<row_type> output(shards.begin() + m_dataShards, shards.end());

    // Do the coding.
    FecVector<row_type> input(shards.begin(), shards.begin() + m_dataShards);
    codeSomeShards(parity, input, output, m_parityShards);
};

void ReedSolomon::codeSomeShards(FecVector<row_type> &matrixRows, FecVector<row_type> &inputs,
                                 FecVector<row_type> &outputs, int outputCount)
{
    for (int c = 0; c < m_dataShards; c++) {
        auto in = inputs[c];
        for (int iRow = 0; iRow < outputCount; iRow++) {
            if (c == 0) {
                galMulSlice((*matrixRows[iRow])[c], in, outputs[iRow]);
            } else {
                galMulSliceXor((*matrixRows[iRow])[c], in, outputs[iRow]);
            }
        }
    }
}

void ReedSolomon::ReconstructData(FecVector<row_type> &shards)
{
    if (shards.size() != static_cast<size_t>(m_totalShards))
        throw std::invalid_argument("incorrect shard count");
    checkShards(shards, true);

    int missingData = 0;
    int present     = 0;
    for (int i = 0; i < m_totalShards; ++i)
    {
        if (shards[i])
            ++present;
        else if (i < m_dataShards)
            ++missingData;
    }
    if (missingData == 0)
        return;
    if (present < m_dataShards)
        throw std::invalid_argument("too few shards given");

    // Pair each available shard with its encoding row. The inverse depends
    // on the loss pattern, so retaining it would grow a long-lived decoder
    // with every new combination of missing rows.
    FecVector<row_type> subShards(m_dataShards);
    auto                subMatrix = rs_matrix::newMatrix(m_dataShards, m_dataShards);
    int                 row       = 0;
    for (int i = 0; i < m_totalShards && row < m_dataShards; ++i)
    {
        if (! shards[i])
            continue;
        subShards[row] = shards[i];
        for (int col = 0; col < m_dataShards; ++col)
            subMatrix.at(row, col) = m.at(i, col);
        ++row;
    }
    auto dataDecodeMatrix = subMatrix.Invert();
    if (dataDecodeMatrix.empty())
        throw std::runtime_error("cannot invert decoding matrix");

    // A single lost original can be repaired even if every other parity row
    // is absent. Allocate and multiply only the rows a decoder will deliver.
    FecVector<row_type> outputs(missingData);
    FecVector<row_type> matrixRows(missingData);
    int                 output = 0;
    for (int i = 0; i < m_dataShards; ++i)
    {
        if (shards[i])
            continue;
        shards[i]          = fecMakeShared<FecVector<byte>>(subShards.front()->size());
        outputs[output]    = shards[i];
        matrixRows[output] = dataDecodeMatrix.data[i];
        ++output;
    }
    codeSomeShards(matrixRows, subShards, outputs, missingData);
}

void ReedSolomon::checkShards(FecVector<row_type> &shards, bool nilok)
{
    auto size = shardSize(shards);
    if (size == 0) {
        throw std::invalid_argument("no shard data");
    }

    for (int i = 0; i < shards.size(); i++) {
        if (shards[i] == nullptr) {
            if (!nilok) {
                throw std::invalid_argument("shard sizes does not match");
            }
        } else if (shards[i]->size() != size) {
            throw std::invalid_argument("shard sizes does not match");
        }
    }
}

int ReedSolomon::shardSize(FecVector<row_type> &shards)
{
    for (int i = 0; i < shards.size(); i++) {
        if (shards[i] != nullptr) {
            return shards[i]->size();
        }
    }

    return 0;
}
