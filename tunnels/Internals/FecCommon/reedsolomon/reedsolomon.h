//
// Created by 理 傅 on 2017/1/1.
//

#ifndef KCP_REEDSOLOMON_H
#define KCP_REEDSOLOMON_H

#include "galois.h"
#include "matrix.h"

class ReedSolomon
{
  public:
    ReedSolomon() = default;

    ReedSolomon(int dataShards, int parityShards);

    // Both counts must be positive and their sum must be at most 255.
    static ReedSolomon New(int dataShards, int parityShards);

    // Supply equally sized, nonempty data rows followed by writable parity
    // rows of the same size. Encode overwrites only the parity rows.
    void Encode(FecVector<row_type> &shards);

    // Fill missing data rows from at least dataShards equally sized rows.
    // Both decoders consume only originals, so leave missing parity absent.
    // The inverse for this loss pattern lives only for the current repair.
    void ReconstructData(FecVector<row_type> &shards);

  private:
    int m_dataShards;   // Number of data shards, should not be modified.
    int m_parityShards; // Number of parity shards, should not be modified.
    int m_totalShards;  // Total number of shards. Calculated, and should not be modified.

    rs_matrix           m;
    FecVector<row_type> parity;

    int shardSize(FecVector<row_type> &shards);

    // Multiplies a subset of rows from a coding matrix by a full set of
    // Input shards to produce some output shards.
    // 'matrixRows' is The rows from the matrix to use.
    // 'inputs' An array of byte arrays, each of which is one Input shard.
    // The number of inputs used is determined by the length of each matrix row.
    // outputs Byte arrays where the computed shards are stored.
    // The number of outputs computed, and the
    // number of matrix rows used, is determined by
    // outputCount, which is the number of outputs to compute.
    void codeSomeShards(FecVector<row_type> &matrixRows, FecVector<row_type> &inputs, FecVector<row_type> &outputs,
                        int outputCount);

    // checkShards will check if shards are the same size
    // or 0, if allowed. An error is returned if this fails.
    // An error is also returned if all shards are size 0.
    void checkShards(FecVector<row_type> &shards, bool nilok);
};

#endif // KCP_REEDSOLOMON_H
