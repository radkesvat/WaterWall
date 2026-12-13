#pragma once

#include "codec.h"
#include "reedsolomon.h"

#include <algorithm>
#include <cassert>

/* One cache per node per worker. Only the full geometry and most recent
 * shortened geometry are retained. The session owns all shard data. */
struct fec_codec_s
{
    fec_options_t options{};
    ReedSolomon   full;
    ReedSolomon   shortened;
    unsigned      shortCount = 0;
    bool          fullReady  = false;

    ReedSolomon &matrix(unsigned data);
};

inline uint64_t fecDeadline(uint64_t now, uint32_t delay)
{
    return now > UINT64_MAX - delay ? UINT64_MAX : now + delay;
}

using FecRows = FecVector<row_type>;
