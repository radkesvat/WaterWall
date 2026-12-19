#pragma once

// Start with warmup 0. Include measured DATA 0 unless testing the next warmup.
// Check the next frame before any later DATA or REPORT could hide a premature END.
typedef enum
{
    kTestData,
    kTestNextWarmup,
    kTestWarmup,
    kTestEnd
} speedtest_input_t;

typedef struct
{
    const char       *name;
    speedtest_input_t type;
    uint64_t          sequence;
    uint64_t          bytes;
    uint64_t          packets;
} speedtest_bad_frame_t;

static const speedtest_bad_frame_t bad_tcp_frames[] = {
    {"TCP duplicate warmup", kTestNextWarmup, 0, 0, 0},
    {"TCP skipped warmup", kTestNextWarmup, 2, 0, 0},
    {"TCP duplicate DATA", kTestData, 0, 0, 0},
    {"TCP skipped DATA", kTestData, 2, 0, 0},
    {"TCP warmup after measured DATA", kTestWarmup, 1, 0, 0},
    {"TCP early END", kTestEnd, 2, 512, 2},
    {"TCP END with a stale sequence", kTestEnd, 0, 256, 1},
    {"TCP END with a wrong byte count", kTestEnd, 1, 255, 1},
    {"TCP END with a wrong packet count", kTestEnd, 1, 256, 2},
};
