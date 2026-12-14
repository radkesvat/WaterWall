/* One independent Brotli stream per synthetic body. Read the bounded trace
 * from a seekable stdin and print per-profile costs for the diagnostic only.
 * End-to-end measurements use Waterwall's real codec and allocator. */
#include <brotli/decode.h>
#include <brotli/encode.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum
{
    kMaxBody   = 1024 * 1024,
    kMaxFrames = 1024
};

static uint8_t input[kMaxBody], output[kMaxBody], decoded[kMaxBody];

static double cpuMicros(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &now) != 0)
        exit(1);
    return 1000000.0 * (double) now.tv_sec + (double) now.tv_nsec / 1000.0;
}

static int compareDuration(const void *left, const void *right)
{
    const double a = *(const double *) left, b = *(const double *) right;
    return (a > b) - (a < b);
}

static void profile(int quality, int window, size_t cutoff)
{
    if (fseek(stdin, 0, SEEK_SET) != 0)
        exit(1);
    size_t frames = 0, original = 0, transmitted = 0, attempts = 0;
    double encode_us = 0, decode_us = 0, durations[kMaxFrames];
    for (;;)
    {
        uint8_t header[4];
        size_t  bytes = fread(header, 1, sizeof(header), stdin);
        if (bytes == 0 && feof(stdin))
            break;
        if (bytes != sizeof(header) || ++frames > kMaxFrames)
            exit(1);
        size_t length = ((size_t) header[0] << 24) | ((size_t) header[1] << 16) | ((size_t) header[2] << 8) | header[3];
        if (! length || length > kMaxBody || fread(input, 1, length, stdin) != length)
            exit(1);
        original += length;
        transmitted += length;
        if (length < cutoff)
            continue;
        size_t      encoded = length - 4;
        double      start   = cpuMicros();
        BROTLI_BOOL ok = BrotliEncoderCompress(quality, window, BROTLI_MODE_GENERIC, length, input, &encoded, output);
        double      split = cpuMicros();
        encode_us += split - start;
        if (ok && encoded + 4 < length)
        {
            transmitted -= length - encoded - 4;
            size_t restored = length;
            if (BrotliDecoderDecompress(encoded, output, &restored, decoded) != BROTLI_DECODER_RESULT_SUCCESS ||
                restored != length || memcmp(input, decoded, length) != 0)
                exit(1);
        }
        double end = cpuMicros();
        decode_us += end - split;
        durations[attempts++] = end - start;
    }
    if (! attempts)
        exit(1);
    qsort(durations, attempts, sizeof(double), compareDuration);
    printf("%d,%d,%zu,%zu,%zu,%zu,%zu,%.2f,%.2f,%.2f\n",
           quality,
           window,
           cutoff,
           frames,
           original,
           transmitted,
           attempts,
           encode_us,
           decode_us,
           durations[(attempts * 99U - 1U) / 100U]);
}

int main(void)
{
    puts("quality,window,cutoff,frames,original,encoded,attempts,encode_us,decode_us,p99_us");
    for (int quality = 1; quality <= 6; ++quality)
        profile(quality, 18, 1024);
    for (int quality = 2; quality <= 4; quality += 2)
        for (int window = 16; window <= 18; window += 2)
            for (size_t cutoff = 512; cutoff <= 4096; cutoff *= 2)
                if (cutoff != 2048 && (window != 18 || cutoff != 1024))
                    profile(quality, window, cutoff);
    return 0;
}
