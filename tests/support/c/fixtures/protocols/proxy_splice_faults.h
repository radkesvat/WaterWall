#pragma once

/* Include once in each Trojan/VLESS splice executable. Link with --wrap=bufferqueueTryPushBack
 * and, for pipe-enabled builds, --wrap=splice and --wrap=read. Each case resets the controls
 * before setup. The caller owns any inventory it holds to force ordinary-buffer fallback. */
#include "wwapi.h"

#if WW_HAVE_SPLICE
#include <fcntl.h>
#include <unistd.h>
#endif

static struct
{
    bool     fail_queue;
    bool     pressure;
    bool     immediate_pressure;
    unsigned moves;
    unsigned pressure_refusals;
    size_t   reads;
} splice_faults;

bool __real_bufferqueueTryPushBack(buffer_queue_t *, sbuf_t **);
bool __wrap_bufferqueueTryPushBack(buffer_queue_t *, sbuf_t **);
bool __wrap_bufferqueueTryPushBack(buffer_queue_t *q, sbuf_t **n)
{
    if (splice_faults.fail_queue)
    {
        splice_faults.fail_queue = false;
        return false;
    }
    return __real_bufferqueueTryPushBack(q, n);
}

#if WW_HAVE_SPLICE
ssize_t __real_splice(int, off_t *, int, off_t *, size_t, unsigned);
ssize_t __wrap_splice(int, off_t *, int, off_t *, size_t, unsigned);
ssize_t __wrap_splice(int in, off_t *oi, int out, off_t *oo, size_t count, unsigned flags)
{
    /* Only block a destination pipe. Discard must still drain the source. */
    if ((splice_faults.pressure || splice_faults.immediate_pressure) && fcntl(out, F_GETPIPE_SZ) < 0)
        return __real_splice(in, oi, out, oo, count, flags);
    if (splice_faults.immediate_pressure)
    {
        ++splice_faults.pressure_refusals;
        errno = EAGAIN;
        return -1;
    }
    /* In partial-transfer cases permit one short move before the pipe blocks. */
    if (splice_faults.pressure && splice_faults.moves++ != 0)
    {
        errno = EAGAIN;
        return -1;
    }
    return __real_splice(in, oi, out, oo, splice_faults.pressure ? min(count, (size_t) 17) : count, flags);
}

ssize_t __real_read(int, void *, size_t);
ssize_t __wrap_read(int, void *, size_t);
ssize_t __wrap_read(int fd, void *out, size_t count)
{
    ssize_t n = __real_read(fd, out, count);
    if (n > 0)
        splice_faults.reads += (size_t) n;
    return n;
}
#endif
