#pragma once

/* Include once in each Trojan/VLESS splice executable. Pipe-enabled
 * targets wrap splice and read to observe prefix and body transfers. */
#include "fixtures/buffer_allocation_ledger.h"
#include "wwapi.h"

#if WW_HAVE_SPLICE
#include <fcntl.h>
#include <unistd.h>
#endif

static struct
{
    bool     pressure;
    bool     immediate_pressure;
    unsigned moves;
    unsigned pressure_refusals;
    size_t   reads;
    size_t   discarded;
} splice_faults;

#if WW_HAVE_SPLICE
ssize_t __real_splice(int, off_t *, int, off_t *, size_t, unsigned);
ssize_t __wrap_splice(int, off_t *, int, off_t *, size_t, unsigned);
ssize_t __wrap_splice(int in, off_t *oi, int out, off_t *oo, size_t count, unsigned flags)
{
    /* Only block a destination pipe. Discard must still drain the source. */
    if (fcntl(out, F_GETPIPE_SZ) < 0)
    {
        const ssize_t moved = __real_splice(in, oi, out, oo, count, flags);
        if (moved > 0)
            splice_faults.discarded += (size_t) moved;
        return moved;
    }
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
