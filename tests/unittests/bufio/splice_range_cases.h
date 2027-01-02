/*
 * Exercise exact moves and discards with the pool and source fixtures from
 * bufio_contract_test.c. The headroom tests also use these syscall probes.
 * CTest: waterwall.bufio_contract_unit, waterwall.bufio_contract_no_splice_unit
 */
#include "fixtures/protocols/splice_source.h"

static void requireRangeBytes(buffer_pool_t *pool, sbuf_t *buf, const void *expected, size_t length)
{
    uint8_t actual[32];
    require(length <= sizeof(actual) && sbufGetLength(buf) == length, "range length changed");
    sbufReadRangeToMemory(buf, actual, length);
    require(memoryEqual(actual, expected, length), "range bytes or order changed");
    bufferpoolReuseBuffer(pool, buf);
}

#if WW_HAVE_SPLICE
typedef enum
{
    kTransferNormal,
    kTransferInterrupt,
    kTransferShort,
    kTransferAgain,
    kTransferUnsupported,
    kTransferPartialRefusal
} transfer_fault_t;

typedef struct
{
    bool             active;
    transfer_fault_t fault;
    size_t           read, spliced;
    int              target;
} range_probe_t;

static range_probe_t rangeProbe;

static void startRangeProbe(transfer_fault_t fault)
{
    rangeProbe = (range_probe_t) {.active = true, .fault = fault, .target = -1};
}

ssize_t __real_read(int fd, void *buffer, size_t count);
ssize_t __wrap_read(int fd, void *buffer, size_t count);
ssize_t __real_splice(int source, off_t *source_offset, int target, off_t *target_offset, size_t count, unsigned flags);
ssize_t __wrap_splice(int source, off_t *source_offset, int target, off_t *target_offset, size_t count, unsigned flags);

ssize_t __wrap_read(int fd, void *buffer, size_t count)
{
    const ssize_t n = __real_read(fd, buffer, count);
    if (rangeProbe.active && n > 0)
        rangeProbe.read += (size_t) n;
    return n;
}

ssize_t __wrap_splice(int source, off_t *source_offset, int target, off_t *target_offset, size_t count, unsigned flags)
{
    if (rangeProbe.active)
    {
        rangeProbe.target = target;
        switch (rangeProbe.fault)
        {
        case kTransferInterrupt:
            rangeProbe.fault = kTransferShort;
            errno            = EINTR;
            return -1;
        case kTransferAgain:
        case kTransferUnsupported:
            errno            = rangeProbe.fault == kTransferAgain ? EAGAIN : EINVAL;
            rangeProbe.fault = kTransferNormal;
            return -1;
        case kTransferPartialRefusal:
            rangeProbe.fault = kTransferUnsupported;
            count            = min(count, (size_t) 1);
            break;
        case kTransferShort:
            count = min(count, (size_t) 1);
            break;
        case kTransferNormal:
            break;
        }
    }
    const ssize_t n = __real_splice(source, source_offset, target, target_offset, count, flags);
    if (rangeProbe.active && n > 0)
        rangeProbe.spliced += (size_t) n;
    return n;
}

static void testRangeTransfer(buffer_pool_t *pool)
{
    const transfer_fault_t faults[] = {kTransferInterrupt, kTransferAgain, kTransferPartialRefusal};
    for (size_t i = 0; i < ARRAY_SIZE(faults); ++i)
    {
        sbuf_t   *source = makeSpliceTestBuffer(pool, NULL, 0, (const uint8_t *) "abcdef", 6);
        const int fd     = sbufSpliceMetadata(source).pipefd[0];
        sbuf_t   *dest   = bufferpoolGetSpliceBuffer(pool);
        require(dest != NULL, "missing range destination");
        startRangeProbe(faults[i]);
        dest                = sbufMoveRangeTo(pool, source, dest, 3, 3, 64);
        rangeProbe.active   = false;
        const bool fallback = faults[i] != kTransferInterrupt;
        require(rangeProbe.spliced == (faults[i] == kTransferPartialRefusal ? 1U
                                       : fallback                           ? 0U
                                                                            : 3U) &&
                    rangeProbe.read == (fallback ? 3U : 0U),
                "range fallback lost progress or read excess bytes");
        require(sbufGetHeadroom(dest) >= 64 && sbufIsSplice(dest) == ! fallback &&
                    (fallback || sbufSpliceMetadata(dest).pipefd[0] != fd) &&
                    sbufSpliceMetadata(source).pipefd[0] == fd,
                "split lost padding or independent suffix ownership");
        requireRangeBytes(pool, source, "def", 3);
        requireRangeBytes(pool, dest, "abc", 3);
    }
}

static void testRangePipeSlots(buffer_pool_t *pool)
{
    /* A byte from one pipe occupies an entire destination slot. The next
     * pipe must fall back when that was the only slot, despite free bytes. */
    const long page = sysconf(_SC_PAGESIZE);
    require(page > 0 && page <= INT_MAX / 2, "invalid test host page size");
    for (int slots = 1; slots <= 2; ++slots)
    {
        sbuf_t                  *a        = makeSpliceTestBuffer(pool, NULL, 0, (const uint8_t *) "A", 1);
        sbuf_t                  *bc       = makeSpliceTestBuffer(pool, NULL, 0, (const uint8_t *) "BC", 2);
        sbuf_t                  *dest     = testSpliceSourceBuffer(64, 0);
        splice_buffer_metadata_t metadata = sbufSpliceMetadata(dest);
        const int                capacity = fcntl(metadata.pipefd[1], F_SETPIPE_SZ, (int) page * slots);
        require(capacity == page * slots, "cannot set test pipe slots");
        metadata.pipe_capacity = (uint32_t) capacity;
        sbufSpliceSetMetadata(dest, metadata);
        startRangeProbe(kTransferNormal);
        dest              = sbufMoveRangeTo(pool, a, dest, 1, 2, 64);
        dest              = sbufMoveRangeTo(pool, bc, dest, 1, 2, 64);
        rangeProbe.active = false;
        require(sbufIsSplice(dest) == (slots == 2) && rangeProbe.read == (slots == 1 ? 2U : 0U) &&
                    rangeProbe.spliced == (size_t) slots && sbufGetHeadroom(dest) >= 64,
                "destination slot pressure lost progress or chose the wrong representation");
        require(sbufSpliceIsReusable(a), "consumed source pipe was not reusable");
        bufferpoolReuseBuffer(pool, a);
        requireRangeBytes(pool, dest, "AB", 2);
        requireRangeBytes(pool, bc, "C", 1);
    }
}

static int testRangeDiscard(buffer_pool_t *pool)
{
    int                    sink     = -1;
    const transfer_fault_t faults[] = {
        kTransferInterrupt, kTransferAgain, kTransferUnsupported, kTransferPartialRefusal, kTransferNormal};
    for (size_t i = 0; i < ARRAY_SIZE(faults); ++i)
    {
        sbuf_t      *source = makeSpliceTestBuffer(pool, (const uint8_t *) "AB", 2, (const uint8_t *) "abcdef", 6);
        const int    fd     = sbufSpliceMetadata(source).pipefd[0];
        const size_t charge = sbufGetQueueCharge(source);
        startRangeProbe(faults[i]);
        sbufDiscardRange(source, 5);
        rangeProbe.active  = false;
        const size_t moved = faults[i] == kTransferPartialRefusal                              ? 1U
                             : faults[i] == kTransferInterrupt || faults[i] == kTransferNormal ? 3U
                                                                                               : 0U;
        require(rangeProbe.read == 3U - moved && rangeProbe.spliced == moved &&
                    sbufGetQueueCharge(source) == charge - 3 && sbufSpliceMetadata(source).pipefd[0] == fd,
                "mixed discard lost partial progress, charge or the source pipe");
        if (i == 0)
            sink = rangeProbe.target;
        require(sink >= 0 && rangeProbe.target == sink && fcntl(sink, F_GETFD) == FD_CLOEXEC,
                "discard closed or replaced the inventory sink");
        requireRangeBytes(pool, source, "def", 3);
    }
    sbuf_t   *full = makeSpliceTestBuffer(pool, (const uint8_t *) "AB", 2, (const uint8_t *) "abc", 3);
    const int fd   = sbufSpliceMetadata(full).pipefd[0];
    startRangeProbe(kTransferNormal);
    sbufDiscardRange(full, sbufGetLength(full));
    rangeProbe.active = false;
    require(rangeProbe.spliced == 3 && ! rangeProbe.read && sbufSpliceIsReusable(full) &&
                sbufSpliceMetadata(full).pipefd[0] == fd,
            "full discard did not leave its original pipe empty and reusable");
    bufferpoolReuseBuffer(pool, full);

    const pid_t child = fork();
    require(child >= 0, "could not fork discard invariant child");
    if (child == 0)
    {
        sbuf_t *source = makeSpliceTestBuffer(pool, NULL, 0, (const uint8_t *) "ab", 2);
        ++source->len;
        ++source->capacity;
        sbufDiscardRange(source, 3);
        _Exit(kChildReturned);
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1,
            "discard accepted missing private-pipe bytes");
    return sink;
}

static void testRangeWithoutInventory(void)
{
    /* A private source can outsize a single scratch read. */
    uint8_t bytes[4098]      = {0};
    bytes[sizeof(bytes) - 1] = 'Z';
    sbuf_t *source           = testSpliceSourceBuffer(64, sizeof(bytes));
    writeSpliceTestBody(sbufSpliceMetadata(source).pipefd[1], bytes, sizeof(bytes));
    source->capacity = source->initial_headroom + sizeof(bytes);
    sbufSetLength(source, sizeof(bytes));
    startRangeProbe(kTransferNormal);
    sbufDiscardRange(source, sizeof(bytes) - 1);
    rangeProbe.active = false;
    require(rangeProbe.target == -1 && rangeProbe.read == sizeof(bytes) - 1 && sbufGetLength(source) == 1,
            "discard without a sink did not use exact reads");
    uint8_t suffix;
    sbufReadRangeToMemory(source, &suffix, 1);
    require(suffix == 'Z' && sbufSpliceIsReusable(source), "scratch discard consumed the suffix");
    sbufDestroy(source);
}
#endif

static void testSpliceRangeContracts(void)
{
    pool_fixture_t fixture = poolFixtureCreate(32768, 4096, 64, 64);
    buffer_pool_t *pool    = fixture.pool;
    sbuf_t        *source  = bufferpoolGetSmallBuffer(pool);
    sbufSetLength(source, 5);
    sbufWrite(source, "abcde", 5);
    sbufDiscardRange(source, 0);
    sbufDiscardRange(source, 1);
    /* An unavailable destination pipe must also fall back on no-splice builds. */
    sbuf_t *dest = sbufCreateSplice(64);
    memoryCopy(sbufShiftLeft(dest, 2), "XY", 2);
    sbufDiscardRange(dest, 2);
    require(! sbufGetLength(dest) && sbufGetHeadroom(dest) == 64, "resident discard entered pipe storage");
    dest = sbufMoveRangeTo(pool, source, dest, 2, 2, 64);
    require(! sbufIsSplice(dest) && sbufGetHeadroom(dest) >= 64, "ordinary fallback lost padding");
    requireRangeBytes(pool, dest, "bc", 2);
    requireRangeBytes(pool, source, "de", 2);
#if WW_HAVE_SPLICE
    testRangeTransfer(pool);
    testRangePipeSlots(pool);
    const int sink = testRangeDiscard(pool);
#endif
    poolFixtureDestroy(&fixture);
#if WW_HAVE_SPLICE
    sbufSplicePoolDestroy();
    require(fcntl(sink, F_GETFD) == -1 && errno == EBADF, "inventory leaked the shared discard descriptor");
    testRangeWithoutInventory();
#endif
}
