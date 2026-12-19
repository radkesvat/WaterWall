#include "devices/device_flow_affinity.h"
#include "devices/device_pool.h"
#include "devices/device_reader_session.h"
#include "devices/tun/tun_io_error.h"
#include "devices/tun/tun_lifecycle.h"
#ifdef OS_LINUX
#include "devices/tun/tun_linux_gso_limits.h"
#include "devices/tun/tun_linux_offload.h"
#include "devices/tun/tun_linux_queues.h"
#endif
#include "generic_pool.h"
#include "global_state.h"
#include "loggers/internal_logger.h"
#include "loggers/log_rate_limiter.h"
#include "tun.h"
#include "tun_linux_internal.h"
#include "watomic.h"
#include "wplatform.h"
#include "wproc.h"
#include "wthread.h"
#include "wtime.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include <netinet/in.h>
#include <netinet/ip.h>
#include <poll.h>
#include <sys/ioctl.h>

#ifdef OS_LINUX
#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/ipv6.h>
#elif defined(OS_BSD)
#include <net/if.h>
#include <net/if_tun.h>
#else
#error "Unsupported OS"
#endif

#include "tun_linux_private.h"

#ifdef OS_LINUX
bool tundeviceEnableTrustedChecksums(tun_device_t *tdev)
{
    assert(tdev != NULL && tunLifecycleLoad(&tdev->lifecycle) == kTunLifecycleDown);
    assert(tdev->reader == NULL);
    if (! tdev->checksum_offload_enabled)
    {
        return false;
    }
    assert(tdev->offload_scratch_capacity >= kTunOffloadPacketStorageCapacity &&
           tdev->offload_scratch_padding >= kTunVirtioHeaderSize && tdev->offload_scratch_charge > 0 &&
           tdev->reader_session->worker_queues != NULL);
    assert(deviceReaderSessionOutputWakeFd(tdev->reader_session) >= 0);
    if (! tundeviceEnableTrustedReceiveChecksums(tdev))
        return false;
    tdev->partial_transmit_checksums = true;
    return true;
}

bool tundeviceEnableTrustedReceiveChecksums(tun_device_t *tdev)
{
    assert(tdev != NULL && tunLifecycleLoad(&tdev->lifecycle) == kTunLifecycleDown);
    assert(tdev->reader == NULL);
    deviceFragAffinityTrustIpv4HeaderChecksum(tdev->reader_session->frag_affinity);
    tdev->trusted_receive_checksums = true;
    return true;
}
#endif

bool tundeviceIsUp(const tun_device_t *tdev)
{
    return tdev != NULL && tunLifecycleLoad(&tdev->lifecycle) == kTunLifecycleUp;
}

static bool tunSetNonBlocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
    {
        LOGW("TunDevice: failed to get fd flags for O_NONBLOCK: %s", strerror(errno));
        return false;
    }

    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
    {
        LOGW("TunDevice: failed to set O_NONBLOCK: %s", strerror(errno));
        return false;
    }

    return true;
}

#ifndef OS_LINUX
static bool tunSetCloseOnExec(int fd)
{
    int flags = fcntl(fd, F_GETFD, 0);
    return flags >= 0 && fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0;
}

static bool tunCreateStopPipe(int fds[2])
{
    if (pipe(fds) != 0)
    {
        return false;
    }
    if (tunSetNonBlocking(fds[0]) && tunSetNonBlocking(fds[1]) && tunSetCloseOnExec(fds[0]) &&
        tunSetCloseOnExec(fds[1]))
    {
        return true;
    }
    discard close(fds[0]);
    discard close(fds[1]);
    fds[0] = -1;
    fds[1] = -1;
    return false;
}

#endif

bool tundeviceGetLuid(tun_device_t *tdev, uint64_t *out)
{
    discard tdev;
    *out = 0;
    return false;
}

static void tundeviceCloseLifetimeGates(tun_device_t *tdev)
{
    tunWriterCloseRequest(&tdev->writer);
    deviceReaderSessionEndRequest(tdev->reader_session);
#ifdef OS_LINUX
    tunReaderCloseRequest(tdev);
#endif
}

static void tundeviceRetireReaderGeneration(tun_device_t *tdev)
{
    if (! tdev->reader_generation_open)
    {
        return;
    }
    bufferpoolResetThreadOwnership(tdev->reader_buffer_pool);
    deviceReaderSessionRetireGenerationBuffers(tdev->reader_session);
    tdev->reader_generation_open = false;
}

#ifndef OS_LINUX
static bool tundeviceSignalReaderStop(tun_device_t *tdev)
{
    if (! tdev->reader_joinable)
    {
        return true;
    }

    ssize_t write_res;
    do
    {
        write_res = write(tdev->linux_pipe_fds[1], "x", 1);
    } while (write_res < 0 && errno == EINTR);

    return write_res == 1 || (write_res < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
}

static void tundeviceDrainStopPipe(tun_device_t *tdev)
{
    struct pollfd fd = {.fd = tdev->linux_pipe_fds[0], .events = POLLIN};

    for (;;)
    {
        int ret = poll(&fd, 1, 0);
        if (ret < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            LOGW("TunDevice: failed to poll stop pipe while draining: %s", strerror(errno));
            return;
        }

        if (ret == 0 || ! (fd.revents & POLLIN))
        {
            return;
        }

        char    buf[64];
        ssize_t read_res = read(tdev->linux_pipe_fds[0], buf, sizeof(buf));
        if (read_res < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            LOGW("TunDevice: failed to drain stop pipe: %s", strerror(errno));
            return;
        }

        if (read_res == 0)
        {
            return;
        }
    }
}

/*
 * An unexpected reader exit publishes device failure after all reader-owned
 * buffers have settled. The coordinator owns cleanup and joining; this thread
 * only requests shutdown, and must never try to join itself. Worker output
 * publishes the same failure state from tunWriteBatch, then requests shutdown
 * after leaving the writer admission gate.
 */
static void tundeviceNoteUnexpectedThreadExit(tun_device_t *tdev, const char *which)
{
    tun_lifecycle_state_t failed_from;
    if (! tunLifecycleTransitionToFailed(&tdev->lifecycle, &failed_from))
    {
        // Either normal teardown already moved the device to STOPPING (this
        // routine returned because it was asked to), or a worker already
        // published the failure. Neither case logs or requests again.
        return;
    }

    LOGE("TunDevice: %s thread for device %s exited unexpectedly; the device is no longer usable", which, tdev->name);

    /*
     * STARTING -> FAILED is a startup failure: tundeviceBringUp() observes the
     * failed publication, rolls back what it owns and returns false, and the
     * main-thread TunDevice::onStart path decides what happens next. Requesting
     * shutdown from here would race that synchronous rollback.
     *
     * UP -> FAILED is an already published device losing a required I/O thread
     * at runtime. The packet chain cannot continue correctly, so this is
     * process-fatal: request the orderly, worker-0-owned shutdown.
     */
    if (failed_from == kTunLifecycleUp && ! requestProgramShutdown(1))
    {
        LOGF("TunDevice: %s thread exited unexpectedly; orderly shutdown unavailable", which);
        abortProgramNow(1);
    }
}

static WTHREAD_ROUTINE(tundeviceReaderThreadMain) // NOLINT
{
    assert(! currentThreadIsWorker());
    tun_device_t *tdev = userdata;
    discard       tdev->routine_reader(tdev);
    tundeviceNoteUnexpectedThreadExit(tdev, "reader");
    return 0;
}

#else
static bool tundeviceSignalReaderStop(tun_device_t *tdev)
{
    discard tdev;
    return true;
}
#endif

// Bring TUN device up
bool tundeviceBringUp(tun_device_t *tdev)
{
    if (! tunLifecycleTransitionDownToStarting(&tdev->lifecycle))
    {
        LOGE("TunDevice: device cannot be started in current lifecycle state");
        return false;
    }

    /*
     * Device bring-up runs on a worker. Copy its finalized pool geometry to the
     * device-owned reader pool; BSD readers remain unregistered and never access
     * worker-local state.
     */
    buffer_pool_t *worker_pool = getCurrentWorkerBufferPool();

    devicePoolUpdatePadding(tdev->reader_buffer_pool, worker_pool);

#ifdef OS_LINUX
    atomicStoreRelaxed(&tdev->gso_write_disabled, false);
    atomicStoreU64Relaxed(&tdev->gso_generated_segments, 0);
    atomicStoreU64Relaxed(&tdev->gso_intact_aggregates, 0);
#endif
    if (! tunWriterOpen(&tdev->writer, kTunWriterQueueMax, SIZE_MAX, tdev, tunWriteBatch))
    {
        LOGE("TunDevice: failed to open worker output queues");
        tunLifecycleTransitionStoppingToDown(&tdev->lifecycle);
        return false;
    }
    if (deviceReaderSessionBegin(tdev->reader_session) == 0)
    {
        LOGE("TunDevice: failed to open reader delivery generation");
        tunWriterCloseRequest(&tdev->writer);
        tunWriterCloseWait(&tdev->writer);
        tunLifecycleTransitionStoppingToDown(&tdev->lifecycle);
        return false;
    }
    tdev->reader_generation_open = true;

    if (! tunSetStateByName(tdev->name, true))
    {
        LOGE("TunDevice: error bringing device %s up", tdev->name);
        tundeviceCloseLifetimeGates(tdev);
        deviceReaderSessionEndWait(tdev->reader_session);
        tundeviceRetireReaderGeneration(tdev);
        tunWriterCloseWait(&tdev->writer);
        tunLifecycleTransitionStoppingToDown(&tdev->lifecycle);
        return false;
    }

#ifdef OS_LINUX
    if (! tunReaderOpen(tdev))
        goto rollback;
#else
    if (tdev->read_event_callback != NULL)
    {
        tundeviceDrainStopPipe(tdev);
        wthread_error_t error = threadCreate(&tdev->read_thread, tundeviceReaderThreadMain, tdev);
        if (UNLIKELY(error != kWThreadErrorNone))
        {
            LOGE("TunDevice: failed to create reader thread: error %u (%s)", error, strerror((int) error));
            goto rollback;
        }
        tdev->reader_joinable = true;

        if (tunLifecycleLoad(&tdev->lifecycle) == kTunLifecycleFailed)
        {
            goto rollback;
        }
    }

#endif

    if (! tunLifecycleTransitionStartingToUp(&tdev->lifecycle))
    {
        LOGE("TunDevice: an I/O thread failed during startup");
        goto rollback;
    }

    LOGI("TunDevice: device %s is now up", tdev->name);
    return true;

rollback:
    tunLifecycleTransitionToStopping(&tdev->lifecycle);
    tundeviceCloseLifetimeGates(tdev);
    discard tundeviceSignalReaderStop(tdev);
    deviceReaderSessionEndWait(tdev->reader_session);
    tunWriterCloseWait(&tdev->writer);

    bool rollback_ok = tunSetStateByName(tdev->name, false);
    if (! rollback_ok)
    {
        LOGE("TunDevice: error restoring %s down after startup failure", tdev->name);
    }

#ifdef OS_LINUX
    tunReaderCloseWait(tdev);
    tundeviceRetireReaderGeneration(tdev);
#else
    if (tdev->reader_joinable)
    {
        if (safeThreadJoin(tdev->read_thread))
        {
            tundeviceDrainStopPipe(tdev);
            tdev->reader_joinable = false;
        }
        else
        {
            LOGE("TunDevice: failed to join reader during startup rollback");
            rollback_ok = false;
        }
    }
    if (! tdev->reader_joinable)
    {
        tundeviceRetireReaderGeneration(tdev);
    }
#endif

    if (rollback_ok)
    {
        tunLifecycleTransitionStoppingToDown(&tdev->lifecycle);
    }
    return false;
}

bool tundeviceRequestStop(tun_device_t *tdev)
{
    tunLifecycleTransitionToStopping(&tdev->lifecycle);
    tundeviceCloseLifetimeGates(tdev);

    return tundeviceSignalReaderStop(tdev);
}

// Bring TUN device down
bool tundeviceBringDown(tun_device_t *tdev)
{
    // A previous interface-down failure retains STOPPING after the reader and
    // worker output queues have been released. Keep retrying until that last owned operation
    // succeeds and DOWN can be published.
    if (tunLifecycleLoad(&tdev->lifecycle) == kTunLifecycleDown && ! tdev->reader_generation_open)
    {
        return true;
    }

    bool bring_down_ok = tundeviceRequestStop(tdev);
    deviceReaderSessionEndWait(tdev->reader_session);
    tunWriterCloseWait(&tdev->writer);

    if (! tunSetStateByName(tdev->name, false))
    {
        LOGE("TunDevice: error bringing %s down", tdev->name);
        bring_down_ok = false;
    }
    else
    {
        LOGI("TunDevice: device %s is now down", tdev->name);
    }

#ifdef OS_LINUX
    tunReaderCloseWait(tdev);
    tundeviceRetireReaderGeneration(tdev);
#else
    if (tdev->reader_joinable)
    {
        if (safeThreadJoin(tdev->read_thread))
        {
            tundeviceDrainStopPipe(tdev);
            tdev->reader_joinable = false;
        }
        else
        {
            LOGE("TunDevice: failed to join reader thread; retaining reader resources");
            bring_down_ok = false;
        }
    }
    if (! tdev->reader_joinable)
    {
        tundeviceRetireReaderGeneration(tdev);
    }
#endif

    if (bring_down_ok)
    {
        tunLifecycleTransitionStoppingToDown(&tdev->lifecycle);
    }

    return bring_down_ok;
}

#ifdef OS_LINUX
typedef enum tun_linux_open_result_e
{
    kTunLinuxOpenOk = 0,
    kTunLinuxOpenOffloadUnavailable,
    kTunLinuxOpenNameConflict,
    kTunLinuxOpenFailure
} tun_linux_open_result_t;

static tun_linux_open_result_t tunLinuxCapabilityFailure(int error)
{
    return error == EINVAL || error == EOPNOTSUPP || error == ENOTTY || error == ENOSYS
               ? kTunLinuxOpenOffloadUnavailable
               : kTunLinuxOpenFailure;
}

static tun_linux_open_result_t tunLinuxOpenAttempt(const char *name, bool checksum_setup, bool gso_requested,
                                                   bool multi_queue_requested, bool exclusive, uint16_t mtu,
                                                   int *out_fd, struct ifreq *out_ifr, bool *out_gso_enabled,
                                                   const char **out_reason, int *out_errno)
{
    assert(! gso_requested || checksum_setup);
    *out_gso_enabled = false;
    int fd           = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0)
    {
        *out_reason = "opening /dev/net/tun";
        *out_errno  = errno;
        return kTunLinuxOpenFailure;
    }

    if (checksum_setup)
    {
        unsigned int features       = 0;
        const int    feature_result = ioctl(fd, TUNGETFEATURES, &features);
        if (feature_result < 0 || (features & IFF_VNET_HDR) == 0)
        {
            *out_reason = "IFF_VNET_HDR capability check";
            *out_errno  = feature_result < 0 ? errno : EOPNOTSUPP;
            close(fd);
            return tunLinuxCapabilityFailure(*out_errno);
        }
    }

    struct ifreq ifr;
    memoryZero(&ifr, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI | (checksum_setup ? IFF_VNET_HDR : 0) | (exclusive ? IFF_TUN_EXCL : 0);
    if (*name)
    {
        stringCopyN(ifr.ifr_name, name, IFNAMSIZ);
        ifr.ifr_name[IFNAMSIZ - 1] = '\0';
    }

    const short base_flags = ifr.ifr_flags;
    if (multi_queue_requested && exclusive && getWorkersCount() > 1)
        ifr.ifr_flags |= IFF_MULTI_QUEUE;
    int set_result = ioctl(fd, TUNSETIFF, (void *) &ifr);
    if (set_result < 0 && (ifr.ifr_flags & IFF_MULTI_QUEUE) != 0 &&
        (errno == EINVAL || errno == EOPNOTSUPP || errno == ENOTTY))
    {
        ifr.ifr_flags = base_flags;
        set_result    = ioctl(fd, TUNSETIFF, (void *) &ifr);
    }
    if (set_result < 0)
    {
        const int saved_errno = errno;
        *out_reason           = "TUNSETIFF";
        *out_errno            = saved_errno;
        close(fd);
        if (saved_errno == EBUSY || saved_errno == EEXIST)
        {
            return kTunLinuxOpenNameConflict;
        }
        return checksum_setup ? tunLinuxCapabilityFailure(saved_errno) : kTunLinuxOpenFailure;
    }

    if (checksum_setup)
    {
        int header_size   = kTunVirtioHeaderSize;
        int little_endian = 1;
        if (ioctl(fd, TUNSETVNETHDRSZ, &header_size) < 0)
        {
            *out_reason = "TUNSETVNETHDRSZ";
            *out_errno  = errno;
            close(fd);
            return tunLinuxCapabilityFailure(*out_errno);
        }
        if (ioctl(fd, TUNSETVNETLE, &little_endian) < 0)
        {
            *out_reason = "TUNSETVNETLE";
            *out_errno  = errno;
            close(fd);
            return tunLinuxCapabilityFailure(*out_errno);
        }
        if (ioctl(fd, TUNSETOFFLOAD, (unsigned long) TUN_F_CSUM) < 0)
        {
            *out_reason = "TUNSETOFFLOAD(CSUM)";
            *out_errno  = errno;
            close(fd);
            return tunLinuxCapabilityFailure(*out_errno);
        }
        if (gso_requested)
        {
            /* Successful calls replace the mask. Linux validates an upgrade
             * before publishing it, so rejection preserves CSUM-only mode. */
            if (ioctl(fd, TUNSETOFFLOAD, (unsigned long) (TUN_F_CSUM | TUN_F_TSO4)) == 0)
            {
                *out_gso_enabled = true;
            }
            else
            {
                const int upgrade_errno = errno;
                LOGW("TunDevice: %s TCPv4 GSO upgrade unavailable (errno %d: %s); retaining checksum-only offload",
                     ifr.ifr_name,
                     upgrade_errno,
                     strerror(upgrade_errno));
            }
        }
    }
    if (*out_gso_enabled)
    {
        uint32_t active_max_segments = 0;
        if (tunLinuxGsoMaxSegmentsConfigure(ifr.ifr_name, kTunLinuxRequestedGsoMaxSegments, &active_max_segments))
        {
            LOGI("TunDevice: %s kernel GSO max segments set to %u", ifr.ifr_name, active_max_segments);
        }
        else
        {
            const int limit_errno = errno;
            LOGW("TunDevice: %s could not set/verify kernel GSO max segments %u (active %u; errno %d: %s); "
                 "continuing with bounded reader output",
                 ifr.ifr_name,
                 kTunLinuxRequestedGsoMaxSegments,
                 active_max_segments,
                 limit_errno,
                 strerror(limit_errno));
        }
    }

    if (! tunSetMtuByName(ifr.ifr_name, mtu))
    {
        *out_reason = "setting MTU";
        *out_errno  = errno;
        close(fd);
        return kTunLinuxOpenFailure;
    }
    if (! tunSetNonBlocking(fd))
    {
        *out_reason = "setting nonblocking I/O";
        *out_errno  = errno;
        close(fd);
        return kTunLinuxOpenFailure;
    }

    *out_fd  = fd;
    *out_ifr = ifr;
    return kTunLinuxOpenOk;
}
#endif

tun_device_t *tundeviceCreate(const char *name, bool gso_requested, bool multi_queue_requested, uint16_t mtu,
                              void *userdata, TunReadEventHandle cb, device_fragment_policy_t fragment_policy,
                              device_opaque_flow_mode_t opaque_flow_mode)
{
    assert(opaque_flow_mode == kDeviceOpaqueFlowPrefix || opaque_flow_mode == kDeviceOpaqueFlowPeer ||
           opaque_flow_mode == kDeviceOpaqueFlowSpread);
    if (mtu <= 16)
    {
        LOGE("TunDevice: refusing device creation: invalid MTU (mtu_bytes=%u, minimum_bytes=17)", (unsigned) mtu);
        return NULL;
    }

    struct ifreq ifr;
#ifdef OS_BSD
    discard gso_requested;
    discard multi_queue_requested;
    int     fd = -1;

    // Open the TUN device
    char tun_path[64];
    snprintf(tun_path, sizeof(tun_path), "/dev/%s", name);
    if ((fd = open(tun_path, O_RDWR)) < 0)
    {
        const int error = errno;
        LOGE("TunDevice: opening %s failed (errno=%d: %s)", tun_path, error, strerror(error));
        return NULL;
    }

    // Prepare the ifreq structure to configure the TUN device
    memoryZero(&ifr, sizeof(ifr));
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
    ifr.ifr_name[IFNAMSIZ - 1] = '\0';

    if (! tunSetMtuByName(ifr.ifr_name, mtu))
    {
        close(fd);
        return NULL;
    }

    // The reader drains until EAGAIN after every readiness notification, so a
    // blocking descriptor cannot be published safely.
    if (! tunSetNonBlocking(fd))
    {
        close(fd);
        return NULL;
    }

#else
    int                     fd                       = -1;
    bool                    interface_preexisting    = false;
    bool                    gso_enabled              = false;
    bool                    checksum_offload_enabled = false;
    const char             *reason                   = NULL;
    int                     failure_errno            = 0;
    tun_linux_open_result_t result                   = tunLinuxOpenAttempt(
        name, true, gso_requested, multi_queue_requested, true, mtu, &fd, &ifr, &gso_enabled, &reason, &failure_errno);
    if (result == kTunLinuxOpenOk)
    {
        checksum_offload_enabled = true;
    }
    else
    {
        if (result == kTunLinuxOpenOffloadUnavailable)
        {
            LOGW(
                "TunDevice: checksum offload setup unavailable for %s at %s (errno %d: %s); falling back to raw-IP TUN",
                name,
                reason,
                failure_errno,
                strerror(failure_errno));
        }
        if (result == kTunLinuxOpenFailure || (gso_requested && result == kTunLinuxOpenNameConflict))
        {
            LOGE("TunDevice: cannot open %s: %s (errno %d: %s)", name, reason, failure_errno, strerror(failure_errno));
            return NULL;
        }
        result = tunLinuxOpenAttempt(
            name, false, false, multi_queue_requested, true, mtu, &fd, &ifr, &gso_enabled, &reason, &failure_errno);
        if (! gso_requested && result == kTunLinuxOpenNameConflict)
        {
            /* Preserve raw-IP attachment support, but only an exclusive open
             * proves ownership of a fresh interface's resolver baseline. */
            interface_preexisting = true;
            result                = tunLinuxOpenAttempt(name,
                                         false,
                                         false,
                                         multi_queue_requested,
                                         false,
                                         mtu,
                                         &fd,
                                         &ifr,
                                         &gso_enabled,
                                         &reason,
                                         &failure_errno);
        }
        if (result != kTunLinuxOpenOk)
        {
            LOGE("TunDevice: raw-IP TUN setup failed for %s at %s (errno %d: %s)",
                 name,
                 reason,
                 failure_errno,
                 strerror(failure_errno));
            return NULL;
        }
    }
#endif

    /*
     * Device bring-up/creation runs on an event worker even though the reader
     * thread it manages stays unregistered. Read that worker's pool
     * geometry once here and copy it onto the device-owned reader pool; the auxiliary
     * reader never touches worker-local state itself.
     */
    buffer_pool_t *worker_pool = getCurrentWorkerBufferPool();

    buffer_pool_t *reader_bpool = devicePoolCreate(worker_pool, mtu);
    if (UNLIKELY(reader_bpool == NULL))
    {
        LOGE("TunDevice: failed to construct reader buffer pool");
        close(fd);
        return NULL;
    }

    tun_device_t *tdev        = memoryAllocate(sizeof(tun_device_t));
    char         *device_name = stringDuplicate(ifr.ifr_name);

    *tdev = (tun_device_t) {.name = device_name,
#ifndef OS_LINUX
                            .routine_reader = routineReadFromTun,
#endif
                            .handle              = fd,
                            .read_event_callback = cb,
                            .userdata            = userdata,
                            .reader_session      = NULL,
                            .reader_buffer_pool  = reader_bpool,
                            .mtu                 = mtu,
#ifdef OS_LINUX
                            .checksum_offload_enabled = checksum_offload_enabled,
                            .gso_enabled              = gso_enabled,
                            .interface_preexisting    = interface_preexisting
#else
                            .gso_enabled = false
#endif
    };
    atomic_init(&tdev->lifecycle, kTunLifecycleDown);
#ifdef OS_LINUX
    atomic_init(&tdev->gso_write_disabled, false);
    atomic_init(&tdev->gso_generated_segments, 0);
    atomic_init(&tdev->gso_intact_aggregates, 0);
#endif
    tunWriterInit(&tdev->writer);
    tdev->reader_session = deviceReaderSessionCreate(
        RAM_PROFILE * 2, kTunReaderMessageBatchCapacity, tdev, tunDeliverPacket, reader_bpool, fragment_policy);
    if (UNLIKELY(tdev->reader_session == NULL))
    {
        LOGE("TunDevice: failed to allocate reader session");
        tunWriterDestroy(&tdev->writer);
        memoryFree(tdev->name);
        bufferpoolDestroy(tdev->reader_buffer_pool);
        close(tdev->handle);
        memoryFree(tdev);
        return NULL;
    }

    deviceReaderSessionSetOpaqueFlowMode(tdev->reader_session, opaque_flow_mode);

#ifdef OS_LINUX
    bool offload_fallback = false;
    if (tdev->checksum_offload_enabled)
    {
        devicePoolUpdatePadding(tdev->reader_buffer_pool, worker_pool);
        const uint16_t    padding = bufferpoolGetLargeBufferPadding(tdev->reader_buffer_pool);
        buffer_pool_fit_t scratch_fit;
        if (! bufferpoolQueryBestFit(tdev->reader_buffer_pool,
                                     kTunOffloadPacketStorageCapacity,
                                     max(padding, (uint16_t) kTunVirtioHeaderSize),
                                     &scratch_fit))
        {
            LOGW("TunDevice: offload receive scratch geometry unavailable for %s; falling back to raw-IP TUN",
                 tdev->name);
            offload_fallback = true;
        }
        else
        {
            if (UNLIKELY(scratch_fit.left_padding < kTunVirtioHeaderSize ||
                         scratch_fit.payload_capacity < kTunOffloadPacketStorageCapacity))
            {
                LOGF("TunDevice: offload scratch query violates required geometry");
                abortProgramNow(1);
            }
            tdev->offload_scratch_capacity = scratch_fit.payload_capacity;
            tdev->offload_scratch_padding  = scratch_fit.left_padding;
            tdev->offload_scratch_charge   = scratch_fit.allocation_charge;
            if (! tunConfigureWorkerOffload(tdev))
            {
                const int budget_errno = errno;
                LOGW("TunDevice: offload worker-budget setup failed for %s (errno %d: %s); falling back to raw-IP TUN",
                     tdev->name,
                     budget_errno,
                     strerror(budget_errno));
                offload_fallback = true;
            }
            else if (tdev->gso_enabled && ! tunConfigureWorkerGso(tdev))
            {
                LOGW("TunDevice: %s GSO output allowance unavailable; disabling TCPv4 segmentation", tdev->name);
                if (ioctl(tdev->handle, TUNSETOFFLOAD, (unsigned long) TUN_F_CSUM) == 0)
                {
                    tdev->gso_enabled = false;
                }
                else
                {
                    const int downgrade_errno = errno;
                    LOGW("TunDevice: %s checksum-only downgrade failed (errno %d: %s); reopening device",
                         tdev->name,
                         downgrade_errno,
                         strerror(downgrade_errno));
                    close(tdev->handle);
                    tdev->handle = -1;
                    result       = tunLinuxOpenAttempt(tdev->name,
                                                 true,
                                                 false,
                                                 multi_queue_requested,
                                                 true,
                                                 mtu,
                                                 &tdev->handle,
                                                 &ifr,
                                                 &tdev->gso_enabled,
                                                 &reason,
                                                 &failure_errno);
                    if (result == kTunLinuxOpenOffloadUnavailable)
                    {
                        offload_fallback = true;
                    }
                    else if (result != kTunLinuxOpenOk)
                    {
                        LOGE("TunDevice: checksum-only reopen failed for %s at %s (errno %d: %s)",
                             tdev->name,
                             reason,
                             failure_errno,
                             strerror(failure_errno));
                        goto fail_after_session;
                    }
                }
                memoryZero(tdev->gso_output_charge, sizeof(tdev->gso_output_charge));
            }
        }
    }
    if (offload_fallback)
    {
        tdev->offload_scratch_capacity = 0;
        tdev->offload_scratch_padding  = 0;
        tdev->offload_scratch_charge   = 0;
        if (tdev->handle >= 0)
        {
            close(tdev->handle);
        }
        tdev->handle        = -1;
        int          raw_fd = -1;
        struct ifreq raw_ifr;
        result = tunLinuxOpenAttempt(tdev->name,
                                     false,
                                     false,
                                     multi_queue_requested,
                                     true,
                                     mtu,
                                     &raw_fd,
                                     &raw_ifr,
                                     &tdev->gso_enabled,
                                     &reason,
                                     &failure_errno);
        if (result != kTunLinuxOpenOk)
        {
            LOGE("TunDevice: raw-IP fallback failed for %s at %s (errno %d: %s)",
                 name,
                 reason,
                 failure_errno,
                 strerror(failure_errno));
            goto fail_after_session;
        }
        tdev->handle                   = raw_fd;
        tdev->gso_enabled              = false;
        tdev->checksum_offload_enabled = false;
        LOGI("TunDevice: %s opened with raw IP after offload setup fallback", tdev->name);
    }
#endif

#ifdef OS_LINUX
    /* Queue count and framing are fixed before any worker receives data. */
    const char *queue_reason = NULL;
    tdev->queue_count        = tdev->interface_preexisting ? 1
                                                           : tunLinuxQueuesOpen(tdev->handle,
                                                                         tdev->name,
                                                                         tdev->checksum_offload_enabled,
                                                                         multi_queue_requested ? getWorkersCount() : 1,
                                                                         tdev->queue_fds,
                                                                         &queue_reason,
                                                                         opaque_flow_mode);
    tdev->queue_fds[0]       = tdev->handle;
    if (queue_reason != NULL)
        LOGW("TunDevice: %s using one receive queue: %s (%s)", tdev->name, queue_reason, strerror(errno));
    LOGI("TunDevice: %s uses %u worker-owned receive queue(s) (requested %u; effective opaque mode %s)",
         tdev->name,
         (unsigned) tdev->queue_count,
         (unsigned) (multi_queue_requested ? getWorkersCount() : 1),
         deviceOpaqueFlowModeName(opaque_flow_mode));
    if (tdev->reader_session->output_charge_limit == 0 &&
        ! deviceReaderSessionConfigureOutputBudget(
            tdev->reader_session, kTunOffloadPendingChargeLimit, kTunOffloadPendingPacketLimit))
        goto fail_after_session;
    if (tdev->reader_session->worker_queues == NULL && ! deviceReaderSessionEnableWorkerQueue(tdev->reader_session))
        goto fail_after_session;
    deviceReaderSessionConfigureCapacityNotify(tdev->reader_session, tunReaderCapacityReady, tdev);
    devicePoolUpdatePadding(tdev->reader_buffer_pool, worker_pool);
    deviceFragAffinityEnableShared(tdev->reader_session->frag_affinity,
                                   bufferpoolGetLargeBufferPadding(tdev->reader_buffer_pool));
#else
    LOGI("TunDevice: %s uses 1 receive queue (effective opaque mode %s)",
         tdev->name,
         deviceOpaqueFlowModeName(opaque_flow_mode));
    if (! deviceReaderSessionConfigureOutputBudget(tdev->reader_session, 8U * 1024U * 1024U, 1024) ||
        ! deviceReaderSessionEnableWorkerQueue(tdev->reader_session))
    {
        LOGE("TunDevice: failed to configure bounded reader dispatch");
        goto fail_after_session;
    }
    if (! tunCreateStopPipe(tdev->linux_pipe_fds))
    {
        LOGE("TunDevice: failed to create pipe for linux_pipe_fds");
        goto fail_after_session;
    }

#endif

#ifdef OS_LINUX
    assert(! tdev->gso_enabled || tdev->checksum_offload_enabled);
    LOGI("TunDevice: %s configured framing: %s (GSO requested: %s)",
         tdev->name,
         tdev->gso_enabled                ? "TCPv4 GSO with checksum offload"
         : tdev->checksum_offload_enabled ? "checksum-only offload"
                                          : "raw IP",
         gso_requested ? "yes" : "no");
#endif

    return tdev;

fail_after_session:
#ifdef OS_LINUX
    for (uint16_t i = 1; i < tdev->queue_count; ++i)
        close(tdev->queue_fds[i]);
#endif
    memoryFree(tdev->name);
    deviceReaderSessionRetireProducerBuffers(tdev->reader_session);
    bufferpoolDestroy(tdev->reader_buffer_pool);
    deviceReaderSessionUnref(tdev->reader_session);
    if (tdev->handle >= 0)
    {
        close(tdev->handle);
    }
    memoryFree(tdev);
    return NULL;
}
// Destroy TUN device
void tundeviceDestroy(tun_device_t *tdev)
{
    // Unconditional: bring-down is a no-op when nothing is owned, and gating this
    // on readiness would skip cleanup after a thread died on its own.
    if (! tundeviceBringDown(tdev))
    {
        /*
         * Category D: interface cleanup did not complete, so the validity of the
         * remaining device state is unknown and continuing to free it would be a
         * use-after-free risk. Hard-abort with an explicit diagnostic rather than
         * trying to run more cleanup.
         */
        LOGF("TunDevice: refusing to destroy device while interface cleanup is incomplete");
        abortProgramNow(1);
    }
    /*
     * Device destruction follows worker/lwIP shutdown, so no producer can
     * retain a generation pointer while retired queues are reclaimed.
     */
    tunWriterDestroy(&tdev->writer);
    memoryFree(tdev->name);
#ifdef OS_LINUX
    tunLinuxDnsDropSnapshot(tdev);
#endif
    deviceReaderSessionRetireProducerBuffers(tdev->reader_session);
    bufferpoolDestroy(tdev->reader_buffer_pool);
    close(tdev->handle);
#ifdef OS_LINUX
    for (uint16_t i = 1; i < tdev->queue_count; ++i)
        close(tdev->queue_fds[i]);
#else
    close(tdev->linux_pipe_fds[0]);
    close(tdev->linux_pipe_fds[1]);
#endif
    deviceReaderSessionUnref(tdev->reader_session);
    memoryFree(tdev);
}

#if defined(OS_LINUX)

device_reader_session_t *tunLinuxReaderSession(tun_device_t *tdev)
{
    return tdev->reader_session;
}

tun_writer_t *tunLinuxWriter(tun_device_t *tdev)
{
    return &tdev->writer;
}

tun_lifecycle_state_t tunLinuxLifecycleState(const tun_device_t *tdev)
{
    return tunLifecycleLoad(&tdev->lifecycle);
}

#endif
