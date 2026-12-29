#pragma once

/*
 * UDP connector activity and DNS setup use a controlled transport. Keep
 * peer allocation, registration, WIO callbacks and teardown on the production
 * path while avoiding a service port. The corresponding socket suite
 * also exercises real network sockets without this mode.
 */
#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>

static bool       controlled_udp_sockets;
static bool       fail_udp_socket;
static int        udp_bind_error;
static bool       fail_udp_adoption;
static int        adopting_datagram = -1;
static sockaddr_u local_datagram_addr;
static uint16_t   local_datagram_port = 39000;

int    __real_socket(int domain, int type, int protocol);
int    __wrap_socket(int domain, int type, int protocol);
int    __real_bind(int fd, const struct sockaddr *address, socklen_t len);
int    __wrap_bind(int fd, const struct sockaddr *address, socklen_t len);
wio_t *__real_wioGet(wloop_t *loop, int fd);
wio_t *__wrap_wioGet(wloop_t *loop, int fd);

int __wrap_socket(int domain, int type, int protocol)
{
    if (! controlled_udp_sockets || (domain != AF_INET && domain != AF_INET6) || type != SOCK_DGRAM)
        return __real_socket(domain, type, protocol);
    if (fail_udp_socket)
    {
        fail_udp_socket = false;
        errno           = EMFILE;
        return -1;
    }
    int pair[2];
    twfRequire(adopting_datagram == -1 && socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, pair) == 0,
               "local datagram pair");
    close(pair[1]);
    adopting_datagram   = pair[0];
    local_datagram_addr = (sockaddr_u) {0};
    return adopting_datagram;
}

int __wrap_bind(int fd, const struct sockaddr *address, socklen_t len)
{
    if (fd != adopting_datagram)
        return __real_bind(fd, address, len);
    twfRequire((address->sa_family == AF_INET && len == sizeof(struct sockaddr_in)) ||
                   (address->sa_family == AF_INET6 && len == sizeof(struct sockaddr_in6)),
               "unexpected UDP origin address");
    if (udp_bind_error)
    {
        errno             = udp_bind_error;
        udp_bind_error    = 0;
        adopting_datagram = -1;
        return -1;
    }
    memoryCopy(&local_datagram_addr, address, len);
    twfRequire(! sockaddrPort(&local_datagram_addr), "UDP activity fixture expected an ephemeral port");
    sockaddrSetPort(&local_datagram_addr, ++local_datagram_port);
    return 0;
}

wio_t *__wrap_wioGet(wloop_t *loop, int fd)
{
    if (fd == adopting_datagram && fail_udp_adoption)
    {
        fail_udp_adoption = false;
        adopting_datagram = -1;
        return NULL;
    }
    wio_t *io = __real_wioGet(loop, fd);
    if (fd == adopting_datagram)
    {
        adopting_datagram = -1;
        if (io == NULL)
        {
            twfRequire(wloopIsQuiescing(loop), "unexpected UDP adoption refusal");
            return NULL;
        }
        twfRequire(sockaddrPort(&local_datagram_addr), "unbound local datagram WIO");
        wioSetType(io, WIO_TYPE_UDP);
        wioSetLocaladdr(io, &local_datagram_addr.sa, sockaddrLen(&local_datagram_addr));
    }
    return io;
}

static void udpLocalBufferSettings(cJSON *settings)
{
    if (controlled_udp_sockets)
        twfRequire(cJSON_AddBoolToObject(settings, "large-send-buffer", false) &&
                       cJSON_AddBoolToObject(settings, "large-recv-buffer", false),
                   "local UDP settings");
}
