#pragma once

/*
 * UDP connector activity and DNS routing use a controlled transport. Keep
 * peer allocation, registration, WIO callbacks and teardown on the production
 * path while avoiding a service port. The corresponding socket pool suite
 * also exercises real network sockets without this mode.
 */
#include <sys/socket.h>
#include <unistd.h>

static bool       controlled_udp_sockets;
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
    if (! controlled_udp_sockets || domain != AF_INET || type != SOCK_DGRAM)
        return __real_socket(domain, type, protocol);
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
    twfRequire(address->sa_family == AF_INET && len == sizeof(struct sockaddr_in), "unexpected UDP origin address");
    memoryCopy(&local_datagram_addr, address, len);
    twfRequire(! sockaddrPort(&local_datagram_addr), "UDP activity fixture expected an ephemeral port");
    sockaddrSetPort(&local_datagram_addr, ++local_datagram_port);
    return 0;
}

wio_t *__wrap_wioGet(wloop_t *loop, int fd)
{
    wio_t *io = __real_wioGet(loop, fd);
    if (fd == adopting_datagram)
    {
        twfRequire(io != NULL && sockaddrPort(&local_datagram_addr), "unbound local datagram WIO");
        wioSetType(io, WIO_TYPE_UDP);
        wioSetLocaladdr(io, &local_datagram_addr.sa, sockaddrLen(&local_datagram_addr));
        adopting_datagram = -1;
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
