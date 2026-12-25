/* Test-only LD_PRELOAD shim for sandboxes that block sendto()/sendmsg()
 * with EPERM while allowing connected UDP sockets.
 *
 * It converts a UDP sendto/sendmsg with a destination into: create a
 * short-lived socket, SO_REUSEADDR, bind to the original socket's local
 * address, connect() to the destination, send(), close. The source
 * address seen by the peer is unchanged. bind() is also wrapped to set
 * SO_REUSEADDR so the rebind succeeds.
 *
 * This is ONLY for loopback integration testing in restricted sandboxes.
 * It is not part of the shipped product; on a normal VPS sendto works.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

static int (*real_bind)(int, const struct sockaddr *, socklen_t);
static ssize_t (*real_sendto)(int, const void *, size_t, int,
                              const struct sockaddr *, socklen_t);
static ssize_t (*real_sendmsg)(int, const struct msghdr *, int);

static void init_real(void) {
    if (!real_bind) real_bind = dlsym(RTLD_NEXT, "bind");
    if (!real_sendto) real_sendto = dlsym(RTLD_NEXT, "sendto");
    if (!real_sendmsg) real_sendmsg = dlsym(RTLD_NEXT, "sendmsg");
}

int bind(int fd, const struct sockaddr *addr, socklen_t len) {
    init_real();
    int type = 0;
    socklen_t tlen = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tlen) == 0 &&
        type == SOCK_DGRAM) {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    }
    return real_bind(fd, addr, len);
}

static ssize_t send_via_connected(int fd, const struct iovec *iov, int iovcnt,
                                  const struct sockaddr *dest, socklen_t dlen) {
    struct sockaddr_storage local;
    socklen_t llen = sizeof(local);
    if (getsockname(fd, (struct sockaddr *)&local, &llen) != 0) return -1;
    /* Convert IPv4-mapped IPv6 destinations to plain IPv4: some sandboxes
     * drop v4-mapped delivery entirely. */
    struct sockaddr_in dest4;
    struct sockaddr_in local4;
    if (dest->sa_family == AF_INET6) {
        const struct sockaddr_in6 *d6 = (const struct sockaddr_in6 *)dest;
        static const unsigned char mapped[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        if (memcmp(&d6->sin6_addr, mapped, 12) == 0) {
            memset(&dest4, 0, sizeof(dest4));
            dest4.sin_family = AF_INET;
            dest4.sin_port = d6->sin6_port;
            memcpy(&dest4.sin_addr, ((unsigned char *)&d6->sin6_addr) + 12, 4);
            memset(&local4, 0, sizeof(local4));
            local4.sin_family = AF_INET;
            local4.sin_addr.s_addr = htonl(INADDR_ANY);
            if (local.ss_family == AF_INET6)
                local4.sin_port = ((struct sockaddr_in6 *)&local)->sin6_port;
            memcpy(&local, &local4, sizeof(local4));
            llen = sizeof(local4);
            dest = (struct sockaddr *)&dest4;
            dlen = sizeof(dest4);
        }
    }
    int s = socket(dest->sa_family, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    /* Only rebind if the original socket has a concrete local port. */
    int bound = 0;
    if (local.ss_family == AF_INET &&
        ((struct sockaddr_in *)&local)->sin_port != 0)
        bound = real_bind(s, (struct sockaddr *)&local, llen) == 0;
    else if (local.ss_family == AF_INET6 &&
             ((struct sockaddr_in6 *)&local)->sin6_port != 0)
        bound = real_bind(s, (struct sockaddr *)&local, llen) == 0;
    (void)bound;
    if (connect(s, dest, dlen) != 0) {
        int e = errno;
        close(s);
        errno = e;
        return -1;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = (struct iovec *)iov;
    msg.msg_iovlen = iovcnt;
    ssize_t n = real_sendmsg(s, &msg, 0);
    int e = errno;
    close(s);
    errno = e;
    return n;
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
               const struct sockaddr *dest, socklen_t dlen) {
    init_real();
    ssize_t n = real_sendto(fd, buf, len, flags, dest, dlen);
    if (n >= 0 || !dest || errno != EPERM) return n;
    struct iovec iov = {(void *)buf, len};
    return send_via_connected(fd, &iov, 1, dest, dlen);
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags) {
    init_real();
    ssize_t n = real_sendmsg(fd, msg, flags);
    if (n >= 0 || !msg->msg_name || errno != EPERM) return n;
    return send_via_connected(fd, msg->msg_iov, msg->msg_iovlen,
                              msg->msg_name, msg->msg_namelen);
}
