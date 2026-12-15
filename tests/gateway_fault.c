/* Linked only into the Linux coverage binary for managed startup failures. */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

extern ssize_t __real_read(int, void *, size_t);
extern int __real_connect(int, const struct sockaddr *, socklen_t);
extern ssize_t __real_send(int, const void *, size_t, int);

ssize_t __wrap_read(int fd, void *buf, size_t size) {
    ssize_t n = __real_read(fd, buf, size);
    static const char hello[] = "krun-cri-v1\n";
    if (n == (ssize_t)sizeof(hello) - 1 && !memcmp(buf, hello, sizeof(hello)-1)
        && getenv("TEST_BAD_GREETING")) {
        ((char *)buf)[0] = '?';
    }
    return n;
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    const char *path = getenv("TEST_REFUSED_CRI");
    const struct sockaddr_un *endpoint = (const struct sockaddr_un *)addr;
    if (path && addr && addr->sa_family == AF_UNIX && len == sizeof(struct sockaddr_un)
        && !strncmp(endpoint->sun_path, path, sizeof(endpoint->sun_path))) {
        errno = ECONNREFUSED;
        return -1;
    }
    return __real_connect(fd, addr, len);
}

ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags) {
    const unsigned char *p = (const unsigned char *)buf;
    if (getenv("TEST_FAIL_TLS_SEND") && len > 80 && p[0] == 0x17 && p[1] == 0x03 && p[2] == 0x03) {
        errno = ECONNRESET;
        return -1;
    }
    return __real_send(fd, buf, len, flags);
}
