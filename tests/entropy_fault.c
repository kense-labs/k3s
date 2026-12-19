/* Linked only into the disposable Linux fault-test executable. */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

extern FILE *__real_fopen(const char *, const char *);
extern int __real_open(const char *, int, ...);

int __wrap_getentropy(void *buf, size_t len) {
    errno = ENOSYS;
    return -1;
}

FILE *__wrap_fopen(const char *path, const char *mode) {
    if (strcmp(path, "/dev/urandom") == 0) {
        errno = EIO;
        return NULL;
    }
    return __real_fopen(path, mode);
}

int __wrap_open(const char *path, int flags, ...) {
    if (strcmp(path, "/dev/urandom") == 0) {
        errno = EIO;
        return -1;
    }
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode_t mode = (mode_t)va_arg(ap, int);
        va_end(ap);
        return __real_open(path, flags, mode);
    }
    return __real_open(path, flags);
}
