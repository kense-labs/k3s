/* Linked only into the disposable Linux fault-test executable. */
#include <errno.h>
#include <stdio.h>
#include <string.h>

extern FILE *__real_fopen(const char *, const char *);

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
