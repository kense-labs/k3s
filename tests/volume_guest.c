// Static guest for the volume suite without an external image dependency.
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <stddef.h>
#include <unistd.h>

static int put(const char *path, const char *value) {
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    int wrote = fputs(value, f);
    return fclose(f) == 0 && wrote >= 0;
}

int main(int argc, char **argv) {
    if (argc == 1) {
        if (mkdir("/data/sub", 0755) || mkdir("/data/sub/inner", 0755) ||
            !put("/data/sub/inner/item", "keep\n") || !put("/data/msg", "live\n")) return 1;
        sleep(120);
        return 0;
    }
    if (!strcmp(argv[1], "ls") && argc == 3) {
        DIR *dir = opendir(argv[2]);
        if (!dir) return 2;
        struct dirent *entry;
        errno = 0;
        while ((entry = readdir(dir))) {
            if (entry->d_name[0] != '.') puts(entry->d_name);
        }
        if (errno) { perror("readdir"); return 6; }
        return closedir(dir) != 0;
    }
    if (!strcmp(argv[1], "small") && argc == 3) {
        int fd = open(argv[2], O_DIRECTORY | O_RDONLY);
        if (fd < 0) return 7;
        // The first record often leaves insufficient space for the next.
        // That entry must still be returned by the next getdents64 call.
        union { struct dirent aligned; unsigned char bytes[56]; } buf;
        for (int tries = 0; tries < 100; tries++) {
            long n = syscall(SYS_getdents64, fd, buf.bytes, sizeof(buf.bytes));
            if (!n) return close(fd) != 0;
            if (n < 0 || n > (long)sizeof(buf.bytes)) return 8;
            for (long off = 0; off < n;) {
                struct dirent *entry = (void *)(buf.bytes + off);
                if (n-off < 24 || entry->d_reclen < 24 || entry->d_reclen > n-off ||
                    entry->d_reclen % 8 || !memchr(entry->d_name, 0,
                        entry->d_reclen - offsetof(struct dirent, d_name))) return 9;
                if (entry->d_name[0] != '.') puts(entry->d_name);
                off += entry->d_reclen;
            }
        }
        return 10;
    }
    if (strcmp(argv[1], "cat")) return 3;
    for (int i = 2; i < argc; i++) {
        FILE *f = fopen(argv[i], "r");
        if (!f) return 4;
        int ch;
        while ((ch = fgetc(f)) != EOF) putchar(ch);
        if (ferror(f) || fclose(f)) return 5;
    }
    return 0;
}
