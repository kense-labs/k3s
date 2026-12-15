// Static guest for platforms whose knix loader cannot run Alpine's dynamic ELF.
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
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
