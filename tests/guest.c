// Static Linux test guest. Echo requests after EOF to exercise proxy half-close.
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static unsigned char data[256 * 1024];

static int write_all(int fd, const void *bytes, size_t size) {
    const unsigned char *p = bytes;
    while (size) {
        ssize_t n = write(fd, p, size);
        if (n <= 0) return 0;
        p += n;
        size -= n;
    }
    return 1;
}

static int serve(const char *body_text) {
    signal(SIGPIPE, SIG_IGN);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(body_text ? 8080 : 8040)};
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) || listen(listener, 8)) return 2;
    if (!write_all(STDOUT_FILENO, "LISTENING\n", 10)) return 4;
    for (;;) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0) return 3;
        size_t used = 0;
        size_t end = 0;
        while (used < sizeof(data)-1) {
            ssize_t n = read(fd, data+used, sizeof(data)-1-used);
            if (n <= 0) break;
            used += n;
            data[used] = 0;
            if (body_text) {
                if (!strstr((char *)data, "\r\n\r\n")) continue;
                char header[128];
                size_t len = strlen(body_text);
                int count = snprintf(header, sizeof(header),
                    "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", len + 1);
                if (count > 0 && (size_t)count < sizeof(header) &&
                    write_all(fd, header, count) && write_all(fd, body_text, len)) {
                    write_all(fd, "\n", 1);
                }
                used = 0;
                break;
            }
            if (used >= 9 && !memcmp(data,"GET /raw ",9)) {
                write_all(fd,"raw-proxy",9);
                used = 0;
                break;
            }
            if (!end && used >= 5 && !memcmp(data,"POST ",5)) {
                char *body = strstr((char *)data,"\r\n\r\n");
                char *len = strstr((char *)data,"Content-Length: ");
                if (body && len) end = body+4-(char *)data+strtoul(len+16,NULL,10);
            }
            if (end && used >= end) break;
        }
        if (end) {
            char reply[96];
            int n = snprintf(reply,sizeof(reply),"HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",used);
            write_all(fd,reply,n);
        }
        write_all(fd,data,used);
        close(fd);
    }
}

int main(int argc, char **argv) {
    if (argc >= 2 && (!strcmp(argv[1], "serve") || !strcmp(argv[1], "stream") ||
                      !strcmp(argv[1], "identity"))) {
        if (getuid() != 405 || geteuid() != 405 || getgid() != 100 || getegid() != 100) {
            fprintf(stderr, "identity mismatch %u:%u effective %u:%u\n",
                    getuid(), getgid(), geteuid(), getegid());
            return 91;
        }
        if (!strcmp(argv[1], "identity")) return 7;
    }
    if (argc == 2 && !strcmp(argv[1], "serve")) return serve(NULL);
    if (argc == 3 && !strcmp(argv[1], "web")) return serve(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "stream") && !strcmp(argv[2], "a + b")) {
        for (size_t i = 0; i < sizeof(data); ++i) data[i] = i % 256;
        // First wake the reader, then exceed a 64 KiB pipe on both streams.
        if (!write_all(1, data, 1)) return 8;
        usleep(50000);
        if (!write_all(1, data+1, 131072) || !write_all(2, data+1, 65537)) return 8;
        return 7;
    }
    if (argc == 2 && (!strcmp(argv[1], "exit-0") || !strcmp(argv[1], "exit-137"))) {
        puts(argv[1]);
        return !strcmp(argv[1], "exit-0") ? 0 : 137;
    }
    if (argc == 2 && !strcmp(argv[1], "exec")) {
        puts("guest-exec");
        return 7;
    }
    printf("LIVE:%s:%s\n", getenv("GREET"), getenv("TOKEN"));
    fflush(stdout);
    sleep(30);
    return 0;
}
