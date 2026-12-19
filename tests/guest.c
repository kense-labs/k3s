// Static Linux test guest. Echo requests after EOF to exercise proxy half-close.
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/uio.h>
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

// Query the cluster DNS service from inside an IPv4 pod, using scatter/gather.
static int dns_query(void) {
    if (socket(AF_INET6, SOCK_DGRAM, 0) != -1 || errno != EAFNOSUPPORT) return 31;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 32;
    struct sockaddr_in dst = {.sin_family = AF_INET, .sin_port = htons(53)};
    if (inet_pton(AF_INET, "10.43.0.2", &dst.sin_addr) != 1) return 33;
    unsigned char header[12] = {0x12, 0x34, 1, 0, 0, 1};
    char question[] = "\012kubernetes\007default\003svc\007cluster\005local\000\000\001\000\001";
    struct iovec parts[] = {{header, sizeof(header)}, {NULL, 0}, {question, sizeof(question)-1}};
    struct msghdr msg = {.msg_name = &dst, .msg_namelen = sizeof(dst),
                         .msg_iov = parts, .msg_iovlen = 3};
    parts[1] = (struct iovec){data, 65507};
    if (sendmsg(fd, &msg, 0) != -1 || errno != EMSGSIZE) return 34;
    parts[1] = (struct iovec){NULL, 1};
    if (sendmsg(fd, &msg, 0) != -1 || errno != EFAULT) return 35;
    parts[1].iov_len = 0;
    if (sendmsg(fd, &msg, 0) != (ssize_t)(sizeof(header)+sizeof(question)-1)) return 36;
    struct pollfd p = {.fd = fd, .events = POLLIN};
    if (poll(&p, 1, 3000) != 1) return 37;
    ssize_t n = recv(fd, data, sizeof(data), 0);
    close(fd);
    if (n < 16 || data[0] != 0x12 || data[1] != 0x34 || !(data[2] & 128) ||
        (data[3] & 15) || memcmp(data+n-4, "\012\053\000\001", 4)) return 38;
    puts("dns-ok");
    return 0;
}

// A separate data-plane fixture, not a DNS implementation. Each listener
// returns its own marker so a connection to the wrong target cannot pass.
static int mixed_backend(void) {
    struct pollfd sockets[3];
    const int ports[] = {1053, 2053, 9153};
    for (int i = 0; i < 3; ++i) {
        int fd = socket(AF_INET, i ? SOCK_STREAM : SOCK_DGRAM, 0);
        struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(ports[i])};
        if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) || (i && listen(fd, 4))) {
            perror("mixed listener");
            return 41;
        }
        sockets[i] = (struct pollfd){.fd = fd, .events = POLLIN};
    }
    signal(SIGPIPE, SIG_IGN);
    if (!write_all(1, "LISTENING\n", 10)) return 42;
    for (;;) {
        if (poll(sockets, 3, 1000) < 0 && errno != EINTR) return 43;
        for (int i = 0; i < 3; ++i) {
            if (!(sockets[i].revents & POLLIN)) continue;
            int fd = sockets[i].fd;
            char marker = 'A' + i, request;
            if (!i) {
                struct sockaddr_in peer;
                socklen_t size = sizeof(peer);
                if (recvfrom(fd, &request, 1, 0, (struct sockaddr *)&peer, &size) == 1 && request == '?')
                    sendto(fd, &marker, 1, 0, (struct sockaddr *)&peer, size);
            } else {
                int client = accept(fd, NULL, NULL);
                if (client < 0) return 44;
                struct pollfd p = {.fd = client, .events = POLLIN};
                if (poll(&p, 1, 2000) == 1 && read(client, &request, 1) == 1 && request == '?')
                    write_all(client, &marker, 1);
                close(client);
            }
        }
    }
}

static int mixed_client(char expected) {
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(expected == 'C' ? 9153 : 53)};
    if (inet_pton(AF_INET, "10.43.0.10", &addr.sin_addr) != 1) return 45;
    int fd = socket(AF_INET, expected == 'A' ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (fd < 0) return 50;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
        int error = errno;
        printf("connect: errno=%d (%s)\n", error, strerror(error));
        return 46;
    }
    if (send(fd, "?", 1, 0) != 1) return 47;
    struct pollfd p = {.fd = fd, .events = POLLIN};
    if (poll(&p, 1, 3000) != 1) return 48;
    char received;
    if (recv(fd, &received, 1, 0) != 1 || received != expected) return 49;
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "mixed-backend")) return mixed_backend();
    if (argc == 3 && !strcmp(argv[1], "mixed-client") && strlen(argv[2]) == 1 &&
        argv[2][0] >= 'A' && argv[2][0] <= 'C') return mixed_client(argv[2][0]);
    if (argc == 2 && !strcmp(argv[1], "projection")) {
        char line[256];
        FILE *core = fopen("/etc/coredns/Corefile", "r");
        if (!core || !fgets(line, sizeof(line), core) || strcmp(line, "projection-test\n")) return 21;
        fclose(core);
        FILE *hosts = fopen("/etc/coredns/NodeHosts", "r");
        if (!hosts || !fgets(line, sizeof(line), hosts) || !strstr(line, "k3s-node-1")) return 22;
        fclose(hosts);
        if (fopen("/etc/coredns/Corefile", "w")) return 23;
        puts("projection-ok");
        fflush(stdout);
        sleep(90);
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "dns")) return dns_query();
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
