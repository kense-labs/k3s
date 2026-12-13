/* K3s Native Enterprise Runtime Shim (C11):
 * - OpenSSL 3 dynamic TLS 1.3 + mTLS API server terminator (zero external proxy)
 * - OpenSSL 3 verified HTTPS client (for multi-node `k3s agent`)
 * - Zero-config X.509v3 Cluster PKI bootstrap & rotation (CA + API Server + mTLS Admin)
 * - Built-in RFC 1035 UDP DNS resolver (`<svc>.<ns>.svc.cluster.local`)
 * - Built-in L7 HTTP Ingress reverse proxy & L4 TCP NodePort forwarder
 * - POSIX filesystem & graceful SIGTERM/SIGINT signal helpers
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "klang.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    const uint8_t *data;
    int64_t len;
} k_sl_u8;

static char *k_cstr(k_sl_u8 s, char *stack, size_t cap, int *heap) {
    *heap = 0;
    size_t n = (s.len > 0 && s.data) ? (size_t)s.len : 0;
    char *p = (n < cap) ? stack : (char *)malloc(n + 1);
    if (!p) return NULL;
    if (p != stack) *heap = 1;
    if (n > 0) memcpy(p, s.data, n);
    p[n] = '\0';
    return p;
}

/* =========================================================================
 * 1. Graceful Shutdown Signals & Filesystem Helpers
 * ========================================================================= */

static volatile sig_atomic_t g_shutdown_flag = 0;

static void on_term_signal(int sig) {
    (void)sig;
    g_shutdown_flag = 1;
}

void k3s_install_signals(void) {
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
}

int32_t k3s_shutdown_requested(void) {
    return g_shutdown_flag ? 1 : 0;
}

static int mkdir_p_c(const char *path) {
    if (!path || !*path) return -1;
    char tmp[1024];
    size_t n = strlen(path);
    if (n >= sizeof(tmp)) return -1;
    memcpy(tmp, path, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

int32_t k3s_mkdir_p(k_sl_u8 path) {
    char sb[512]; int heap = 0;
    char *p = k_cstr(path, sb, sizeof(sb), &heap);
    if (!p) return -1;
    int rc = mkdir_p_c(p);
    if (heap) free(p);
    return rc;
}

int32_t k3s_read_file(k_sl_u8 path, k_rref out) {
    char sb[512]; int heap = 0;
    char *p = k_cstr(path, sb, sizeof(sb), &heap);
    if (!p) return -1;
    FILE *f = fopen(p, "rb");
    if (heap) free(p);
    if (!f) return -1;
    uint8_t buf[4096];
    size_t r;
    while ((r = fread(buf, 1, sizeof(buf), f)) > 0) {
        k_bld_append(out, buf, (int64_t)r);
    }
    fclose(f);
    return 0;
}

int32_t k3s_append_file(k_sl_u8 path, k_sl_u8 data) {
    char sb[512]; int heap = 0;
    char *p = k_cstr(path, sb, sizeof(sb), &heap);
    if (!p) return -1;
    int fd = open(p, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (heap) free(p);
    if (fd < 0) return -1;
    int32_t rc = 0;
    if (data.len > 0 && data.data) {
        ssize_t w = write(fd, data.data, (size_t)data.len);
        if (w != (ssize_t)data.len) rc = -1;
    }
    close(fd);
    return rc;
}

/* =========================================================================
 * 2. OpenSSL 3 Dynamic Loader (macOS + Linux portable, zero link fragility)
 * ========================================================================= */

typedef void SSL_METHOD;
typedef void SSL_CTX;
typedef void SSL;
typedef void X509;
typedef void X509_NAME;

#define K3S_SSL_FILETYPE_PEM 1
#define K3S_SSL_VERIFY_NONE  0x00
#define K3S_SSL_VERIFY_PEER  0x01
#define K3S_NID_commonName   13
#define K3S_NID_organizationName 17

typedef struct {
    int loaded;
    const SSL_METHOD *(*TLS_server_method)(void);
    const SSL_METHOD *(*TLS_client_method)(void);
    SSL_CTX *(*SSL_CTX_new)(const SSL_METHOD *);
    void (*SSL_CTX_free)(SSL_CTX *);
    int (*SSL_CTX_use_certificate_chain_file)(SSL_CTX *, const char *);
    int (*SSL_CTX_use_PrivateKey_file)(SSL_CTX *, const char *, int);
    int (*SSL_CTX_load_verify_locations)(SSL_CTX *, const char *, const char *);
    void (*SSL_CTX_set_verify)(SSL_CTX *, int, int (*)(int, void *));
    SSL *(*SSL_new)(SSL_CTX *);
    void (*SSL_free)(SSL *);
    int (*SSL_set_fd)(SSL *, int);
    int (*SSL_accept)(SSL *);
    int (*SSL_connect)(SSL *);
    int (*SSL_read)(SSL *, void *, int);
    int (*SSL_write)(SSL *, const void *, int);
    int (*SSL_shutdown)(SSL *);
    int (*SSL_pending)(const SSL *);
    X509 *(*SSL_get1_peer_certificate)(const SSL *);
    X509 *(*SSL_get_peer_certificate)(const SSL *);
    long (*SSL_get_verify_result)(const SSL *);
    X509_NAME *(*X509_get_subject_name)(const X509 *);
    int (*X509_NAME_get_text_by_NID)(X509_NAME *, int, char *, int);
    void (*X509_free)(X509 *);
} K3sSslApi;

static K3sSslApi g_ssl = {0};
static pthread_mutex_t g_ssl_mu = PTHREAD_MUTEX_INITIALIZER;

static int load_openssl(void) {
    pthread_mutex_lock(&g_ssl_mu);
    if (g_ssl.loaded) {
        pthread_mutex_unlock(&g_ssl_mu);
        return 0;
    }
    static const char *ssl_paths[] = {
        "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib",
        "/usr/local/opt/openssl@3/lib/libssl.3.dylib",
        "libssl.3.dylib",
        "libssl.so.3",
        "libssl.so",
        NULL
    };
    static const char *crypto_paths[] = {
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
        "libcrypto.3.dylib",
        "libcrypto.so.3",
        "libcrypto.so",
        NULL
    };
    void *h_crypto = NULL, *h_ssl = NULL;
    for (int i = 0; crypto_paths[i] && !h_crypto; i++)
        h_crypto = dlopen(crypto_paths[i], RTLD_NOW | RTLD_GLOBAL);
    for (int i = 0; ssl_paths[i] && !h_ssl; i++)
        h_ssl = dlopen(ssl_paths[i], RTLD_NOW | RTLD_GLOBAL);
    if (!h_ssl || !h_crypto) {
        pthread_mutex_unlock(&g_ssl_mu);
        return -1;
    }
    *(void **)&g_ssl.TLS_server_method = dlsym(h_ssl, "TLS_server_method");
    *(void **)&g_ssl.TLS_client_method = dlsym(h_ssl, "TLS_client_method");
    *(void **)&g_ssl.SSL_CTX_new = dlsym(h_ssl, "SSL_CTX_new");
    *(void **)&g_ssl.SSL_CTX_free = dlsym(h_ssl, "SSL_CTX_free");
    *(void **)&g_ssl.SSL_CTX_use_certificate_chain_file = dlsym(h_ssl, "SSL_CTX_use_certificate_chain_file");
    *(void **)&g_ssl.SSL_CTX_use_PrivateKey_file = dlsym(h_ssl, "SSL_CTX_use_PrivateKey_file");
    *(void **)&g_ssl.SSL_CTX_load_verify_locations = dlsym(h_ssl, "SSL_CTX_load_verify_locations");
    *(void **)&g_ssl.SSL_CTX_set_verify = dlsym(h_ssl, "SSL_CTX_set_verify");
    *(void **)&g_ssl.SSL_new = dlsym(h_ssl, "SSL_new");
    *(void **)&g_ssl.SSL_free = dlsym(h_ssl, "SSL_free");
    *(void **)&g_ssl.SSL_set_fd = dlsym(h_ssl, "SSL_set_fd");
    *(void **)&g_ssl.SSL_accept = dlsym(h_ssl, "SSL_accept");
    *(void **)&g_ssl.SSL_connect = dlsym(h_ssl, "SSL_connect");
    *(void **)&g_ssl.SSL_read = dlsym(h_ssl, "SSL_read");
    *(void **)&g_ssl.SSL_write = dlsym(h_ssl, "SSL_write");
    *(void **)&g_ssl.SSL_shutdown = dlsym(h_ssl, "SSL_shutdown");
    *(void **)&g_ssl.SSL_pending = dlsym(h_ssl, "SSL_pending");
    *(void **)&g_ssl.SSL_get1_peer_certificate = dlsym(h_ssl, "SSL_get1_peer_certificate");
    *(void **)&g_ssl.SSL_get_peer_certificate = dlsym(h_ssl, "SSL_get_peer_certificate");
    *(void **)&g_ssl.SSL_get_verify_result = dlsym(h_ssl, "SSL_get_verify_result");
    *(void **)&g_ssl.X509_get_subject_name = dlsym(h_crypto, "X509_get_subject_name");
    *(void **)&g_ssl.X509_NAME_get_text_by_NID = dlsym(h_crypto, "X509_NAME_get_text_by_NID");
    *(void **)&g_ssl.X509_free = dlsym(h_crypto, "X509_free");

    if (!g_ssl.TLS_server_method || !g_ssl.SSL_CTX_new || !g_ssl.SSL_accept || !g_ssl.SSL_connect) {
        pthread_mutex_unlock(&g_ssl_mu);
        return -2;
    }
    g_ssl.loaded = 1;
    pthread_mutex_unlock(&g_ssl_mu);
    return 0;
}

/* =========================================================================
 * 3. X.509v3 Cluster PKI Bootstrap & Rotation
 * ========================================================================= */

static int run_argv(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int file_exists(const char *p) {
    struct stat st;
    return (stat(p, &st) == 0 && st.st_size > 0);
}

static const char *find_openssl_bin(void) {
    if (access("/opt/homebrew/opt/openssl@3/bin/openssl", X_OK) == 0)
        return "/opt/homebrew/opt/openssl@3/bin/openssl";
    return "openssl";
}

int32_t k3s_pki_ensure(k_sl_u8 tls_dir_sl, k_sl_u8 extra_san_sl, int32_t force_rotate) {
    char dir_sb[512], san_sb[512];
    int dir_h = 0, san_h = 0;
    char *dir = k_cstr(tls_dir_sl, dir_sb, sizeof(dir_sb), &dir_h);
    char *extra_san = k_cstr(extra_san_sl, san_sb, sizeof(san_sb), &san_h);
    if (!dir) { if (san_h) free(extra_san); return -1; }
    if (mkdir_p_c(dir) != 0) {
        if (dir_h) free(dir); if (san_h) free(extra_san);
        return -2;
    }

    char ca_key[768], ca_crt[768], srv_key[768], srv_csr[768], srv_crt[768], srv_ext[768];
    char cli_key[768], cli_csr[768], cli_crt[768], cli_ext[768];
    snprintf(ca_key, sizeof(ca_key), "%s/server-ca.key", dir);
    snprintf(ca_crt, sizeof(ca_crt), "%s/server-ca.crt", dir);
    snprintf(srv_key, sizeof(srv_key), "%s/serving-kube-apiserver.key", dir);
    snprintf(srv_csr, sizeof(srv_csr), "%s/serving-kube-apiserver.csr", dir);
    snprintf(srv_crt, sizeof(srv_crt), "%s/serving-kube-apiserver.crt", dir);
    snprintf(srv_ext, sizeof(srv_ext), "%s/serving-kube-apiserver.ext", dir);
    snprintf(cli_key, sizeof(cli_key), "%s/client-admin.key", dir);
    snprintf(cli_csr, sizeof(cli_csr), "%s/client-admin.csr", dir);
    snprintf(cli_crt, sizeof(cli_crt), "%s/client-admin.crt", dir);
    snprintf(cli_ext, sizeof(cli_ext), "%s/client-admin.ext", dir);

    const char *ossl = find_openssl_bin();
    int rc = 0;

    /* 1. Root CA (created once unless missing) */
    if (!file_exists(ca_crt) || !file_exists(ca_key)) {
        char ca_ext[768];
        snprintf(ca_ext, sizeof(ca_ext), "%s/server-ca.ext", dir);
        FILE *f = fopen(ca_ext, "w");
        if (!f) { rc = -3; goto done; }
        fprintf(f, "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n"
                   "[dn]\nCN=k3s-server-ca\n"
                   "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\n");
        fclose(f);
        char *argv[] = {
            (char *)ossl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", ca_key, "-out", ca_crt, "-days", "3650",
            "-config", ca_ext, NULL
        };
        if (run_argv(argv) != 0) { rc = -4; goto done; }
        unlink(ca_ext);
    }

    /* 2. API Server Leaf Cert (with full K8s SANs + optional extra SAN) */
    if (force_rotate || !file_exists(srv_crt) || !file_exists(srv_key)) {
        FILE *f = fopen(srv_ext, "w");
        if (!f) { rc = -5; goto done; }
        fprintf(f, "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
                   "extendedKeyUsage=serverAuth\n"
                   "subjectAltName=DNS:localhost,DNS:kubernetes,DNS:kubernetes.default,"
                   "DNS:kubernetes.default.svc,DNS:kubernetes.default.svc.cluster.local,"
                   "IP:127.0.0.1,IP:::1,IP:10.43.0.1");
        if (extra_san && *extra_san) {
            fprintf(f, ",%s", extra_san);
        }
        fprintf(f, "\n");
        fclose(f);

        char *a1[] = {
            (char *)ossl, "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", srv_key, "-out", srv_csr, "-subj", "/CN=kube-apiserver", NULL
        };
        if (run_argv(a1) != 0) { rc = -6; goto done; }
        char *a2[] = {
            (char *)ossl, "x509", "-req", "-in", srv_csr,
            "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
            "-out", srv_crt, "-days", "365", "-extfile", srv_ext, NULL
        };
        if (run_argv(a2) != 0) { rc = -7; goto done; }
        unlink(srv_csr); unlink(srv_ext);
    }

    /* 3. Admin mTLS Client Cert (CN=system:admin, O=system:masters) */
    if (force_rotate || !file_exists(cli_crt) || !file_exists(cli_key)) {
        FILE *f = fopen(cli_ext, "w");
        if (!f) { rc = -8; goto done; }
        fprintf(f, "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
                   "extendedKeyUsage=clientAuth\n");
        fclose(f);
        char *a1[] = {
            (char *)ossl, "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", cli_key, "-out", cli_csr,
            "-subj", "/CN=system:admin/O=system:masters", NULL
        };
        if (run_argv(a1) != 0) { rc = -9; goto done; }
        char *a2[] = {
            (char *)ossl, "x509", "-req", "-in", cli_csr,
            "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
            "-out", cli_crt, "-days", "365", "-extfile", cli_ext, NULL
        };
        if (run_argv(a2) != 0) { rc = -10; goto done; }
        unlink(cli_csr); unlink(cli_ext);
    }

done:
    if (dir_h) free(dir);
    if (san_h) free(extra_san);
    return rc;
}

int32_t k3s_pki_cert_info(k_sl_u8 cert_path_sl, k_rref out) {
    char sb[512]; int heap = 0;
    char *p = k_cstr(cert_path_sl, sb, sizeof(sb), &heap);
    if (!p) return -1;
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "%s x509 -in '%s' -noout -subject -issuer -dates -serial 2>/dev/null", find_openssl_bin(), p);
    if (heap) free(p);
    FILE *fp = popen(cmd, "r");
    if (!fp) return -2;
    uint8_t buf[512];
    size_t r;
    while ((r = fread(buf, 1, sizeof(buf), fp)) > 0) {
        k_bld_append(out, buf, (int64_t)r);
    }
    int rc = pclose(fp);
    return (rc == 0) ? 0 : -3;
}

/* =========================================================================
 * 4. Native Built-in OpenSSL 3 TLS 1.3 + mTLS API Server Thread
 * ========================================================================= */

typedef struct {
    int listen_fd;
    int backend_port;
    SSL_CTX *ctx;
    char internal_secret[65];
} K3sTlsServer;

typedef struct {
    int client_fd;
    K3sTlsServer *srv;
} K3sTlsConnArg;

static int ssl_write_all(SSL *ssl, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int w = g_ssl.SSL_write(ssl, buf + off, (int)(len - off));
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int fd_write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, buf + off, len - off, 0);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int ci_starts_with(const char *s, size_t len, const char *prefix) {
    size_t plen = strlen(prefix);
    if (len < plen) return 0;
    for (size_t i = 0; i < plen; i++) {
        if (tolower((unsigned char)s[i]) != tolower((unsigned char)prefix[i])) return 0;
    }
    return 1;
}

typedef struct {
    SSL *ssl;
    int backend_fd;
} PipeDownArg;

static void *pipe_backend_to_ssl(void *arg) {
    PipeDownArg *a = (PipeDownArg *)arg;
    uint8_t buf[16384];
    for (;;) {
        ssize_t r = recv(a->backend_fd, buf, sizeof(buf), 0);
        if (r <= 0) break;
        if (ssl_write_all(a->ssl, buf, (size_t)r) != 0) break;
    }
    return NULL;
}

/* Forward persistent HTTP/1.1 requests over TLS -> loopback HTTP backend,
 * stripping untrusted X-K3s-Client-* headers and injecting verified mTLS identity. */
static void *handle_tls_conn(void *arg) {
    K3sTlsConnArg *ca = (K3sTlsConnArg *)arg;
    int cfd = ca->client_fd;
    K3sTlsServer *srv = ca->srv;
    free(ca);

    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    SSL *ssl = g_ssl.SSL_new(srv->ctx);
    if (!ssl) { close(cfd); return NULL; }
    g_ssl.SSL_set_fd(ssl, cfd);
    if (g_ssl.SSL_accept(ssl) != 1) {
        g_ssl.SSL_free(ssl);
        close(cfd);
        return NULL;
    }

    /* Extract verified mTLS client cert CN & O if client presented a valid CA-signed cert */
    char peer_cn[128] = {0};
    char peer_org[128] = {0};
    X509 *peer = g_ssl.SSL_get1_peer_certificate ? g_ssl.SSL_get1_peer_certificate(ssl)
               : (g_ssl.SSL_get_peer_certificate ? g_ssl.SSL_get_peer_certificate(ssl) : NULL);
    if (peer) {
        if (g_ssl.SSL_get_verify_result(ssl) == 0) {
            X509_NAME *subj = g_ssl.X509_get_subject_name(peer);
            if (subj) {
                g_ssl.X509_NAME_get_text_by_NID(subj, K3S_NID_commonName, peer_cn, sizeof(peer_cn));
                g_ssl.X509_NAME_get_text_by_NID(subj, K3S_NID_organizationName, peer_org, sizeof(peer_org));
            }
        }
        g_ssl.X509_free(peer);
    }

    int bfd = socket(AF_INET, SOCK_STREAM, 0);
    if (bfd < 0) { g_ssl.SSL_shutdown(ssl); g_ssl.SSL_free(ssl); close(cfd); return NULL; }
    setsockopt(bfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct sockaddr_in baddr;
    memset(&baddr, 0, sizeof(baddr));
    baddr.sin_family = AF_INET;
    baddr.sin_port = htons((uint16_t)srv->backend_port);
    inet_pton(AF_INET, "127.0.0.1", &baddr.sin_addr);
    if (connect(bfd, (struct sockaddr *)&baddr, sizeof(baddr)) != 0) {
        close(bfd); g_ssl.SSL_shutdown(ssl); g_ssl.SSL_free(ssl); close(cfd);
        return NULL;
    }

    PipeDownArg down = { ssl, bfd };
    pthread_t down_tid;
    int has_down = (pthread_create(&down_tid, NULL, pipe_backend_to_ssl, &down) == 0);

    uint8_t *rbuf = (uint8_t *)malloc(65536);
    size_t rlen = 0, rcap = 65536;
    if (!rbuf) goto cleanup;

    for (;;) {
        /* Read until we find \r\n\r\n */
        uint8_t *sep = NULL;
        while (!sep) {
            for (size_t i = 0; i + 3 < rlen; i++) {
                if (rbuf[i] == '\r' && rbuf[i+1] == '\n' && rbuf[i+2] == '\r' && rbuf[i+3] == '\n') {
                    sep = rbuf + i;
                    break;
                }
            }
            if (sep) break;
            if (rlen + 4096 > rcap) {
                if (rcap >= 1024 * 1024) goto cleanup;
                rcap *= 2;
                uint8_t *nb = (uint8_t *)realloc(rbuf, rcap);
                if (!nb) goto cleanup;
                rbuf = nb;
            }
            int n = g_ssl.SSL_read(ssl, rbuf + rlen, (int)(rcap - rlen));
            if (n <= 0) goto cleanup;
            rlen += (size_t)n;
        }

        size_t head_len = (size_t)(sep - rbuf);
        size_t body_off = head_len + 4;
        long long content_len = 0;
        int is_chunked = 0;

        /* Reconstruct sanitized headers + verified mTLS headers */
        char hdr_out[16384];
        size_t ho = 0;
        size_t lp = 0;
        int first_line = 1;
        while (lp <= head_len) {
            size_t le = lp;
            while (le < head_len && !(rbuf[le] == '\r' && le + 1 < head_len && rbuf[le+1] == '\n')) le++;
            size_t llen = le - lp;
            const char *line = (const char *)(rbuf + lp);
            int drop = 0;
            if (!first_line) {
                if (ci_starts_with(line, llen, "x-k3s-client-") || ci_starts_with(line, llen, "x-k3s-tls-")) {
                    drop = 1;
                } else if (ci_starts_with(line, llen, "content-length:")) {
                    content_len = strtoll(line + 15, NULL, 10);
                    if (content_len < 0) content_len = 0;
                } else if (ci_starts_with(line, llen, "transfer-encoding:")) {
                    for (size_t k = 18; k + 7 <= llen; k++) {
                        if (ci_starts_with(line + k, llen - k, "chunked")) { is_chunked = 1; break; }
                    }
                }
            }
            if (!drop && ho + llen + 2 < sizeof(hdr_out) - 512) {
                memcpy(hdr_out + ho, line, llen);
                ho += llen;
                hdr_out[ho++] = '\r'; hdr_out[ho++] = '\n';
            }
            first_line = 0;
            if (le >= head_len) break;
            lp = le + 2;
        }
        if (peer_cn[0]) {
            ho += (size_t)snprintf(hdr_out + ho, sizeof(hdr_out) - ho,
                "X-K3s-Client-CN: %s\r\nX-K3s-Client-Org: %s\r\nX-K3s-TLS-Secret: %s\r\n",
                peer_cn, peer_org, srv->internal_secret);
        }
        hdr_out[ho++] = '\r'; hdr_out[ho++] = '\n';
        if (fd_write_all(bfd, (const uint8_t *)hdr_out, ho) != 0) goto cleanup;

        /* Shift remaining bytes after headers */
        size_t rem = rlen - body_off;
        if (rem > 0) memmove(rbuf, rbuf + body_off, rem);
        rlen = rem;

        if (is_chunked) {
            /* Forward chunked body cleanly until terminating 0\r\n\r\n */
            for (;;) {
                /* find chunk size line */
                uint8_t *crlf = NULL;
                while (!crlf) {
                    for (size_t i = 0; i + 1 < rlen; i++) {
                        if (rbuf[i] == '\r' && rbuf[i+1] == '\n') { crlf = rbuf + i; break; }
                    }
                    if (crlf) break;
                    int n = g_ssl.SSL_read(ssl, rbuf + rlen, (int)(rcap - rlen));
                    if (n <= 0) goto cleanup;
                    rlen += (size_t)n;
                }
                size_t line_sz = (size_t)(crlf - rbuf) + 2;
                unsigned long csz = strtoul((const char *)rbuf, NULL, 16);
                size_t need = line_sz + csz + 2;
                while (rlen < need) {
                    if (need > rcap) {
                        rcap = need + 4096;
                        uint8_t *nb = (uint8_t *)realloc(rbuf, rcap);
                        if (!nb) goto cleanup;
                        rbuf = nb;
                    }
                    int n = g_ssl.SSL_read(ssl, rbuf + rlen, (int)(rcap - rlen));
                    if (n <= 0) goto cleanup;
                    rlen += (size_t)n;
                }
                if (fd_write_all(bfd, rbuf, need) != 0) goto cleanup;
                rlen -= need;
                if (rlen > 0) memmove(rbuf, rbuf + need, rlen);
                if (csz == 0) break;
            }
        } else if (content_len > 0) {
            long long left = content_len;
            if (rlen > 0) {
                size_t send_n = ((long long)rlen < left) ? rlen : (size_t)left;
                if (fd_write_all(bfd, rbuf, send_n) != 0) goto cleanup;
                rlen -= send_n;
                if (rlen > 0) memmove(rbuf, rbuf + send_n, rlen);
                left -= (long long)send_n;
            }
            while (left > 0) {
                int want = (left > (long long)rcap) ? (int)rcap : (int)left;
                int n = g_ssl.SSL_read(ssl, rbuf, want);
                if (n <= 0) goto cleanup;
                if (fd_write_all(bfd, rbuf, (size_t)n) != 0) goto cleanup;
                left -= n;
            }
        }
    }

cleanup:
    free(rbuf);
    shutdown(bfd, SHUT_WR);
    if (has_down) pthread_join(down_tid, NULL);
    close(bfd);
    g_ssl.SSL_shutdown(ssl);
    g_ssl.SSL_free(ssl);
    close(cfd);
    return NULL;
}

static void *tls_accept_loop(void *arg) {
    K3sTlsServer *srv = (K3sTlsServer *)arg;
    while (!g_shutdown_flag) {
        struct sockaddr_in caddr;
        socklen_t clen = sizeof(caddr);
        int cfd = accept(srv->listen_fd, (struct sockaddr *)&caddr, &clen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        K3sTlsConnArg *ca = (K3sTlsConnArg *)malloc(sizeof(K3sTlsConnArg));
        if (!ca) { close(cfd); continue; }
        ca->client_fd = cfd;
        ca->srv = srv;
        pthread_t tid;
        if (pthread_create(&tid, NULL, handle_tls_conn, ca) == 0) {
            pthread_detach(tid);
        } else {
            free(ca);
            close(cfd);
        }
    }
    return NULL;
}

int32_t k3s_tls_server_start(int32_t tls_port, int32_t backend_port,
                             k_sl_u8 ca_crt_sl, k_sl_u8 srv_crt_sl, k_sl_u8 srv_key_sl,
                             k_sl_u8 internal_secret_sl) {
    if (load_openssl() != 0) return -1;

    char ca_sb[512], crt_sb[512], key_sb[512], sec_sb[128];
    int ca_h = 0, crt_h = 0, key_h = 0, sec_h = 0;
    char *ca_crt = k_cstr(ca_crt_sl, ca_sb, sizeof(ca_sb), &ca_h);
    char *srv_crt = k_cstr(srv_crt_sl, crt_sb, sizeof(crt_sb), &crt_h);
    char *srv_key = k_cstr(srv_key_sl, key_sb, sizeof(key_sb), &key_h);
    char *secret = k_cstr(internal_secret_sl, sec_sb, sizeof(sec_sb), &sec_h);

    SSL_CTX *ctx = g_ssl.SSL_CTX_new(g_ssl.TLS_server_method());
    int rc = 0;
    if (!ctx) { rc = -2; goto out; }
    if (g_ssl.SSL_CTX_use_certificate_chain_file(ctx, srv_crt) != 1) { rc = -3; goto out; }
    if (g_ssl.SSL_CTX_use_PrivateKey_file(ctx, srv_key, K3S_SSL_FILETYPE_PEM) != 1) { rc = -4; goto out; }
    if (ca_crt && *ca_crt) {
        if (g_ssl.SSL_CTX_load_verify_locations(ctx, ca_crt, NULL) == 1) {
            /* Request optional client cert: valid CA-signed cert authenticates via mTLS,
             * while Bearer-token clients without a client cert continue cleanly! */
            g_ssl.SSL_CTX_set_verify(ctx, K3S_SSL_VERIFY_PEER, NULL);
        }
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { rc = -5; goto out; }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)tls_port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 128) != 0) {
        close(fd);
        rc = -6;
        goto out;
    }

    K3sTlsServer *srv = (K3sTlsServer *)calloc(1, sizeof(K3sTlsServer));
    srv->listen_fd = fd;
    srv->backend_port = backend_port;
    srv->ctx = ctx;
    if (secret) strncpy(srv->internal_secret, secret, sizeof(srv->internal_secret) - 1);

    pthread_t tid;
    if (pthread_create(&tid, NULL, tls_accept_loop, srv) != 0) {
        close(fd); free(srv); rc = -7; goto out;
    }
    pthread_detach(tid);
    ctx = NULL; /* owned by srv */

out:
    if (ctx) g_ssl.SSL_CTX_free(ctx);
    if (ca_h) free(ca_crt);
    if (crt_h) free(srv_crt);
    if (key_h) free(srv_key);
    if (sec_h) free(secret);
    return rc;
}

/* =========================================================================
 * 5. Native Verified OpenSSL 3 HTTPS Client (for Multi-Node `k3s agent`)
 * ========================================================================= */

int32_t k3s_https_request(k_sl_u8 host_sl, int32_t port, k_sl_u8 ca_crt_sl,
                          k_sl_u8 method_sl, k_sl_u8 path_sl, k_sl_u8 bearer_sl,
                          k_sl_u8 body_sl, k_rref resp_out) {
    if (load_openssl() != 0) return -1;
    char host_sb[128], ca_sb[512], meth_sb[16], path_sb[512], tok_sb[256];
    int hh=0, ch=0, mh=0, ph=0, th=0;
    char *host = k_cstr(host_sl, host_sb, sizeof(host_sb), &hh);
    char *ca_crt = k_cstr(ca_crt_sl, ca_sb, sizeof(ca_sb), &ch);
    char *method = k_cstr(method_sl, meth_sb, sizeof(meth_sb), &mh);
    char *path = k_cstr(path_sl, path_sb, sizeof(path_sb), &ph);
    char *tok = k_cstr(bearer_sl, tok_sb, sizeof(tok_sb), &th);

    int status_code = -1;
    SSL_CTX *ctx = g_ssl.SSL_CTX_new(g_ssl.TLS_client_method());
    SSL *ssl = NULL;
    int fd = -1;
    if (!ctx) goto done;
    if (ca_crt && *ca_crt) {
        if (g_ssl.SSL_CTX_load_verify_locations(ctx, ca_crt, NULL) != 1) goto done;
        g_ssl.SSL_CTX_set_verify(ctx, K3S_SSL_VERIFY_PEER, NULL);
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) goto done;
    struct timeval tv = { 10, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, (host && *host) ? host : "127.0.0.1", &addr.sin_addr) != 1) {
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) goto done;

    ssl = g_ssl.SSL_new(ctx);
    g_ssl.SSL_set_fd(ssl, fd);
    if (g_ssl.SSL_connect(ssl) != 1) goto done;

    char req_hdr[2048];
    int hlen = snprintf(req_hdr, sizeof(req_hdr),
        "%s %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: %lld\r\n",
        method, path, host, port, (long long)(body_sl.len > 0 ? body_sl.len : 0));
    if (tok && *tok) {
        hlen += snprintf(req_hdr + hlen, sizeof(req_hdr) - (size_t)hlen, "Authorization: Bearer %s\r\n", tok);
    }
    hlen += snprintf(req_hdr + hlen, sizeof(req_hdr) - (size_t)hlen, "\r\n");

    if (ssl_write_all(ssl, (const uint8_t *)req_hdr, (size_t)hlen) != 0) goto done;
    if (body_sl.len > 0 && body_sl.data) {
        if (ssl_write_all(ssl, body_sl.data, (size_t)body_sl.len) != 0) goto done;
    }

    size_t cap = 16384, len = 0;
    uint8_t *raw = (uint8_t *)malloc(cap);
    if (!raw) goto done;
    uint8_t *sep = NULL;
    long long expected_total = -1;
    for (;;) {
        if (len + 4096 > cap) {
            if (cap >= 4 * 1024 * 1024) break;
            cap *= 2;
            uint8_t *nb = (uint8_t *)realloc(raw, cap);
            if (!nb) break;
            raw = nb;
            sep = NULL;
        }
        int n = g_ssl.SSL_read(ssl, raw + len, (int)(cap - len));
        if (n <= 0) break;
        len += (size_t)n;
        if (!sep) {
            for (size_t i = 0; i + 3 < len; i++) {
                if (raw[i] == '\r' && raw[i+1] == '\n' && raw[i+2] == '\r' && raw[i+3] == '\n') {
                    sep = raw + i;
                    size_t hlen_r = (size_t)(sep - raw);
                    size_t lp = 0;
                    while (lp < hlen_r) {
                        size_t le = lp;
                        while (le < hlen_r && raw[le] != '\r') le++;
                        if (ci_starts_with((const char *)(raw + lp), le - lp, "content-length:")) {
                            long long cl = strtoll((const char *)(raw + lp + 15), NULL, 10);
                            if (cl >= 0) expected_total = (long long)(hlen_r + 4) + cl;
                        }
                        lp = le + 2;
                    }
                    break;
                }
            }
        }
        if (expected_total >= 0 && (long long)len >= expected_total) break;
    }

    /* Parse HTTP status + body */
    if (!sep) {
        for (size_t i = 0; i + 3 < len; i++) {
            if (raw[i] == '\r' && raw[i+1] == '\n' && raw[i+2] == '\r' && raw[i+3] == '\n') {
                sep = raw + i;
                break;
            }
        }
    }
    if (sep && len > 12) {
        const char *sp = strchr((const char *)raw, ' ');
        if (sp) status_code = atoi(sp + 1);
        size_t boff = (size_t)(sep - raw) + 4;
        if (boff < len) {
            k_bld_append(resp_out, raw + boff, (int64_t)(len - boff));
        }
    }
    free(raw);

done:
    if (ssl) { g_ssl.SSL_shutdown(ssl); g_ssl.SSL_free(ssl); }
    if (fd >= 0) close(fd);
    if (ctx) g_ssl.SSL_CTX_free(ctx);
    if (hh) free(host); if (ch) free(ca_crt); if (mh) free(method); if (ph) free(path); if (th) free(tok);
    return status_code;
}

/* =========================================================================
 * 6. Built-in RFC 1035 UDP DNS Server (`<svc>.<ns>.svc.cluster.local`)
 * ========================================================================= */

typedef struct {
    int sock_fd;
    char db_path[512];
} K3sDnsArg;

static int lookup_svc_ip(const char *db_path, const char *ns, const char *name, char *ip_out, size_t cap) {
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return 0;
    }
    sqlite3_busy_timeout(db, 1000);
    sqlite3_stmt *st = NULL;
    int found = 0;
    if (sqlite3_prepare_v2(db, "SELECT cluster_ip FROM k3s_services WHERE namespace = ? AND name = ?", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, ns, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, name, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char *txt = sqlite3_column_text(st, 0);
            if (txt) { strncpy(ip_out, (const char *)txt, cap - 1); ip_out[cap - 1] = '\0'; found = 1; }
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return found;
}

static void *dns_loop(void *arg) {
    K3sDnsArg *a = (K3sDnsArg *)arg;
    uint8_t pkt[512];
    while (!g_shutdown_flag) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        ssize_t n = recvfrom(a->sock_fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&cli, &clen);
        if (n < 17) continue;

        /* Decode QNAME labels starting at byte 12 */
        char labels[8][64];
        int lcnt = 0;
        size_t pos = 12;
        while (pos < (size_t)n && pkt[pos] != 0 && lcnt < 8) {
            uint8_t llen = pkt[pos++];
            if (llen >= 64 || pos + llen > (size_t)n) break;
            memcpy(labels[lcnt], pkt + pos, llen);
            labels[lcnt][llen] = '\0';
            for (int k = 0; k < llen; k++) labels[lcnt][k] = (char)tolower((unsigned char)labels[lcnt][k]);
            lcnt++;
            pos += llen;
        }
        if (pos + 5 > (size_t)n) continue;
        size_t qend = pos + 5; /* 0x00 + QTYPE(2) + QCLASS(2) */

        char ip_str[64] = {0};
        int found = 0;
        if (lcnt >= 2) {
            /* Accept <svc>.<ns>.svc.cluster.local or <svc>.<ns> */
            found = lookup_svc_ip(a->db_path, labels[1], labels[0], ip_str, sizeof(ip_str));
        } else if (lcnt == 1 && strcmp(labels[0], "kubernetes") == 0) {
            found = lookup_svc_ip(a->db_path, "default", "kubernetes", ip_str, sizeof(ip_str));
        }

        uint8_t resp[512];
        memcpy(resp, pkt, qend);
        resp[2] = 0x81; /* QR=1, AA=0, RD=1 */
        resp[3] = found ? 0x80 : 0x83; /* RA=1, NOERROR(0) or NXDOMAIN(3) */
        resp[6] = 0; resp[7] = found ? 1 : 0; /* ANCOUNT */
        resp[8] = 0; resp[9] = 0; resp[10] = 0; resp[11] = 0;
        size_t rlen = qend;
        if (found) {
            struct in_addr ina;
            if (inet_pton(AF_INET, ip_str, &ina) == 1 && rlen + 16 <= sizeof(resp)) {
                resp[rlen++] = 0xC0; resp[rlen++] = 0x0C; /* pointer to QNAME */
                resp[rlen++] = 0x00; resp[rlen++] = 0x01; /* TYPE A */
                resp[rlen++] = 0x00; resp[rlen++] = 0x01; /* CLASS IN */
                resp[rlen++] = 0; resp[rlen++] = 0; resp[rlen++] = 0; resp[rlen++] = 30; /* TTL 30s */
                resp[rlen++] = 0x00; resp[rlen++] = 0x04; /* RDLENGTH 4 */
                memcpy(resp + rlen, &ina.s_addr, 4);
                rlen += 4;
            }
        }
        sendto(a->sock_fd, resp, rlen, 0, (struct sockaddr *)&cli, clen);
    }
    close(a->sock_fd);
    free(a);
    return NULL;
}

int32_t k3s_dns_server_start(int32_t udp_port, k_sl_u8 db_path_sl) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)udp_port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -2;
    }
    K3sDnsArg *a = (K3sDnsArg *)calloc(1, sizeof(K3sDnsArg));
    a->sock_fd = fd;
    size_t n = (db_path_sl.len > 0 && db_path_sl.data) ? (size_t)db_path_sl.len : 0;
    if (n >= sizeof(a->db_path)) n = sizeof(a->db_path) - 1;
    memcpy(a->db_path, db_path_sl.data, n);
    pthread_t tid;
    if (pthread_create(&tid, NULL, dns_loop, a) != 0) {
        close(fd); free(a); return -3;
    }
    pthread_detach(tid);
    return 0;
}

/* =========================================================================
 * 7. Built-in L7 HTTP Ingress Reverse Proxy (`k3s_ingresses` -> live Pods)
 * ========================================================================= */

typedef struct {
    int sock_fd;
    char db_path[512];
} K3sIngressArg;

static int resolve_ingress_backend(const char *db_path, const char *host, const char *req_path,
                                   char *pod_ip_out, size_t ip_cap, int *port_out) {
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return 0;
    }
    sqlite3_busy_timeout(db, 1000);
    sqlite3_stmt *st = NULL;
    char ns[64] = {0}, svc[64] = {0};
    int svc_port = 80;
    int matched = 0;
    size_t best_plen = 0;

    if (sqlite3_prepare_v2(db, "SELECT namespace, host, path_prefix, service_name, service_port FROM k3s_ingresses", -1, &st, NULL) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const char *r_ns = (const char *)sqlite3_column_text(st, 0);
            const char *r_host = (const char *)sqlite3_column_text(st, 1);
            const char *r_path = (const char *)sqlite3_column_text(st, 2);
            const char *r_svc = (const char *)sqlite3_column_text(st, 3);
            int r_port = sqlite3_column_int(st, 4);
            if (!r_ns || !r_svc) continue;
            if (r_host && *r_host && strcmp(r_host, "*") != 0 && strcmp(r_host, host) != 0) continue;
            size_t plen = r_path ? strlen(r_path) : 0;
            if (plen > 0 && strncmp(req_path, r_path, plen) != 0) continue;
            if (!matched || plen >= best_plen) {
                strncpy(ns, r_ns, sizeof(ns) - 1);
                strncpy(svc, r_svc, sizeof(svc) - 1);
                svc_port = r_port > 0 ? r_port : 80;
                best_plen = plen;
                matched = 1;
            }
        }
        sqlite3_finalize(st);
    }
    if (!matched) { sqlite3_close(db); return 0; }

    /* Look up first ready endpoint IP in k3s_endpoints (addresses_json: [{"ip":"..."}]) */
    int found_ip = 0;
    if (sqlite3_prepare_v2(db, "SELECT addresses_json, port FROM k3s_endpoints WHERE namespace = ? AND name = ?", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, ns, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, svc, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const char *aj = (const char *)sqlite3_column_text(st, 0);
            int ep_port = sqlite3_column_int(st, 1);
            if (ep_port > 0) svc_port = ep_port;
            if (aj) {
                const char *p = strstr(aj, "\"ip\":\"");
                if (p) {
                    p += 6;
                    const char *q = strchr(p, '"');
                    if (q && (size_t)(q - p) < ip_cap) {
                        memcpy(pod_ip_out, p, (size_t)(q - p));
                        pod_ip_out[q - p] = '\0';
                        found_ip = 1;
                    }
                }
            }
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    *port_out = svc_port;
    return found_ip;
}

static void handle_ingress_client(int cfd, const char *db_path) {
    char req[8192];
    struct timeval tv = { 5, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
    if (n <= 0) { close(cfd); return; }
    req[n] = '\0';

    char method[16] = {0}, path[512] = {0}, host[256] = {0};
    sscanf(req, "%15s %511s", method, path);
    const char *hp = req;
    while ((hp = strstr(hp, "\r\n")) != NULL) {
        hp += 2;
        if (ci_starts_with(hp, 5, "host:")) {
            hp += 5;
            while (*hp == ' ' || *hp == '\t') hp++;
            size_t i = 0;
            while (hp[i] && hp[i] != '\r' && hp[i] != '\n' && hp[i] != ':' && i < sizeof(host) - 1) {
                host[i] = (char)tolower((unsigned char)hp[i]);
                i++;
            }
            host[i] = '\0';
            break;
        }
    }

    char pod_ip[64] = {0};
    int pod_port = 80;
    if (!resolve_ingress_backend(db_path, host, path, pod_ip, sizeof(pod_ip), &pod_port)) {
        const char *r404 = "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 27\r\nConnection: close\r\n\r\nk3s ingress: no route/pod\n";
        send(cfd, r404, strlen(r404), 0);
        close(cfd);
        return;
    }

    int ufd = socket(AF_INET, SOCK_STREAM, 0);
    if (ufd < 0) { close(cfd); return; }
    setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(ufd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in uaddr;
    memset(&uaddr, 0, sizeof(uaddr));
    uaddr.sin_family = AF_INET;
    uaddr.sin_port = htons((uint16_t)pod_port);
    inet_pton(AF_INET, pod_ip, &uaddr.sin_addr);
    if (connect(ufd, (struct sockaddr *)&uaddr, sizeof(uaddr)) != 0) {
        const char *r502 = "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 28\r\nConnection: close\r\n\r\nk3s ingress: upstream error\n";
        send(cfd, r502, strlen(r502), 0);
        close(ufd); close(cfd);
        return;
    }
    send(ufd, req, (size_t)n, 0);
    uint8_t buf[8192];
    ssize_t r;
    while ((r = recv(ufd, buf, sizeof(buf), 0)) > 0) {
        if (fd_write_all(cfd, buf, (size_t)r) != 0) break;
    }
    close(ufd);
    close(cfd);
}

static void *ingress_loop(void *arg) {
    K3sIngressArg *a = (K3sIngressArg *)arg;
    while (!g_shutdown_flag) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        int cfd = accept(a->sock_fd, (struct sockaddr *)&cli, &clen);
        if (cfd < 0) { if (errno == EINTR) continue; break; }
        handle_ingress_client(cfd, a->db_path);
    }
    close(a->sock_fd);
    free(a);
    return NULL;
}

int32_t k3s_ingress_server_start(int32_t http_port, k_sl_u8 db_path_sl) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)http_port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 64) != 0) {
        close(fd);
        return -2;
    }
    K3sIngressArg *a = (K3sIngressArg *)calloc(1, sizeof(K3sIngressArg));
    a->sock_fd = fd;
    size_t n = (db_path_sl.len > 0 && db_path_sl.data) ? (size_t)db_path_sl.len : 0;
    if (n >= sizeof(a->db_path)) n = sizeof(a->db_path) - 1;
    memcpy(a->db_path, db_path_sl.data, n);
    pthread_t tid;
    if (pthread_create(&tid, NULL, ingress_loop, a) != 0) {
        close(fd); free(a); return -3;
    }
    pthread_detach(tid);
    return 0;
}

/* =========================================================================
 * 8. Atomic SQLite Online Backup (`k3s etcd-snapshot save|restore`)
 * ========================================================================= */

int32_t k3s_sqlite_snapshot(k_sl_u8 src_db_sl, k_sl_u8 dst_file_sl) {
    char s_sb[512], d_sb[512]; int sh=0, dh=0;
    char *src = k_cstr(src_db_sl, s_sb, sizeof(s_sb), &sh);
    char *dst = k_cstr(dst_file_sl, d_sb, sizeof(d_sb), &dh);
    sqlite3 *s_db = NULL, *d_db = NULL;
    int rc = -1;
    if (sqlite3_open_v2(src, &s_db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
        if (s_db) { sqlite3_close(s_db); s_db = NULL; }
        if (sqlite3_open_v2(src, &s_db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) goto out;
    }
    sqlite3_busy_timeout(s_db, 5000);
    unlink(dst);
    if (sqlite3_open(dst, &d_db) != SQLITE_OK) goto out;
    sqlite3_busy_timeout(d_db, 5000);
    sqlite3_backup *bk = sqlite3_backup_init(d_db, "main", s_db, "main");
    if (!bk) goto out;
    int step_rc = SQLITE_OK;
    do {
        step_rc = sqlite3_backup_step(bk, 128);
        if (step_rc == SQLITE_BUSY || step_rc == SQLITE_LOCKED) {
            usleep(10000);
        }
    } while (step_rc == SQLITE_OK || step_rc == SQLITE_BUSY || step_rc == SQLITE_LOCKED);
    int fin_rc = sqlite3_backup_finish(bk);
    if (step_rc == SQLITE_DONE && fin_rc == SQLITE_OK) rc = 0;
out:
    if (d_db) sqlite3_close(d_db);
    if (s_db) sqlite3_close(s_db);
    if (sh) free(src); if (dh) free(dst);
    return rc;
}
