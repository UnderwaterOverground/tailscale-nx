// tailscale-nx MITM test: runs the socket-virtualization suite
// (native/interpose/vsock_test.c) as ordinary homebrew, so its plain BSD
// socket calls go through the sysmodule's bsd:u MITM. Output goes to nxlink.
//
//   nxlink -s mitm-test.nro <tailnet peer ip> [<non-tailnet ip:port>]
//
// The peer needs TCP+UDP echo on port 7 (tools/echo-server.py).
//
// "bsds" as the first argument, before any of the modes here, opens the
// system socket service (bsd:s) instead, as homebrew using libnx's
// BsdServiceType_System does: the same tests then go through the
// sysmodule's bsd:s MITM.
//
//   nxlink -s mitm-test.nro [bsds] lowport <ip> <port> <local port>
//
// connects from a chosen local port (below 1024 needs bsds) and holds the
// connection for 3 s: the peer (`nc -lv <port>`) shows the port it came from.
//
//   nxlink -s mitm-test.nro tls <ip:port> [<ip:port> ...]
//
// instead does an HTTPS GET through the console's ssl service at each
// address: a tunnel address checks the
// sysmodule's ssl hand-off bridge, one outside it that nothing broke.
// tools/tls-server.py serves it; with its cert.pem copied to
// sdmc:/switch/mitm-test-ca.pem the handshake verifies it (host name
// "test"), otherwise verification is off.
//
//   nxlink -s mitm-test.nro tlshold <ip:port> <n> <seconds>
//
// holds n TLS reads open for that long at once (the server's ?delay), and
// meanwhile times opening the ssl service twice and a call on each: while
// every one of the sysmodule's ssl threads waits on a read, a new session
// waits for one to come free. It also times a new bsd:s session then: sm
// holds those back while a session of the sysmodule's waits to be accepted.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <switch.h>

#define main vsock_test_main
#include "vsock_test.c"
#undef main

// sdmc:/switch/mitm-test-ca.pem: tls-server.py's certificate (PEM).
static char g_ca[8192];
static u32 g_ca_len;

static bool load_ca(void) {
    if (g_ca_len) return true;
    FILE *f = fopen("sdmc:/switch/mitm-test-ca.pem", "rb");
    if (!f) return false;
    const size_t n = fread(g_ca, 1, sizeof g_ca, f);
    fclose(f);
    g_ca_len = n < sizeof g_ca ? (u32)n : 0;
    return g_ca_len != 0;
}

// One GET of path through the ssl service; 0 on a reply that looks like
// HTTP with more than min bytes.
static int tls_get_path(const char *target, const char *path, size_t min) {
    char ip[64];
    snprintf(ip, sizeof ip, "%s", target);
    char *colon = strrchr(ip, ':');
    if (!colon) {
        printf("FAIL tls %s: want ip:port\n", target);
        return 1;
    }
    *colon = 0;
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)atoi(colon + 1));
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1) {
        printf("FAIL tls %s: bad address\n", target);
        return 1;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        printf("FAIL tls %s: connect (errno %d)\n", target, errno);
        if (fd >= 0) close(fd);
        return 1;
    }

    int rc = 1;
    SslContext ctx = {0};
    SslConnection conn = {0};
    Result r;
    if (R_FAILED(r = sslCreateContext(&ctx, SslVersion_Auto))) {
        printf("FAIL tls %s: context 0x%x\n", target, r);
        close(fd);
        return 1;
    }
    // The server's (self-signed) certificate, if it's on the SD card, so
    // the handshake verifies it; without it, verification is turned off.
    const bool trust = load_ca() && R_SUCCEEDED(sslContextImportServerPki(&ctx, g_ca, g_ca_len, SslCertificateFormat_Pem, NULL));
    if (R_FAILED(r = sslContextCreateConnection(&ctx, &conn))) {
        printf("FAIL tls %s: connection 0x%x\n", target, r);
        goto out_ctx;
    }
    sslConnectionSetOption(&conn, SslOptionType_DoNotCloseSocket, true);
    if (socketSslConnectionSetSocketDescriptor(&conn, fd) == -1 && errno != ENOENT) {
        printf("FAIL tls %s: hand the socket to TLS (errno %d)\n", target, errno);
        goto out_conn;
    }
    if (trust) {
        sslConnectionSetHostName(&conn, "test", 4);
        r = sslConnectionSetVerifyOption(&conn, SslVerifyOption_PeerCa | SslVerifyOption_HostName);
    } else {
        r = sslConnectionSetVerifyOption(&conn, 0);
    }
    if (R_FAILED(r)) printf("     tls %s: verify option 0x%x\n", target, r);
    sslConnectionSetIoMode(&conn, SslIoMode_Blocking);
    if (R_FAILED(r = sslConnectionDoHandshake(&conn, NULL, NULL, NULL, 0))) {
        const Result verr = sslConnectionGetVerifyCertError(&conn);
        printf("FAIL tls %s: handshake 0x%x (certificate %s, verify error 0x%x)\n", target, r, trust ? "trusted" : "unchecked", verr);
        goto out_conn;
    }
    char req[160];
    const int req_len = snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: test\r\n\r\n", path);
    u32 n = 0;
    if (R_FAILED(r = sslConnectionWrite(&conn, req, (u32)req_len, &n))) {
        printf("FAIL tls %s: write 0x%x\n", target, r);
        goto out_conn;
    }
    char buf[2048], chunk[4096];
    size_t got = 0, kept = 0;
    for (;;) {
        n = 0;
        r = sslConnectionRead(&conn, chunk, sizeof chunk, &n);
        if (R_FAILED(r) || n == 0) break;
        const size_t take = n < sizeof buf - 1 - kept ? n : sizeof buf - 1 - kept;
        memcpy(buf + kept, chunk, take);
        kept += take;
        got += n;
    }
    buf[kept] = 0;
    char *eol = strpbrk(buf, "\r\n");
    if (eol) *eol = 0;
    if (strncmp(buf, "HTTP/1.", 7) == 0 && got > min) {
        printf("PASS tls %s: %s (%zu bytes)\n", target, buf, got);
        rc = 0;
    } else {
        printf("FAIL tls %s: reply \"%.60s\" (%zu bytes, last 0x%x)\n", target, buf, got, r);
    }
out_conn:
    sslConnectionClose(&conn);
out_ctx:
    sslContextClose(&ctx);
    close(fd);
    return rc;
}

// 100 KB back: many rounds of the bridge's 4 KB buffers.
static int tls_get(const char *target) { return tls_get_path(target, "/?size=100000", 100000); }

static u64 now_ms(void) { return armTicksToNs(armGetSystemTick()) / 1000000; }

typedef struct {
    const char *target;
    char path[64];
    int rc;
    u64 ms;
} TlsJob;

static void tls_job(void *arg) {
    TlsJob *j = arg;
    const u64 t0 = now_ms();
    j->rc = tls_get_path(j->target, j->path, 1000);
    j->ms = now_ms() - t0;
}

// Opens the ssl service and makes one call on it (SetInterfaceVersion), each
// timed; 0 if both worked.
static int ssl_open_timed(const char *what) {
    Service s;
    u64 t0 = now_ms();
    Result r = smGetService(&s, "ssl");
    const u64 open_ms = now_ms() - t0;
    if (R_FAILED(r)) {
        printf("FAIL tlshold: %s: open 0x%x after %lu ms\n", what, r, open_ms);
        return 1;
    }
    t0 = now_ms();
    const u32 version = 0x3;
    r = serviceDispatchIn(&s, 5, version);
    const u64 call_ms = now_ms() - t0;
    printf("     tlshold: %s: open %lu ms, first call %lu ms (0x%x)\n", what, open_ms, call_ms, r);
    serviceClose(&s);
    return 0;
}

static void open_other(void *arg) {
    (void)arg;
    svcSleepThread(2000000000ULL);
    Service other;
    const u64 t0 = now_ms();
    const Result r = smGetService(&other, "set");
    printf("     tlshold: opening \"set\" 2 s into the ssl open: %lu ms (0x%x)\n", now_ms() - t0, r);
    if (R_SUCCEEDED(r)) serviceClose(&other);
}

static int tls_hold(const char *target, int n, int secs) {
    enum { MaxJobs = 8 };
    if (n < 1 || n > MaxJobs || secs < 1) {
        printf("FAIL tlshold: want 1-%d reads and a delay\n", MaxJobs);
        return 1;
    }
    static TlsJob jobs[MaxJobs];
    static Thread threads[MaxJobs];
    int started = 0, rc = 0;
    for (int i = 0; i < n; i++) {
        jobs[i].target = target;
        snprintf(jobs[i].path, sizeof jobs[i].path, "/?size=1000&delay=%d", secs);
        jobs[i].rc = 1;
        jobs[i].ms = 0;
        if (R_FAILED(threadCreate(&threads[i], tls_job, &jobs[i], NULL, 0x8000, 0x2C, -2)) || R_FAILED(threadStart(&threads[i]))) {
            printf("FAIL tlshold: thread %d\n", i);
            rc = 1;
            break;
        }
        started++;
    }
    svcSleepThread(3000000000ULL);  // the reads are waiting on the server by now
    const u64 t0 = now_ms();
    // Meanwhile another service, opened while the ssl open below waits: tells
    // a stalled sm from waiting ssl lookups.
    Thread probe;
    const bool probing = R_SUCCEEDED(threadCreate(&probe, open_other, NULL, NULL, 0x4000, 0x2C, -2)) && R_SUCCEEDED(threadStart(&probe));
    {
        Service bsd;
        const u64 b0 = now_ms();
        const Result r = smGetService(&bsd, "bsd:s");
        printf("     tlshold: opening \"bsd:s\" during the hold: %lu ms (0x%x)\n", now_ms() - b0, r);
        if (R_SUCCEEDED(r)) serviceClose(&bsd);
    }
    rc |= ssl_open_timed("first open during the hold");
    rc |= ssl_open_timed("second open during the hold");
    printf("     tlshold: both opens done %lu ms into the hold (+3 s)\n", now_ms() - t0);
    if (probing) {
        threadWaitForExit(&probe);
        threadClose(&probe);
    }
    for (int i = 0; i < started; i++) {
        threadWaitForExit(&threads[i]);
        threadClose(&threads[i]);
        printf("     tlshold: read %d %s after %lu ms\n", i, jobs[i].rc == 0 ? "ok" : "FAILED", jobs[i].ms);
        rc |= jobs[i].rc;
    }
    rc |= ssl_open_timed("open after the hold");
    rc |= tls_get(target);
    printf("%s tlshold %s: %d reads of %d s\n", rc == 0 ? "PASS" : "FAIL", target, n, secs);
    return rc;
}

// Connects to ip:port from local_port and holds the connection briefly.
static int low_port(const char *ip, int port, int local_port) {
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons(local_port)};
    struct sockaddr_in remote = {.sin_family = AF_INET, .sin_port = htons(port)};
    int rc = 1;
    if (fd < 0 || inet_pton(AF_INET, ip, &remote.sin_addr) != 1) {
        printf("FAIL lowport: socket or address\n");
    } else if (bind(fd, (struct sockaddr *)&local, sizeof local) != 0) {
        printf("FAIL lowport: bind to %d: %s\n", local_port, strerror(errno));
    } else if (connect(fd, (struct sockaddr *)&remote, sizeof remote) != 0) {
        printf("FAIL lowport: connect: %s\n", strerror(errno));
    } else {
        struct sockaddr_in self = {0};
        socklen_t len = sizeof self;
        getsockname(fd, (struct sockaddr *)&self, &len);
        printf("PASS lowport: connected to %s:%d from local port %d (asked for %d); check the peer saw the same\n", ip, port, ntohs(self.sin_port), local_port);
        rc = ntohs(self.sin_port) == local_port ? 0 : 1;
        svcSleepThread(3000000000ULL);
    }
    if (fd >= 0) close(fd);
    return rc;
}

int main(int argc, char **argv) {
    Result init;
    const bool bsds = argc >= 2 && strcmp(argv[1], "bsds") == 0;
    if (bsds) {
        SocketInitConfig conf = *socketGetDefaultInitConfig();
        conf.bsd_service_type = BsdServiceType_System;
        init = socketInitialize(&conf);
        argv[1] = argv[0];
        argv++;
        argc--;
    } else {
        init = socketInitializeDefault();
    }
    if (R_FAILED(init)) return 2;  // no sockets: nowhere to print to either
    nxlinkStdio();
    printf("tailscale-nx MITM test (%s)\n", bsds ? "bsd:s" : "bsd:u");
    int rc = 2;
    if (argc >= 5 && strcmp(argv[1], "lowport") == 0) {
        rc = low_port(argv[2], atoi(argv[3]), atoi(argv[4]));
    } else if (argc >= 5 && strcmp(argv[1], "tlshold") == 0) {
        if (R_FAILED(sslInitialize(4))) {
            printf("FAIL tlshold: no ssl service\n");
        } else {
            rc = tls_hold(argv[2], atoi(argv[3]), atoi(argv[4]));
            sslExit();
        }
    } else if (argc >= 3 && strcmp(argv[1], "tls") == 0) {
        if (R_FAILED(sslInitialize(3))) {
            printf("FAIL tls: no ssl service\n");
        } else {
            rc = 0;
            for (int i = 2; i < argc; i++) rc |= tls_get(argv[i]);
            sslExit();
        }
    } else if (argc >= 2) {
        rc = vsock_test_main(argc, argv);
    } else {
        printf("usage: nxlink -s mitm-test.nro [bsds] <tailnet peer ip> [<ip:port>]\n"
               "       nxlink -s mitm-test.nro [bsds] lowport <ip> <port> <local port>\n"
               "       nxlink -s mitm-test.nro tls <ip:port> [<ip:port> ...]\n"
               "       nxlink -s mitm-test.nro tlshold <ip:port> <n> <seconds>\n");
    }
    printf("exit %d\n", rc);
    socketExit();
    return rc;
}
