// tailscale-nx MITM test: runs the socket-virtualization suite
// (native/interpose/vsock_test.c) as ordinary homebrew, so its plain BSD
// socket calls go through the sysmodule's bsd:u MITM. Output goes to nxlink.
//
//   nxlink -s mitm-test.nro <tailnet peer ip> [<non-tailnet ip:port>]
//
// The peer needs TCP+UDP echo on port 7 (tools/echo-server.py).
//
//   nxlink -s mitm-test.nro tls <ip:port> [<ip:port> ...]
//
// instead does an HTTPS GET through the console's ssl service at each
// address (certificates not checked): a tunnel address checks the
// sysmodule's ssl hand-off bridge, one outside it that nothing broke.
// tools/tls-server.py serves it.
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

// One GET through the ssl service; 0 on a reply that looks like HTTP.
static int tls_get(const char *target) {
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
    if (R_FAILED(r = sslContextCreateConnection(&ctx, &conn))) {
        printf("FAIL tls %s: connection 0x%x\n", target, r);
        goto out_ctx;
    }
    sslConnectionSetOption(&conn, SslOptionType_DoNotCloseSocket, true);
    if (socketSslConnectionSetSocketDescriptor(&conn, fd) == -1 && errno != ENOENT) {
        printf("FAIL tls %s: hand the socket to TLS (errno %d)\n", target, errno);
        goto out_conn;
    }
    sslConnectionSetVerifyOption(&conn, 0);
    sslConnectionSetIoMode(&conn, SslIoMode_Blocking);
    if (R_FAILED(r = sslConnectionDoHandshake(&conn, NULL, NULL, NULL, 0))) {
        printf("FAIL tls %s: handshake 0x%x\n", target, r);
        goto out_conn;
    }
    // 100 KB back: many rounds of the bridge's 4 KB buffers.
    static const char req[] = "GET /?size=100000 HTTP/1.0\r\nHost: test\r\n\r\n";
    u32 n = 0;
    if (R_FAILED(r = sslConnectionWrite(&conn, req, sizeof req - 1, &n))) {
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
    if (strncmp(buf, "HTTP/1.", 7) == 0 && got > 100000) {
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

int main(int argc, char **argv) {
    socketInitializeDefault();
    nxlinkStdio();
    printf("tailscale-nx MITM test\n");
    int rc = 2;
    if (argc >= 3 && strcmp(argv[1], "tls") == 0) {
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
        printf("usage: nxlink -s mitm-test.nro <tailnet peer ip> [<ip:port>]\n"
               "       nxlink -s mitm-test.nro tls <ip:port> [<ip:port> ...]\n");
    }
    printf("exit %d\n", rc);
    socketExit();
    return rc;
}
