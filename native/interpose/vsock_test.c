// Exercises the socket patterns real apps (Moonlight, curl, ENet, ...) use,
// against a tailnet peer running TCP+UDP echo on port 7. Plain POSIX: run it
// under the interpose shim to test the virtualization layer.
//
//   vsock_test <tailnet peer ip> [<non-tailnet ip:port for pass-through>]
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

static struct sockaddr_in peer;
static int failures;

#define CHECK(cond, what)                                                         \
    do {                                                                          \
        if (!(cond)) {                                                            \
            printf("  FAIL: %s (errno %d: %s)\n", what, errno, strerror(errno)); \
            return 0;                                                             \
        }                                                                         \
    } while (0)

static void report(const char *name, int ok) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) failures++;
}

static int wait_fd(int fd, short ev, int ms) {
    struct pollfd p = {fd, ev, 0};
    return poll(&p, 1, ms) == 1 ? p.revents : 0;
}

static int tcp_blocking(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0, "socket");
    CHECK(connect(fd, (struct sockaddr *)&peer, sizeof peer) == 0, "connect");
    CHECK(send(fd, "hello tcp", 9, 0) == 9, "send");
    char buf[32];
    size_t got = 0;
    while (got < 9) {
        ssize_t n = recv(fd, buf + got, sizeof buf - got, 0);
        CHECK(n > 0, "recv");
        got += (size_t)n;
    }
    CHECK(memcmp(buf, "hello tcp", 9) == 0, "echo content");

    struct sockaddr_in me, them;
    socklen_t ml = sizeof me, tl = sizeof them;
    CHECK(getsockname(fd, (struct sockaddr *)&me, &ml) == 0, "getsockname");
    CHECK((ntohl(me.sin_addr.s_addr) & 0xffc00000u) == 0x64400000u, "local address is a tailnet address");
    CHECK(getpeername(fd, (struct sockaddr *)&them, &tl) == 0 && them.sin_addr.s_addr == peer.sin_addr.s_addr &&
              them.sin_port == peer.sin_port,
          "getpeername");
    close(fd);
    return 1;
}

static int tcp_nonblocking(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0, "socket");
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    int rc = connect(fd, (struct sockaddr *)&peer, sizeof peer);
    CHECK(rc == 0 || errno == EINPROGRESS, "connect returns EINPROGRESS");
    CHECK(wait_fd(fd, POLLOUT, 10000) & POLLOUT, "poll POLLOUT");
    int err = -1;
    socklen_t el = sizeof err;
    CHECK(getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0, "SO_ERROR == 0");
    CHECK(send(fd, "nonblocking", 11, 0) == 11, "send");
    char buf[32];
    size_t got = 0;
    while (got < 11) {
        CHECK(wait_fd(fd, POLLIN, 5000) & POLLIN, "poll POLLIN");
        ssize_t n = recv(fd, buf + got, sizeof buf - got, 0);
        CHECK(n > 0, "recv");
        got += (size_t)n;
    }
    CHECK(memcmp(buf, "nonblocking", 11) == 0, "echo content");
    errno = 0;
    CHECK(recv(fd, buf, sizeof buf, 0) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK), "empty recv -> EAGAIN");
    close(fd);
    return 1;
}

// Apps that check a non-blocking connect without poll (Akira asks SO_ERROR and
// getpeername in a loop): while the handshake is out, SO_ERROR is 0 and
// getpeername fails with ENOTCONN, as on Linux.
static int tcp_connect_pending(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0, "socket");
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    int rc = connect(fd, (struct sockaddr *)&peer, sizeof peer);
    CHECK(rc == 0 || errno == EINPROGRESS, "connect returns EINPROGRESS");
    int err = -1;
    socklen_t el = sizeof err;
    CHECK(getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0, "SO_ERROR == 0 while pending");
    struct sockaddr_in them;
    socklen_t tl = sizeof them;
    errno = 0;
    rc = getpeername(fd, (struct sockaddr *)&them, &tl);
    CHECK(rc < 0 ? errno == ENOTCONN : (wait_fd(fd, POLLOUT, 0) & POLLOUT) != 0,
          "getpeername while pending: ENOTCONN");
    CHECK(wait_fd(fd, POLLOUT, 10000) & POLLOUT, "poll POLLOUT");
    tl = sizeof them;
    CHECK(getpeername(fd, (struct sockaddr *)&them, &tl) == 0 && them.sin_addr.s_addr == peer.sin_addr.s_addr,
          "getpeername once connected");
    close(fd);

    // Refused: reported once through SO_ERROR, then cleared.
    struct sockaddr_in closed = peer;
    closed.sin_port = htons(1);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0, "socket");
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    rc = connect(fd, (struct sockaddr *)&closed, sizeof closed);
    CHECK(rc < 0 && errno == EINPROGRESS, "connect to a closed port returns EINPROGRESS");
    CHECK(wait_fd(fd, POLLOUT, 10000) & (POLLERR | POLLHUP), "poll reports the refusal");
    tl = sizeof them;
    errno = 0;
    CHECK(getpeername(fd, (struct sockaddr *)&them, &tl) < 0 && errno == ENOTCONN, "getpeername after refusal");
    el = sizeof err;
    CHECK(getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == ECONNREFUSED, "SO_ERROR == ECONNREFUSED");
    el = sizeof err;
    CHECK(getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0, "SO_ERROR cleared after reading");
    close(fd);
    return 1;
}

// Apps that finish a non-blocking connect by calling connect again (ftpsrv's
// active-mode data connections): EALREADY while the handshake is out, then
// EISCONN; a refused one reports ECONNREFUSED, as on Linux.
static int tcp_connect_again(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0, "socket");
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    int rc = connect(fd, (struct sockaddr *)&peer, sizeof peer);
    CHECK(rc == 0 || errno == EINPROGRESS, "connect returns EINPROGRESS");
    int done = rc == 0;
    for (int i = 0; i < 1000 && !done; i++) {
        errno = 0;
        rc = connect(fd, (struct sockaddr *)&peer, sizeof peer);
        if (rc == 0 || errno == EISCONN) {
            done = 1;
        } else {
            CHECK(errno == EALREADY, "connect again while pending: EALREADY");
            usleep(10000);
        }
    }
    CHECK(done, "connect again once connected: EISCONN");
    CHECK(send(fd, "again", 5, 0) == 5, "send");
    char buf[8];
    size_t got = 0;
    while (got < 5) {
        CHECK(wait_fd(fd, POLLIN, 5000) & POLLIN, "poll POLLIN");
        ssize_t n = recv(fd, buf + got, sizeof buf - got, 0);
        CHECK(n > 0, "recv");
        got += (size_t)n;
    }
    CHECK(memcmp(buf, "again", 5) == 0, "echo content");
    close(fd);

    struct sockaddr_in closed = peer;
    closed.sin_port = htons(1);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0, "socket");
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    rc = connect(fd, (struct sockaddr *)&closed, sizeof closed);
    CHECK(rc < 0 && errno == EINPROGRESS, "connect to a closed port returns EINPROGRESS");
    int refused = 0;
    for (int i = 0; i < 1000 && !refused; i++) {
        errno = 0;
        rc = connect(fd, (struct sockaddr *)&closed, sizeof closed);
        CHECK(rc < 0 && (errno == EALREADY || errno == ECONNREFUSED), "connect again to a closed port: EALREADY, then ECONNREFUSED");
        if (errno == ECONNREFUSED) refused = 1; else usleep(10000);
    }
    CHECK(refused, "connect again reports the refusal");
    close(fd);
    return 1;
}

// Sends `msg` until an echo arrives (UDP may drop the first while paths form).
static int udp_roundtrip(int fd, int connected, const char *msg) {
    char buf[64];
    for (int attempt = 0; attempt < 10; attempt++) {
        ssize_t s = connected ? send(fd, msg, strlen(msg), 0)
                              : sendto(fd, msg, strlen(msg), 0, (struct sockaddr *)&peer, sizeof peer);
        CHECK(s == (ssize_t)strlen(msg), "send");
        if (!(wait_fd(fd, POLLIN, 1000) & POLLIN)) continue;
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
        CHECK(n == (ssize_t)strlen(msg) && memcmp(buf, msg, (size_t)n) == 0, "echo content");
        CHECK(from.sin_addr.s_addr == peer.sin_addr.s_addr && from.sin_port == peer.sin_port, "source address");
        return 1;
    }
    CHECK(0, "no UDP echo after 10 attempts");
}

static int udp_unconnected(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "socket");
    int ok = udp_roundtrip(fd, 0, "udp unconnected");
    close(fd);
    return ok;
}

// A datagram past the tunnel's MTU (3000 bytes: past each project's, 1280,
// 1420 or 2800): it leaves in IPv4 fragments and the echo comes back in
// fragments too.
static int udp_over_mtu(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "socket");
    static char msg[3000], buf[4096];
    for (size_t i = 0; i < sizeof msg; i++) msg[i] = (char)('a' + i % 26);
    for (int attempt = 0; attempt < 10; attempt++) {
        CHECK(sendto(fd, msg, sizeof msg, 0, (struct sockaddr *)&peer, sizeof peer) == (ssize_t)sizeof msg, "sendto");
        if (!(wait_fd(fd, POLLIN, 1000) & POLLIN)) continue;
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        CHECK(n == (ssize_t)sizeof msg && memcmp(buf, msg, sizeof msg) == 0, "echo content");
        close(fd);
        return 1;
    }
    close(fd);
    CHECK(0, "no UDP echo after 10 attempts");
}

static int udp_connected(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "socket");
    CHECK(connect(fd, (struct sockaddr *)&peer, sizeof peer) == 0, "connect");
    int ok = udp_roundtrip(fd, 1, "udp connected");
    close(fd);
    return ok;
}

// Moonlight style: bind the wildcard address, then talk to the host.
static int udp_bound_any(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "socket");
    struct sockaddr_in any = {0};
    any.sin_family = AF_INET;
    CHECK(bind(fd, (struct sockaddr *)&any, sizeof any) == 0, "bind 0.0.0.0:0");
    int ok = udp_roundtrip(fd, 0, "udp bound any");
    close(fd);
    return ok;
}

// A server on 0.0.0.0 listens on the tailnet and the real network; poll()
// must report real-side connections too (sys-ftpd and ftpd accept only after
// poll says the listener is ready).
static int dual_listener_real_side(void) {
    int l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(l >= 0, "socket");
    int one = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in any = {0};
    any.sin_family = AF_INET;
    CHECK(bind(l, (struct sockaddr *)&any, sizeof any) == 0, "bind 0.0.0.0:0");
    CHECK(listen(l, 4) == 0, "listen");
    struct sockaddr_in me = {0};
    socklen_t ml = sizeof me;
    CHECK(getsockname(l, (struct sockaddr *)&me, &ml) == 0, "getsockname");
    fcntl(l, F_SETFL, O_NONBLOCK);
    // The listener has seen no real traffic yet when the connection arrives.
    CHECK(wait_fd(l, POLLIN, 300) == 0, "idle listener not ready");
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in lo = {0};
    lo.sin_family = AF_INET;
    lo.sin_port = me.sin_port;
    lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(c, (struct sockaddr *)&lo, sizeof lo) == 0, "connect over loopback");
    CHECK(wait_fd(l, POLLIN, 3000) & POLLIN, "poll reports the real connection");
    int a = accept(l, NULL, NULL);
    CHECK(a >= 0, "accept");
    close(a);
    close(c);
    close(l);
    return 1;
}

// Servers bind to their tailnet address with port 0 and read the chosen port
// back (ftpd's passive mode).
static int tailnet_ephemeral_listener(void) {
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(c >= 0 && connect(c, (struct sockaddr *)&peer, sizeof peer) == 0, "connect to learn our address");
    struct sockaddr_in me = {0};
    socklen_t ml = sizeof me;
    CHECK(getsockname(c, (struct sockaddr *)&me, &ml) == 0, "getsockname");
    close(c);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    me.sin_port = 0;
    CHECK(bind(l, (struct sockaddr *)&me, sizeof me) == 0, "bind tailnet address, port 0");
    CHECK(listen(l, 1) == 0, "listen");
    struct sockaddr_in got = {0};
    socklen_t gl = sizeof got;
    CHECK(getsockname(l, (struct sockaddr *)&got, &gl) == 0, "getsockname");
    CHECK(got.sin_port != 0 && got.sin_addr.s_addr == me.sin_addr.s_addr, "a real port on the tailnet address");
    close(l);
    return 1;
}

static int tcp_select(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0, "socket");
    CHECK(connect(fd, (struct sockaddr *)&peer, sizeof peer) == 0, "connect");
    CHECK(write(fd, "select", 6) == 6, "write");
    fd_set r;
    FD_ZERO(&r);
    FD_SET(fd, &r);
    struct timeval tv = {5, 0};
    CHECK(select(fd + 1, &r, NULL, NULL, &tv) == 1 && FD_ISSET(fd, &r), "select readable");
    char buf[16];
    ssize_t n = read(fd, buf, sizeof buf);
    CHECK(n > 0 && memcmp(buf, "select", (size_t)n) == 0, "read echo");
    close(fd);
    return 1;
}

#ifdef __SWITCH__
// sendmmsg/recvmmsg, which the MITM serves itself for tailnet sockets. The
// receive slots are large (as Punktfunk's are; libnx allows 512 KB in all):
// the MITM once copied each one and ran out of heap. The first slot is
// split over two iovecs.
static int udp_mmsg(void) {
    enum { N = 3, R = 2, SLOT = 240 * 1024, SPLIT = 50 };
    static const size_t sizes[N] = {100, 700, 1200};
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0, "socket");
    CHECK(connect(fd, (struct sockaddr *)&peer, sizeof peer) == 0, "connect");
    static char out[N][1200];
    struct iovec oiov[N];
    struct mmsghdr omsg[N];
    memset(omsg, 0, sizeof omsg);
    for (int i = 0; i < N; i++) {
        memset(out[i], 'a' + i, sizes[i]);
        oiov[i].iov_base = out[i];
        oiov[i].iov_len = sizes[i];
        omsg[i].msg_hdr.msg_iov = &oiov[i];
        omsg[i].msg_hdr.msg_iovlen = 1;
    }
    char *slots = malloc((size_t)R * SLOT);
    CHECK(slots != NULL, "malloc");
    int seen = 0;  // bit per size echoed back intact
    for (int attempt = 0; attempt < 10 && seen != (1 << N) - 1; attempt++) {
        CHECK(sendmmsg(fd, omsg, N, 0) == N, "sendmmsg sends all three");
        while (seen != (1 << N) - 1 && (wait_fd(fd, POLLIN, 1000) & POLLIN)) {
            struct iovec iiov[R + 1];
            struct mmsghdr imsg[R];
            struct sockaddr_in from[R];
            memset(imsg, 0, sizeof imsg);
            iiov[0].iov_base = slots;
            iiov[0].iov_len = SPLIT;
            iiov[1].iov_base = slots + SPLIT;
            iiov[1].iov_len = SLOT - SPLIT;
            imsg[0].msg_hdr.msg_iov = &iiov[0];
            imsg[0].msg_hdr.msg_iovlen = 2;
            for (int i = 1; i < R; i++) {
                iiov[i + 1].iov_base = slots + (size_t)i * SLOT;
                iiov[i + 1].iov_len = SLOT;
                imsg[i].msg_hdr.msg_iov = &iiov[i + 1];
                imsg[i].msg_hdr.msg_iovlen = 1;
            }
            for (int i = 0; i < R; i++) {
                imsg[i].msg_hdr.msg_name = &from[i];
                imsg[i].msg_hdr.msg_namelen = sizeof from[i];
            }
            struct timespec t = {1, 0};
            const int n = recvmmsg(fd, imsg, R, 0, &t);
            CHECK(n > 0, "recvmmsg");
            for (int i = 0; i < n; i++) {
                const size_t len = imsg[i].msg_len;
                // Message 0's bytes are split over its two iovecs, which are
                // contiguous here, so every slot reads as one run.
                const char *got = slots + (size_t)i * SLOT;
                int k = -1;
                for (int j = 0; j < N; j++)
                    if (sizes[j] == len) k = j;
                CHECK(k >= 0, "a received length that was sent");
                for (size_t b = 0; b < len; b++) CHECK(got[b] == 'a' + k, "echo content");
                CHECK(from[i].sin_addr.s_addr == peer.sin_addr.s_addr && from[i].sin_port == peer.sin_port, "source address");
                seen |= 1 << k;
            }
        }
    }
    free(slots);
    close(fd);
    CHECK(seen == (1 << N) - 1, "all three echoed back intact");
    return 1;
}
#endif

static int passthrough(const char *target) {
    char host[64];
    int port;
    if (sscanf(target, "%63[^:]:%d", host, &port) != 2) return 0;
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, host, &a.sin_addr);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0, "socket");
    CHECK(connect(fd, (struct sockaddr *)&a, sizeof a) == 0, "connect to non-tailnet address");
    struct sockaddr_in me;
    socklen_t ml = sizeof me;
    CHECK(getsockname(fd, (struct sockaddr *)&me, &ml) == 0, "getsockname");
    CHECK((ntohl(me.sin_addr.s_addr) & 0xffc00000u) != 0x64400000u, "real (non-tailnet) local address");
    close(fd);
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <peer ip> [passthrough ip:port]\n", argv[0]);
        return 2;
    }
    peer.sin_family = AF_INET;
    peer.sin_port = htons(7);
    if (inet_pton(AF_INET, argv[1], &peer.sin_addr) != 1) return 2;
    setvbuf(stdout, NULL, _IONBF, 0);

    report("tcp blocking + addresses", tcp_blocking());
    report("tcp non-blocking + poll", tcp_nonblocking());
    report("tcp connect pending: SO_ERROR and getpeername", tcp_connect_pending());
    report("tcp connect again until connected", tcp_connect_again());
    report("tcp select + read/write", tcp_select());
    report("dual listener: poll sees real connections", dual_listener_real_side());
    report("tailnet listener on an ephemeral port", tailnet_ephemeral_listener());
    report("udp unconnected", udp_unconnected());
    report("udp connected", udp_connected());
    report("udp bound to wildcard", udp_bound_any());
    report("udp datagram over the tunnel MTU", udp_over_mtu());
#ifdef __SWITCH__
    report("udp sendmmsg/recvmmsg, large slots", udp_mmsg());
#endif
    if (argc > 2) report("pass-through to non-tailnet", passthrough(argv[2]));
    printf(failures ? "%d test(s) failed\n" : "all vsock tests passed\n", failures);
    return failures ? 1 : 0;
}
