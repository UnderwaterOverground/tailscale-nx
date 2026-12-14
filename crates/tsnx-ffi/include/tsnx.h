// C interface to the tsnx Rust core (crates/tsnx-ffi).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Selftest failure codes returned by tsnx_selftest().
enum tsnx_selftest_failure {
    TSNX_SELFTEST_OK = 0,
    TSNX_SELFTEST_X25519 = 1,
    TSNX_SELFTEST_AEAD_SEAL = 2,
    TSNX_SELFTEST_AEAD_OPEN = 3,
    TSNX_SELFTEST_AEAD_TAMPER = 4,
    TSNX_SELFTEST_BLAKE2S = 5,
};

const char *tsnx_version(void);
uint32_t tsnx_selftest(void);
uint64_t tsnx_bench_aead(size_t packet_len, uint32_t iterations);
uint64_t tsnx_bench_x25519(uint32_t iterations);

// Routes the core's log records to cb (level 1 error .. 5 trace; msg valid
// only during the call). max_level 0 disables logging.
typedef void (*tsnx_log_fn)(uint32_t level, const char *msg);
void tsnx_set_log_callback(tsnx_log_fn cb, uint32_t max_level);

// Rust heap usage (bytes): current and high-water mark.
void tsnx_heap_stats(size_t *current, size_t *peak);

// Live Rust heap by allocation size class as text ("<=64:12K/310 ..." =
// KB/allocations per class), NUL-terminated. Returns the length written.
size_t tsnx_heap_classes(char *buf, size_t len);

// Seeds the core's CSPRNG with 32 bytes of entropy. Call once at startup.
void tsnx_seed_rng(const uint8_t seed[32]);
// Wall-clock time (Unix seconds) used for certificate validity checks.
void tsnx_set_unix_time(uint64_t unix_secs);

// Standalone TLS 1.3 session; the caller moves bytes between it and a socket.
// Not on the Switch: it uses the console's ssl service instead (tsnx_ssl.h).
typedef struct TsnxTls TsnxTls;
#define TSNX_TLS_ESTABLISHED 1u
#define TSNX_TLS_PEER_CLOSED 2u
#define TSNX_TLS_FAILED 4u
TsnxTls *tsnx_tls_new(const char *server_name);
void tsnx_tls_free(TsnxTls *s);
int tsnx_tls_feed(TsnxTls *s, const uint8_t *data, size_t len);
int tsnx_tls_write(TsnxTls *s, const uint8_t *data, size_t len);
size_t tsnx_tls_take_outgoing(TsnxTls *s, uint8_t *buf, size_t cap);
size_t tsnx_tls_read(TsnxTls *s, uint8_t *buf, size_t cap);
uint32_t tsnx_tls_state(const TsnxTls *s);
const char *tsnx_tls_last_error(const TsnxTls *s);

// ---- Engine ----------------------------------------------------------------
// A complete Tailscale node. The caller owns sockets and the clock: perform the
// I/O it requests, report results back, and call tsnx_engine_timeout by
// tsnx_engine_next_deadline. Times are monotonic nanoseconds.

typedef struct TsnxEngine TsnxEngine;

typedef struct {
    const char *control_url;  // e.g. "https://controlplane.tailscale.com"
    const char *auth_key;     // may be NULL (interactive login)
    const char *hostname;
    const uint8_t *machine_key;  // 32-byte private keys, persisted by the caller
    const uint8_t *node_key;
    const uint8_t *disco_key;    // persist too (NULL = new per run; peers then reset sessions)
    const uint8_t *extra_root_der;  // optional trusted root (DER), for dev servers
    size_t extra_root_len;
} TsnxConfig;

#define TSNX_IO_CONNECT 1u  // resolve host (or parse IP literal), TCP connect to port
#define TSNX_IO_SEND 2u     // write data to connection id
#define TSNX_IO_CLOSE 3u    // close connection id
#define TSNX_IO_SEND_UDP 4u // send data as one datagram to addr from the engine's UDP socket

typedef struct {
    uint8_t family;  // 4 or 6
    uint8_t ip[16];  // IPv4 in the first 4 bytes
    uint16_t port;
} TsnxAddr;

typedef struct {
    uint32_t kind;
    uint32_t id;
    const char *host;
    uint16_t port;
    // CONNECT: do TLS with this server name, or NULL for plain TCP. Only the
    // Switch's engine asks this (it has no TLS of its own; see tsnx_ssl.h).
    const char *tls_name;
    // CONNECT: each SEND is whole DERP frames, which the driver may drop
    // when the connection is backed up (as a full UDP socket would).
    bool lossy;
    const uint8_t *data;  // valid until the next tsnx_engine_poll_io
    size_t len;
    TsnxAddr addr;        // SEND_UDP destination
} TsnxIo;

#define TSNX_EVENT_LOG 0u
#define TSNX_EVENT_LOGIN_URL 1u
#define TSNX_EVENT_AUTHORIZED 2u
#define TSNX_EVENT_ADDRESSES 3u
#define TSNX_EVENT_PEERS 4u
#define TSNX_EVENT_HOME_DERP 5u
#define TSNX_EVENT_ERROR 6u
#define TSNX_EVENT_ENDPOINTS 7u  // our advertised direct endpoints (text)
#define TSNX_EVENT_PEER_PATH 8u  // value 1 = direct, 0 = DERP; text describes it
// Our node key expired and was replaced: save tsnx_engine_node_key() as the
// state file's node= key (no text; the key is never put in an event).
#define TSNX_EVENT_NODE_KEY 9u
// The control server's map stream: value 1 = up, 0 = lost (it retries).
#define TSNX_EVENT_CONTROL 10u

typedef struct {
    uint32_t kind;
    uint32_t value;    // peer count, DERP region, ...
    const char *text;  // valid until the next tsnx_engine_poll_event
} TsnxEvent;

TsnxEngine *tsnx_engine_new(const TsnxConfig *cfg, uint64_t now_ns, uint64_t unix_secs);
void tsnx_engine_free(TsnxEngine *e);
bool tsnx_engine_poll_io(TsnxEngine *e, TsnxIo *out);
bool tsnx_engine_poll_event(TsnxEngine *e, TsnxEvent *out);
void tsnx_engine_connected(TsnxEngine *e, uint32_t id, uint64_t now_ns);
void tsnx_engine_data(TsnxEngine *e, uint32_t id, const uint8_t *data, size_t len, uint64_t now_ns);
void tsnx_engine_closed(TsnxEngine *e, uint32_t id, uint64_t now_ns);
// A datagram arrived on the engine's UDP socket.
void tsnx_engine_udp(TsnxEngine *e, const TsnxAddr *src, const uint8_t *data, size_t len, uint64_t now_ns);
// Local UDP endpoints (interface address + bound port) to advertise to peers.
void tsnx_engine_set_local_endpoints(TsnxEngine *e, const TsnxAddr *eps, size_t n, uint64_t now_ns);
void tsnx_engine_timeout(TsnxEngine *e, uint64_t now_ns);
// The network came back (offline -> online): control and DERP retry now
// instead of waiting out their backoff. Leaves connections that are up alone.
void tsnx_engine_network_up(TsnxEngine *e, uint64_t now_ns);
uint64_t tsnx_engine_next_deadline(TsnxEngine *e);

// ---- Overlay sockets (tailnet side) -------------------------------------------
// Non-blocking. Ids are > 0; errors are negative TSNX_E* codes.

#define TSNX_EAGAIN (-1)
#define TSNX_ENOTCONN (-2)
#define TSNX_EBADF (-3)
#define TSNX_EADDRINUSE (-4)
#define TSNX_ECONNREFUSED (-5)
#define TSNX_ECONNRESET (-6)
#define TSNX_EINVAL (-7)
#define TSNX_ENOBUFS (-8)

#define TSNX_READABLE 1u
#define TSNX_WRITABLE 2u
#define TSNX_HUP 4u

int32_t tsnx_net_tcp_connect(TsnxEngine *e, const TsnxAddr *dst);
// The same from local_port, the port the socket was bound to (0: any).
// TSNX_EADDRINUSE if that port already has a connection to dst.
int32_t tsnx_net_tcp_connect_from(TsnxEngine *e, uint16_t local_port, const TsnxAddr *dst);
int32_t tsnx_net_tcp_listen(TsnxEngine *e, uint16_t port, uint32_t backlog);
int32_t tsnx_net_tcp_accept(TsnxEngine *e, int32_t id, TsnxAddr *peer);
int32_t tsnx_net_send(TsnxEngine *e, int32_t id, const uint8_t *data, size_t len);
int32_t tsnx_net_recv(TsnxEngine *e, int32_t id, uint8_t *buf, size_t len);
int32_t tsnx_net_shutdown(TsnxEngine *e, int32_t id);
int32_t tsnx_net_udp_bind(TsnxEngine *e, uint16_t port);
int32_t tsnx_net_udp_sendto(TsnxEngine *e, int32_t id, const uint8_t *data, size_t len, const TsnxAddr *dst);
int32_t tsnx_net_udp_recvfrom(TsnxEngine *e, int32_t id, uint8_t *buf, size_t len, TsnxAddr *src);
uint32_t tsnx_net_readiness(TsnxEngine *e, int32_t id);
// Writes "a.b.c.d name short\n" for this node and every peer (MagicDNS name
// and its first label), then "a.b.c.d name\n" for the tailnet's own A
// records; no trailing dots. NUL-terminated, cut to whole lines that fit in
// cap. Returns the full length.
size_t tsnx_engine_hosts(TsnxEngine *e, char *buf, size_t cap);
// Peers we sent to in the last 45 s, most recent first: up to max of them
// into out. Returns how many there are (can be more than max).
typedef struct {
    char name[32];          // first label of its name, NUL-terminated
    uint8_t direct;         // 1: confirmed direct path; 2: a peer relay; 0: DERP
    uint8_t reserved;
    uint16_t latency_ms;    // the path's round trip, direct or relayed (0 if unknown)
    uint32_t relay_region;  // when relayed: the DERP region (0 if unknown)
} TsnxActivePeer;
size_t tsnx_engine_active_peers(TsnxEngine *e, TsnxActivePeer *out, size_t max);
// Our current private node key (32 bytes), for the state file.
void tsnx_engine_node_key(TsnxEngine *e, uint8_t out[32]);
// Bytes of overlay socket buffers in use (TCP buffers, queued datagrams).
size_t tsnx_net_buffer_usage(TsnxEngine *e);
// Tailnet TCP sockets: those apps hold, and the closed ones still saying
// goodbye with the bytes of buffers they keep until they're done.
void tsnx_net_tcp_stats(TsnxEngine *e, size_t *open, size_t *closing, size_t *closing_bytes);
// Most bytes of overlay socket buffers allowed at once (new TCP connections
// get smaller buffers as it fills; past it they fail with TSNX_ENOBUFS).
void tsnx_net_set_budget(TsnxEngine *e, size_t bytes);
void tsnx_net_close(TsnxEngine *e, int32_t id);
int32_t tsnx_net_local_addr(TsnxEngine *e, int32_t id, TsnxAddr *out);
int32_t tsnx_net_peer_addr(TsnxEngine *e, int32_t id, TsnxAddr *out);

// Taildrop receive (the peer API's PUT /v0/put/<name>). After enabling, the
// driver polls for events: OFFER (answer with accept, or finish with an
// error status), then reads the body with tsnx_taildrop_read until COMPLETE
// (then finish with 200 once the file is saved) or ABORTED (discard it; no
// finish needed). The engine never touches files.
#define TSNX_DROP_OFFER 1u
#define TSNX_DROP_COMPLETE 2u
#define TSNX_DROP_ABORTED 3u

typedef struct {
    uint32_t kind;
    uint32_t id;
    uint64_t size;     // OFFER: announced size (UINT64_MAX = unknown); COMPLETE: bytes received
    const char *name;  // OFFER: validated file name (safe in any directory)
    const char *text;  // OFFER: sending device; ABORTED: why
} TsnxDropEvent;      // strings valid until the next tsnx_taildrop_poll

// Listens on `port` of our tailnet addresses and advertises it. 0 or -1.
int32_t tsnx_taildrop_enable(TsnxEngine *e, uint16_t port);
bool tsnx_taildrop_poll(TsnxEngine *e, TsnxDropEvent *out);
void tsnx_taildrop_accept(TsnxEngine *e, uint32_t id, uint64_t now_ns);
// Body bytes into buf; 0 when none are available yet or the transfer ended.
size_t tsnx_taildrop_read(TsnxEngine *e, uint32_t id, uint8_t *buf, size_t len, uint64_t now_ns);
// Ends a transfer: 200 when saved, else an HTTP error status (e.g. 507 no
// space, 500 write failed) and a message the sender shows.
void tsnx_taildrop_finish(TsnxEngine *e, uint32_t id, uint16_t status, const char *msg, uint64_t now_ns);

// Subnet routes (like `tailscale up --accept-routes`; off by default).
typedef struct {
    uint8_t family;  // 4 or 6
    uint8_t len;     // prefix length
    uint8_t ip[16];  // IPv4 uses the first 4 bytes
} TsnxPrefix;
void tsnx_engine_set_accept_routes(TsnxEngine *e, bool on);
// Copies up to cap routes in use into out; returns how many there are.
size_t tsnx_engine_routes(TsnxEngine *e, TsnxPrefix *out, size_t cap);

// Must be provided by the embedding program on no_std targets. Called with a
// (non NUL-terminated) panic message; must not return.
#ifdef __cplusplus
[[noreturn]]
#else
_Noreturn
#endif
void tsnx_platform_panic(const uint8_t *msg, size_t len);

#ifdef __cplusplus
}
#endif
