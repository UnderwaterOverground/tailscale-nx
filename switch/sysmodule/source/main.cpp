// tailscale-nx sysmodule: runs the Tailscale engine from boot (boot2), so the
// console is on the tailnet without any app open.
//
// It also MITMs bsd:u and bsd:s for homebrew (bsd_mitm.cpp), so their sockets
// reach tailnet addresses through the engine (mitm=off in config.ini disables
// that).
//
// Files (SD card):
//   config/tailscale-nx/config.ini   shared with the app (control_url, auth_key,
//                                    hostname, ca_cert, log_udp=<ip>:<port>,
//                                    mitm=homebrew|homebrew,sys-ftpd|off,
//                                    mitm_titles=<program IDs>, mitm_tls=on|off,
//                                    mitm_bsd_s=on|off,
//                                    magicdns=on|off,
//                                    overlay_budget_kb=<128..384>,
//                                    connect_notice=on|off, taildrop=on|off,
//                                    accept_routes=on|off, update_check=on|off)
//   config/tailscale-nx/state        node keys, shared with the app
//   config/tailscale-nx/disabled     kill switch: if present, exit at boot
//   config/tailscale-nx/no-update-check  the overlay's update check switch (off)
//   config/tailscale-nx/crashed      written after 3 boots in a row that ended
//                                    within 3 minutes, or 2 sleeps that never woke;
//                                    keeps it off (delete to retry)
//   config/tailscale-nx/start_requested  written by the overlay just before it
//                                    starts us (its system tick): not a boot start
//   config/tailscale-nx/sysmodule.log (+ .1 from the previous boot)
#include <stratosphere.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include <switch/services/bsd.h>
#include "tsnx.h"
#include "tsnx_app.h"
#include "tsnx_dns.h"
#include "tsnx_driver.h"
#include "tsnx_ssl.h"
#include "tsnx_update.h"
}

#include <memory>
#include <string>

#include "bsd_mitm.hpp"
#include "ctl.hpp"
#include "hosts.hpp"
#include "log.hpp"
#include "runtime.hpp"
#include "vsock.hpp"
#include "stack_watch.hpp"
#include "heap_size.h"
#include "memory.hpp"
#include "status.hpp"
#include "taildrop.hpp"

namespace ams {

    namespace {

        constexpr const char ConfigDir[] = "sdmc:/config/tailscale-nx";
        constexpr const char ConfigPath[] = "sdmc:/config/tailscale-nx/config.ini";
        constexpr const char StatePath[] = "sdmc:/config/tailscale-nx/state";
        constexpr const char DisabledPath[] = "sdmc:/config/tailscale-nx/disabled";
        // Why we didn't start this time (too little system memory), for the
        // overlay; removed once we do start.
        constexpr const char NotStartedPath[] = "sdmc:/config/tailscale-nx/not_started";
        // System memory left for everything launched after us: Nintendo
        // starts some modules on demand, and they fail without it.
        constexpr u64 MinSystemFree = 1_MB;
        // How long after our start to watch the system's free memory (boot
        // and the HOME menu starting), for the log and a low-memory warning.
        constexpr u64 BootLowWindowNs = 120'000'000'000ull;
        constexpr const char CrashedPath[] = "sdmc:/config/tailscale-nx/crashed";
        constexpr const char StartingPath[] = "sdmc:/config/tailscale-nx/starting";
        constexpr const char SleepingPath[] = "sdmc:/config/tailscale-nx/sleeping";
        constexpr const char SleepFailuresPath[] = "sdmc:/config/tailscale-nx/sleep_failures";
        constexpr const char StartRequestedPath[] = "sdmc:/config/tailscale-nx/start_requested";
        // How old the overlay's start request may be (pm launches at once).
        constexpr u64 StartRequestFreshNs = 30'000'000'000ull;
        // A boot that doesn't last HealthyAfterNs counts against us (the
        // console itself can go down: a failed sleep made omm abort and
        // reboot it every ~2.5 minutes). Only boot-time starts count; a
        // sysmodule that dies isn't restarted, so loops span reboots.
        constexpr int MaxUnhealthyStarts = 3;
        constexpr u64 HealthyAfterNs = 180'000'000'000ull;
        constexpr u64 BootStartWithinNs = 120'000'000'000ull;
        constexpr int MaxSleepFailures = 2;
        constexpr const char LogPath[] = "sdmc:/config/tailscale-nx/sysmodule.log";
        constexpr const char OldLogPath[] = "sdmc:/config/tailscale-nx/sysmodule.log.1";
        constexpr s64 LogMaxSize = 512_KB;

        // Heap for the engine (Rust core + driver) and our own allocations,
        // sized at build time so the whole sysmodule takes exactly 2.5 MB
        // (heap_size.h). Measured on the console: everything peaked at
        // 629 KB with the default 320 KB overlay budget (a Moonlight
        // connection burst).
        constexpr size_t MallocBufferSize = TSNX_HEAP_SIZE;
        static_assert(MallocBufferSize % os::MemoryPageSize == 0);
        alignas(os::MemoryPageSize) constinit u8 g_malloc_buffer[MallocBufferSize];

        // The engine's own sockets: control, DERP and the update check (TCP);
        // WireGuard, DNS, the runtime's wake pair and the log (UDP). The
        // transfer memory is the buffer pool for all of them: each socket's
        // buffers are taken from it, and one that doesn't fit fails with
        // ENOBUFS. UDP sockets start with a small receive buffer, as only
        // WireGuard's needs to be big, and it grows its own
        // (tsnx_driver.c): at 48 KB each, the small sockets took so much
        // that once WireGuard had grown, a new DNS socket didn't fit, and
        // after a pause or a wake the engine couldn't reach control. The
        // pool keeps the size it had with 48 KB (sb_efficiency sockets'
        // worth), so WireGuard gets what the small sockets no longer take.
        constexpr u32 UdpRxPoolShare = 0xC000;
        consteval size_t BsdTransferMemorySize(const ::SocketInitConfig &c) {
            const u32 sum = c.tcp_tx_buf_max_size + c.tcp_rx_buf_max_size + c.udp_tx_buf_size + UdpRxPoolShare;
            return static_cast<size_t>(c.sb_efficiency) * util::AlignUp(sum, os::MemoryPageSize);
        }

        constexpr const ::SocketInitConfig SocketConfig = {
            .tcp_tx_buf_size = 0x4000,
            .tcp_rx_buf_size = 0x4000,
            .tcp_tx_buf_max_size = 0x8000,
            .tcp_rx_buf_max_size = 0x8000,
            .udp_tx_buf_size = 0x2000,
            .udp_rx_buf_size = 0x2000,
            .sb_efficiency = 3,
            // Each counts against the socket service's session limit, which
            // every process shares: two cover the engine's long poll plus
            // log writes from other threads.
            .num_bsd_sessions = 2,
            .bsd_service_type = BsdServiceType_System,
        };

        alignas(os::MemoryPageSize) constinit u8 g_bsd_tmem[BsdTransferMemorySize(SocketConfig)];

        constexpr const ::BsdInitConfig BsdConfig = {
            .version = 1,
            .tmem_buffer = g_bsd_tmem,
            .tmem_buffer_size = sizeof(g_bsd_tmem),
            .tcp_tx_buf_size = SocketConfig.tcp_tx_buf_size,
            .tcp_rx_buf_size = SocketConfig.tcp_rx_buf_size,
            .tcp_tx_buf_max_size = SocketConfig.tcp_tx_buf_max_size,
            .tcp_rx_buf_max_size = SocketConfig.tcp_rx_buf_max_size,
            .udp_tx_buf_size = SocketConfig.udp_tx_buf_size,
            .udp_rx_buf_size = SocketConfig.udp_rx_buf_size,
            .sb_efficiency = SocketConfig.sb_efficiency,
        };

        // ---- files -------------------------------------------------------

        bool FileExists(const char *path) {
            fs::DirectoryEntryType type;
            return R_SUCCEEDED(fs::GetEntryType(std::addressof(type), path)) && type == fs::DirectoryEntryType_File;
        }

        // Reads a whole (small) file into buf, NUL-terminated. Returns length or -1.
        s64 ReadWholeFile(const char *path, char *buf, size_t cap) {
            fs::FileHandle f;
            if (R_FAILED(fs::OpenFile(std::addressof(f), path, fs::OpenMode_Read))) return -1;
            ON_SCOPE_EXIT { fs::CloseFile(f); };
            s64 size = 0;
            if (R_FAILED(fs::GetFileSize(std::addressof(size), f)) || size < 0 || static_cast<size_t>(size) >= cap) return -1;
            size_t got = 0;
            if (R_FAILED(fs::ReadFile(std::addressof(got), f, 0, buf, static_cast<size_t>(size)))) return -1;
            buf[got] = 0;
            return static_cast<s64>(got);
        }

        bool WriteWholeFile(const char *path, const void *data, size_t len) {
            static_cast<void>(fs::DeleteFile(path));
            if (R_FAILED(fs::CreateFile(path, static_cast<s64>(len)))) return false;
            fs::FileHandle f;
            if (R_FAILED(fs::OpenFile(std::addressof(f), path, fs::OpenMode_Write))) return false;
            ON_SCOPE_EXIT { fs::CloseFile(f); };
            return R_SUCCEEDED(fs::WriteFile(f, 0, data, len, fs::WriteOption::Flush));
        }

        // ---- logging -----------------------------------------------------

        constinit os::SdkMutex g_log_mutex;
        constinit fs::FileHandle g_log_file;
        constinit bool g_log_open = false;
        constinit s64 g_log_offset = 0;
        constinit int g_log_udp_fd = -1;
        // The socket service dropped the log socket (the network went away
        // without a sleep); the engine loop's network check opens another.
        constinit std::atomic<bool> g_log_udp_lost = false;
        // While the console sleeps, logging must not touch the socket service
        // (it may be asleep and block the caller): file only.
        constinit std::atomic<bool> g_log_udp_paused = false;
        // log_udp pointing at a tailnet address: lines queue here and the
        // engine loop sends them through the tunnel (works away from the LAN).
        constinit bool g_log_tailnet = false;
        constinit char g_tailnet_log[4_KB] = {};
        constinit size_t g_tailnet_log_len = 0;
        // After a wake the tunnel needs a moment to re-handshake; lines sent
        // before then are lost, so hold them until this tick.
        constinit u64 g_tailnet_log_hold_until_ns = 0;
        // The engine loop's last round, to log stalls (0: not since resuming;
        // it doesn't run while suspended).
        constinit u64 g_last_round_ns = 0;

        // Runs a housekeeping step of the engine loop, logging it if it held
        // the loop up (homebrew's tailnet sockets wait meanwhile).
        template <class F>
        void Timed(const char *what, F &&f) {
            const u64 t0 = armTicksToNs(armGetSystemTick());
            status::EngineStep(what);
            f();
            status::EngineStep(nullptr);
            const u64 ms = (armTicksToNs(armGetSystemTick()) - t0) / 1'000'000;
            if (ms >= 500) Log("slow: %s took %llu ms", what, static_cast<unsigned long long>(ms));
        }

        // Appends a line, dropping the oldest whole lines to make room.
        void QueueTailnetLog(const char *line, size_t n) {
            if (n > sizeof g_tailnet_log) return;
            while (g_tailnet_log_len + n > sizeof g_tailnet_log) {
                const char *nl = static_cast<const char *>(std::memchr(g_tailnet_log, '\n', g_tailnet_log_len));
                const size_t drop = nl ? static_cast<size_t>(nl - g_tailnet_log) + 1 : g_tailnet_log_len;
                std::memmove(g_tailnet_log, g_tailnet_log + drop, g_tailnet_log_len - drop);
                g_tailnet_log_len -= drop;
            }
            std::memcpy(g_tailnet_log + g_tailnet_log_len, line, n);
            g_tailnet_log_len += n;
        }
        constinit sockaddr_in g_log_udp_addr = {};
        // Lines logged before the UDP log socket exists, replayed once it does.
        // Once the engine loop runs, the buffer holds its thread's lines
        // instead (g_log_defer_thread).
        constinit char g_early_log[4_KB] = {};
        constinit size_t g_early_log_len = 0;
        constinit bool g_early_log_done = false;
        // The engine thread, while the engine loop runs: its lines wait in
        // g_early_log until the loop has released the runtime lock (an SD
        // write takes 5-9 ms, and homebrew's tailnet sockets wait on that
        // lock). Other threads write theirs directly, after any waiting.
        constinit os::ThreadType *g_log_defer_thread = nullptr;

        // Sends lines to the log socket, a datagram each (g_log_mutex held).
        void SendLogLines(const char *lines, size_t n) {
            for (size_t off = 0; off < n;) {
                const char *nl = static_cast<const char *>(std::memchr(lines + off, '\n', n - off));
                const size_t len = nl ? static_cast<size_t>(nl - (lines + off)) + 1 : n - off;
                if (::sendto(g_log_udp_fd, lines + off, len, 0, reinterpret_cast<sockaddr *>(std::addressof(g_log_udp_addr)), sizeof g_log_udp_addr) < 0 &&
                    (errno == EPIPE || errno == EBADF || errno == ENOTSOCK || errno == ENOTCONN)) {
                    ::close(g_log_udp_fd);
                    g_log_udp_fd = -1;
                    g_log_udp_lost = true;
                    return;
                }
                off += len;
            }
        }

        // Writes lines to the log file and the log socket or tunnel queue
        // (g_log_mutex held).
        void EmitLog(const char *lines, size_t n) {
            if (g_log_open && g_log_offset + static_cast<s64>(n) <= LogMaxSize) {
                // Logging must never take the sysmodule down: ignore failures.
                if (R_SUCCEEDED(fs::WriteFile(g_log_file, g_log_offset, lines, n, fs::WriteOption::Flush))) g_log_offset += n;
            }
            if (g_log_tailnet) {
                QueueTailnetLog(lines, n);
            } else if (g_log_udp_fd >= 0 && g_early_log_done && !g_log_udp_paused) {
                SendLogLines(lines, n);
            } else if (!g_early_log_done && g_early_log_len + n <= sizeof g_early_log) {
                std::memcpy(g_early_log + g_early_log_len, lines, n);
                g_early_log_len += n;
            }
        }

        // Writes the engine thread's waiting lines (g_log_mutex held).
        void EmitDeferredLog() {
            if (!g_early_log_done || g_early_log_len == 0) return;
            const size_t n = g_early_log_len;
            g_early_log_len = 0;
            EmitLog(g_early_log, n);
        }

    }  // namespace

    void Log(const char *fmt, ...) {
            char line[600];
            const u64 ms = armTicksToNs(armGetSystemTick()) / 1'000'000;
            int n = util::SNPrintf(line, sizeof line, "[%5llu.%03llu] ", static_cast<unsigned long long>(ms / 1000),
                                  static_cast<unsigned long long>(ms % 1000));
            va_list ap;
            va_start(ap, fmt);
            n += util::VSNPrintf(line + n, sizeof line - n - 1, fmt, ap);
            va_end(ap);
            if (n > static_cast<int>(sizeof line) - 2) n = sizeof line - 2;
            line[n++] = '\n';
            line[n] = 0;

            std::scoped_lock lk(g_log_mutex);
            // The engine thread's lines wait for the loop to write them, except
            // while asleep (the loop doesn't run then).
            if (g_log_defer_thread == os::GetCurrentThread() && !g_log_udp_paused && g_early_log_len + n <= sizeof g_early_log) {
                std::memcpy(g_early_log + g_early_log_len, line, n);
                g_early_log_len += n;
                return;
            }
            EmitDeferredLog();
            EmitLog(line, n);
    }

    namespace {

        void OpenLog() {
            static_cast<void>(fs::DeleteFile(OldLogPath));
            static_cast<void>(fs::RenameFile(LogPath, OldLogPath));
            if (R_FAILED(fs::CreateFile(LogPath, 0))) return;
            g_log_open = R_SUCCEEDED(fs::OpenFile(std::addressof(g_log_file), LogPath, fs::OpenMode_Write | fs::OpenMode_AllowAppend));
        }

        // ---- config ------------------------------------------------------

        struct Config {
            char control_url[256] = "https://controlplane.tailscale.com";
            char auth_key[256] = {};
            char hostname[64] = "nintendo-switch";
            char ca_cert[256] = {};
            char log_udp[64] = {};
            char mitm[32] = "homebrew";  // "homebrew,sys-ftpd" or "off"
            char mitm_titles[384] = {};  // forwarders' program IDs, served like homebrew
            char mitm_tls[8] = "on";     // homebrew's ssl sessions through us (TLS on tunnel connections), or "off"
            char mitm_bsd_s[8] = "on";   // homebrew on bsd:s (the system's socket service) too, or "off"
            char magicdns[8] = "on";      // tailnet names in Atmosphere's hosts file, or "off"
            char overlay_budget_kb[8] = {};  // tailnet socket buffers; default 320
            char connect_notice[8] = "on";   // toast with our address when first connected
            char taildrop[8] = "on";         // receive files into sdmc:/Taildrop
            char accept_routes[8] = "on";    // use peers' subnet routes
            char update_check[8] = "on";     // ask GitHub for a newer release at boot
        };

        // The commented example is over 2 KB, and people copy it whole, so
        // leave plenty of room; borrowed from the heap only while parsing.
        constexpr size_t ConfigMaxSize = 8_KB;

        void LoadConfig(Config &c) {
            if (!FileExists(ConfigPath)) return;
            auto buf = std::make_unique<char[]>(ConfigMaxSize);
            if (ReadWholeFile(ConfigPath, buf.get(), ConfigMaxSize) < 0) {
                s64 size = -1;
                fs::FileHandle f;
                if (R_SUCCEEDED(fs::OpenFile(std::addressof(f), ConfigPath, fs::OpenMode_Read))) {
                    if (R_FAILED(fs::GetFileSize(std::addressof(size), f))) size = -1;
                    fs::CloseFile(f);
                }
                if (size >= static_cast<s64>(ConfigMaxSize)) {
                    Log("config: %s is %lld bytes, over the %zu KB limit; ignored, so every setting is its default (delete some comment lines)",
                        ConfigPath, static_cast<long long>(size), ConfigMaxSize / 1_KB);
                } else {
                    Log("config: cannot read %s; every setting is its default", ConfigPath);
                }
                return;
            }
            char *save = nullptr;
            for (char *line = strtok_r(buf.get(), "\r\n", &save); line; line = strtok_r(nullptr, "\r\n", &save)) {
                if (line[0] == '#') continue;
                char *eq = std::strchr(line, '=');
                if (!eq) continue;
                *eq = 0;
                const char *v = eq + 1;
                auto set = [&](const char *key, char *dst, size_t cap) {
                    if (!std::strcmp(line, key)) util::SNPrintf(dst, cap, "%s", v);
                };
                set("control_url", c.control_url, sizeof c.control_url);
                set("auth_key", c.auth_key, sizeof c.auth_key);
                set("hostname", c.hostname, sizeof c.hostname);
                set("ca_cert", c.ca_cert, sizeof c.ca_cert);
                set("log_udp", c.log_udp, sizeof c.log_udp);
                set("mitm", c.mitm, sizeof c.mitm);
                set("mitm_titles", c.mitm_titles, sizeof c.mitm_titles);
                set("mitm_tls", c.mitm_tls, sizeof c.mitm_tls);
                set("mitm_bsd_s", c.mitm_bsd_s, sizeof c.mitm_bsd_s);
                set("magicdns", c.magicdns, sizeof c.magicdns);
                set("overlay_budget_kb", c.overlay_budget_kb, sizeof c.overlay_budget_kb);
                set("connect_notice", c.connect_notice, sizeof c.connect_notice);
                set("taildrop", c.taildrop, sizeof c.taildrop);
                set("accept_routes", c.accept_routes, sizeof c.accept_routes);
                set("update_check", c.update_check, sizeof c.update_check);
            }
        }

        // ---- node keys (same format as the app: machine=/node=/disco= hex) --

        int HexNibble(char ch) {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
            return -1;
        }

        bool ParseKey(const char *text, const char *name, u8 out[32]) {
            char needle[16];
            util::SNPrintf(needle, sizeof needle, "%s=", name);
            const char *p = std::strstr(text, needle);
            if (!p || (p != text && p[-1] != '\n')) return false;
            p += std::strlen(needle);
            for (int i = 0; i < 32; i++) {
                const int hi = HexNibble(p[2 * i]), lo = HexNibble(p[2 * i + 1]);
                if (hi < 0 || lo < 0) return false;
                out[i] = static_cast<u8>(hi * 16 + lo);
            }
            return true;
        }

        bool WriteKeys(const u8 machine[32], const u8 node[32], const u8 disco[32]) {
            char out[256];
            int n = 0;
            auto put = [&](const char *name, const u8 *k) {
                n += util::SNPrintf(out + n, sizeof out - n, "%s=", name);
                for (int i = 0; i < 32; i++) n += util::SNPrintf(out + n, sizeof out - n, "%02x", k[i]);
                n += util::SNPrintf(out + n, sizeof out - n, "\n");
            };
            put("machine", machine);
            put("node", node);
            put("disco", disco);
            return WriteWholeFile(StatePath, out, n);
        }

        bool LoadOrCreateKeys(u8 machine[32], u8 node[32], u8 disco[32]) {
            static char buf[1_KB];
            bool have_m = false, have_n = false, have_d = false;
            if (ReadWholeFile(StatePath, buf, sizeof buf) >= 0) {
                have_m = ParseKey(buf, "machine", machine);
                have_n = ParseKey(buf, "node", node);
                have_d = ParseKey(buf, "disco", disco);
                if (have_m && have_n && have_d) return true;
            }
            if (!have_m) os::GenerateRandomBytes(machine, 32);
            if (!have_n) os::GenerateRandomBytes(node, 32);
            if (!have_d) os::GenerateRandomBytes(disco, 32);
            return WriteKeys(machine, node, disco);
        }

        // The engine replaced our expired node key (TSNX_EVENT_NODE_KEY): store
        // it, or the next boot would come back with the expired one.
        void SaveNodeKey(TsnxEngine *engine) {
            u8 machine[32], node[32], disco[32];
            if (!LoadOrCreateKeys(machine, node, disco)) return;
            tsnx_engine_node_key(engine, node);
            if (!WriteKeys(machine, node, disco)) Log("cannot save the new node key to %s", StatePath);
        }

        // ---- network -----------------------------------------------------

        bool NetworkUp() {
            NifmInternetConnectionStatus status;
            return R_SUCCEEDED(nifmGetInternetConnectionStatus(nullptr, nullptr, &status)) &&
                   status == NifmInternetConnectionStatus_Connected;
        }

        // DNS through the servers nifm reports (the system resolver can't be
        // used from a sysmodule), falling back to public resolvers. It blocks
        // the engine loop, so: nothing at all while offline (every reconnect
        // attempt would wait out each server), and about 3 s at most.
        int ResolveViaDns(const char *host, u32 *out) {
            struct Done {
                ~Done() { status::EngineStep(nullptr); }
            } done;
            status::EngineStep("DNS lookup (network status)");
            if (!NetworkUp()) {
                errno = ENETUNREACH;
                return -1;
            }
            u32 ip = 0, mask = 0, gw = 0, dns1 = 0, dns2 = 0;
            u32 servers[4] = {};
            int n = 0;
            status::EngineStep("DNS lookup (network settings)");
            const bool have_config = R_SUCCEEDED(nifmGetCurrentIpConfigInfo(&ip, &mask, &gw, &dns1, &dns2));
            status::EngineStep("DNS lookup");
            if (have_config) {
                if (dns1) servers[n++] = dns1;
                if (dns2) servers[n++] = dns2;
            }
            servers[n++] = inet_addr("1.1.1.1");
            servers[n++] = inet_addr("8.8.8.8");
            const u64 deadline = armTicksToNs(armGetSystemTick()) + 3'000'000'000ull;
            for (int i = 0; i < n; i++) {
                const u64 now = armTicksToNs(armGetSystemTick());
                if (now >= deadline) break;
                const int timeout_ms = static_cast<int>(std::min<u64>(1500, (deadline - now) / 1'000'000));
                if (tsnx_dns_query_a(servers[i], host, out, timeout_ms) == 0) return 0;
                Log("dns: %s via %s failed: errno %d", host, inet_ntoa(in_addr{servers[i]}), errno);
            }
            return -1;
        }

        u32 CurrentIp() {
            u32 ip = 0;
            return R_SUCCEEDED(nifmGetCurrentIpAddress(&ip)) ? ip : 0;
        }

        // Tells the MITM our LAN (subnet routes overlapping it stay local).
        void SetLocalNet(u32 ip) {
            u32 cur = 0, mask = 0, gw = 0, dns1 = 0, dns2 = 0;
            unsigned len = 32;
            if (ip && R_SUCCEEDED(nifmGetCurrentIpConfigInfo(&cur, &mask, &gw, &dns1, &dns2)) && cur == ip) {
                len = static_cast<unsigned>(__builtin_popcount(mask));
            }
            ::tsnx::VSock::SetLocalNet(ntohl(ip), len);
        }

        // The network clock if synced, else the user clock. The time service
        // has room for only so many clients' clocks, and a new homebrew app
        // can't start without them (libnx fails with 2345-0038), so the
        // clocks are opened only while reading, never held.
        // *synced: it's the network clock (the user clock may be anything).
        u64 ConsoleUnixTime(bool *synced) {
            *synced = false;
            if (const Result rc = timeInitialize(); R_FAILED(rc)) {
                Log("time service: 0x%x (clock from server)", rc.GetValue());
                return 0;
            }
            u64 t = 0;
            if (R_SUCCEEDED(timeGetCurrentTime(TimeType_NetworkSystemClock, &t)) && t > static_cast<u64>(TSNX_BUILD_UNIX)) {
                *synced = true;
            } else if (R_FAILED(timeGetCurrentTime(TimeType_UserSystemClock, &t))) {
                t = 0;
            }
            timeExit();
            return t;
        }

        // ---- update check --------------------------------------------------

        // Once per boot, soon after connecting (once the "Connected" toast
        // is gone), or a minute after starting if it doesn't connect: a newer
        // release on GitHub gets a toast. Failures are only logged. Off with
        // update_check=off or the overlay's switch.
        constexpr const char NoUpdateCheckPath[] = "sdmc:/config/tailscale-nx/no-update-check";
        constexpr u64 UpdateCheckAfterConnectNs = 10'000'000'000ull;
        constexpr u64 UpdateCheckLatestNs = 60'000'000'000ull;
        constexpr u32 UpdateCheckTimeoutMs = 30'000;

        constinit bool g_update_check = false;  // still to do this boot
        constinit u64 g_update_check_at_ns = 0;  // 0: counted from the next tick
        constinit TsnxUpdate *g_update = nullptr;

        // Engine loop, runtime lock held. Only the start blocks (DNS lookup).
        void StepUpdateCheck(u64 now) {
            if (!g_update_check) return;
            if (!g_update) {
                if (g_update_check_at_ns == 0) g_update_check_at_ns = now + UpdateCheckLatestNs;
                if (status::IsConnected()) g_update_check_at_ns = std::min(g_update_check_at_ns, now + UpdateCheckAfterConnectNs);
                if (now < g_update_check_at_ns) return;
                if (!NetworkUp()) {
                    g_update_check_at_ns = now + 5'000'000'000ull;
                    return;
                }
                // Read now, so the overlay's switch applies to this boot too.
                if (FileExists(NoUpdateCheckPath)) {
                    g_update_check = false;
                    return;
                }
                g_update = tsnx_update_start(TSNX_UPDATE_REPO, tsnx_version(), tsnx_driver_now_ns(), UpdateCheckTimeoutMs);
                if (!g_update) {
                    Log("update check: out of memory");
                    g_update_check = false;
                    return;
                }
            }
            const int r = tsnx_update_step(g_update, tsnx_driver_now_ns());
            if (r == TSNX_UPDATE_PENDING) return;
            if (r == TSNX_UPDATE_NEWER) {
                Log("update check: %s is available (this is %s)", tsnx_update_latest(g_update), tsnx_version());
                status::AnnounceUpdate(tsnx_update_latest(g_update));
            } else if (r == TSNX_UPDATE_CURRENT) {
                Log("update check: up to date (latest release %s)", tsnx_update_latest(g_update));
            } else {
                Log("update check failed: %s", tsnx_update_error(g_update));
            }
            tsnx_update_free(g_update);
            g_update = nullptr;
            g_update_check = false;
        }

        // Sleep or pause (engine thread): the socket must close now. Checks
        // again a while after resuming.
        void SuspendUpdateCheck() {
            if (g_update) {
                tsnx_update_free(g_update);
                g_update = nullptr;
                Log("update check: interrupted; trying again after resuming");
            }
            g_update_check_at_ns = 0;
        }

        // Free system memory through boot; too little left gets a warning
        // in the log and a toast.
        void WatchBootMemory(u64 now_ns) {
            u64 low = 0;
            if (!memory::SampleBootLow(now_ns, BootLowWindowNs, &low) || low >= TSNX_CTL_LOW_SYSTEM_FREE_KB * 1024ull) return;
            Log("WARN memory: under %u KB free: modules started later can fail (2001-0132)", TSNX_CTL_LOW_SYSTEM_FREE_KB);
            status::AnnounceLowMemory(static_cast<u32>(low / 1024));
        }

        const char *EventName(u32 kind) {
            switch (kind) {
                case TSNX_EVENT_LOGIN_URL: return "login-url";
                case TSNX_EVENT_AUTHORIZED: return "authorized";
                case TSNX_EVENT_ADDRESSES: return "addresses";
                case TSNX_EVENT_PEERS: return "peers";
                case TSNX_EVENT_HOME_DERP: return "home-derp";
                case TSNX_EVENT_ERROR: return "error";
                case TSNX_EVENT_ENDPOINTS: return "endpoints";
                case TSNX_EVENT_PEER_PATH: return "path";
                case TSNX_EVENT_NODE_KEY: return "node-key";
                case TSNX_EVENT_CONTROL: return "control";
                default: return "log";
            }
        }

        bool OpenUdpLogSocket();

        void SetUpUdpLog(const char *target) {
            char host[48];
            const char *colon = std::strchr(target, ':');
            const int port = colon ? std::atoi(colon + 1) : 0;
            if (!colon || port <= 0 || port > 65535 || static_cast<size_t>(colon - target) >= sizeof host) return;
            std::memcpy(host, target, colon - target);
            host[colon - target] = 0;
            g_log_udp_addr.sin_family = AF_INET;
            g_log_udp_addr.sin_port = htons(static_cast<u16>(port));
            g_log_udp_addr.sin_addr.s_addr = inet_addr(host);
            if ((ntohl(g_log_udp_addr.sin_addr.s_addr) & 0xffc00000u) == 0x64400000u) {
                // A tailnet address (100.64.0.0/10): send through the engine.
                std::scoped_lock lk(g_log_mutex);
                g_log_tailnet = true;
                QueueTailnetLog(g_early_log, g_early_log_len);
                g_early_log_len = 0;
                g_early_log_done = true;
                return;
            }
            OpenUdpLogSocket();
        }

        // Sends queued log lines through the tunnel (engine loop, runtime lock
        // held). Waits while we're not on the tailnet; lines from boot are
        // kept (the oldest dropped if the queue fills).
        void FlushTailnetLog(TsnxEngine *engine) {
            static int32_t udp = 0;
            static char out[sizeof g_tailnet_log];
            if (!g_log_tailnet) return;
            const TsnxCtlStatus st = status::Get();
            if (st.state == TSNX_CTL_PAUSED || st.ipv4[0] == 0) return;
            if (armTicksToNs(armGetSystemTick()) < g_tailnet_log_hold_until_ns) return;
            size_t len;
            {
                std::scoped_lock lk(g_log_mutex);
                if (g_tailnet_log_len == 0) return;
                len = g_tailnet_log_len;
                std::memcpy(out, g_tailnet_log, len);
                g_tailnet_log_len = 0;
            }
            if (udp <= 0) udp = tsnx_net_udp_bind(engine, 0);
            if (udp <= 0) return;
            TsnxAddr dst = {};
            dst.family = 4;
            std::memcpy(dst.ip, &g_log_udp_addr.sin_addr.s_addr, 4);
            dst.port = ntohs(g_log_udp_addr.sin_port);
            for (size_t off = 0; off < len;) {
                const char *nl = static_cast<const char *>(std::memchr(out + off, '\n', len - off));
                const size_t n = (nl ? static_cast<size_t>(nl - (out + off)) : len - off) + (nl ? 1 : 0);
                tsnx_net_udp_sendto(engine, udp, reinterpret_cast<const u8 *>(out + off), n, &dst);
                off += n;
            }
        }

        void CloseUdpLogSocket() {
            std::scoped_lock lk(g_log_mutex);
            if (g_log_udp_fd >= 0) ::close(g_log_udp_fd);
            g_log_udp_fd = -1;
        }

        // Returns false if it couldn't (no socket).
        bool OpenUdpLogSocket() {
            if (g_log_udp_addr.sin_family != AF_INET || g_log_tailnet) return true;
            const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
            if (fd < 0) return false;
            // Send-only: keep its share of the socket buffer pool small.
            const int rcv = 0x1000, snd = 0x2000;
            ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv);
            ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &snd, sizeof snd);
            std::scoped_lock lk(g_log_mutex);
            if (g_log_udp_fd >= 0) ::close(g_log_udp_fd);
            g_log_udp_fd = fd;
            g_log_udp_lost = false;
            return true;
        }

        // Sends the lines logged so far over UDP, once the network is up (at
        // boot the log socket exists before Wi-Fi does); later lines go out
        // directly.
        void FlushEarlyLog() {
            std::scoped_lock lk(g_log_mutex);
            if (g_early_log_done) return;  // includes the tailnet case (queued instead)
            if (g_log_udp_fd < 0) {
                g_early_log_len = 0;
                g_early_log_done = true;
                return;
            }
            SendLogLines(g_early_log, g_early_log_len);
            g_early_log_len = 0;
            g_early_log_done = true;
        }

    }

    namespace {

        // ---- sleep / wake ----------------------------------------------------

        // With our sockets open and in use across sleep, the transition
        // failed and omm aborted (2165-0001). So we take part in power-state
        // changes (psc) and close every socket we own on the way down.
        constexpr auto TsnxPmModuleId = static_cast<psc::PmModuleId>(0x7453);
        constexpr psc::PmModuleId PmDependencies[] = {psc::PmModuleId_Nifm, psc::PmModuleId_Fs};

        psc::PmModule g_pm_module;
        constinit ::tsnx::Runtime *g_power_runtime = nullptr;
        alignas(os::ThreadStackAlignment) constinit u8 g_power_thread_stack[0x2000];  // measured: ~1 KB
        constinit os::ThreadType g_power_thread;
        constinit bool g_power_running = false;  // registered with psc, thread started

        // A stop from the overlay (StopForOverlay) asks the power thread to
        // leave psc, which it does only between transitions. Asked -> Taken
        // (the thread is deciding; can't be withdrawn) -> Done or Refused;
        // the asker may withdraw Asked -> Idle.
        enum PowerStop : int { PowerStop_Idle, PowerStop_Asked, PowerStop_Taken, PowerStop_Done, PowerStop_Refused };
        constinit std::atomic<int> g_power_stop = PowerStop_Idle;
        constinit os::EventType g_power_stop_event = {};

        // Every step is acknowledged without waiting on the network: by the
        // time "sleep ready" arrives the socket service may already be asleep,
        // and a blocked call there would hang the whole transition. So the
        // sockets close on the first step down (FullAwake -> MinimumAwake),
        // while everything is still awake, and reopen after FullAwake is
        // acknowledged, on the engine thread.
        void PowerThread(void *) {
            psc::PmState last = psc::PmState_FullAwake;
            bool suspended = false;
            // Time between being asked and acknowledging, over a wake's steps
            // (the system waits on every module, so this is our share).
            u64 wake_held_ns = 0;
            bool waking = false;
            auto handle_request = [&] {
                const u64 asked = armTicksToNs(armGetSystemTick());
                psc::PmState state;
                psc::PmFlagSet flags;
                if (R_FAILED(g_pm_module.GetRequest(std::addressof(state), std::addressof(flags)))) return;
                if (!suspended && last == psc::PmState_FullAwake && state != psc::PmState_FullAwake) {
                    // Every socket must be closed before we acknowledge: with
                    // ours open, the transition fails and omm aborts (2165-0001;
                    // also seen when this ran asynchronously). The engine thread
                    // does the closing; this thread never touches the socket
                    // service (it may already be asleep if the system went
                    // straight to "sleep ready") and waits a bounded time.
                    g_log_udp_paused = true;
                    Log("power: leaving full awake (state %d); closing sockets", static_cast<int>(state));
                    // A reboot or power-off (ShutdownReady) never wakes, so it
                    // must not count as a failed sleep.
                    if (state != psc::PmState_ShutdownReady) WriteWholeFile(SleepingPath, "1", 1);  // removed on wake; see PassesCrashGuard
                    g_power_runtime->RequestSuspend(::tsnx::Runtime::kSleep);
                    const u64 deadline = armTicksToNs(armGetSystemTick()) + 2'500'000'000ull;
                    while (!g_power_runtime->IsSuspended() && armTicksToNs(armGetSystemTick()) < deadline) {
                        os::SleepThread(TimeSpan::FromMilliSeconds(10));
                    }
                    if (!g_power_runtime->IsSuspended()) Log("power: sockets not closed in time; continuing");
                    suspended = true;
                }
                if (state == psc::PmState_ShutdownReady) {
                    // A clean power-off or reboot: this boot ended normally, so
                    // it mustn't count towards the crash guard (people reboot
                    // a lot while setting things up).
                    static_cast<void>(fs::DeleteFile(StartingPath));
                    if (suspended) static_cast<void>(fs::DeleteFile(SleepingPath));
                }
                if (const Result rc = g_pm_module.Acknowledge(state, ResultSuccess()); R_FAILED(rc)) Log("power: acknowledge failed: 0x%x", rc.GetValue());
                // Wake steps: from "essential services awake" up to full awake
                // (a light sleep goes straight back to full awake).
                if (state == psc::PmState_EssentialServicesAwake) waking = true;
                if (suspended && (waking || state == psc::PmState_FullAwake)) wake_held_ns += armTicksToNs(armGetSystemTick()) - asked;
                if (suspended && state == psc::PmState_FullAwake) {
                    g_log_udp_paused = false;
                    g_power_runtime->Resume(::tsnx::Runtime::kSleep);
                    suspended = false;
                    static_cast<void>(fs::DeleteFile(SleepingPath));
                    static_cast<void>(fs::DeleteFile(SleepFailuresPath));
                    Log("power: awake; reconnecting (we held the wake for %llu us)", static_cast<unsigned long long>(wake_held_ns / 1000));
                    wake_held_ns = 0;
                    waking = false;
                }
                last = state;
            };
            for (;;) {
                os::WaitAny(g_pm_module.GetEventPointer()->GetBase(), std::addressof(g_power_stop_event));
                if (g_pm_module.GetEventPointer()->TryWait()) handle_request();
                if (!os::TryWaitEvent(std::addressof(g_power_stop_event))) continue;
                int expected = PowerStop_Asked;
                if (!g_power_stop.compare_exchange_strong(expected, PowerStop_Taken)) continue;  // withdrawn
                // Only fully awake with no request waiting; one that just
                // arrived is handled first, and the stop refused.
                if (g_pm_module.GetEventPointer()->TryWait()) {
                    handle_request();
                } else if (!suspended && last == psc::PmState_FullAwake) {
                    if (const Result rc = g_pm_module.Finalize(); R_SUCCEEDED(rc)) {
                        Log("power: left psc (stopping)");
                        g_power_stop = PowerStop_Done;
                        return;
                    } else {
                        Log("power: leaving psc failed: 0x%x", rc.GetValue());
                    }
                }
                g_power_stop = PowerStop_Refused;
            }
        }

        // Without psc, sleep with our sockets open makes omm abort (the
        // console restarts): false means don't run at all.
        bool StartPowerHandling(::tsnx::Runtime &rt) {
            g_power_runtime = std::addressof(rt);
            if (R_FAILED(::pscmInitialize())) {
                Log("power: psc unavailable; not starting (sleep would fail)");
                return false;
            }
            if (const Result rc = g_pm_module.Initialize(TsnxPmModuleId, PmDependencies, util::size(PmDependencies), os::EventClearMode_AutoClear); R_FAILED(rc)) {
                Log("power: psc module registration failed: 0x%x; not starting (sleep would fail)", rc.GetValue());
                return false;
            }
            os::InitializeEvent(std::addressof(g_power_stop_event), false, os::EventClearMode_AutoClear);
            stack_watch::Paint(g_power_thread_stack, sizeof g_power_thread_stack);
            if (R_FAILED(os::CreateThread(std::addressof(g_power_thread), PowerThread, nullptr, g_power_thread_stack, sizeof g_power_thread_stack,
                                          os::GetThreadCurrentPriority(os::GetCurrentThread())))) {
                Log("power: cannot create thread; not starting");
                static_cast<void>(g_pm_module.Finalize());
                return false;
            }
            os::SetThreadNamePointer(std::addressof(g_power_thread), "tsnx.Power");
            stack_watch::Add("power", std::addressof(g_power_thread));
            os::StartThread(std::addressof(g_power_thread));
            g_power_running = true;
            return true;
        }

        // Leaves psc for a stop, if no power transition is under way. Once
        // this returns true the system no longer waits for us at sleep, so
        // our sockets must already be closed.
        bool StopPowerHandling() {
            if (!g_power_running) return true;
            g_power_stop = PowerStop_Asked;
            os::SignalEvent(std::addressof(g_power_stop_event));
            const u64 deadline = armTicksToNs(armGetSystemTick()) + 3'000'000'000ull;
            for (;;) {
                const int st = g_power_stop.load();
                if (st == PowerStop_Done || st == PowerStop_Refused) break;
                if (st == PowerStop_Asked && armTicksToNs(armGetSystemTick()) > deadline) {
                    int expected = PowerStop_Asked;
                    if (g_power_stop.compare_exchange_strong(expected, PowerStop_Idle)) return false;
                }
                // Taken: the thread is deciding (bounded by one request).
                os::SleepThread(TimeSpan::FromMilliSeconds(10));
            }
            const bool done = g_power_stop.load() == PowerStop_Done;
            if (done) {
                g_power_running = false;
            } else {
                g_power_stop = PowerStop_Idle;
            }
            return done;
        }

    }

    namespace init {

        // Only what logging needs; everything else is initialized in Main()
        // where failures are logged and end the process cleanly, never in a
        // fatal error screen.
        void InitializeSystemModule() {
            R_ABORT_UNLESS(sm::Initialize());
            fs::InitializeForSystem();
            fs::SetEnabledAutoAbort(false);
        }

        void FinalizeSystemModule() {}

        void Startup() {
            init::InitializeAllocator(g_malloc_buffer, sizeof(g_malloc_buffer));
        }

    }

    void NORETURN Exit(int rc) {
        AMS_UNUSED(rc);
        ::svcExitProcess();
        __builtin_unreachable();
    }

    // The overlay's Start writes its system tick to StartRequestedPath just
    // before launching us. A fresh one means this isn't a boot-time start
    // (the tick restarts at boot, so a leftover from an earlier boot is
    // never fresh). Always consumed.
    bool StartedFromOverlay() {
        char buf[32] = {};
        const bool have = ReadWholeFile(StartRequestedPath, buf, sizeof buf) > 0;
        static_cast<void>(fs::DeleteFile(StartRequestedPath));
        if (!have) return false;
        const u64 asked = std::strtoull(buf, nullptr, 10);
        const u64 now = armGetSystemTick();
        if (asked == 0 || asked > now || armTicksToNs(now - asked) > StartRequestFreshNs) return false;
        Log("started from the overlay");
        return true;
    }

    // Crash-loop guard: stays off (and writes `crashed`) after repeated
    // boots that died early, or repeated sleeps that never woke up.
    bool PassesCrashGuard() {
        auto give_up = [](const char *why) {
            Log("%s: disabling (see %s)", why, CrashedPath);
            char msg[256];
            const int n = util::SNPrintf(msg, sizeof msg,
                                        "tailscale-nx stopped itself: %s.\n"
                                        "See sysmodule.log / sysmodule.log.1. Delete this file to try again.\n", why);
            WriteWholeFile(CrashedPath, msg, n);
            static_cast<void>(fs::DeleteFile(StartingPath));
            static_cast<void>(fs::DeleteFile(SleepFailuresPath));
            return false;
        };
        if (FileExists(CrashedPath)) {
            Log("%s exists (earlier runs failed): staying off; delete it to retry", CrashedPath);
            return false;
        }

        char buf[16] = {};
        if (FileExists(SleepingPath)) {
            // The console went to sleep with us running and never woke us.
            static_cast<void>(fs::DeleteFile(SleepingPath));
            const int failures = (ReadWholeFile(SleepFailuresPath, buf, sizeof buf) > 0 ? std::atoi(buf) : 0) + 1;
            if (failures >= MaxSleepFailures) return give_up("the console didn't wake from sleep twice in a row");
            Log("warning: the last sleep never woke up (%d of %d before disabling)", failures, MaxSleepFailures);
            WriteWholeFile(SleepFailuresPath, buf, util::SNPrintf(buf, sizeof buf, "%d", failures));
        }

        if (StartedFromOverlay()) return true;
        if (armTicksToNs(armGetSystemTick()) > BootStartWithinNs) return true;  // started by hand
        const int count = ReadWholeFile(StartingPath, buf, sizeof buf) > 0 ? std::atoi(buf) : 0;
        if (count >= MaxUnhealthyStarts) return give_up("3 boots in a row crashed within 3 minutes");
        WriteWholeFile(StartingPath, buf, util::SNPrintf(buf, sizeof buf, "%d", count + 1));
        return true;
    }

    namespace {

        constinit ::tsnx::Runtime *g_runtime = nullptr;
        constinit std::atomic<bool> g_stopping = false;  // committed: exit once the engine loop ends
        constinit bool g_stop_failed = false;  // committed but can't exit: idle until restart

        // tsnx:ctl Stop, on the ctl thread. Exiting is safe only with no
        // client session through our MITM, the MITM uninstalled from sm
        // (sm aborts on queries to a dead owner), our psc module gone (the
        // system would wait on it at sleep) and our sockets closed before
        // that. Each check that can refuse runs while it can still be undone.
        u32 StopForOverlay(u32 *detail) {
            *detail = 0;
            if (g_stopping) return TSNX_CTL_STOP_OK;
            if (g_stop_failed) return TSNX_CTL_STOP_FAILED;
            if (!g_runtime) return TSNX_CTL_STOP_BUSY;
            Log("stop: requested from the overlay");

            // 1. No homebrew sessions; new ones bypass us from now on.
            switch (bsd_mitm::PrepareStop(detail)) {
                case bsd_mitm::StopCheck::Ok:
                    break;
                case bsd_mitm::StopCheck::Homebrew:
                    Log("stop: refused, homebrew has %u session(s) through us", *detail);
                    return TSNX_CTL_STOP_HOMEBREW;
                case bsd_mitm::StopCheck::Busy:
                    return TSNX_CTL_STOP_BUSY;
            }
            // 2. Close the engine's sockets (and the UDP log's).
            if (!g_runtime->Suspend(::tsnx::Runtime::kStopping, std::chrono::milliseconds(3000))) {
                Log("stop: refused, the engine didn't close its sockets in time");
                g_runtime->Resume(::tsnx::Runtime::kStopping);
                bsd_mitm::CancelStop();
                return TSNX_CTL_STOP_BUSY;
            }
            // 3. Leave psc, unless a sleep or wake is under way.
            if (!StopPowerHandling()) {
                Log("stop: refused, a power state change is under way");
                g_runtime->Resume(::tsnx::Runtime::kStopping);
                bsd_mitm::CancelStop();
                return TSNX_CTL_STOP_BUSY;
            }

            // Committed. On failure from here on the process stays, idle:
            // engine suspended, out of psc, new sessions not MITM'd.
            status::SetStopping();
            // A deliberate stop isn't a failed boot for the crash guard.
            static_cast<void>(fs::DeleteFile(StartingPath));
            if (!bsd_mitm::UninstallForStop()) {
                Log("stop: couldn't detach from the system cleanly; staying idle until the console restarts");
                g_stop_failed = true;
                return TSNX_CTL_STOP_FAILED;
            }
            Log("stop: exiting (it starts again at boot, or from the overlay)");
            g_stopping = true;
            g_runtime->Stop();  // the main thread exits once the loop returns
            return TSNX_CTL_STOP_OK;
        }

        // After StopForOverlay: nothing of ours is registered anywhere, and
        // our threads are idle. End the process without running global
        // destructors under those threads.
        void NORETURN ExitAfterStop() {
            os::SleepThread(TimeSpan::FromMilliSeconds(250));  // let the ctl reply go out
            {
                std::scoped_lock lk(g_log_mutex);
                if (g_log_open) fs::CloseFile(g_log_file);
                g_log_open = false;
            }
            ::svcExitProcess();
            __builtin_unreachable();
        }

    }

    void Main() {
        stack_watch::AddCurrent("main");
        // Without the SD card there is nothing to log to or configure from.
        if (R_FAILED(fs::MountSdCard("sdmc"))) return;
        static_cast<void>(fs::CreateDirectory("sdmc:/config"));
        static_cast<void>(fs::CreateDirectory(ConfigDir));
        OpenLog();
        Log("tailscale-nx sysmodule %s starting", tsnx_version());
        if (FileExists(DisabledPath)) {
            Log("%s exists: staying disabled", DisabledPath);
            return;
        }
        // Our memory was taken when we were launched; if that left the
        // system short, give it back now (exiting), before anything needs it.
        // Not a failure for the crash guard. Only useful for a start from the
        // overlay: at boot most other sysmodules start after us (about 14 MB
        // later on a typical setup), so plenty is still free here.
        u64 sys_free = 0, sys_total = 0;
        const bool pool_known = memory::SystemPool(&sys_free, &sys_total);
        Log("memory: %lu KB (fixed); system memory free: %lu KB of %lu KB", static_cast<unsigned long>(memory::Own() / 1024),
            static_cast<unsigned long>(sys_free / 1024), static_cast<unsigned long>(sys_total / 1024));
        if (pool_known && sys_free < MinSystemFree) {
            char why[200];
            const int n = util::SNPrintf(why, sizeof why,
                                         "Too little system memory: other sysmodules leave %lu KB free with tailscale-nx running, "
                                         "and it keeps %lu KB free for the system.\n",
                                         static_cast<unsigned long>(sys_free / 1024), static_cast<unsigned long>(MinSystemFree / 1024));
            Log("%.*s; not starting", n - 1, why);
            WriteWholeFile(NotStartedPath, why, static_cast<size_t>(n));
            return;
        }
        static_cast<void>(fs::DeleteFile(NotStartedPath));
        if (!PassesCrashGuard()) return;

        // Services, initialized here so a failure is a logged, clean exit.
        if (Result rc = nifmInitialize(NifmServiceType_Admin); R_FAILED(rc)) {
            Log("nifmInitialize failed: 0x%x", rc.GetValue());
            return;
        }
        if (Result rc = bsdInitialize(&BsdConfig, SocketConfig.num_bsd_sessions, SocketConfig.bsd_service_type); R_FAILED(rc)) {
            Log("bsdInitialize failed: 0x%x", rc.GetValue());
            return;
        }
        if (Result rc = socketInitialize(&SocketConfig); R_FAILED(rc)) {
            Log("socketInitialize failed: 0x%x", rc.GetValue());
            return;
        }

        Config cfg;
        LoadConfig(cfg);
        if (cfg.log_udp[0]) SetUpUdpLog(cfg.log_udp);
        tsnx_set_log_callback([](u32 level, const char *msg) { Log("%s%s", level <= 2 ? "WARN " : "", msg); }, 3);
        tsnx_set_resolver(ResolveViaDns);

        u8 seed[32];
        os::GenerateRandomBytes(seed, sizeof seed);
        tsnx_seed_rng(seed);
        if (const u32 st = tsnx_selftest(); st != TSNX_SELFTEST_OK) {
            Log("crypto selftest FAILED (%u); not starting", st);
            return;
        }

        u8 machine[32], node[32], disco[32];
        if (!LoadOrCreateKeys(machine, node, disco)) {
            Log("cannot read/write %s", StatePath);
            return;
        }

        // Boot2 runs before Wi-Fi is up (about 25 s before, typically).
        // nifm only signals events for network requests of our own, which
        // would change how it manages the connection, so poll instead: one
        // cheap IPC per 100 ms, so we start soon after Wi-Fi does.
        if (!NetworkUp()) {
            Log("waiting for the network");
            while (!NetworkUp()) {
                WatchBootMemory(armTicksToNs(armGetSystemTick()));
                os::SleepThread(TimeSpan::FromMilliSeconds(100));
            }
        }
        u32 ip = CurrentIp();
        Log("network up, local address %s", inet_ntoa(in_addr{ip}));
        SetLocalNet(ip);
        FlushEarlyLog();

        // Only a dev setup (self-signed control/DERP) has one; the engine
        // copies it, so it lives on the heap just until then.
        std::unique_ptr<u8[]> ca;
        s64 ca_len = -1;
        if (cfg.ca_cert[0]) {
            ca = std::make_unique<u8[]>(16_KB);
            ca_len = ReadWholeFile(cfg.ca_cert, reinterpret_cast<char *>(ca.get()), 16_KB);
            if (ca_len <= 0) Log("cannot read ca_cert %s", cfg.ca_cert);
        }

        bool corrected = false, synced = false;
        const u64 console_time = ConsoleUnixTime(&synced);
        u64 unix_time = tsnx_checked_unix_time(console_time, synced, cfg.control_url, &corrected);
        if (corrected) {
            const long long off = static_cast<long long>(unix_time) - static_cast<long long>(console_time);
            Log("console clock is %lld day(s) %s (%llu); using the control server's time (%llu), and certificate dates aren't checked. "
                "Set the date and time in System Settings",
                (off < 0 ? -off : off) / 86400, off < 0 ? "ahead" : "behind", static_cast<unsigned long long>(console_time),
                static_cast<unsigned long long>(unix_time));
        }
        const bool clock_right = unix_time != 0 && !corrected;
        if (unix_time == 0) unix_time = console_time;
        // The console's ssl service does our TLS (control, DERP, the update
        // check). It checks certificate dates by the console's clock, so
        // only when that's right.
        if (const u32 rc = tsnx_ssl_init(clock_right); rc != 0) {
            Log("ssl service: 0x%x", rc);
        }
        if (ca_len > 0) {
            if (const u32 rc = tsnx_ssl_add_root(ca.get(), static_cast<size_t>(ca_len)); rc != 0) Log("ca_cert not accepted: 0x%x", rc);
        }

        TsnxConfig ecfg = {};
        ecfg.control_url = cfg.control_url;
        ecfg.auth_key = cfg.auth_key[0] ? cfg.auth_key : nullptr;
        ecfg.hostname = cfg.hostname;
        ecfg.machine_key = machine;
        ecfg.node_key = node;
        ecfg.disco_key = disco;
        ecfg.extra_root_der = ca_len > 0 ? ca.get() : nullptr;
        ecfg.extra_root_len = ca_len > 0 ? static_cast<size_t>(ca_len) : 0;
        TsnxEngine *engine = tsnx_engine_new(&ecfg, tsnx_driver_now_ns(), unix_time);
        ca.reset();
        if (!engine) {
            Log("engine init failed (control_url %s)", cfg.control_url);
            return;
        }
        // Peer names or addresses changed: refresh the hosts file (debounced
        // in the loop below). Events arrive with the runtime lock held.
        static u64 hosts_dirty_since = 0;
        TsnxDriver *driver = tsnx_driver_new(engine, [](void *ctx, const TsnxEvent *ev) {
            Log("%s: %s (%u)", EventName(ev->kind), ev->text, ev->value);
            if (ev->kind == TSNX_EVENT_NODE_KEY) SaveNodeKey(static_cast<TsnxEngine *>(ctx));
            status::OnEvent(*ev);
            if ((ev->kind == TSNX_EVENT_PEERS || ev->kind == TSNX_EVENT_ADDRESSES) && hosts_dirty_since == 0) {
                hosts_dirty_since = armTicksToNs(armGetSystemTick());
            }
            if (ev->kind == TSNX_EVENT_PEERS) {
                // Subnet routes and peers outside 100.64.0.0/10 for the MITM
                // (64 * 18 bytes: static, not stack).
                static TsnxPrefix routes[::tsnx::VSock::MaxRoutes];
                const size_t n = tsnx_engine_routes(static_cast<TsnxEngine *>(ctx), routes, ::tsnx::VSock::MaxRoutes);
                static size_t logged = SIZE_MAX;
                if (n != logged) {
                    logged = n;
                    Log("routes in use: %zu (subnet routes, and peers' addresses outside 100.64.0.0/10)%s", n, n > ::tsnx::VSock::MaxRoutes ? " (only the first 64 are used)" : "");
                }
                ::tsnx::VSock::SetRoutes(routes, std::min(n, ::tsnx::VSock::MaxRoutes));
            }
        }, engine);
        const bool accept_routes = std::strcmp(cfg.accept_routes, "off") != 0;
        tsnx_engine_set_accept_routes(engine, accept_routes);
        const bool magicdns = std::strcmp(cfg.magicdns, "off") != 0;
        if (cfg.overlay_budget_kb[0]) {
            // Bounded by the sysmodule's heap (heap_size.h): the engine and
            // the MITM need about 300 KB of it besides the overlay buffers.
            const unsigned long kb = std::clamp(std::strtoul(cfg.overlay_budget_kb, nullptr, 10), 128ul, 384ul);
            tsnx_net_set_budget(engine, kb * 1024);
            Log("overlay buffer budget: %lu KB", kb);
        }
        if (tsnx_driver_open_udp(driver, 41641) != 0 && tsnx_driver_open_udp(driver, 0) != 0) Log("no UDP socket: DERP only");
        std::string error;
        auto rt = ::tsnx::Runtime::Adopt(engine, driver, &error);
        if (!rt) {
            Log("runtime: %s (errno %d)", error.c_str(), errno);
            return;
        }
        Log("engine started: control %s, hostname %s", cfg.control_url, cfg.hostname);
        // Before the loop and the MITM threads use the engine.
        if (std::strcmp(cfg.taildrop, "off") != 0) taildrop::Start(driver);

        // Homebrew sockets to tailnet addresses go through the engine.
        // The log socket goes down and up with the engine's own (sleep).
        // Coming back counts as having been offline (see the loop below).
        g_update_check = std::strcmp(cfg.update_check, "off") != 0;
        // Slow steps of the engine loop run after its tick, without the
        // runtime lock (see Runtime::Run): the network check (nifm calls,
        // 3-7 ms), the hosts file (most of a second) and log lines written
        // to the SD card.
        bool network_check_due = false, network_checked = false, hosts_due = false;
        u32 network_ip = 0;
        bool udp_fresh = false;  // the UDP socket was opened since we last had an address (it was opened with one)
        rt->SetSuspendHooks([] {
            {
                std::scoped_lock lk(g_log_mutex);
                EmitDeferredLog();  // the loop won't run to write them
            }
            CloseUdpLogSocket();
            SuspendUpdateCheck();
        }, [&ip, &network_checked, &udp_fresh] {
            network_checked = false;  // from before the sleep
            udp_fresh = true;
            g_tailnet_log_hold_until_ns = armTicksToNs(armGetSystemTick()) + 10'000'000'000ull;
            if (!OpenUdpLogSocket()) g_log_udp_lost = true;  // the network check retries
            ip = 0;
            g_last_round_ns = 0;
            status::EngineRan(armTicksToNs(armGetSystemTick()));
        });
        if (!StartPowerHandling(*rt)) return;
        g_runtime = rt.get();
        // mitm=homebrew (default), off, or homebrew,sys-ftpd (which also
        // serves ftpsrv; homebrew,ftpsrv says the same). Homebrew
        // includes forwarders (non-01 IDs); mitm_titles adds others.
        // mitm_tls=off leaves their ssl sessions alone (TLS to tunnel
        // addresses then fails), as a fallback if it breaks an app's HTTPS.
        // mitm_bsd_s=off leaves homebrew's bsd:s sessions alone (apps that
        // open it then bypass the tailnet).
        const bool mitm = bsd_mitm::Start(*rt, std::strcmp(cfg.mitm, "off") == 0 ? bsd_mitm::Scope::Off : bsd_mitm::Scope::Homebrew,
                                          std::strstr(cfg.mitm, "sys-ftpd") != nullptr || std::strstr(cfg.mitm, "ftpsrv") != nullptr, cfg.mitm_titles,
                                          std::strcmp(cfg.mitm_tls, "off") != 0, std::strcmp(cfg.mitm_bsd_s, "off") != 0);

        // Status for the overlay (and the user's pause switch, applied before
        // the engine loop's first round), then its control service.
        status::Initialize(*rt, (mitm ? TSNX_CTL_FLAG_MITM : 0) | (magicdns ? TSNX_CTL_FLAG_MAGICDNS : 0),
                           std::strcmp(cfg.connect_notice, "off") != 0);
        ctl::Start(StopForOverlay);

        // Engine loop on this thread; housekeeping between rounds. Re-detect
        // our address after Wi-Fi changes (roaming, sleep/wake): every 5 s,
        // or 250 ms while offline (a wake usually finds Wi-Fi still down).
        // Back online, control and DERP retry at once rather than after the
        // backoff their failures while offline grew, and the LAN endpoint is
        // refreshed.
        u64 last_check = armTicksToNs(armGetSystemTick());
        u64 last_heap_log = 0;
        const u64 started = armTicksToNs(armGetSystemTick());
        bool healthy = false;
        size_t heap_all_peak = 0;
        int batched = 0;  // the driver's batched receive state, as last logged
        // The driver's UDP socket reopens and the loop's wake pairs remade, as
        // last logged, and when: while offline it can be every second, so a
        // line every 10 s at most.
        unsigned int udp_reopens = 0;
        uint64_t wake_remakes = 0;
        u64 last_udp_log = 0, last_wake_log = 0;
        {
            std::scoped_lock lk(g_log_mutex);
            g_log_defer_thread = os::GetCurrentThread();
        }
        // The engine loop runs on core 2 when it can (see bsd_mitm::EngineCores).
        os::SetThreadCoreMask(os::GetCurrentThread(), bsd_mitm::PreferredCore, bsd_mitm::EngineCores);
        rt->Run([&](TsnxDriver *d) {
            const u64 now = armTicksToNs(armGetSystemTick());
            WatchBootMemory(now);
            // A round takes at most about a second (the poll timeout).
            if (g_last_round_ns && now - g_last_round_ns > 3'000'000'000ull) {
                Log("engine loop stalled: %llu ms since the last round", static_cast<unsigned long long>((now - g_last_round_ns) / 1'000'000));
            }
            g_last_round_ns = now;
            status::EngineRan(now);
            TsnxActivePeer active[TSNX_CTL_MAX_PEERS];
            status::SetActivePeers(active, tsnx_engine_active_peers(engine, active, TSNX_CTL_MAX_PEERS));
            // Whole-heap use (Rust, C++, C), sampled every round; the Rust
            // peak below is exact.
            const size_t heap_free = init::GetAllocator()->GetTotalFreeSize();
            heap_all_peak = std::max(heap_all_peak, MallocBufferSize - std::min(heap_free, MallocBufferSize));
            if (!healthy && now - started > HealthyAfterNs) {
                healthy = true;
                static_cast<void>(fs::DeleteFile(StartingPath));
                Log("running stably; crash guard reset");
            }
            if (now - last_heap_log > 60'000'000'000ull) {
                last_heap_log = now;
                size_t cur = 0, peak = 0;
                tsnx_heap_stats(&cur, &peak);
                size_t tcp_open = 0, tcp_closing = 0, tcp_closing_bytes = 0;
                tsnx_net_tcp_stats(engine, &tcp_open, &tcp_closing, &tcp_closing_bytes);
                Log("heap: rust %zu KB (peak %zu), all %zu KB (peak %zu, largest free %zu) of %zu KB; overlay buffers %zu KB (tcp: %zu open, %zu closing with %zu KB)",
                    cur / 1024, peak / 1024, (MallocBufferSize - std::min(heap_free, MallocBufferSize)) / 1024, heap_all_peak / 1024,
                    init::GetAllocator()->GetAllocatableSize() / 1024, MallocBufferSize / 1024, tsnx_net_buffer_usage(engine) / 1024, tcp_open,
                    tcp_closing, tcp_closing_bytes / 1024);
                char classes[200];
                tsnx_heap_classes(classes, sizeof classes);
                Log("heap by size (KB/allocs): %s", classes);
                stack_watch::Log();
            }
            int bsd_errno = 0;
            if (const int b = tsnx_driver_batched_receive(d, &bsd_errno); b != batched) {
                batched = b;
                if (b > 0) {
                    Log("udp: batched receive");
                } else {
                    Log("udp: one datagram per call (batched receive errno %d)", bsd_errno);
                }
            }
            if (const unsigned int r = tsnx_driver_udp_reopens(d); r != udp_reopens && now - last_udp_log >= 10'000'000'000ull) {
                udp_reopens = r;
                last_udp_log = now;
                Log("udp: socket reopened on port %u (%u so far)", tsnx_driver_udp_port(d), r);
            }
            if (const uint64_t w = rt->WakeRemakes(); w != wake_remakes && now - last_wake_log >= 10'000'000'000ull) {
                wake_remakes = w;
                last_wake_log = now;
                Log("loop: wake sockets remade (%llu so far)", static_cast<unsigned long long>(w));
            }
            FlushTailnetLog(engine);
            Timed("update check", [&] { StepUpdateCheck(now); });
            if (magicdns && hosts_dirty_since != 0 && now - hosts_dirty_since > 3'000'000'000ull) {
                hosts_dirty_since = 0;
                hosts_due = hosts::Collect(engine);
            }
            if (now - last_check > (ip ? 5'000'000'000ull : 250'000'000ull)) {
                last_check = now;
                network_check_due = true;
            }
            if (network_checked) {
                network_checked = false;
                const u32 cur = network_ip;
                status::SetOffline(cur == 0);
                if (cur && g_log_udp_lost) OpenUdpLogSocket();
                if (cur != ip) {
                    Log("local address changed: %s", cur ? inet_ntoa(in_addr{cur}) : "(offline)");
                    if (cur && !ip) tsnx_engine_network_up(engine, tsnx_driver_now_ns());
                    ip = cur;
                    SetLocalNet(cur);
                    // Back from Airplane Mode or on another network, the
                    // socket may have been dropped with the old one, unnoticed
                    // so far: a new one, same port (which re-advertises our
                    // endpoints too). Not when it was opened since we last
                    // had an address (at start, and after a wake).
                    if (cur && (udp_fresh || tsnx_driver_reopen_udp(d) != 0)) tsnx_driver_refresh_endpoints(d);
                    if (cur) udp_fresh = false;
                }
            }
        }, [&] {
            if (network_check_due) {
                network_check_due = false;
                Timed("network check", [&] { network_ip = NetworkUp() ? CurrentIp() : 0; });
                network_checked = true;
            }
            if (hosts_due) {
                hosts_due = false;
                Timed("hosts file update", [] { hosts::Write(); });
            }
            std::scoped_lock lk(g_log_mutex);
            EmitDeferredLog();
        });
        {
            std::scoped_lock lk(g_log_mutex);
            g_log_defer_thread = nullptr;
            EmitDeferredLog();
        }
        // Only a stop from the overlay ends the loop.
        if (g_stopping) ExitAfterStop();
        Log("engine loop ended unexpectedly; exiting");
        bsd_mitm::UninstallForExit();
        ::svcExitProcess();
    }

}

namespace ams {

    // A crash in this process (libstratosphere's CrashHandler builds `ctx`
    // and calls this; the default reboots into the fatal screen). Log where
    // it happened, as offsets into our binary for addr2line, then end only
    // this process: tailscale-nx stops but the console keeps running.
    // Runs on the one-page exception stack, maybe with the log mutex held,
    // so it formats into a static buffer and writes without locking.
    void ExceptionHandler(FatalErrorContext *ctx) {
        static char line[640];
        const u64 base = ctx->module_base;
        auto off = [base](u64 a) { return a >= base ? a - base : a; };
        // x0/x1: an abort's failing Result is usually among them.
        int n = util::SNPrintf(line, sizeof line, "CRASH desc 0x%x: pc +0x%lx lr +0x%lx far 0x%lx sp 0x%lx base 0x%lx x0 0x%lx x1 0x%lx; trace",
                               ctx->error_desc, off(ctx->pc), off(ctx->lr), ctx->far, ctx->sp, base, ctx->gprs[0], ctx->gprs[1]);
        for (u64 i = 0; i < ctx->stack_trace_size && i < 12 && n < static_cast<int>(sizeof line) - 24; i++) {
            n += util::SNPrintf(line + n, sizeof line - n, " +0x%lx", off(ctx->stack_trace[i]));
        }
        if (n > static_cast<int>(sizeof line) - 2) n = sizeof line - 2;
        line[n++] = '\n';
        if (g_log_open) {
            // Lines the engine thread logged since the loop last wrote them.
            if (g_early_log_done && g_early_log_len) {
                static_cast<void>(fs::WriteFile(g_log_file, g_log_offset, g_early_log, g_early_log_len, fs::WriteOption::Flush));
                g_log_offset += g_early_log_len;
            }
            static_cast<void>(fs::WriteFile(g_log_file, g_log_offset, line, n, fs::WriteOption::Flush));
            g_log_offset += n;
        }
        if (g_log_udp_fd >= 0) {
            ::sendto(g_log_udp_fd, line, n, 0, reinterpret_cast<sockaddr *>(std::addressof(g_log_udp_addr)), sizeof g_log_udp_addr);
        }
        bsd_mitm::UninstallForExit();
        svcExitProcess();
        __builtin_unreachable();
    }

}

extern "C" [[noreturn]] void tsnx_platform_panic(const uint8_t *msg, size_t len) {
    ams::g_log_defer_thread = nullptr;  // written now, with any lines still waiting
    ams::Log("PANIC in tsnx core: %.*s", static_cast<int>(len), reinterpret_cast<const char *>(msg));
    AMS_ABORT("tsnx core panic");
}

// libstratosphere routes operator new/delete through its allocator only when
// asked; send them to malloc (backed by g_malloc_buffer).
void *operator new(size_t size) { return std::malloc(size); }
void *operator new(size_t size, const std::nothrow_t &) { return std::malloc(size); }
void operator delete(void *p) { std::free(p); }
void operator delete(void *p, size_t) { std::free(p); }
void *operator new[](size_t size) { return std::malloc(size); }
void *operator new[](size_t size, const std::nothrow_t &) { return std::malloc(size); }
void operator delete[](void *p) { std::free(p); }
void operator delete[](void *p, size_t) { std::free(p); }

// The shared C helpers' snprintf, routed to libstratosphere's formatter
// (the sysmodule build defines snprintf=tsnx_snprintf): newlib's would add
// its float formatting and stdio to the binary.
extern "C" int tsnx_snprintf(char *dst, size_t size, const char *fmt, ...) {
    std::va_list vl;
    va_start(vl, fmt);
    const int n = ams::util::VSNPrintf(dst, size, fmt, vl);
    va_end(vl);
    return n;
}

// Used by the shared app helpers (tsnx_app.c).
extern "C" void tsnx_platform_random(uint8_t *buf, size_t len) { ams::os::GenerateRandomBytes(buf, len); }
