// See bsd_mitm.hpp.
//
// Request layouts follow libnx's bsd.c (what homebrew sends). A handler either
// serves the call through VSock or returns ResultShouldForwardToSession, which
// passes the original request to the real bsd:u untouched. Only sockets VSock
// tracks (created while the MITM was active) can become virtual; for all
// others every command is forwarded, so plain networking costs one extra hop.
#include <stratosphere.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <vector>

#include "bridge.hpp"
#include "bsd_mitm.hpp"
#include "log.hpp"
#include "runtime.hpp"
#include "stack_watch.hpp"
#include "status.hpp"
#include "vsock.hpp"

namespace ams::bsd_mitm {

    // RecvMMsg's request data (libnx bsdRecvMMsg).
    struct RecvMMsgArgs {
        s32 fd;
        s32 vlen;
        s32 flags;
        u32 pad;
        s64 timeout_sec;
        s64 timeout_nsec;
    };
    static_assert(sizeof(RecvMMsgArgs) == 0x20 && alignof(RecvMMsgArgs) == 8);

}

#define TSNX_BSD_MITM_INTERFACE_INFO(C, H)                                                                                                                                                                            \
    AMS_SF_METHOD_INFO(C, H,  2, Result, Socket,      (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 domain, s32 type, s32 protocol),                                                                         (out_ret, out_errno, domain, type, protocol))                  \
    AMS_SF_METHOD_INFO(C, H,  6, Result, Poll,        (sf::Out<s32> out_ret, sf::Out<s32> out_errno, u32 nfds, s32 timeout, const sf::InAutoSelectBuffer &fds_in, const sf::OutAutoSelectBuffer &fds_out),          (out_ret, out_errno, nfds, timeout, fds_in, fds_out))          \
    AMS_SF_METHOD_INFO(C, H,  8, Result, Recv,        (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &buf),                                                       (out_ret, out_errno, fd, flags, buf))                          \
    AMS_SF_METHOD_INFO(C, H,  9, Result, RecvFrom,    (sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_len, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &buf, const sf::OutAutoSelectBuffer &addr), (out_ret, out_errno, out_len, fd, flags, buf, addr))     \
    AMS_SF_METHOD_INFO(C, H, 10, Result, Send,        (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &buf),                                                        (out_ret, out_errno, fd, flags, buf))                          \
    AMS_SF_METHOD_INFO(C, H, 11, Result, SendTo,      (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &buf, const sf::InAutoSelectBuffer &addr),                   (out_ret, out_errno, fd, flags, buf, addr))                    \
    AMS_SF_METHOD_INFO(C, H, 12, Result, Accept,      (sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_len, s32 fd, const sf::OutAutoSelectBuffer &addr),                                           (out_ret, out_errno, out_len, fd, addr))                       \
    AMS_SF_METHOD_INFO(C, H, 13, Result, Bind,        (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr),                                                                  (out_ret, out_errno, fd, addr))                                \
    AMS_SF_METHOD_INFO(C, H, 14, Result, Connect,     (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr),                                                                  (out_ret, out_errno, fd, addr))                                \
    AMS_SF_METHOD_INFO(C, H, 15, Result, GetPeerName, (sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_len, s32 fd, const sf::OutAutoSelectBuffer &addr),                                           (out_ret, out_errno, out_len, fd, addr))                       \
    AMS_SF_METHOD_INFO(C, H, 16, Result, GetSockName, (sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_len, s32 fd, const sf::OutAutoSelectBuffer &addr),                                           (out_ret, out_errno, out_len, fd, addr))                       \
    AMS_SF_METHOD_INFO(C, H, 17, Result, GetSockOpt,  (sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_len, s32 fd, s32 level, s32 name, const sf::OutAutoSelectBuffer &val),                       (out_ret, out_errno, out_len, fd, level, name, val))           \
    AMS_SF_METHOD_INFO(C, H, 18, Result, Listen,      (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 backlog),                                                                                         (out_ret, out_errno, fd, backlog))                             \
    AMS_SF_METHOD_INFO(C, H, 20, Result, Fcntl,       (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 cmd, s32 flags),                                                                                  (out_ret, out_errno, fd, cmd, flags))                          \
    AMS_SF_METHOD_INFO(C, H, 21, Result, SetSockOpt,  (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 level, s32 name, const sf::InAutoSelectBuffer &val),                                              (out_ret, out_errno, fd, level, name, val))                    \
    AMS_SF_METHOD_INFO(C, H, 22, Result, Shutdown,    (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 how),                                                                                             (out_ret, out_errno, fd, how))                                 \
    AMS_SF_METHOD_INFO(C, H, 24, Result, Write,       (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &buf),                                                                   (out_ret, out_errno, fd, buf))                                 \
    AMS_SF_METHOD_INFO(C, H, 25, Result, Read,        (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::OutAutoSelectBuffer &buf),                                                                  (out_ret, out_errno, fd, buf))                                 \
    AMS_SF_METHOD_INFO(C, H, 26, Result, Close,       (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd),                                                                                                      (out_ret, out_errno, fd))                                      \
    AMS_SF_METHOD_INFO(C, H, 29, Result, RecvMMsg,    (sf::Out<s32> out_ret, sf::Out<s32> out_errno, ::ams::bsd_mitm::RecvMMsgArgs args, const sf::OutBuffer &buf),                                                                 (out_ret, out_errno, args, buf))                               \
    AMS_SF_METHOD_INFO(C, H, 30, Result, SendMMsg,    (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 vlen, s32 flags, const sf::OutBuffer &buf),                                                       (out_ret, out_errno, fd, vlen, flags, buf))

AMS_SF_DEFINE_MITM_INTERFACE(ams::bsd_mitm, IBsdMitm, TSNX_BSD_MITM_INTERFACE_INFO, 0x7473626D)

// The console's ssl service (libnx ssl.c), for TLS on a tunnel connection.
// Not ssl:s, which homebrew uses only when it asks for it (libnx
// SslServiceType_System) and which system services open: every new session
// there would wait on our query answer while our threads sit in blocking
// TLS calls. Only the calls that reach the socket hand-off are ours; every other
// command (and the objects' other commands) goes to the real service as it
// came. Objects are domain objects with the real ones' ids (libnx makes the
// session a domain), as fs.mitm does it.
#define TSNX_SSL_CONNECTION_MITM_INFO(C, H)                                                                     \
    AMS_SF_METHOD_INFO(C, H, 0, Result, SetSocketDescriptor, (sf::Out<s32> out_fd, s32 fd), (out_fd, fd))

AMS_SF_DEFINE_MITM_INTERFACE(ams::bsd_mitm, ISslConnectionMitm, TSNX_SSL_CONNECTION_MITM_INFO, 0x7767736C)

#define TSNX_SSL_CONTEXT_MITM_INFO(C, H)                                                                     \
    AMS_SF_METHOD_INFO(C, H, 2, Result, CreateConnection, (sf::Out<sf::SharedPointer<::ams::bsd_mitm::ISslConnectionMitm>> out), (out))

AMS_SF_DEFINE_MITM_INTERFACE(ams::bsd_mitm, ISslContextMitm, TSNX_SSL_CONTEXT_MITM_INFO, 0x77677363)

#define TSNX_SSL_MITM_INFO(C, H)                                                                                                                                                   \
    AMS_SF_METHOD_INFO(C, H, 0, Result, CreateContext, (sf::Out<sf::SharedPointer<::ams::bsd_mitm::ISslContextMitm>> out, u32 version, const sf::ClientProcessId &client_pid), (out, version, client_pid))

AMS_SF_DEFINE_MITM_INTERFACE(ams::bsd_mitm, ISslMitm, TSNX_SSL_MITM_INFO, 0x7767736D)

namespace ams::bsd_mitm {

    namespace {

        using VResult = ::tsnx::Result;

        constinit ::tsnx::Runtime *g_runtime = nullptr;
        constinit Scope g_scope = Scope::Off;
        constinit bool g_installed = false;
        constinit bool g_sys_ftpd = false;
        constinit bool g_bsd_s_homebrew = false;  // homebrew on bsd:s too (mitm_bsd_s)
        constinit bool g_installed_s = false;
        constinit bool g_installed_ssl = false;
        constexpr sm::ServiceName BsdUName = sm::ServiceName::Encode("bsd:u");
        constexpr sm::ServiceName BsdSName = sm::ServiceName::Encode("bsd:s");
        constexpr u64 SysFtpdProgramId = 0x420000000000000E;
        // ftpsrv's sysmodule ("sys-ftp", github.com/ITotalJustice/ftpsrv).
        // Served with sys-ftpd under mitm=homebrew,sys-ftpd, but on the bsd:u
        // server's threads: by default it polls with no timeout, which would
        // hold one of bsd:s's own threads for good.
        constexpr u64 FtpsrvProgramId = 0x420000000000011B;
        constexpr u64 FtpProgramIds[] = {SysFtpdProgramId, FtpsrvProgramId};

        bool IsFtpSysmodule(u64 program_id) { return program_id == SysFtpdProgramId || program_id == FtpsrvProgramId; }

        const char *FtpName(u64 program_id) { return program_id == FtpsrvProgramId ? "ftpsrv" : "sys-ftpd"; }
        // mitm_titles (forwarders), served like homebrew. Filled by Start()
        // before the MITM is registered and only read after, so the server
        // threads need no lock.
        constexpr size_t MaxTitles = 16;
        constinit u64 g_titles[MaxTitles] = {};
        constinit size_t g_num_titles = 0;

        bool IsListedTitle(u64 program_id) {
            return std::find(g_titles, g_titles + g_num_titles, program_id) != g_titles + g_num_titles;
        }

        // ---- forwarders, without mitm_titles ---------------------------------
        //
        // A forwarder is an installed app that loads an NRO itself, so it
        // lacks the homebrew-loader mark; but its program ID is outside
        // Nintendo's 01... range. Homebrew sysmodules use such IDs too, so it
        // must also be the running application, which only pm knows. sm waits
        // on our answer and pm may be waiting on sm (it registers each process
        // it launches), so pm is asked from another thread, and an answer
        // later than AppCheckTimeout counts as "no" rather than a deadlock.
        constexpr TimeSpan AppCheckTimeout = TimeSpan::FromMilliSeconds(50);
        constexpr size_t AppCheckStackSize = 0x2000;  // Log needs about 2 KB
        alignas(os::ThreadStackAlignment) constinit u8 g_app_check_stack[AppCheckStackSize];
        constinit os::ThreadType g_app_check_thread;
        constinit os::EventType g_app_check_request;
        constinit os::EventType g_app_check_answer;
        constinit bool g_app_check = false;                     // pm:dmnt open and the thread running
        constinit std::atomic<bool> g_app_check_busy = false;   // a request is with pm
        constinit std::atomic<bool> g_app_check_waiting = false;
        constinit std::atomic<u64> g_app_check_program = 0;     // for the log, if pm answers late
        constinit std::atomic<u64> g_app_pid = 0;               // pm's last answer (pids aren't reused)

        bool IsNintendoId(u64 program_id) { return (program_id >> 56) == 0x01; }

        void AppCheckThread(void *) {
            while (true) {
                os::WaitEvent(std::addressof(g_app_check_request));
                u64 pid = 0;
                if (R_FAILED(pmdmntGetApplicationProcessId(std::addressof(pid)))) pid = 0;  // no application
                g_app_pid = pid;
                os::SignalEvent(std::addressof(g_app_check_answer));
                // Off sm's path, so logging is safe here.
                if (!g_app_check_waiting.exchange(false)) {
                    Log("bsd mitm: pm answered too late; program %016lx isn't served (start it again)", g_app_check_program.load());
                }
                g_app_check_busy = false;
            }
        }

        // Processes pm said weren't the application (homebrew sysmodules with
        // their own IDs, which open bsd:s often): not asked about again, as sm
        // waits on each answer. Only the query thread touches it.
        constexpr size_t MaxNotApps = 16;
        constinit u64 g_not_apps[MaxNotApps] = {};
        constinit size_t g_next_not_app = 0;

        // On libstratosphere's query thread, while sm waits: never block long.
        bool IsRunningApplication(const sm::MitmProcessInfo &c) {
            if (!g_app_check) return false;
            if (g_app_pid.load() == c.process_id.value) return true;
            if (std::find(g_not_apps, g_not_apps + MaxNotApps, c.process_id.value) != g_not_apps + MaxNotApps) return false;
            bool idle = false;
            if (!g_app_check_busy.compare_exchange_strong(idle, true)) return false;  // still waiting on pm
            g_app_check_program = c.program_id.value;
            g_app_check_waiting = true;
            os::ClearEvent(std::addressof(g_app_check_answer));
            os::SignalEvent(std::addressof(g_app_check_request));
            if (!os::TimedWaitEvent(std::addressof(g_app_check_answer), AppCheckTimeout)) {
                if (g_app_check_waiting.exchange(false)) return false;  // the thread logs the late answer
            }
            if (g_app_pid.load() == c.process_id.value) return true;
            g_not_apps[g_next_not_app++ % MaxNotApps] = c.process_id.value;  // pm's answer, so it holds for good
            return false;
        }

        // Homebrew, forwarders and mitm_titles, for bsd:u, bsd:s and ssl.
        // Never sys-ftpd or ftpsrv, even if listed: mitm=homebrew,sys-ftpd
        // alone serves them (they must be restarted, and Stop counts them
        // apart).
        bool IsServedHomebrew(const sm::MitmProcessInfo &c) {
            if (g_scope != Scope::Homebrew || IsFtpSysmodule(c.program_id.value)) return false;
            if (c.override_status.IsHbl() || IsListedTitle(c.program_id.value)) return true;
            // Asking pm can take a moment, so only for possible forwarders.
            return !IsNintendoId(c.program_id.value) && IsRunningApplication(c);
        }

        void StartAppCheck(s32 priority) {
            if (R_FAILED(pmdmntInitialize())) {
                Log("bsd mitm: cannot open pm:dmnt; forwarders need mitm_titles");
                return;
            }
            os::InitializeEvent(std::addressof(g_app_check_request), false, os::EventClearMode_AutoClear);
            os::InitializeEvent(std::addressof(g_app_check_answer), false, os::EventClearMode_AutoClear);
            stack_watch::Paint(g_app_check_stack, AppCheckStackSize);
            if (R_FAILED(os::CreateThread(std::addressof(g_app_check_thread), AppCheckThread, nullptr, g_app_check_stack, AppCheckStackSize, priority))) {
                Log("bsd mitm: cannot create the forwarder check thread; forwarders need mitm_titles");
                pmdmntExit();
                return;
            }
            os::SetThreadNamePointer(std::addressof(g_app_check_thread), "tsnx.AppCheck");
            stack_watch::Add("appcheck", std::addressof(g_app_check_thread));
            os::StartThread(std::addressof(g_app_check_thread));
            g_app_check = true;
        }

        // For a deliberate stop (PrepareStop): sessions alive now, and the
        // sessions sm was told to send us versus those acknowledged. sm's
        // queries arrive on libstratosphere's own query thread.
        constinit os::SdkMutex g_query_mutex;
        constinit bool g_stopping = false;  // answer "don't MITM" to everything
        constinit u32 g_answered_yes = 0;   // under g_query_mutex
        constinit std::atomic<u32> g_accepted = 0;
        constinit std::atomic<s32> g_live_sessions = 0;
        constinit std::atomic<s32> g_live_sys_ftpd_sessions = 0;

        bool AnswerQuery(bool mitm) {
            std::scoped_lock lk(g_query_mutex);
            if (g_stopping) return false;
            if (mitm) g_answered_yes++;
            return mitm;
        }

        u32 PendingAcknowledgements() {
            std::scoped_lock lk(g_query_mutex);
            return g_answered_yes - g_accepted.load();
        }

        // bsd:u speaks Linux errno numbers and O_NONBLOCK = 0x800 (libnx
        // translates both for its callers); everything else matches libnx's
        // FreeBSD-derived headers.
        constexpr int WireEIO = 5;
        constexpr int WireENetUnreach = 101;  // tailnet traffic while the user paused Tailscale
        constexpr int WireNonBlock = 0x800;
        constexpr int WireENoBufs = 105;
        // Most fds one poll may ask the MITM about (real apps use a handful).
        constexpr u32 MaxPollFds = 256;

        // ---- the real bsd:u ------------------------------------------------

        // Real socket calls for VSock, over a session private to us (a clone
        // of the client's), so they never queue behind a call the client has
        // blocked in on one of its own sessions.
        class HorizonBackend final : public ::tsnx::Backend {
            public:
                // The clone of the client's session is made on first use: every
                // real bsd session counts against the socket service's limit
                // (shared by all processes), and some sessions never need one.
                explicit HorizonBackend(std::shared_ptr<::Service> parent) : m_parent(std::move(parent)) {}
                ~HorizonBackend() override {
                    if (m_cloned) serviceClose(std::addressof(m_srv));
                }

                VResult Socket(int domain, int type, int protocol) override {
                    const struct { s32 domain, type, protocol; } in = {domain, type, protocol};
                    return Call(2, in, Params());
                }
                VResult Close(int fd) override { return Call(26, static_cast<s32>(fd), Params()); }
                VResult Connect(int fd, const sockaddr *addr, socklen_t len) override {
                    return Call(14, static_cast<s32>(fd), Params().In(addr, len));
                }
                VResult Bind(int fd, const sockaddr *addr, socklen_t len) override {
                    return Call(13, static_cast<s32>(fd), Params().In(addr, len));
                }
                VResult Listen(int fd, int backlog) override {
                    const struct { s32 fd, backlog; } in = {fd, backlog};
                    return Call(18, in, Params());
                }
                VResult Accept(int fd, sockaddr *addr, socklen_t *len) override {
                    return CallLen(12, static_cast<s32>(fd), Params().Out(addr, len ? *len : 0), len);
                }
                VResult Send(int fd, const void *buf, size_t len, int flags) override {
                    const struct { s32 fd, flags; } in = {fd, flags};
                    return Call(10, in, Params().In(buf, len));
                }
                VResult SendTo(int fd, const void *buf, size_t len, int flags, const sockaddr *to, socklen_t tolen) override {
                    const struct { s32 fd, flags; } in = {fd, flags};
                    return Call(11, in, Params().In(buf, len).In(to, to ? tolen : 0));
                }
                VResult Recv(int fd, void *buf, size_t len, int flags) override {
                    const struct { s32 fd, flags; } in = {fd, flags};
                    return Call(8, in, Params().Out(buf, len));
                }
                VResult RecvFrom(int fd, void *buf, size_t len, int flags, sockaddr *from, socklen_t *fromlen) override {
                    const struct { s32 fd, flags; } in = {fd, flags};
                    return CallLen(9, in, Params().Out(buf, len).Out(from, fromlen ? *fromlen : 0), fromlen);
                }
                VResult Poll(pollfd *fds, nfds_t n, int timeout_ms) override {
                    const struct { u32 nfds; s32 timeout; } in = {static_cast<u32>(n), timeout_ms};
                    return Call(6, in, Params().In(fds, n * sizeof(pollfd)).Out(fds, n * sizeof(pollfd)));
                }
                VResult Shutdown(int fd, int how) override {
                    const struct { s32 fd, how; } in = {fd, how};
                    return Call(22, in, Params());
                }
                VResult GetSockName(int fd, sockaddr *addr, socklen_t *len) override {
                    return CallLen(16, static_cast<s32>(fd), Params().Out(addr, len ? *len : 0), len);
                }
                VResult GetPeerName(int fd, sockaddr *addr, socklen_t *len) override {
                    return CallLen(15, static_cast<s32>(fd), Params().Out(addr, len ? *len : 0), len);
                }
                VResult GetSockOpt(int fd, int level, int name, void *val, socklen_t *len) override {
                    const struct { s32 fd, level, name; } in = {fd, level, name};
                    return CallLen(17, in, Params().Out(val, len ? *len : 0), len);
                }
                VResult SetSockOpt(int fd, int level, int name, const void *val, socklen_t len) override {
                    const struct { s32 fd, level, name; } in = {fd, level, name};
                    return Call(21, in, Params().In(val, len));
                }
                VResult Fcntl(int fd, int cmd, int arg) override {
                    const struct { s32 fd, cmd, flags; } in = {fd, cmd, arg};
                    return Call(20, in, Params());
                }

                int Errno(::tsnx::Err e) override {
                    using ::tsnx::Err;
                    switch (e) {
                        case Err::Again:       return 11;
                        case Err::InProgress:  return 115;
                        case Err::ConnRefused: return 111;
                        case Err::ConnReset:   return 104;
                        case Err::NotConn:     return 107;
                        case Err::BadF:        return 9;
                        case Err::Inval:       return 22;
                        case Err::AddrInUse:   return 98;
                        case Err::IsConn:      return 106;
                        case Err::TimedOut:    return 110;
                        case Err::Pipe:        return 32;
                        case Err::AfNoSupport: return 97;
                        case Err::NoBufs:      return 105;
                        case Err::Already:     return 114;
                    }
                    return 22;
                }
                int DontWaitFlag() override { return MSG_DONTWAIT; }
                int NonBlockFlag() override { return WireNonBlock; }

            private:
                // Up to two AutoSelect buffers, in request order.
                struct Params {
                    SfDispatchParams d = {};
                    int n = 0;
                    Params &In(const void *p, size_t size) { return Add(SfBufferAttr_HipcAutoSelect | SfBufferAttr_In, p, size); }
                    Params &Out(void *p, size_t size) { return Add(SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out, p, size); }
                    Params &Add(u32 attr, const void *p, size_t size) {
                        (n == 0 ? d.buffer_attrs.attr0 : d.buffer_attrs.attr1) = attr;
                        d.buffers[n++] = SfBuffer{p, size};
                        return *this;
                    }
                };

                // Out of line: inlined into every call it costs ~7 KB each.
                [[gnu::noinline]] ::Service *Srv() {
                    std::scoped_lock lk(m_clone_mutex);
                    if (!m_cloned && R_SUCCEEDED(serviceClone(m_parent.get(), std::addressof(m_srv)))) m_cloned = true;
                    return m_cloned ? std::addressof(m_srv) : nullptr;
                }

                template<typename In>
                VResult Call(u32 id, const In &in, const Params &p) {
                    struct { s32 ret, err; } out = {};
                    ::Service *srv = Srv();
                    if (!srv) return {-1, WireENoBufs};
                    if (serviceDispatchImpl(srv, id, std::addressof(in), sizeof(in), std::addressof(out), sizeof(out), p.d) != 0) {
                        return {-1, WireEIO};
                    }
                    return {out.ret, out.ret < 0 ? out.err : 0};
                }

                // Calls that also return a length (addresses, option values).
                template<typename In>
                VResult CallLen(u32 id, const In &in, const Params &p, socklen_t *len) {
                    struct { s32 ret, err; u32 len; } out = {};
                    ::Service *srv = Srv();
                    if (!srv) return {-1, WireENoBufs};
                    if (serviceDispatchImpl(srv, id, std::addressof(in), sizeof(in), std::addressof(out), sizeof(out), p.d) != 0) {
                        return {-1, WireEIO};
                    }
                    if (out.ret >= 0 && len) *len = out.len;
                    return {out.ret, out.ret < 0 ? out.err : 0};
                }

                std::shared_ptr<::Service> m_parent;
                os::SdkMutex m_clone_mutex;
                ::Service m_srv = {};
                bool m_cloned = false;
        };

        bool ProcessAlive(u64 pid) {
            u64 pids[0x100];
            s32 n = 0;
            if (svcGetProcessList(std::addressof(n), pids, 0x100) != 0) return true;
            for (s32 i = 0; i < n; i++) {
                if (pids[i] == pid) return true;
            }
            return false;
        }

        // A socket address in a client buffer, if it is complete enough for
        // VSock to read.
        const sockaddr *AddrIn(const sf::InAutoSelectBuffer &buf) {
            const size_t size = buf.GetSize();
            if (size < 2) return nullptr;
            const auto *sa = reinterpret_cast<const sockaddr *>(buf.GetPointer());
            if (sa->sa_family == AF_INET && size >= sizeof(sockaddr_in)) return sa;
            if (sa->sa_family == AF_INET6 && size >= sizeof(sockaddr_in6)) return sa;
            return nullptr;
        }

        void FormatAddr(const sockaddr *sa, char *out, size_t cap) {
            char ip[INET6_ADDRSTRLEN] = "?";
            u16 port = 0;
            if (sa->sa_family == AF_INET) {
                const auto *in = reinterpret_cast<const sockaddr_in *>(sa);
                inet_ntop(AF_INET, std::addressof(in->sin_addr), ip, sizeof ip);
                port = ntohs(in->sin_port);
            } else if (sa->sa_family == AF_INET6) {
                const auto *in6 = reinterpret_cast<const sockaddr_in6 *>(sa);
                inet_ntop(AF_INET6, std::addressof(in6->sin6_addr), ip, sizeof ip);
                port = ntohs(in6->sin6_port);
            }
            util::SNPrintf(out, cap, "%s:%u", ip, port);
        }

        // ---- sendmsg/recvmsg ------------------------------------------------

        // libnx serializes struct mmsghdr arrays (sendmmsg/recvmmsg, and so
        // sendmsg/recvmsg) into one buffer: a 0x08 byte, then per message
        //   u32 namelen, name, s32 iovlen, iovlen x (u64 len, data),
        //   u32 controllen, control, s32 flags, s32 msg_len.
        // For receives the lengths are capacities and the reply rewrites the
        // buffer with the actual ones.
        struct MMsg {
            size_t name_off = 0;
            u32 name_len = 0;
            std::vector<std::pair<size_t, u64>> iovs;  // data offset, length
            size_t msg_len_off = 0;
        };

        bool ParseMMsgs(const u8 *buf, size_t size, s32 vlen, std::vector<MMsg> &out) {
            if (vlen < 1 || vlen > 0x20 || size < 1) return false;
            size_t off = 1;
            auto take = [&](size_t n) { const size_t at = off; off += n; return off <= size ? at : SIZE_MAX; };
            for (s32 i = 0; i < vlen; i++) {
                MMsg m;
                size_t at = take(sizeof(u32));
                if (at == SIZE_MAX) return false;
                std::memcpy(std::addressof(m.name_len), buf + at, sizeof(u32));
                if ((m.name_off = take(m.name_len)) == SIZE_MAX) return false;
                s32 iovlen;
                if ((at = take(sizeof(s32))) == SIZE_MAX) return false;
                std::memcpy(std::addressof(iovlen), buf + at, sizeof(s32));
                if (iovlen < 0 || iovlen > 64) return false;
                for (s32 v = 0; v < iovlen; v++) {
                    u64 len;
                    if ((at = take(sizeof(u64))) == SIZE_MAX) return false;
                    std::memcpy(std::addressof(len), buf + at, sizeof(u64));
                    if (len > size) return false;
                    const size_t data = take(static_cast<size_t>(len));
                    if (data == SIZE_MAX) return false;
                    m.iovs.emplace_back(data, len);
                }
                u32 controllen;
                if ((at = take(sizeof(u32))) == SIZE_MAX) return false;
                std::memcpy(std::addressof(controllen), buf + at, sizeof(u32));
                if (take(controllen) == SIZE_MAX || take(sizeof(s32)) == SIZE_MAX) return false;
                if ((m.msg_len_off = take(sizeof(s32))) == SIZE_MAX) return false;
                out.push_back(std::move(m));
            }
            return true;
        }

        // ---- per-client state ----------------------------------------------

        struct ClientState {
            u64 pid = 0;
            std::shared_ptr<::Service> forward;  // the client's session (for the bridge's clone)
            std::unique_ptr<HorizonBackend> backend;
            std::unique_ptr<::tsnx::VSock> vsock;
            // Made on the first hand-off to the ssl service (see SslBridge):
            // its own clone of the session, so the pump never waits behind
            // the client's calls. Destroyed before vsock (declared after).
            os::SdkMutex bridge_mutex;
            std::unique_ptr<HorizonBackend> bridge_backend;
            std::unique_ptr<::tsnx::Bridge> bridge;

            ~ClientState() {
                bridge.reset();
                if (vsock) vsock->CloseAll();
            }
        };

        // Every client's state, for the ssl MITM (which finds a socket by
        // the client's process) and the bridge pump.
        constinit os::SdkMutex g_clients_mutex;
        constinit std::vector<std::weak_ptr<ClientState>> *g_clients = nullptr;

        void AddClient(const std::shared_ptr<ClientState> &st) {
            std::scoped_lock lk(g_clients_mutex);
            if (!g_clients) g_clients = new (std::nothrow) std::vector<std::weak_ptr<ClientState>>();
            if (!g_clients) return;
            std::erase_if(*g_clients, [](const std::weak_ptr<ClientState> &w) { return w.expired(); });
            g_clients->push_back(st);
        }

    }

    class BsdMitmService : public sf::MitmServiceImplBase {
        private:
            // Null if we couldn't set up (then every call is forwarded).
            std::shared_ptr<ClientState> m_state;
            const bool m_bsd_s;                 // came in on bsd:s
            std::atomic<bool> m_log_pending;    // "session from" waits for its first socket

        public:
            BsdMitmService(std::shared_ptr<::Service> &&s, const sm::MitmProcessInfo &c, bool bsd_s)
                : MitmServiceImplBase(std::move(s), c), m_bsd_s(bsd_s), m_log_pending(bsd_s && c.program_id.value != SysFtpdProgramId) {
                g_live_sessions++;
                if (IsFtpSysmodule(m_client_info.program_id.value)) g_live_sys_ftpd_sessions++;
                auto st = std::make_shared<ClientState>();
                st->pid = m_client_info.process_id.value;
                st->forward = m_forward_service;
                st->backend = std::make_unique<HorizonBackend>(m_forward_service);
                st->vsock = std::make_unique<::tsnx::VSock>(*st->backend, *g_runtime);
                const u64 pid = m_client_info.process_id.value;
                st->vsock->SetAliveCheck([pid] { return ProcessAlive(pid); });
                st->vsock->SetEagerDualUdp(false);
                AddClient(st);
                m_state = std::move(st);
                // Homebrew's bsd:s sessions are made on the thread that
                // acknowledges every system service's bsd:s sessions, which
                // sm holds back meanwhile: they log on their first socket,
                // since a log line can wait on the SD card.
                if (!m_log_pending) LogSession();
            }

            ~BsdMitmService() {
                FlushRepeats();
                m_state.reset();  // its sockets close while the session still counts
                if (IsFtpSysmodule(m_client_info.program_id.value)) g_live_sys_ftpd_sessions--;
                g_live_sessions--;
            }

            static bool ShouldMitm(const sm::MitmProcessInfo &c) {
                // sys-ftpd builds whose libnx prefers bsd:u come through here.
                if (IsFtpSysmodule(c.program_id.value)) return AnswerQuery(g_sys_ftpd);
                return AnswerQuery(IsServedHomebrew(c));
            }

        private:
            void LogSession() {
                Log("bsd mitm: session from program %016lx (pid %lu)%s", m_client_info.program_id.value, m_client_info.process_id.value,
                    m_bsd_s ? " on bsd:s" : "");
            }

            ::tsnx::VSock *V() { return m_state ? m_state->vsock.get() : nullptr; }
            bool Known(s32 fd) { return V() && V()->IsKnown(fd); }
            bool Virtual(s32 fd) { return V() && V()->IsVirtual(fd); }

            static Result Reply(sf::Out<s32> &ret, sf::Out<s32> &err, const VResult &r) {
                ret.SetValue(static_cast<s32>(r.ret));
                err.SetValue(r.ret < 0 ? r.err : 0);
                R_SUCCEED();
            }

            // Reply, logging real failures of calls that set sockets up
            // (would-block and in-progress are normal), a few per session.
            // The same failure again and again (Moonlight asking for ever
            // smaller buffers) is one line plus a count.
            Result ReplyLogged(const char *call, s32 fd, sf::Out<s32> &ret, sf::Out<s32> &err, const VResult &r) {
                if (r.ret < 0 && r.err != 11 && r.err != 115) {
                    if (call == m_last_call && fd == m_last_fd && r.err == m_last_err) {
                        m_repeats++;
                    } else {
                        FlushRepeats();
                        if (m_failures_logged < 32) {
                            m_failures_logged++;
                            Log("bsd mitm: pid %lu %s(fd %d) failed: errno %d", m_client_info.process_id.value, call, fd, r.err);
                        }
                        m_last_call = call, m_last_fd = fd, m_last_err = r.err;
                    }
                } else if (r.ret >= 0 && call == m_last_call && fd == m_last_fd) {
                    FlushRepeats();
                    m_last_call = nullptr;
                }
                return Reply(ret, err, r);
            }
            void FlushRepeats() {
                if (m_repeats > 0) Log("bsd mitm: pid %lu %s(fd %d): %d more like it", m_client_info.process_id.value, m_last_call, m_last_fd, m_repeats);
                m_repeats = 0;
            }
            int m_failures_logged = 0;
            const char *m_last_call = nullptr;  // the last failure logged (string literals)
            s32 m_last_fd = -1;
            int m_last_err = 0;
            int m_repeats = 0;

        public:
            Result Socket(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 domain, s32 type, s32 protocol) {
                if (m_log_pending.exchange(false)) LogSession();
                R_UNLESS(V() != nullptr, sm::mitm::ResultShouldForwardToSession());
                R_RETURN(ReplyLogged("socket", -1, out_ret, out_errno, V()->Socket(domain, type, protocol)));
            }

            Result Poll(sf::Out<s32> out_ret, sf::Out<s32> out_errno, u32 nfds, s32 timeout, const sf::InAutoSelectBuffer &fds_in, const sf::OutAutoSelectBuffer &fds_out) {
                const size_t size = static_cast<size_t>(nfds) * sizeof(pollfd);
                R_UNLESS(V() != nullptr && nfds > 0 && fds_in.GetSize() >= size && fds_out.GetSize() >= size, sm::mitm::ResultShouldForwardToSession());
                // Every entry costs ~100 bytes of heap here and in VSock::Poll,
                // and the app picks how many: past MaxPollFds the console's
                // own service takes the call (it can't serve tailnet sockets,
                // but a failed allocation would crash us).
                R_UNLESS(nfds <= MaxPollFds, sm::mitm::ResultShouldForwardToSession());
                std::vector<pollfd> fds(nfds);
                std::memcpy(fds.data(), fds_in.GetPointer(), size);
                bool any_virtual = false;
                for (const auto &p : fds) any_virtual |= p.fd >= 0 && Virtual(p.fd);
                R_UNLESS(any_virtual, sm::mitm::ResultShouldForwardToSession());

                const VResult r = V()->Poll(fds.data(), nfds, timeout);
                std::memcpy(fds_out.GetPointer(), fds.data(), size);
                R_RETURN(Reply(out_ret, out_errno, r));
            }

            Result Recv(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &buf) {
                R_UNLESS(Virtual(fd), sm::mitm::ResultShouldForwardToSession());
                R_RETURN(Reply(out_ret, out_errno, V()->Recv(fd, buf.GetPointer(), buf.GetSize(), flags)));
            }

            Result RecvFrom(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_len, s32 fd, s32 flags, const sf::OutAutoSelectBuffer &buf, const sf::OutAutoSelectBuffer &addr) {
                R_UNLESS(Virtual(fd), sm::mitm::ResultShouldForwardToSession());
                socklen_t len = static_cast<socklen_t>(addr.GetSize());
                auto *sa = len ? reinterpret_cast<sockaddr *>(addr.GetPointer()) : nullptr;
                const VResult r = V()->RecvFrom(fd, buf.GetPointer(), buf.GetSize(), flags, sa, sa ? std::addressof(len) : nullptr);
                out_len.SetValue(r.ret >= 0 && sa ? len : 0);
                R_RETURN(Reply(out_ret, out_errno, r));
            }

            Result Send(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &buf) {
                R_UNLESS(Virtual(fd), sm::mitm::ResultShouldForwardToSession());
                if (status::IsPaused()) R_RETURN(Reply(out_ret, out_errno, VResult{-1, WireENetUnreach}));
                R_RETURN(Reply(out_ret, out_errno, V()->Send(fd, buf.GetPointer(), buf.GetSize(), flags)));
            }

            Result SendTo(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 flags, const sf::InAutoSelectBuffer &buf, const sf::InAutoSelectBuffer &addr) {
                const sockaddr *to = AddrIn(addr);
                R_UNLESS(Virtual(fd) || (Known(fd) && ::tsnx::VSock::IsTailnet(to)), sm::mitm::ResultShouldForwardToSession());
                if (status::IsPaused() && (to == nullptr || ::tsnx::VSock::IsTailnet(to))) R_RETURN(Reply(out_ret, out_errno, VResult{-1, WireENetUnreach}));
                R_RETURN(Reply(out_ret, out_errno, V()->SendTo(fd, buf.GetPointer(), buf.GetSize(), flags, to, to ? static_cast<socklen_t>(addr.GetSize()) : 0)));
            }

            Result Accept(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_len, s32 fd, const sf::OutAutoSelectBuffer &addr) {
                R_UNLESS(Virtual(fd), sm::mitm::ResultShouldForwardToSession());
                socklen_t len = static_cast<socklen_t>(addr.GetSize());
                auto *sa = len ? reinterpret_cast<sockaddr *>(addr.GetPointer()) : nullptr;
                const VResult r = V()->Accept(fd, sa, sa ? std::addressof(len) : nullptr);
                out_len.SetValue(r.ret >= 0 && sa ? len : 0);
                // Dual listeners also accept plain LAN connections here.
                if (r.ret >= 0 && sa && ::tsnx::VSock::IsTailnet(sa)) {
                    char peer[64];
                    FormatAddr(sa, peer, sizeof peer);
                    Log("bsd mitm: pid %lu accepted tailnet connection from %s on fd %d (new fd %d; %zu sockets tracked)", m_client_info.process_id.value, peer, fd,
                        static_cast<int>(r.ret), V()->Tracked());
                }
                R_RETURN(ReplyLogged("accept", fd, out_ret, out_errno, r));
            }

            Result Bind(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr) {
                const sockaddr *sa = AddrIn(addr);
                R_UNLESS(Known(fd) && sa != nullptr, sm::mitm::ResultShouldForwardToSession());
                R_RETURN(ReplyLogged("bind", fd, out_ret, out_errno, V()->Bind(fd, sa, static_cast<socklen_t>(addr.GetSize()))));
            }

            Result Connect(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr) {
                const sockaddr *sa = AddrIn(addr);
                const bool tailnet = ::tsnx::VSock::IsTailnet(sa);
                R_UNLESS(Known(fd) && sa != nullptr && (tailnet || Virtual(fd)), sm::mitm::ResultShouldForwardToSession());
                if (tailnet && status::IsPaused()) R_RETURN(Reply(out_ret, out_errno, VResult{-1, WireENetUnreach}));
                const VResult r = V()->Connect(fd, sa, static_cast<socklen_t>(addr.GetSize()));
                // Apps that poll by calling connect again: log the start and the
                // outcome, not each repeat (EALREADY, 114) while it's under way.
                if (tailnet && !(r.ret < 0 && r.err == 114)) {
                    char dst[64];
                    FormatAddr(sa, dst, sizeof dst);
                    // A non-blocking connect reports in-progress (115), not failure;
                    // connect again once it's up says already connected (106).
                    Log("bsd mitm: pid %lu fd %d connect to %s over the tailnet: %s (errno %d)", m_client_info.process_id.value, fd, dst,
                        r.ret >= 0 ? "ok" : r.err == 115 ? "in progress" : r.err == 106 ? "connected" : "failed", r.ret < 0 ? r.err : 0);
                }
                R_RETURN(Reply(out_ret, out_errno, r));
            }

            Result GetPeerName(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_len, s32 fd, const sf::OutAutoSelectBuffer &addr) {
                R_UNLESS(Virtual(fd), sm::mitm::ResultShouldForwardToSession());
                socklen_t len = static_cast<socklen_t>(addr.GetSize());
                const VResult r = V()->GetPeerName(fd, reinterpret_cast<sockaddr *>(addr.GetPointer()), std::addressof(len));
                out_len.SetValue(r.ret >= 0 ? len : 0);
                R_RETURN(Reply(out_ret, out_errno, r));
            }

            Result GetSockName(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_len, s32 fd, const sf::OutAutoSelectBuffer &addr) {
                R_UNLESS(Known(fd), sm::mitm::ResultShouldForwardToSession());
                socklen_t len = static_cast<socklen_t>(addr.GetSize());
                const VResult r = V()->GetSockName(fd, reinterpret_cast<sockaddr *>(addr.GetPointer()), std::addressof(len));
                out_len.SetValue(r.ret >= 0 ? len : 0);
                R_RETURN(ReplyLogged("getsockname", fd, out_ret, out_errno, r));
            }

            Result GetSockOpt(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_len, s32 fd, s32 level, s32 name, const sf::OutAutoSelectBuffer &val) {
                R_UNLESS(Virtual(fd), sm::mitm::ResultShouldForwardToSession());
                socklen_t len = static_cast<socklen_t>(val.GetSize());
                const VResult r = V()->GetSockOpt(fd, level, name, val.GetPointer(), std::addressof(len));
                out_len.SetValue(r.ret >= 0 ? len : 0);
                R_RETURN(Reply(out_ret, out_errno, r));
            }

            Result Listen(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 backlog) {
                R_UNLESS(Known(fd), sm::mitm::ResultShouldForwardToSession());
                const VResult r = V()->Listen(fd, backlog);
                if (r.ret >= 0 && Virtual(fd)) Log("bsd mitm: pid %lu fd %d listening on the tailnet too", m_client_info.process_id.value, fd);
                R_RETURN(ReplyLogged("listen", fd, out_ret, out_errno, r));
            }

            Result Fcntl(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 cmd, s32 flags) {
                R_UNLESS(Known(fd), sm::mitm::ResultShouldForwardToSession());
                R_RETURN(Reply(out_ret, out_errno, V()->Fcntl(fd, cmd, flags)));
            }

            Result SetSockOpt(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 level, s32 name, const sf::InAutoSelectBuffer &val) {
                R_UNLESS(Known(fd), sm::mitm::ResultShouldForwardToSession());
                R_RETURN(ReplyLogged("setsockopt", fd, out_ret, out_errno, V()->SetSockOpt(fd, level, name, val.GetPointer(), static_cast<socklen_t>(val.GetSize()))));
            }

            Result Shutdown(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 how) {
                R_UNLESS(Virtual(fd), sm::mitm::ResultShouldForwardToSession());
                R_RETURN(Reply(out_ret, out_errno, V()->Shutdown(fd, how)));
            }

            Result Write(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &buf) {
                R_UNLESS(Virtual(fd), sm::mitm::ResultShouldForwardToSession());
                if (status::IsPaused()) R_RETURN(Reply(out_ret, out_errno, VResult{-1, WireENetUnreach}));
                R_RETURN(Reply(out_ret, out_errno, V()->Send(fd, buf.GetPointer(), buf.GetSize(), 0)));
            }

            Result Read(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::OutAutoSelectBuffer &buf) {
                R_UNLESS(Virtual(fd), sm::mitm::ResultShouldForwardToSession());
                R_RETURN(Reply(out_ret, out_errno, V()->Recv(fd, buf.GetPointer(), buf.GetSize(), 0)));
            }

            Result Close(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd) {
                R_UNLESS(Known(fd), sm::mitm::ResultShouldForwardToSession());
                R_RETURN(ReplyLogged("close", fd, out_ret, out_errno, V()->Close(fd)));
            }

            Result SendMMsg(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, s32 vlen, s32 flags, const sf::OutBuffer &buf) {
                R_UNLESS(Known(fd), sm::mitm::ResultShouldForwardToSession());
                u8 *data = buf.GetPointer();
                std::vector<MMsg> msgs;
                R_UNLESS(ParseMMsgs(data, buf.GetSize(), vlen, msgs), sm::mitm::ResultShouldForwardToSession());
                auto dest = [&](const MMsg &m) -> const sockaddr * {
                    if (m.name_len < 2) return nullptr;
                    const auto *sa = reinterpret_cast<const sockaddr *>(data + m.name_off);
                    if (sa->sa_family == AF_INET && m.name_len >= sizeof(sockaddr_in)) return sa;
                    if (sa->sa_family == AF_INET6 && m.name_len >= sizeof(sockaddr_in6)) return sa;
                    return nullptr;
                };
                R_UNLESS(Virtual(fd) || ::tsnx::VSock::IsTailnet(dest(msgs[0])), sm::mitm::ResultShouldForwardToSession());
                if (status::IsPaused() && (dest(msgs[0]) == nullptr || ::tsnx::VSock::IsTailnet(dest(msgs[0])))) R_RETURN(Reply(out_ret, out_errno, VResult{-1, WireENetUnreach}));

                s32 sent = 0;
                VResult last = VResult::Ok(0);
                for (const auto &m : msgs) {
                    // One iov (the usual case) is sent from the app's buffer
                    // as it is; several are joined in a checked allocation.
                    const u8 *payload = m.iovs.empty() ? data : data + m.iovs[0].first;
                    size_t len = m.iovs.empty() ? 0 : static_cast<size_t>(m.iovs[0].second);
                    std::unique_ptr<u8[]> joined;
                    if (m.iovs.size() > 1) {
                        len = 0;
                        for (const auto &iov : m.iovs) len += static_cast<size_t>(iov.second);
                        joined.reset(new (std::nothrow) u8[len]);
                        if (!joined) {
                            last = VResult{-1, WireENoBufs};
                            break;
                        }
                        size_t at = 0;
                        for (const auto &[off, n] : m.iovs) {
                            std::memcpy(joined.get() + at, data + off, static_cast<size_t>(n));
                            at += static_cast<size_t>(n);
                        }
                        payload = joined.get();
                    }
                    const sockaddr *to = dest(m);
                    last = V()->SendTo(fd, payload, len, flags, to, to ? m.name_len : 0);
                    if (last.ret < 0) break;
                    const s32 n = static_cast<s32>(last.ret);
                    std::memcpy(data + m.msg_len_off, std::addressof(n), sizeof n);
                    sent++;
                }
                R_RETURN(Reply(out_ret, out_errno, sent > 0 ? VResult::Ok(sent) : last));
            }

            Result RecvMMsg(sf::Out<s32> out_ret, sf::Out<s32> out_errno, ::ams::bsd_mitm::RecvMMsgArgs args, const sf::OutBuffer &buf) {
                R_UNLESS(Virtual(args.fd), sm::mitm::ResultShouldForwardToSession());
                u8 *data = buf.GetPointer();
                std::vector<MMsg> msgs;
                R_UNLESS(ParseMMsgs(data, buf.GetSize(), args.vlen, msgs), sm::mitm::ResultShouldForwardToSession());

                // Each datagram goes straight into its message's slots in the
                // app's own buffer: a copy per message, sized by those slots,
                // ran the heap out when an app (Punktfunk) passed large ones,
                // and the failed allocation crashed the sysmodule. The reply
                // then packs the messages down to what arrived, which only
                // ever moves bytes towards the start of the buffer.
                struct Got {
                    size_t len;
                    socklen_t from_len;
                };
                std::vector<Got> got;
                got.reserve(msgs.size());
                VResult last = VResult::Ok(0);
                for (const auto &m : msgs) {
                    size_t cap = 0;
                    for (const auto &iov : m.iovs) cap += static_cast<size_t>(iov.second);
                    // Several slots need one buffer to receive into first.
                    u8 *into = m.iovs.empty() ? data : data + m.iovs[0].first;
                    std::unique_ptr<u8[]> scratch;
                    if (m.iovs.size() > 1) {
                        scratch.reset(new (std::nothrow) u8[cap]);
                        if (!scratch) {
                            last = VResult{-1, WireENoBufs};
                            break;
                        }
                        into = scratch.get();
                    }
                    sockaddr_storage from = {};
                    socklen_t from_len = static_cast<socklen_t>(std::min<size_t>(m.name_len, sizeof(sockaddr_storage)));
                    // Block (per the socket's mode) for the first message only.
                    const int flags = got.empty() ? args.flags : (args.flags | MSG_DONTWAIT);
                    last = V()->RecvFrom(args.fd, into, cap, flags, from_len ? reinterpret_cast<sockaddr *>(std::addressof(from)) : nullptr,
                                         from_len ? std::addressof(from_len) : nullptr);
                    if (last.ret < 0) break;
                    const size_t n = static_cast<size_t>(last.ret);
                    if (scratch) {
                        size_t done = 0;
                        for (const auto &[off, len] : m.iovs) {
                            const size_t part = std::min(static_cast<size_t>(len), n - done);
                            std::memcpy(data + off, scratch.get() + done, part);
                            done += part;
                        }
                    }
                    // recvfrom reports the address's full length even when the
                    // slot was shorter: keep to the slot, or the copy and the
                    // packed reply would run past it.
                    from_len = std::min<socklen_t>(from_len, static_cast<socklen_t>(std::min<size_t>(m.name_len, sizeof from)));
                    std::memcpy(data + m.name_off, std::addressof(from), from_len);
                    got.push_back(Got{n, from_len});
                }
                if (got.empty()) R_RETURN(Reply(out_ret, out_errno, last));

                size_t off = 1;
                auto put = [&](const void *p, size_t n) { std::memcpy(data + off, p, n); off += n; };
                auto move = [&](size_t from, size_t n) { std::memmove(data + off, data + from, n); off += n; };
                for (size_t i = 0; i < got.size(); i++) {
                    const Got &g = got[i];
                    const MMsg &m = msgs[i];
                    const u32 name_len = g.from_len;
                    put(std::addressof(name_len), sizeof name_len);
                    move(m.name_off, name_len);
                    const s32 iovlen = static_cast<s32>(m.iovs.size());
                    put(std::addressof(iovlen), sizeof iovlen);
                    size_t done = 0;
                    for (const auto &[at, len] : m.iovs) {
                        const u64 n = std::min<u64>(len, g.len - done);
                        put(std::addressof(n), sizeof n);
                        move(at, static_cast<size_t>(n));
                        done += static_cast<size_t>(n);
                    }
                    const u32 controllen = 0;
                    const s32 msg_flags = 0, msg_len = static_cast<s32>(g.len);
                    put(std::addressof(controllen), sizeof controllen);
                    put(std::addressof(msg_flags), sizeof msg_flags);
                    put(std::addressof(msg_len), sizeof msg_len);
                }
                R_RETURN(Reply(out_ret, out_errno, VResult::Ok(static_cast<s32>(got.size()))));
            }
    };
    static_assert(IsIBsdMitm<BsdMitmService>);

    namespace {

        // ---- TLS on tunnel connections: the bridge pump --------------------
        //
        // One thread moves the bytes of every bridged connection (see
        // native/vsock/bridge.hpp), started on the first hand-off. It sleeps
        // on the engine (woken by tunnel data) for at most PumpMaxIdleMs, so
        // the client's side is looked at least that often; the interval
        // starts at 1 ms after any activity and doubles while idle.
        constexpr size_t PumpStackSize = 0x5000;  // engine sends, as on the MITM threads
        constexpr int PumpMaxIdleMs = 50;
        constinit os::SdkMutex g_pump_mutex;
        constinit bool g_pump_started = false;
        constinit os::ThreadType g_pump_thread;
        constinit os::EventType g_pump_wake;
        constinit std::atomic<bool> g_pump_kick = false;
        constinit std::atomic<u32> g_ssl_logged = 0;
        constexpr u32 SslMaxLogged = 32;

        std::vector<std::shared_ptr<ClientState>> BridgedClients() {
            std::vector<std::shared_ptr<ClientState>> out;
            std::scoped_lock lk(g_clients_mutex);
            if (!g_clients) return out;
            for (const auto &w : *g_clients) {
                auto st = w.lock();
                if (!st) continue;
                std::scoped_lock blk(st->bridge_mutex);
                if (st->bridge && st->bridge->Count() > 0) out.push_back(std::move(st));
            }
            return out;
        }

        void PumpThread(void *) {
            std::vector<std::pair<int32_t, uint32_t>> waits;
            int idle_ms = 1;
            while (true) {
                auto clients = BridgedClients();
                if (clients.empty()) {
                    os::WaitEvent(std::addressof(g_pump_wake));
                    idle_ms = 1;
                    continue;
                }
                if (g_pump_kick.exchange(false)) idle_ms = 1;  // a new connection: its first bytes are due
                bool moved = false;
                for (auto &st : clients) moved |= st->bridge->Pump();
                if (moved) {
                    idle_ms = 1;
                    continue;
                }
                waits.clear();
                for (auto &st : clients) st->bridge->Waits(std::addressof(waits));
                clients.clear();  // don't keep a client's state alive while waiting
                const auto deadline = ::tsnx::Runtime::Clock::now() + std::chrono::milliseconds(idle_ms);
                g_runtime->WaitFor([&](TsnxEngine *e) {
                    if (g_pump_kick.load()) return true;
                    for (const auto &[id, mask] : waits) {
                        if (tsnx_net_readiness(e, id) & mask) return true;
                    }
                    return false;
                }, std::addressof(deadline));
                idle_ms = std::min(idle_ms * 2, PumpMaxIdleMs);
            }
        }

        bool StartPump() {
            std::scoped_lock lk(g_pump_mutex);
            if (g_pump_started) return true;
            void *stack = std::aligned_alloc(os::ThreadStackAlignment, PumpStackSize);
            if (!stack) return false;
            stack_watch::Paint(stack, PumpStackSize);
            os::InitializeEvent(std::addressof(g_pump_wake), false, os::EventClearMode_AutoClear);
            const s32 priority = os::GetThreadCurrentPriority(os::GetCurrentThread());
            if (R_FAILED(os::CreateThread(std::addressof(g_pump_thread), PumpThread, nullptr, stack, PumpStackSize, priority))) {
                os::FinalizeEvent(std::addressof(g_pump_wake));
                std::free(stack);
                return false;
            }
            os::SetThreadCoreMask(std::addressof(g_pump_thread), PreferredCore, EngineCores);
            os::SetThreadNamePointer(std::addressof(g_pump_thread), "tsnx.Bridge");
            stack_watch::Add("bridge", std::addressof(g_pump_thread));
            os::StartThread(std::addressof(g_pump_thread));
            g_pump_started = true;
            return true;
        }

        // The client hands fd to the ssl service: if it's a tunnel
        // connection, put it behind a bridge first. Nothing to do for any
        // other socket (its real socket is the connection).
        void SslBridge(u64 pid, s32 fd) {
            std::shared_ptr<ClientState> st;
            {
                std::scoped_lock lk(g_clients_mutex);
                if (g_clients) {
                    for (const auto &w : *g_clients) {
                        auto c = w.lock();
                        if (c && c->pid == pid && c->vsock && c->vsock->IsVirtual(fd)) {
                            st = std::move(c);
                            break;
                        }
                    }
                }
            }
            if (!st) return;
            ::tsnx::Bridge *bridge = nullptr;
            {
                std::scoped_lock lk(st->bridge_mutex);
                if (!st->bridge) {
                    st->bridge_backend = std::make_unique<HorizonBackend>(st->forward);
                    st->bridge = std::make_unique<::tsnx::Bridge>(*st->bridge_backend, *g_runtime);
                }
                bridge = st->bridge.get();
            }
            const bool ok = StartPump() && bridge->Take(*st->vsock, fd);
            if (ok) {
                g_pump_kick = true;
                os::SignalEvent(std::addressof(g_pump_wake));
                g_runtime->NotifyAll();
            }
            if (g_ssl_logged.fetch_add(1) < SslMaxLogged) {
                Log("ssl mitm: pid %lu fd %d handed to TLS: %s", pid, fd, ok ? "bridged over the tailnet" : "could not bridge it (TLS on it will fail)");
            }
        }

        // ---- the ssl service's objects -------------------------------------

        // A call to the real service, sent as the client: Atmosphère's kernel
        // passes a process id tagged 0xFFFE through unchanged, so the real
        // context belongs to the client (the ssl service duplicates sockets
        // from the client's socket stack, not ours).
        Result CreateRealContext(::Service *fwd, u32 version, u64 pid, ::Service *out) {
            const struct { u32 version, pad; u64 pid_placeholder; } in = {version, 0, 0};
            ::Service srv = *fwd;
            SfBuffer buffers[8] = {};
            void *raw = serviceMakeRequest(std::addressof(srv), 0, 0, sizeof in, true, SfBufferAttrs{}, buffers, 0, nullptr, 0, nullptr);
            std::memcpy(raw, std::addressof(in), sizeof in);
            const u64 tagged = 0xFFFE000000000000ul | pid;
            std::memcpy(static_cast<u8 *>(armGetTls()) + sizeof(HipcHeader) + sizeof(HipcSpecialHeader), std::addressof(tagged), sizeof tagged);
            R_TRY(svcSendSyncRequest(srv.session));
            Handle handles[8] = {};
            R_RETURN(serviceParseResponse(std::addressof(srv), 0, nullptr, 1, out, SfOutHandleAttrs{}, handles));
        }

        // Owns a real object (a domain object of the client's session): our
        // object goes when the client closes its id, and the real one with it.
        class SslObject {
            protected:
                ::Service m_real;
                u64 m_pid;
            public:
                SslObject(const ::Service &real, u64 pid) : m_real(real), m_pid(pid) {}
                ~SslObject() { serviceClose(std::addressof(m_real)); }
                SslObject(const SslObject &) = delete;
                SslObject &operator=(const SslObject &) = delete;
        };

        class SslConnection : public SslObject {
            public:
                using SslObject::SslObject;
                Result SetSocketDescriptor(sf::Out<s32> out_fd, s32 fd) {
                    AMS_UNUSED(out_fd);
                    SslBridge(m_pid, fd);
                    R_THROW(sm::mitm::ResultShouldForwardToSession());  // the real service takes fd, now a real connection
                }
        };
        static_assert(IsISslConnectionMitm<SslConnection>);

        class SslContext : public SslObject {
            public:
                using SslObject::SslObject;
                Result CreateConnection(sf::Out<sf::SharedPointer<ISslConnectionMitm>> out) {
                    ::Service conn;
                    SfDispatchParams d = {};
                    d.out_num_objects = 1;
                    d.out_objects = std::addressof(conn);
                    R_TRY(serviceDispatchImpl(std::addressof(m_real), 2, nullptr, 0, nullptr, 0, d));
                    const sf::cmif::DomainObjectId id{serviceGetObjectId(std::addressof(conn))};
                    out.SetValue(sf::CreateSharedObjectEmplaced<ISslConnectionMitm, SslConnection>(conn, m_pid), id);
                    R_SUCCEED();
                }
        };
        static_assert(IsISslContextMitm<SslContext>);

    }

    class SslMitmService : public sf::MitmServiceImplBase {
        public:
            SslMitmService(std::shared_ptr<::Service> &&s, const sm::MitmProcessInfo &c) : MitmServiceImplBase(std::move(s), c) { g_live_sessions++; }
            ~SslMitmService() { g_live_sessions--; }

            static bool ShouldMitm(const sm::MitmProcessInfo &c) { return AnswerQuery(IsServedHomebrew(c)); }

            Result CreateContext(sf::Out<sf::SharedPointer<ISslContextMitm>> out, u32 version, const sf::ClientProcessId &client_pid) {
                // Without a domain our objects would be sessions of their own
                // with nothing to forward to: leave such a client alone.
                R_UNLESS(serviceIsDomain(m_forward_service.get()), sm::mitm::ResultShouldForwardToSession());
                const u64 pid = client_pid.GetValue().value;
                ::Service ctx;
                R_TRY(CreateRealContext(m_forward_service.get(), version, pid, std::addressof(ctx)));
                const sf::cmif::DomainObjectId id{serviceGetObjectId(std::addressof(ctx))};
                out.SetValue(sf::CreateSharedObjectEmplaced<ISslContextMitm, SslContext>(ctx, pid), id);
                R_SUCCEED();
            }
    };
    static_assert(IsISslMitm<SslMitmService>);

    namespace {

        enum PortIndex {
            PortIndex_BsdU,
            PortIndex_Count,
        };

        // Matches what other bsd MITMs use; Start() checks the real service's
        // pointer buffer fits (a smaller one would abort on every session).
        constexpr size_t PointerBufferSize = 0x1000;
        // libnx opens a monitor session plus a pool of num_bsd_sessions (main
        // and clones, at most 16). Borealis apps ask for 12 in full-memory
        // mode and Artemis for the full 16: 17 sessions. One short and the
        // app's socketInitialize fails, leaving it with no sockets at all.
        // 24 also covers an applet-mode app (pool of 6) alongside. Each
        // session costs ~4.4 KB, mostly its pointer buffer.
        constexpr size_t MaxSessions = 24;

        struct ServerOptions {
            static constexpr size_t PointerBufferSize   = bsd_mitm::PointerBufferSize;
            static constexpr size_t MaxDomains          = 0;
            static constexpr size_t MaxDomainObjects    = 0;
            static constexpr bool CanDeferInvokeRequest = false;
            static constexpr bool CanManageMitmServers  = true;
        };

        // A new session on a bsd MITM port: acknowledges it to sm, takes it
        // off the port and registers it with `homebrew`, or with `sys_ftpd`
        // for that program. A failure returned from OnNeedsToAccept aborts
        // the process (libstratosphere's loop), taking every app's sockets
        // and then sm with it; so a session we can't take (all slots in use,
        // usually) is closed instead, and that client's socket service fails.
        constinit std::atomic<u32> g_refusals_logged = 0;

        template<typename Server>  // ServerManagerBase::Server, which only the managers can name
        Result AcceptBsdSession(Server *server, sf::hipc::ServerSessionManager *homebrew, sf::hipc::ServerSessionManager *sys_ftpd, bool bsd_s) {
            std::shared_ptr<::Service> fsrv;
            sm::MitmProcessInfo client_info;
            server->AcknowledgeMitmSession(std::addressof(fsrv), std::addressof(client_info));
            ON_SCOPE_EXIT { g_accepted++; };  // after the session object exists (and counts), or is gone
            const u64 program = client_info.program_id.value;
            os::NativeHandle handle = os::InvalidNativeHandle;
            Result rc = server->AcceptMitmSessionHandle(std::addressof(handle));
            if (R_SUCCEEDED(rc)) {
                // A larger pointer buffer than ours would abort registering
                // (Start and StartSystemMitm checked the real services').
                rc = sf::hipc::ResultOutOfSessionMemory();
                if (fsrv->pointer_buffer_size <= PointerBufferSize) {
                    // ftpsrv blocks in poll, so it goes to homebrew's threads.
                    auto *manager = program == SysFtpdProgramId ? sys_ftpd : homebrew;
                    auto obj = sf::CreateSharedObjectEmplaced<IBsdMitm, BsdMitmService>(decltype(fsrv)(fsrv), client_info, bsd_s);
                    rc = manager->RegisterMitmSession(handle, sf::cmif::ServiceObjectHolder(std::move(obj)), std::move(fsrv));
                }
                if (R_FAILED(rc)) os::CloseNativeHandle(handle);
            }
            // fsrv, if still ours, closes the real session.
            if (R_FAILED(rc) && g_refusals_logged.fetch_add(1) < 8) {
                Log("bsd mitm: no room for a session from program %016lx on %s (0x%x); its sockets won't work", program, bsd_s ? "bsd:s" : "bsd:u",
                    rc.GetValue());
            }
            R_SUCCEED();
        }

        class ServerManager final : public sf::hipc::ServerManager<PortIndex_Count, ServerOptions, MaxSessions> {
            private:
                virtual Result OnNeedsToAccept(int port_index, Server *server) override {
                    AMS_UNUSED(port_index);
                    R_RETURN(AcceptBsdSession(server, this, this, false));
                }
        };

        ServerManager g_server_manager;

        // ---- bsd:s: homebrew that asks for it, and sys-ftpd ------------------

        // libnx gives homebrew bsd:s for BsdServiceType_System or _Auto (as
        // sphaira and SwitchWave ask), and sys-ftpd's old libnx tries it
        // first. Every system service opens bsd:s too, and while a session
        // we said yes to waits for its acknowledgement, sm holds back all the
        // others. So this server has threads of its own that never run a
        // homebrew app's (blocking) calls: they acknowledge, hand homebrew
        // sessions to the bsd:u server's threads, and serve only sys-ftpd
        // themselves (which keeps its sockets non-blocking).
        class BsdSystemMitmService : public BsdMitmService {
            public:
                using BsdMitmService::BsdMitmService;
                static bool ShouldMitm(const sm::MitmProcessInfo &c) {
                    if (IsFtpSysmodule(c.program_id.value)) return AnswerQuery(g_sys_ftpd);
                    return AnswerQuery(g_bsd_s_homebrew && IsServedHomebrew(c));
                }
        };

        // Sessions it serves itself: sys-ftpd's (main, clones, monitor; too
        // few would make its socketInitialize fail, and it aborts on that).
        // Without sys-ftpd it serves none, but a manager needs one slot.
        template<size_t Sessions>
        class SystemServerManager final : public sf::hipc::ServerManager<1, ServerOptions, Sessions> {
            private:
                using Base = sf::hipc::ServerManager<1, ServerOptions, Sessions>;
                virtual Result OnNeedsToAccept(int port_index, typename Base::Server *server) override {
                    AMS_UNUSED(port_index);
                    R_RETURN(AcceptBsdSession(server, std::addressof(g_server_manager), this, true));
                }
        };

        // Allocated only when bsd:s is served.
        constinit sf::hipc::ServerManagerBase *g_system_server_manager = nullptr;

        // Each thread serves one request at a time, and a blocking socket call
        // holds its thread until it completes: allow a few at once.
        constexpr size_t NumThreads = 6;
        constexpr size_t ThreadStackSize = 0x5000;  // measured: ~9 KB through the socket test suite
        alignas(os::MemoryPageSize) constinit u8 g_thread_stacks[NumThreads][ThreadStackSize];
        constinit os::ThreadType g_threads[NumThreads];

        void LoopServerThread(void *) {
            g_server_manager.LoopProcess();
        }

        void LoopSystemServerThread(void *) {
            g_system_server_manager->LoopProcess();
        }

        size_t RealPointerBuffer(const char *name) {
            ::Service probe;
            if (R_FAILED(smGetService(std::addressof(probe), name))) return SIZE_MAX;
            const size_t size = probe.pointer_buffer_size;
            serviceClose(std::addressof(probe));
            return size;
        }

        // GCC speculatively devirtualizes the server manager's calls to the
        // bsd:u manager's type (24 sessions) and then warns that our smaller
        // heap objects can't hold one; that path is never taken.
        #pragma GCC diagnostic push
        #pragma GCC diagnostic ignored "-Warray-bounds"
        template<size_t Sessions>
        bool RegisterSystemMitm(size_t *out_size) {
            auto *manager = new (std::nothrow) SystemServerManager<Sessions>();
            if (!manager) {
                Log("bsd mitm: no memory for the bsd:s server; not serving it");
                return false;
            }
            *out_size = sizeof *manager;
            g_system_server_manager = manager;
            if (const Result rc = manager->template RegisterMitmServer<BsdSystemMitmService>(0, BsdSName); R_FAILED(rc)) {
                Log("bsd mitm: registering bsd:s failed: 0x%x", rc.GetValue());
                return false;  // the manager stays, unused (its threads never start)
            }
            return true;
        }

        // `homebrew`: mitm_bsd_s; `sys_ftpd`: mitm=homebrew,sys-ftpd.
        bool StartSystemMitm(s32 priority, bool homebrew, bool sys_ftpd) {
            if (const size_t real = RealPointerBuffer("bsd:s"); real > PointerBufferSize) {
                Log("bsd mitm: bsd:s unusable (pointer buffer 0x%zx); not serving it", real);
                return false;
            }
            // Every thread exists before sm can send a session: until one
            // acknowledges it, sm holds back every system service's bsd:s.
            // sys-ftpd needs a second (one may sit in its 250 ms poll).
            static os::ThreadType threads[2];
            const size_t num_threads = sys_ftpd ? 2 : 1;
            for (size_t i = 0; i < num_threads; i++) {
                void *stack = std::aligned_alloc(os::ThreadStackAlignment, ThreadStackSize);
                // Paint before CreateThread: it mirrors the stack and locks
                // the original pages (see stack_watch.hpp).
                if (stack) stack_watch::Paint(stack, ThreadStackSize);
                if (!stack || R_FAILED(os::CreateThread(threads + i, LoopSystemServerThread, nullptr, stack, ThreadStackSize, priority))) {
                    Log("bsd mitm: cannot create bsd:s thread %zu; not serving it", i);
                    std::free(stack);
                    // The ones made so far never ran (their stacks stay put).
                    for (size_t k = 0; k < i; k++) os::DestroyThread(threads + k);
                    return false;
                }
                os::SetThreadNamePointer(threads + i, "tsnx.BsdSMitm");
            }
            g_bsd_s_homebrew = homebrew;  // before sm can ask
            size_t size = 0;
            if (!(sys_ftpd ? RegisterSystemMitm<8>(std::addressof(size)) : RegisterSystemMitm<1>(std::addressof(size)))) {
                g_bsd_s_homebrew = false;
                for (size_t i = 0; i < num_threads; i++) os::DestroyThread(threads + i);
                return false;
            }
            g_installed_s = true;
            for (size_t i = 0; i < num_threads; i++) {
                stack_watch::Add("mitm:s", threads + i);
                os::StartThread(threads + i);
            }
            Log("bsd mitm: bsd:s server %zu KB, %zu thread(s)", size / 1024, num_threads);
            return true;
        }
        #pragma GCC diagnostic pop

        // ---- ssl, for TLS on tunnel connections -----------------------------

        enum SslPortIndex {
            SslPortIndex_Ssl,
            SslPortIndex_Count,
        };

        struct SslServerOptions {
            static constexpr size_t PointerBufferSize   = 0x1000;
            // libnx makes each ssl session a domain; its contexts and
            // connections are objects in it.
            static constexpr size_t MaxDomains          = 8;
            static constexpr size_t MaxDomainObjects    = 64;
            static constexpr bool CanDeferInvokeRequest = false;
            static constexpr bool CanManageMitmServers  = true;
        };
        // An app opens one ssl session (no pool): room for a few.
        constexpr size_t SslMaxSessions = 8;

        class SslServerManager final : public sf::hipc::ServerManager<SslPortIndex_Count, SslServerOptions, SslMaxSessions> {
            private:
                virtual Result OnNeedsToAccept(int port_index, Server *server) override {
                    AMS_UNUSED(port_index);
                    std::shared_ptr<::Service> fsrv;
                    sm::MitmProcessInfo client_info;
                    server->AcknowledgeMitmSession(std::addressof(fsrv), std::addressof(client_info));
                    ON_SCOPE_EXIT { g_accepted++; };
                    R_RETURN(this->AcceptMitmImpl(server, sf::CreateSharedObjectEmplaced<ISslMitm, SslMitmService>(decltype(fsrv)(fsrv), client_info), fsrv));
                }
        };

        constinit SslServerManager *g_ssl_server_manager = nullptr;
        // A blocking TLS read holds a thread until it completes.
        constexpr size_t SslNumThreads = 3;
        constexpr size_t SslThreadStackSize = 0x4000;
        constexpr sm::ServiceName SslName = sm::ServiceName::Encode("ssl");

        void LoopSslServerThread(void *) {
            g_ssl_server_manager->LoopProcess();
        }

        #pragma GCC diagnostic push
        #pragma GCC diagnostic ignored "-Warray-bounds"
        bool StartSslMitm(s32 priority) {
            if (const size_t real = RealPointerBuffer("ssl"); real > SslServerOptions::PointerBufferSize) {
                Log("ssl mitm: ssl unusable (pointer buffer 0x%zx); TLS over the tailnet will fail", real);
                return false;
            }
            g_ssl_server_manager = new (std::nothrow) SslServerManager();
            if (!g_ssl_server_manager) {
                Log("ssl mitm: no memory for the ssl server; TLS over the tailnet will fail");
                return false;
            }
            if (const Result rc = g_ssl_server_manager->RegisterMitmServer<SslMitmService>(SslPortIndex_Ssl, SslName); R_FAILED(rc)) {
                Log("ssl mitm: registering ssl failed: 0x%x", rc.GetValue());
                return false;
            }
            g_installed_ssl = true;
            static os::ThreadType threads[SslNumThreads];
            for (size_t i = 0; i < SslNumThreads; i++) {
                void *stack = std::aligned_alloc(os::ThreadStackAlignment, SslThreadStackSize);
                if (stack) stack_watch::Paint(stack, SslThreadStackSize);
                if (!stack || R_FAILED(os::CreateThread(threads + i, LoopSslServerThread, nullptr, stack, SslThreadStackSize, priority))) {
                    Log("ssl mitm: cannot create thread %zu", i);
                    if (i == 0) {  // nobody would answer sm's queries
                        static_cast<void>(sm::mitm::UninstallMitm(SslName));
                        g_installed_ssl = false;
                    }
                    return i > 0;
                }
                os::SetThreadNamePointer(threads + i, "tsnx.SslMitm");
                stack_watch::Add("mitm:ssl", threads + i);
                os::StartThread(threads + i);
            }
            return true;
        }
        #pragma GCC diagnostic pop

        // sys-ftpd and ftpsrv opened their sockets at boot, before the MITM
        // existed; restart whichever is running so its new sessions come
        // through us.
        void RestartFtpSysmodules() {
            if (R_FAILED(pmshellInitialize())) {
                Log("bsd mitm: no pm:shell; restart sys-ftpd or ftpsrv to reach it over the tailnet");
                return;
            }
            bool any = false;
            for (const u64 program : FtpProgramIds) {
                const char *name = FtpName(program);
                u64 pid = 0;
                if (R_FAILED(pmshellGetProcessId(std::addressof(pid), program)) || pid == 0) continue;
                any = true;
                if (const Result rc = pmshellTerminateProgram(program); R_FAILED(rc)) {
                    Log("bsd mitm: could not stop %s (0x%x); restart it to reach it over the tailnet", name, rc.GetValue());
                    continue;
                }
                const NcmProgramLocation loc = {.program_id = program, .storageID = NcmStorageId_None};
                bool started = false;
                for (int i = 0; i < 20 && !started; i++) {  // pm refuses while the old process is still going away
                    os::SleepThread(TimeSpan::FromMilliSeconds(100));
                    started = R_SUCCEEDED(pmshellLaunchProgram(0, std::addressof(loc), std::addressof(pid)));
                }
                if (started) {
                    Log("bsd mitm: %s restarted (pid %lu) to serve it on the tailnet", name, pid);
                } else {
                    Log("bsd mitm: %s stopped but did not start again; toggle it in the overlay", name);
                }
            }
            if (!any) Log("bsd mitm: neither sys-ftpd nor ftpsrv is running; either will use the MITM when started");
            pmshellExit();
        }

        int HexNibble(char ch) {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
            if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
            return -1;
        }

        // mitm_titles into g_titles: 16 hex digits each, 0x optional.
        void ParseTitles(const char *text) {
            for (const char *p = text; *p;) {
                const size_t len = std::strcspn(p, ", \t");
                if (len == 0) {
                    p++;
                    continue;
                }
                const bool prefixed = len > 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X');
                const char *digits = prefixed ? p + 2 : p;
                const size_t n = prefixed ? len - 2 : len;
                u64 id = 0;
                bool ok = n == 16;
                for (size_t i = 0; ok && i < n; i++) {
                    const int v = HexNibble(digits[i]);
                    if (v < 0) ok = false;
                    else id = (id << 4) | static_cast<u64>(v);
                }
                if (!ok || id == 0) {
                    Log("bsd mitm: mitm_titles: ignoring \"%.*s\" (not a 16-digit hex program ID)", static_cast<int>(len), p);
                } else if (g_num_titles == MaxTitles) {
                    Log("bsd mitm: mitm_titles: more than %zu IDs; ignoring %016lx", MaxTitles, id);
                } else if (!IsListedTitle(id)) {
                    g_titles[g_num_titles++] = id;
                }
                p += len;
            }
        }

    }

    bool Start(::tsnx::Runtime &rt, Scope scope, bool sys_ftpd, const char *titles, bool tls, bool bsd_s) {
        if (scope == Scope::Off) {
            Log("bsd mitm: off (mitm=off in config.ini)%s", titles[0] ? "; mitm_titles ignored" : "");
            return false;
        }

        // Our pointer buffer must be at least as large as the real service's.
        ::Service probe;
        if (R_FAILED(smGetService(std::addressof(probe), "bsd:u"))) {
            Log("bsd mitm: cannot open bsd:u; not starting");
            return false;
        }
        const size_t real_pointer_buffer = probe.pointer_buffer_size;
        serviceClose(std::addressof(probe));
        if (real_pointer_buffer > PointerBufferSize) {
            Log("bsd mitm: bsd:u pointer buffer is 0x%zx (> 0x%zx); not starting", real_pointer_buffer, PointerBufferSize);
            return false;
        }

        g_runtime = std::addressof(rt);
        g_scope = scope;
        g_sys_ftpd = sys_ftpd;
        ParseTitles(titles);
        const s32 priority = os::GetThreadCurrentPriority(os::GetCurrentThread());
        StartAppCheck(priority);  // before sm can send us queries
        if (const Result rc = g_server_manager.RegisterMitmServer<BsdMitmService>(PortIndex_BsdU, BsdUName); R_FAILED(rc)) {
            Log("bsd mitm: registering failed: 0x%x", rc.GetValue());
            return false;
        }
        g_installed = true;

        for (size_t i = 0; i < NumThreads; i++) {
            stack_watch::Paint(g_thread_stacks[i], ThreadStackSize);
            if (R_FAILED(os::CreateThread(g_threads + i, LoopServerThread, nullptr, g_thread_stacks[i], ThreadStackSize, priority))) {
                Log("bsd mitm: cannot create server thread %zu", i);
                if (i == 0) UninstallForExit();  // nobody would answer sm's queries
                return i > 0;
            }
            os::SetThreadCoreMask(g_threads + i, PreferredCore, EngineCores);
            os::SetThreadNamePointer(g_threads + i, "tsnx.BsdMitm");
            stack_watch::Add("mitm", g_threads + i);
            os::StartThread(g_threads + i);
        }
        Log("bsd mitm: active for homebrew%s (real pointer buffer 0x%zx, %zu threads)", g_app_check ? " and forwarders" : "", real_pointer_buffer,
            NumThreads);
        if (g_num_titles > 0) {
            char list[MaxTitles * 18];
            int n = 0;
            for (size_t i = 0; i < g_num_titles; i++) n += util::SNPrintf(list + n, sizeof list - n, "%s%016lx", i ? ", " : "", g_titles[i]);
            Log("bsd mitm: active for %zu title(s) from mitm_titles: %s", g_num_titles, list);
        }
        if (!tls) {
            Log("ssl mitm: off (mitm_tls=off in config.ini); TLS to tunnel addresses will fail");
        } else if (StartSslMitm(priority)) {
            Log("ssl mitm: active for homebrew (TLS on tailnet connections; server %zu KB, %zu threads)", sizeof(SslServerManager) / 1024, SslNumThreads);
        }
        if (!bsd_s) Log("bsd mitm: bsd:s left alone (mitm_bsd_s=off in config.ini); homebrew that uses it can't reach the tailnet");
        if ((bsd_s || sys_ftpd) && StartSystemMitm(priority, bsd_s, sys_ftpd)) {
            Log("bsd mitm: bsd:s active for %s", bsd_s && sys_ftpd ? "homebrew, sys-ftpd and ftpsrv" : bsd_s ? "homebrew" : "sys-ftpd and ftpsrv");
            if (sys_ftpd) RestartFtpSysmodules();
        }
        return true;
    }

    namespace {

        // sys-ftpd's and ftpsrv's sockets go through us and die with this
        // process: once bsd:s is uninstalled, restart them so they reconnect
        // directly and FTP keeps working. No logging: this also runs from
        // the crash handler, which may hold the log lock.
        void RestartFtpSysmodulesDirect() {
            if (R_FAILED(pmshellInitialize())) return;
            for (const u64 program : FtpProgramIds) {
                if (R_FAILED(pmshellTerminateProgram(program))) continue;  // not running
                const NcmProgramLocation loc = {.program_id = program, .storageID = NcmStorageId_None};
                u64 pid = 0;
                for (int i = 0; i < 20 && R_FAILED(pmshellLaunchProgram(0, std::addressof(loc), std::addressof(pid))); i++) {
                    svcSleepThread(100'000'000);
                }
            }
            pmshellExit();
        }

    }

    void UninstallForExit() {
        if (g_installed) {
            g_installed = false;
            static_cast<void>(sm::mitm::UninstallMitm(BsdUName));
        }
        if (g_installed_ssl) {
            g_installed_ssl = false;
            static_cast<void>(sm::mitm::UninstallMitm(SslName));
        }
        if (g_installed_s) {
            g_installed_s = false;
            static_cast<void>(sm::mitm::UninstallMitm(BsdSName));
            if (g_sys_ftpd) RestartFtpSysmodulesDirect();
        }
    }

    StopCheck PrepareStop(u32 *out_homebrew_sessions) {
        auto homebrew = [] { return std::max<s32>(0, g_live_sessions.load() - g_live_sys_ftpd_sessions.load()); };
        *out_homebrew_sessions = 0;
        if (!g_installed && !g_installed_s && !g_installed_ssl) return StopCheck::Ok;
        if (const s32 n = homebrew(); n > 0) {
            *out_homebrew_sessions = static_cast<u32>(n);
            return StopCheck::Homebrew;
        }
        {
            std::scoped_lock lk(g_query_mutex);
            g_stopping = true;
        }
        // An acknowledgement takes a server thread a moment; with no
        // homebrew sessions none of them is held up by a blocking call.
        const u32 accepted = g_accepted.load();
        for (int i = 0; i < 100 && PendingAcknowledgements() != 0; i++) os::SleepThread(TimeSpan::FromMilliSeconds(10));
        u32 pending = PendingAcknowledgements();
        if (pending != 0 && g_accepted.load() == accepted) {
            // A second with every thread free and nothing arrived: sessions
            // we said yes to that sm never sent (its own connection to the
            // real service failed, so it isn't waiting on us either).
            // Otherwise Stop would refuse until the next boot.
            Log("bsd mitm: %u session(s) sm asked about never came; not waiting for them", pending);
            std::scoped_lock lk(g_query_mutex);
            g_answered_yes = g_accepted.load();
            pending = 0;
        }
        const s32 n = homebrew();  // a session acknowledged just now counts too
        if (n > 0 || pending != 0) {
            CancelStop();
            *out_homebrew_sessions = static_cast<u32>(n);
            if (pending != 0) Log("bsd mitm: %u session(s) from sm not acknowledged; not stopping", pending);
            return n > 0 ? StopCheck::Homebrew : StopCheck::Busy;
        }
        return StopCheck::Ok;
    }

    void CancelStop() {
        std::scoped_lock lk(g_query_mutex);
        g_stopping = false;
    }

    bool UninstallForStop() {
        if (g_installed) {
            if (const Result rc = sm::mitm::UninstallMitm(BsdUName); R_FAILED(rc)) {
                Log("bsd mitm: uninstalling bsd:u failed: 0x%x", rc.GetValue());
                return false;
            }
            g_installed = false;
        }
        if (g_installed_ssl) {
            if (const Result rc = sm::mitm::UninstallMitm(SslName); R_FAILED(rc)) {
                Log("ssl mitm: uninstalling ssl failed: 0x%x", rc.GetValue());
                return false;
            }
            g_installed_ssl = false;
        }
        if (g_installed_s) {
            if (const Result rc = sm::mitm::UninstallMitm(BsdSName); R_FAILED(rc)) {
                Log("bsd mitm: uninstalling bsd:s failed: 0x%x", rc.GetValue());
                return false;
            }
            g_installed_s = false;
            if (g_sys_ftpd) {
                Log("bsd mitm: restarting sys-ftpd and ftpsrv so they no longer go through us");
                RestartFtpSysmodulesDirect();
            }
        }
        // Left: sys-ftpd's and ftpsrv's sessions, closing as their old processes go away.
        for (int i = 0; i < 300 && g_live_sessions.load() != 0; i++) os::SleepThread(TimeSpan::FromMilliSeconds(10));
        if (const s32 n = g_live_sessions.load(); n != 0) {
            Log("bsd mitm: %d session(s) still open after uninstalling", n);
            return false;
        }
        return true;
    }

}
