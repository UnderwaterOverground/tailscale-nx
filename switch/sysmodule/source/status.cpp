// See status.hpp.
#include <stratosphere.hpp>

#include <atomic>
#include <cstring>

#include "log.hpp"
#include "memory.hpp"
#include "runtime.hpp"
#include "status.hpp"

namespace ams::status {

    namespace {

        constexpr const char PausedPath[] = "sdmc:/config/tailscale-nx/paused";
        constexpr const char LoginPath[] = "sdmc:/config/tailscale-nx/login.txt";
        // Ultrahand shows a toast for each .notify file here (and only if it
        // is installed: we never create the directory).
        constexpr const char NotifyDir[] = "sdmc:/config/ultrahand/notifications";
        constexpr const char NotifyPath[] = "sdmc:/config/ultrahand/notifications/tailscale-nx-login.notify";
        constexpr const char ConnectedNotifyPath[] = "sdmc:/config/ultrahand/notifications/tailscale-nx-connected.notify";
        constexpr const char UpdateNotifyPath[] = "sdmc:/config/ultrahand/notifications/tailscale-nx-update.notify";
        constexpr const char MemoryNotifyPath[] = "sdmc:/config/ultrahand/notifications/tailscale-nx-memory.notify";
        // The overlay's "Connection notice" switch: present = off.
        constexpr const char NoNoticePath[] = "sdmc:/config/tailscale-nx/no-connect-notice";
        constexpr const char UltrahandConfig[] = "sdmc:/config/ultrahand/config.ini";

        constinit os::SdkMutex g_mutex;
        constinit ::tsnx::Runtime *g_runtime = nullptr;
        constinit TsnxCtlStatus g_status = {};
        constinit bool g_authorized = false;
        constinit char g_login_url[256] = {};
        constinit char g_last_error[192] = {};
        constinit TsnxCtlPeer g_peers[TSNX_CTL_MAX_PEERS] = {};
        constinit size_t g_peer_count = 0;  // in g_peers
        constinit size_t g_peer_total = 0;  // active, including any that didn't fit
        constinit std::atomic<bool> g_paused = false;
        constinit bool g_connect_notice = true;   // config.ini connect_notice
        constinit bool g_announced_connected = false;  // once per boot
        // When the control server's map stream went away, 0 while it's up:
        // "Connected" turns into "Reconnecting" after ReconnectingAfterNs.
        constinit u64 g_control_lost_ns = 0;
        constexpr u64 ReconnectingAfterNs = 10'000'000'000ull;
        constinit std::atomic<u64> g_engine_ran_ns = 0;
        // What the engine loop is doing outside the engine itself (nullptr:
        // the engine), and whether its current stall has been logged.
        constinit std::atomic<const char *> g_engine_step = nullptr;
        constinit std::atomic<bool> g_stall_logged = false;

        u64 NowNs() { return armTicksToNs(armGetSystemTick()); }

        bool Exists(const char *path, fs::DirectoryEntryType want) {
            fs::DirectoryEntryType t;
            return R_SUCCEEDED(fs::GetEntryType(std::addressof(t), path)) && t == want;
        }

        void WriteFile(const char *path, const char *data, size_t len) {
            static_cast<void>(fs::DeleteFile(path));
            if (R_FAILED(fs::CreateFile(path, static_cast<s64>(len)))) return;
            fs::FileHandle f;
            if (R_FAILED(fs::OpenFile(std::addressof(f), path, fs::OpenMode_Write))) return;
            static_cast<void>(fs::WriteFile(f, 0, data, len, fs::WriteOption::Flush));
            fs::CloseFile(f);
        }

        // Ultrahand's overlay-menu combo ("L+DDOWN+RS") in words.
        void MenuCombo(char *out, size_t cap) {
            util::SNPrintf(out, cap, "L+Down+R3");
            char buf[2_KB] = {};
            fs::FileHandle f;
            if (R_FAILED(fs::OpenFile(std::addressof(f), UltrahandConfig, fs::OpenMode_Read))) return;
            size_t got = 0;
            static_cast<void>(fs::ReadFile(std::addressof(got), f, 0, buf, sizeof buf - 1));
            fs::CloseFile(f);
            const char *p = std::strstr(buf, "\nkey_combo=");
            if (!p) return;
            p += 11;
            size_t n = 0;
            for (const char *tok = p; *tok && *tok != '\r' && *tok != '\n';) {
                const char *end = tok;
                while (*end && *end != '+' && *end != '\r' && *end != '\n') end++;
                const size_t len = static_cast<size_t>(end - tok);
                struct { const char *key, *word; } names[] = {
                    {"DDOWN", "Down"}, {"DUP", "Up"}, {"DLEFT", "Left"}, {"DRIGHT", "Right"}, {"RS", "R3"}, {"LS", "L3"},
                };
                const char *word = nullptr;
                for (const auto &nm : names) {
                    if (std::strlen(nm.key) == len && std::strncmp(tok, nm.key, len) == 0) word = nm.word;
                }
                n += util::SNPrintf(out + n, cap - n, "%s%.*s", n ? "+" : "", static_cast<int>(word ? std::strlen(word) : len), word ? word : tok);
                if (n >= cap || *end != '+') break;
                tok = end + 1;
            }
        }

        // A login link appeared: tell the user without them opening anything.
        void AnnounceLogin(const char *url) {
            char line[300];
            const int n = util::SNPrintf(line, sizeof line, "%s\n", url);
            WriteFile(LoginPath, line, static_cast<size_t>(n));
            if (!Exists(NotifyDir, fs::DirectoryEntryType_Directory)) return;
            char combo[64];
            MenuCombo(combo, sizeof combo);
            // Ultrahand shows four lines of a toast (font 18) and cuts the
            // fourth at its width: keep it to the link and the overlay combo
            // (the scheme can be typed), and the last line short.
            const char *shown = std::strncmp(url, "https://", 8) == 0 ? url + 8 : url;
            static char json[512];
            const int m = util::SNPrintf(json, sizeof json,
                                         "{\n"
                                         "    \"title\": \"Tailscale: log in needed\",\n"
                                         "    \"text\": \"Open %s or %s > Tailscale for a QR code. Unwanted? Turn it off in Sysmodules.\",\n"
                                         "    \"font_size\": 18,\n"
                                         "    \"duration\": 0,\n"  // 0: stays until dismissed
                                         "    \"priority\": 20\n"
                                         "}\n",
                                         shown, combo);
            WriteFile(NotifyPath, json, static_cast<size_t>(m));
        }

        // A short toast, if Ultrahand is installed. `text` is JSON string
        // content already.
        void Toast(const char *path, const char *title, const char *text, u32 duration_ms) {
            if (!Exists(NotifyDir, fs::DirectoryEntryType_Directory)) return;
            static char json[256];
            const int n = util::SNPrintf(json, sizeof json,
                                         "{\n"
                                         "    \"title\": \"%s\",\n"
                                         "    \"text\": \"%s\",\n"
                                         "    \"font_size\": 18,\n"
                                         "    \"duration\": %u,\n"
                                         "    \"priority\": 10\n"
                                         "}\n",
                                         title, text, static_cast<unsigned>(duration_ms));
            WriteFile(path, json, static_cast<size_t>(n));
        }

        // First connection since boot: a short toast with our address. Not on
        // later reconnects (every wake would show it).
        void AnnounceConnected() {
            if (g_announced_connected || g_status.state != TSNX_CTL_CONNECTED) return;
            g_announced_connected = true;
            if (!g_connect_notice || Exists(NoNoticePath, fs::DirectoryEntryType_File)) return;
            char text[48];
            util::SNPrintf(text, sizeof text, "Connected. IP: %u.%u.%u.%u", g_status.ipv4[0], g_status.ipv4[1], g_status.ipv4[2], g_status.ipv4[3]);
            Toast(ConnectedNotifyPath, "Tailscale", text, 5000);
        }

        // `src` as JSON string content, at most `max` bytes of it (cut at a
        // character boundary, with "..."): quotes and backslashes escaped,
        // control characters dropped, UTF-8 kept.
        void JsonText(char *dst, size_t cap, const char *src, size_t max) {
            size_t n = 0, taken = 0;
            for (const char *p = src; *p && n + 8 < cap; p++) {
                const unsigned char c = static_cast<unsigned char>(*p);
                // Cut only before the first byte of a character.
                if (taken >= max && (c & 0xC0) != 0x80) {
                    dst[n++] = '.', dst[n++] = '.', dst[n++] = '.';
                    break;
                }
                taken++;
                if (c < 0x20 || c == 0x7f) continue;
                if (c == '"' || c == '\\') dst[n++] = '\\';
                dst[n++] = static_cast<char>(c);
            }
            dst[n] = 0;
        }

        void ClearLogin() {
            static_cast<void>(fs::DeleteFile(LoginPath));
            static_cast<void>(fs::DeleteFile(NotifyPath));
        }

        // Login URLs and errors go into JSON and the overlay: keep them to
        // plain printable ASCII without quotes or backslashes.
        void CopySafe(char *dst, size_t cap, const char *src) {
            size_t n = 0;
            for (; *src && n + 1 < cap; src++) {
                const char c = *src;
                if (c >= 0x20 && c < 0x7f && c != '"' && c != '\\') dst[n++] = c;
            }
            dst[n] = 0;
        }

    }

    void Initialize(::tsnx::Runtime &rt, u32 flags, bool connect_notice) {
        std::scoped_lock lk(g_mutex);
        g_runtime = std::addressof(rt);
        g_connect_notice = connect_notice;
        g_status.version = TSNX_CTL_VERSION;
        g_status.flags = flags;
        // A stale prompt from an earlier run: the engine reissues it if needed.
        ClearLogin();
        if (Exists(PausedPath, fs::DirectoryEntryType_File)) {
            g_paused = true;
            g_status.state = TSNX_CTL_PAUSED;
            rt.StartSuspended(::tsnx::Runtime::kPaused);
            Log("status: paused (delete %s or use the overlay to resume)", PausedPath);
        }
    }

    void OnEvent(const TsnxEvent &ev) {
        std::scoped_lock lk(g_mutex);
        switch (ev.kind) {
            case TSNX_EVENT_LOGIN_URL:
                g_authorized = false;
                CopySafe(g_login_url, sizeof g_login_url, ev.text);
                if (!g_paused) g_status.state = TSNX_CTL_NEEDS_LOGIN;
                AnnounceLogin(g_login_url);
                break;
            case TSNX_EVENT_AUTHORIZED:
                if (g_login_url[0]) ClearLogin();
                g_login_url[0] = 0;
                g_authorized = true;
                // Re-authorizing (after a resume or wake) doesn't re-announce
                // unchanged addresses: a known address means we're back.
                if (!g_paused) g_status.state = g_status.ipv4[0] ? TSNX_CTL_CONNECTED : TSNX_CTL_CONNECTING;
                AnnounceConnected();
                break;
            case TSNX_EVENT_ADDRESSES: {
                u32 a = 0, b = 0, c = 0, d = 0;
                const char *p = ev.text;
                auto num = [&p](u32 *out) {
                    if (*p < '0' || *p > '9') return false;
                    for (*out = 0; *p >= '0' && *p <= '9'; p++) *out = *out * 10 + static_cast<u32>(*p - '0');
                    return true;
                };
                if (num(&a) && *p++ == '.' && num(&b) && *p++ == '.' && num(&c) && *p++ == '.' && num(&d)) {
                    g_status.ipv4[0] = a, g_status.ipv4[1] = b, g_status.ipv4[2] = c, g_status.ipv4[3] = d;
                }
                if (g_authorized && !g_paused) g_status.state = TSNX_CTL_CONNECTED;
                AnnounceConnected();
                break;
            }
            case TSNX_EVENT_PEERS:
                g_status.peers = ev.value;
                break;
            case TSNX_EVENT_HOME_DERP:
                g_status.home_derp = ev.value;
                break;
            case TSNX_EVENT_CONTROL:
                if (ev.value) g_control_lost_ns = 0;
                else if (g_control_lost_ns == 0) g_control_lost_ns = NowNs();
                break;
            case TSNX_EVENT_ERROR:
                CopySafe(g_last_error, sizeof g_last_error, ev.text);
                break;
            default:
                break;
        }
    }

    void AnnounceFile(bool saved, const char *name, u64 bytes, const char *from, const char *why) {
        if (!Exists(NotifyDir, fs::DirectoryEntryType_Directory)) return;
        char n[96], f[48], w[200], size[24];
        JsonText(n, sizeof n, name, 48);
        JsonText(f, sizeof f, from, 24);
        JsonText(w, sizeof w, why, 120);
        if (bytes >= 1'000'000) {
            util::SNPrintf(size, sizeof size, "%lu.%lu MB", static_cast<unsigned long>(bytes / 1'000'000), static_cast<unsigned long>(bytes / 100'000 % 10));
        } else {
            util::SNPrintf(size, sizeof size, "%lu KB", static_cast<unsigned long>((bytes + 999) / 1000));
        }
        static char json[512];
        const int len = saved ? util::SNPrintf(json, sizeof json,
                                               "{\n    \"title\": \"Taildrop\",\n    \"text\": \"Received %s (%s) from %s. It's in the Taildrop folder.\",\n"
                                               "    \"font_size\": 18,\n    \"duration\": 6000,\n    \"priority\": 10\n}\n",
                                               n, size, f)
                              : util::SNPrintf(json, sizeof json,
                                               "{\n    \"title\": \"Taildrop\",\n    \"text\": \"Couldn't receive %s from %s: %s.\",\n"
                                               "    \"font_size\": 18,\n    \"duration\": 8000,\n    \"priority\": 10\n}\n",
                                               n, f, w);
        // Several files in a row: a file each, so none replaces another
        // before Ultrahand shows it.
        static u32 seq = 0;
        char path[96];
        util::SNPrintf(path, sizeof path, "%s/tailscale-nx-taildrop-%u.notify", NotifyDir, static_cast<unsigned>(seq++ % 8));
        WriteFile(path, json, static_cast<size_t>(len));
    }

    void AnnounceUpdate(const char *latest) {
        char text[96];
        util::SNPrintf(text, sizeof text, "tailscale-nx %s is out (you have %s).", latest, tsnx_version());
        Toast(UpdateNotifyPath, "Tailscale: update available", text, 10000);
    }

    void AnnounceLowMemory(u32 free_kb) {
        char text[128];
        util::SNPrintf(text, sizeof text, "Only %u KB was free after boot. If the Switch crashes (2001-0132), turn off a sysmodule.",
                       static_cast<unsigned>(free_kb));
        Toast(MemoryNotifyPath, "Tailscale: low system memory", text, 10000);
    }

    TsnxCtlStatus Get() {
        TsnxCtlStatus s;
        u64 control_lost_ns;
        {
            std::scoped_lock lk(g_mutex);
            s = g_status;
            control_lost_ns = g_control_lost_ns;
        }
        s.memory_kb = static_cast<u32>(memory::Own() / 1024);
        u64 free_bytes = 0, total = 0;
        if (memory::SystemPool(&free_bytes, &total)) s.system_free_kb = static_cast<u32>(free_bytes / 1024);
        const u64 now = NowNs();
        if (s.state == TSNX_CTL_CONNECTED && control_lost_ns && now - control_lost_ns > ReconnectingAfterNs) {
            s.state = TSNX_CTL_CONNECTING;
        }
        const u64 ran = g_engine_ran_ns;
        const u64 idle_s = ran && now > ran ? (now - ran) / 1'000'000'000ull : 0;
        // Suspended (the console dozing or asleep, or paused) isn't stuck:
        // the loop is meant to be idle. Resuming counts as a round.
        const bool suspended = g_runtime && g_runtime->IsSuspended();
        if (idle_s >= 3 && !suspended && s.state != TSNX_CTL_PAUSED && s.state != TSNX_CTL_STOPPING) s.engine_stalled_s = static_cast<u32>(idle_s);
        // A stuck loop can't log where it is: say it from here (the overlay
        // asks twice a second while it's open).
        if (s.engine_stalled_s >= 10 && !g_stall_logged.exchange(true)) {
            const char *step = g_engine_step;
            const char *driver = tsnx_driver_step();
            Log("engine loop stuck for %u s, in: %s (driver's last step: %s)", s.engine_stalled_s, step ? step : "the engine",
                driver ? driver : "none");
        }
        return s;
    }

    void EngineRan(u64 now_ns) {
        g_engine_ran_ns = now_ns;
        if (g_stall_logged.load(std::memory_order_relaxed)) {
            g_stall_logged = false;
            Log("engine loop running again");
        }
    }

    void EngineStep(const char *what) {
        g_engine_step = what;
    }

    void SetOffline(bool offline) {
        std::scoped_lock lk(g_mutex);
        if (offline) g_status.flags |= TSNX_CTL_FLAG_OFFLINE;
        else g_status.flags &= ~TSNX_CTL_FLAG_OFFLINE;
    }

    size_t GetLoginUrl(char *out, size_t cap) {
        std::scoped_lock lk(g_mutex);
        return static_cast<size_t>(util::SNPrintf(out, cap, "%s", g_status.state == TSNX_CTL_NEEDS_LOGIN ? g_login_url : ""));
    }

    size_t GetLastError(char *out, size_t cap) {
        std::scoped_lock lk(g_mutex);
        return static_cast<size_t>(util::SNPrintf(out, cap, "%s", g_last_error));
    }

    void SetActivePeers(const TsnxActivePeer *peers, size_t n) {
        std::scoped_lock lk(g_mutex);
        g_peer_total = n;
        g_peer_count = std::min(n, static_cast<size_t>(TSNX_CTL_MAX_PEERS));
        bool direct = false;
        for (size_t i = 0; i < g_peer_count; i++) {
            TsnxCtlPeer &p = g_peers[i];
            p = {};
            std::memcpy(p.name, peers[i].name, sizeof p.name);
            p.name[sizeof p.name - 1] = 0;
            p.direct = peers[i].direct;
            p.latency_ms = peers[i].latency_ms;
            p.relay_region = peers[i].relay_region;
            direct |= p.direct == 1;
        }
        if (direct) g_status.flags |= TSNX_CTL_FLAG_DIRECT;
        else g_status.flags &= ~static_cast<u32>(TSNX_CTL_FLAG_DIRECT);
    }

    size_t GetActivePeers(TsnxCtlPeer *out, size_t max) {
        std::scoped_lock lk(g_mutex);
        std::memcpy(out, g_peers, std::min(g_peer_count, max) * sizeof *out);
        return g_peer_total;
    }

    bool IsPaused() {
        return g_paused;
    }

    bool IsConnected() {
        std::scoped_lock lk(g_mutex);
        return g_status.state == TSNX_CTL_CONNECTED;
    }

    void SetStopping() {
        std::scoped_lock lk(g_mutex);
        g_status.state = TSNX_CTL_STOPPING;
        g_login_url[0] = 0;
        ClearLogin();
    }

    void SetPaused(bool paused) {
        ::tsnx::Runtime *rt;
        {
            std::scoped_lock lk(g_mutex);
            if (g_paused == paused || !g_runtime || g_status.state == TSNX_CTL_STOPPING) return;
            g_paused = paused;
            rt = g_runtime;
            if (paused) {
                g_status.state = TSNX_CTL_PAUSED;
                WriteFile(PausedPath, "1", 1);
            } else {
                g_status.state = g_login_url[0] ? TSNX_CTL_NEEDS_LOGIN : TSNX_CTL_STARTING;  // until re-authorized
                static_cast<void>(fs::DeleteFile(PausedPath));
                // The loop didn't run while paused: that isn't a stall.
                g_engine_ran_ns = NowNs();
            }
        }
        // Without waiting for the engine loop: tsnx:ctl must always answer,
        // even while the loop is busy or stuck. Homebrew's tailnet sockets
        // fail at once anyway (bsd_mitm checks IsPaused), and the loop
        // closes or reopens the engine's own within a second.
        rt->RequestSuspended(::tsnx::Runtime::kPaused, paused);
        Log("status: Tailscale %s", paused ? "paused" : "resumed");
    }

}
