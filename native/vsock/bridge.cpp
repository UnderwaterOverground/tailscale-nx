#include "bridge.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include <algorithm>
#include <cstdint>
#include <new>

namespace tsnx {

namespace {

// A placeholder that connected but was never accepted (the listener's
// backlog dropped it) is given up after this long.
constexpr auto kAcceptTimeout = std::chrono::seconds(10);
// Most connections one bridge (one client) carries at once.
constexpr size_t kMaxConns = 32;

sockaddr_in Loopback(uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    return a;
}

}  // namespace

Bridge::~Bridge() {
    std::lock_guard<std::mutex> lock(mu_);
    for (Conn &c : conns_) Close(c);
    conns_.clear();
    if (listen_fd_ >= 0) real_.Close(listen_fd_);
}

bool Bridge::EnsureListener() {
    if (listen_fd_ >= 0) return true;
    Result r = real_.Socket(AF_INET, SOCK_STREAM, 0);
    if (r.ret < 0) return false;
    const int fd = static_cast<int>(r.ret);
    sockaddr_in any = Loopback(0);
    sockaddr_in self{};
    socklen_t len = sizeof self;
    if (real_.Bind(fd, reinterpret_cast<const sockaddr *>(&any), sizeof any).ret < 0 ||
        real_.GetSockName(fd, reinterpret_cast<sockaddr *>(&self), &len).ret < 0 ||
        real_.Listen(fd, static_cast<int>(kMaxConns)).ret < 0 ||
        real_.Fcntl(fd, F_SETFL, real_.NonBlockFlag()).ret < 0) {
        real_.Close(fd);
        return false;
    }
    listen_fd_ = fd;
    listen_port_ = ntohs(self.sin_port);
    return true;
}

bool Bridge::Take(VSock &vs, int fd) {
    uint16_t port = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (conns_.size() >= kMaxConns || !EnsureListener()) return false;
        port = listen_port_;
    }
    // Outside the lock: it may wait for the tunnel connect to finish.
    uint16_t local = 0;
    const int32_t tcp = vs.HandOff(fd, Loopback(port), &local);
    if (tcp <= 0) return false;
    Conn c;
    c.tcp = tcp;
    c.port = local;
    c.since = std::chrono::steady_clock::now();
    c.up.reset(new (std::nothrow) uint8_t[kBuf]);
    c.down.reset(new (std::nothrow) uint8_t[kBuf]);
    std::lock_guard<std::mutex> lock(mu_);
    if (!c.up || !c.down) {
        // fd is already a loopback socket nobody will serve: closing the
        // tunnel side makes the client see the connection end.
        Close(c);
        return false;
    }
    conns_.push_back(std::move(c));
    return true;
}

void Bridge::AcceptAll() {
    for (;;) {
        sockaddr_in peer{};
        socklen_t len = sizeof peer;
        Result r = real_.Accept(listen_fd_, reinterpret_cast<sockaddr *>(&peer), &len);
        if (r.ret < 0) return;
        const int fd = static_cast<int>(r.ret);
        const uint16_t port = ntohs(peer.sin_port);
        auto it = std::find_if(conns_.begin(), conns_.end(), [&](const Conn &c) { return c.fd < 0 && !c.dead && c.port == port; });
        if (it == conns_.end()) {
            real_.Close(fd);  // not one of ours (another loopback client)
            continue;
        }
        real_.Fcntl(fd, F_SETFL, real_.NonBlockFlag());
        it->fd = fd;
    }
}

// Moves what it can both ways without blocking; marks c.dead when done.
bool Bridge::Move(Conn &c, bool real_readable) {
    const int dontwait = real_.DontWaitFlag();
    bool moved = false;

    // Client -> our buffer.
    if (!c.up_eof && c.up_len == 0 && real_readable) {
        Result r = real_.Recv(c.fd, c.up.get(), kBuf, dontwait);
        if (r.ret > 0) {
            c.up_off = 0;
            c.up_len = static_cast<size_t>(r.ret);
            moved = true;
        } else if (r.ret == 0) {
            c.up_eof = true;  // the FIN goes once the buffer is flushed
            moved = true;
        } else if (r.err != real_.Errno(Err::Again)) {
            c.dead = true;
            return true;
        }
    }

    // Our buffer -> tunnel, and tunnel -> the other buffer, in one go.
    int32_t sent = 0, got = TSNX_EAGAIN;
    const bool want_recv = !c.down_eof && c.down_len == 0;
    rt_.With([&](TsnxEngine *e) {
        if (c.up_len > c.up_off) sent = tsnx_net_send(e, c.tcp, c.up.get() + c.up_off, c.up_len - c.up_off);
        if (c.up_eof && !c.fin_sent && c.up_off + static_cast<size_t>(std::max<int32_t>(sent, 0)) == c.up_len) {
            tsnx_net_shutdown(e, c.tcp);
            c.fin_sent = true;
        }
        if (want_recv) got = tsnx_net_recv(e, c.tcp, c.down.get(), kBuf);
    });
    if (sent > 0) {
        c.up_off += static_cast<size_t>(sent);
        if (c.up_off == c.up_len) c.up_off = c.up_len = 0;
        moved = true;
    } else if (sent < 0 && sent != TSNX_EAGAIN) {
        c.dead = true;
        return true;
    }
    if (want_recv) {
        if (got > 0) {
            c.down_off = 0;
            c.down_len = static_cast<size_t>(got);
            moved = true;
        } else if (got == 0) {  // the far end finished sending
            c.down_eof = true;
            real_.Shutdown(c.fd, SHUT_WR);
            moved = true;
        } else if (got != TSNX_EAGAIN) {
            c.dead = true;  // reset
            return true;
        }
    }

    // The other buffer -> client.
    if (c.down_len > c.down_off) {
        Result r = real_.Send(c.fd, c.down.get() + c.down_off, c.down_len - c.down_off, dontwait);
        if (r.ret > 0) {
            c.down_off += static_cast<size_t>(r.ret);
            if (c.down_off == c.down_len) c.down_off = c.down_len = 0;
            moved = true;
        } else if (r.ret < 0 && r.err != real_.Errno(Err::Again)) {
            c.dead = true;  // the client closed its end
            return true;
        }
    }

    if (c.fin_sent && c.down_eof && c.down_len == 0) c.dead = true;
    return moved;
}

void Bridge::Close(Conn &c) {
    if (c.fd >= 0) real_.Close(c.fd);
    c.fd = -1;
    if (c.tcp > 0) {
        const int32_t tcp = c.tcp;
        rt_.With([&](TsnxEngine *e) { tsnx_net_close(e, tcp); });
    }
    c.tcp = 0;
    c.dead = true;
}

bool Bridge::Pump() {
    std::lock_guard<std::mutex> lock(mu_);
    if (conns_.empty()) return false;
    bool moved = false;

    // One poll for the listener and every accepted end that could take in
    // more of the client's data (HUP and errors show either way).
    std::vector<pollfd> p;
    std::vector<size_t> owner;  // p[i] belongs to conns_[owner[i]]; SIZE_MAX: the listener
    p.reserve(conns_.size() + 1);
    owner.reserve(conns_.size() + 1);
    if (std::any_of(conns_.begin(), conns_.end(), [](const Conn &c) { return c.fd < 0; })) {
        p.push_back(pollfd{listen_fd_, POLLIN, 0});
        owner.push_back(SIZE_MAX);
    }
    for (size_t k = 0; k < conns_.size(); k++) {
        const Conn &c = conns_[k];
        if (c.fd < 0) continue;
        p.push_back(pollfd{c.fd, static_cast<short>(c.up_eof || c.up_len ? 0 : POLLIN), 0});
        owner.push_back(k);
    }
    std::vector<bool> readable(conns_.size(), false);
    if (real_.Poll(p.data(), p.size(), 0).ret > 0) {
        for (size_t i = 0; i < p.size(); i++) {
            if (owner[i] == SIZE_MAX) {
                if (p[i].revents & POLLIN) {
                    AcceptAll();
                    moved = true;
                }
            } else if (p[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                readable[owner[i]] = true;
            }
        }
    }

    const auto now = std::chrono::steady_clock::now();
    for (size_t k = 0; k < conns_.size(); k++) {
        Conn &c = conns_[k];
        if (c.fd < 0) {
            if (now - c.since > kAcceptTimeout) {
                Close(c);
                moved = true;
            }
            continue;
        }
        // Accepted this round: not polled yet, so just try.
        const bool fresh = std::find(owner.begin(), owner.end(), k) == owner.end();
        moved |= Move(c, readable[k] || fresh);
        if (c.dead) {
            Close(c);
            moved = true;
        }
    }
    conns_.erase(std::remove_if(conns_.begin(), conns_.end(), [](const Conn &c) { return c.dead; }), conns_.end());
    return moved;
}

void Bridge::Waits(std::vector<std::pair<int32_t, uint32_t>> *out) {
    std::lock_guard<std::mutex> lock(mu_);
    for (const Conn &c : conns_) {
        if (c.fd < 0) continue;
        uint32_t mask = 0;
        if (!c.down_eof && c.down_len == 0) mask |= TSNX_READABLE | TSNX_HUP;
        if (c.up_len > c.up_off) mask |= TSNX_WRITABLE | TSNX_HUP;
        if (mask) out->emplace_back(c.tcp, mask);
    }
}

size_t Bridge::Count() {
    std::lock_guard<std::mutex> lock(mu_);
    return conns_.size();
}

}  // namespace tsnx
