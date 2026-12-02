// Loopback bridges for tunnel connections a client hands to another process.
//
// The console's ssl service takes a socket by duplicating it in the client's
// real socket stack (SetSocketDescriptor). For a tunnel connection that real
// socket is only VSock's placeholder, never connected, so TLS over the tunnel
// failed. Take() connects the placeholder to a loopback listener in the same
// real stack (VSock::HandOff) and keeps the accepted end; Pump() then copies
// bytes between that end and the engine's connection. Whoever holds the
// placeholder (the ssl service's duplicate, or the app itself) sees an
// ordinary connected socket.
//
// Not thread-safe across Pump() calls: one thread pumps; Take() may run on
// another (it only appends under the lock).
#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

#include "vsock.hpp"

namespace tsnx {

class Bridge {
public:
    // `real`: a session in the client's real stack that only this bridge
    // uses (the pump's calls never wait behind the client's).
    Bridge(Backend &real, Runtime &rt) : real_(real), rt_(rt) {}
    ~Bridge();
    Bridge(const Bridge &) = delete;
    Bridge &operator=(const Bridge &) = delete;

    // Moves fd's tunnel connection (in vs, whose real stack is the same as
    // this bridge's) behind a loopback connection. False if fd isn't an IPv4
    // tunnel TCP connection or the loopback side couldn't be set up; fd is
    // then left as it was.
    bool Take(VSock &vs, int fd);

    // One non-blocking round: accepts, moves data both ways, closes
    // connections that are done. Returns whether anything happened.
    bool Pump();

    // Engine ids (and the readiness bits that would let Pump() move data)
    // to wait on before the next round.
    void Waits(std::vector<std::pair<int32_t, uint32_t>> *out);

    size_t Count();

private:
    static constexpr size_t kBuf = 4096;

    struct Conn {
        int32_t tcp = 0;
        uint16_t port = 0;  // the placeholder's loopback port
        int fd = -1;        // our accepted end, once accepted
        std::chrono::steady_clock::time_point since;
        std::unique_ptr<uint8_t[]> up, down;  // client -> tunnel, tunnel -> client
        size_t up_off = 0, up_len = 0, down_off = 0, down_len = 0;
        bool up_eof = false;    // the client finished sending
        bool fin_sent = false;  // ... and that reached the tunnel side
        bool down_eof = false;  // the tunnel side finished (we shut our end's writes)
        bool dead = false;
    };

    bool EnsureListener();
    void AcceptAll();
    bool Move(Conn &c, bool real_readable);
    void Close(Conn &c);

    Backend &real_;
    Runtime &rt_;
    std::mutex mu_;
    int listen_fd_ = -1;
    uint16_t listen_port_ = 0;
    std::vector<Conn> conns_;
};

}  // namespace tsnx
