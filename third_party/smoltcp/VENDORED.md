# Vendored smoltcp

- Upstream: https://github.com/smoltcp-rs/smoltcp, version 0.14.0, as
  published on crates.io (the `.crate`'s `src/`, `build.rs`, `README.md`
  and licence).
- License: 0BSD, see `LICENSE-0BSD.txt` (copied unmodified).
- Used through `[patch.crates-io]` in the root `Cargo.toml`, so the
  workspace's `smoltcp = "0.14"` dependency and its features are unchanged.

Left out: `examples/`, `tests/`, `benches/`, `utils/` and their
`[[example]]`, `[[test]]` and `[[bench]]` entries in `Cargo.toml`. The
library's own unit tests are in `src/` and still run:
`cargo test --manifest-path third_party/smoltcp/Cargo.toml --lib`.

## Changes

Every change is marked with a `// tsnx:` comment (`# tsnx:` in
`Cargo.toml`); `grep -rn "tsnx:" .` lists them. All are for TCP socket
buffers that grow while the connection is open (`crates/tsnx-core/src/netstack.rs`):

- `RingBuffer::grow_owned`: moves a ring's contents into larger storage,
  keeping data written past the allocated part (out-of-order segments).
- `tcp::Socket::grow_rx_buffer` / `grow_tx_buffer`, on top of it.
- `tcp::Socket::set_rx_capacity_max`: the window scale, fixed by the
  handshake, is chosen for the largest size the receive buffer may reach
  (also in `reset`), and `rx_window_max` gives the window that allows.
- `tcp::Socket::min_rtt`: the shortest round trip sample.
- A SYN's window is unscaled: `remote_last_win` takes it scaled, so a
  shift chosen for a larger buffer doesn't overstate the window offered.
- Tests for each, named `test_tsnx_*` and `test_grow_owned_*`.
- `Cargo.toml`: an empty `[workspace]`, so the library's tests run from
  this directory.

To move to a newer smoltcp: copy the new release's files over these, then
make the marked changes again.
