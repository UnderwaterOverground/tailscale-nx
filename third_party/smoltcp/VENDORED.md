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

Every change is marked with a `// tsnx:` comment; `grep -rn "tsnx:" .`
lists them.

To move to a newer smoltcp: copy the new release's files over these, then
make the marked changes again.
