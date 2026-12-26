# Contributing to unclause

`unclause` builds with zero external crates (`Cargo.toml` keeps `[dependencies]` empty).

## Local Checks

```bash
cargo clippy --all-targets -- -D warnings
cargo test
cargo run --release -- selftest
```

When adding a clause analyzer or NCCI unbundling rule, include both a positive trigger fixture and a statutory carve-out / modifier suppression test in `src/selftest.rs`.
