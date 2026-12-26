.PHONY: build test lint bench install clean

build:
	cargo build --release

test:
	cargo test
	cargo run --release -- selftest

lint:
	cargo clippy --all-targets -- -D warnings

bench:
	cargo run --release -- bench

install: build
	install -d "$(HOME)/.local/bin"
	install -m 755 target/release/unclause "$(HOME)/.local/bin/unclause"

clean:
	cargo clean
