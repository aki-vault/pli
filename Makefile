.PHONY: ci fmt clippy test wasm run

ci: fmt clippy test

fmt:
	cargo fmt --all --check

clippy:
	cargo clippy --workspace --all-targets -- -D warnings
	cargo clippy -p pli-crypto --target wasm32-unknown-unknown -- -D warnings

test:
	cargo test --workspace

wasm:
	wasm-pack build crates/pli-crypto --profile wasm --target web --out-dir ../pli-server/static/pkg --no-pack

run: export PLI_ABUSE_CONTACT ?= abuse@localhost
run: wasm
	cargo run -p pli-server
