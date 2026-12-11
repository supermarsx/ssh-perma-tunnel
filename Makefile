# Cargo remains the source of truth; these targets are local shortcuts.
.DEFAULT_GOAL := build
CARGO ?= cargo

.PHONY: build release check test fmt fmt-check lint clean help

build:
	$(CARGO) build --locked

release:
	$(CARGO) build --release --locked

check:
	$(CARGO) check --workspace --all-targets --locked

test:
	$(CARGO) test --workspace --locked

fmt:
	$(CARGO) fmt --all

fmt-check:
	$(CARGO) fmt --all -- --check

lint:
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings

clean:
	$(CARGO) clean

help:
	@echo 'make [build]  Build the debug spt binary (default)'
	@echo 'make release  Build the optimized spt binary locally; does not publish'
	@echo 'make check    Type-check all workspace targets'
	@echo 'make test     Run the workspace tests'
	@echo 'make fmt      Format Rust sources'
	@echo 'make fmt-check  Check formatting without changing files'
	@echo 'make lint     Run Clippy and treat warnings as errors'
	@echo 'make clean    Remove local Cargo build artifacts'
