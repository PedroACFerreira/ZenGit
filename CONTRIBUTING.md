# Contributing to ZenGit (`zgit`)

Thank you for helping keep `ZenGit` ([PedroACFerreira/ZenGit](https://github.com/PedroACFerreira/ZenGit)) fast, exact, and small.

## Core Invariants

1. **Never mutate `.git/`:** `zgit` is strictly a read-only accelerator and process supervisor. Every repository-mutating command must delegate directly to stock `git`.
2. **Byte-for-byte parity over cleverness:** If an uncommon `git log` flag, config key (`diff.external`, `log.follow`, custom pretty walk-dependent placeholders, `extensions.objectFormat = sha256`), or submodule/textconv edge case cannot be proven exact, route cleanly to stock `git` (`GuardedReadOnly` or `DirectExec`).
3. **Keep the dependency tree tiny:** `zgit` ships with 3 direct Cargo dependencies (`flate2` with pure-Rust `zlib-rs`, `memmap2`, and `libc` on Unix). Proposals adding heavy frameworks or async runtimes will be declined.
4. **Keep scratch and cache paths isolated:** `zgit` stores user caches in `${XDG_CACHE_HOME:-~/.cache}/zgit` (or `%LOCALAPPDATA%\zgit` on Windows), and test suites honor `$TMPDIR` (falling back to `std::env::temp_dir()`).

## Local Pre-PR Checklist

```bash
./scripts/set-repo-url.sh --check
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --document-private-items
cargo build --locked --release
CARGO_BIN_EXE_zgit="$PWD/target/release/zgit" cargo test --locked
```

When touching `src/cli/`, `src/index/`, `src/odb/`, `src/plumbing/`, `src/log_engine/`, `src/guard/`, `src/render.rs`, or `src/needle.rs`, also verify differential parity on a real repository:

```bash
./target/release/zgit -C /path/to/repo --verify log --oneline -S some_symbol
./target/release/zgit -C /path/to/repo --verify log -p -G 'some_regex'
```

## Use of AI Tools

Using AI coding assistants to explore, implement, and test changes is welcome, as long as a human stays accountable for the result (see [AI_POLICY.md](AI_POLICY.md)):

1. **You own what you submit.** You are responsible for every line of code, test, and benchmark in your pull request. Never submit code you haven't run or numbers you haven't measured.
2. **Write in your own words.** Issues, pull request descriptions, and review replies must be written and understood by you, not pasted from an unreviewed model response.
3. **Back claims with something reproducible.** Performance changes need paired measurements (`zgit --bench`), and bug fixes need a regression test under `tests/`.

## Licensing

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `ZenGit` shall be dual-licensed under the [MIT License](LICENSE-MIT) and [The Unlicense](UNLICENSE) (see [COPYING](COPYING)), without additional terms or conditions.
