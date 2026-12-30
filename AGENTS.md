# ZenGit (`zgit`) Repository Guide

`ZenGit` is a lean Rust (`src/`, 3 direct crate dependencies, stripped LTO `gnu` and static `musl` targets) drop-in `git` accelerator and headless coding-agent supervisor.

## Architecture Map

- `src/main.rs` & `src/wrapper.rs`: Entrypoint, `.rodata` self-marker (`ZGIT_SELF_9F4A2C`) + PID-chain loop breaker, route dispatch (`DirectExec`, `ZgitMeta`, `GuardedReadOnly`, `AcceleratedLog`), and opt-in telemetry hook.
- `src/sys.rs` & `src/auth.rs`: Cross-platform OS/filesystem primitives (`O_NOFOLLOW | O_NONBLOCK`, `0700`/`0600` private cache files, endian helpers) and keyed cache authentication (8-lane NH-SipHash-2-4, SipHash-2-4, `zgit.key`).
- `src/cli/` (`mod.rs`, `config.rs`, `history.rs`): Strict allowlist parser for `git` global flags, history/plumbing subcommands, date specs, singleflight storm classification, and `.git/config` + `[include]`/`[includeIf]` INI validation.
- `src/odb/` (`mod.rs`, `graph.rs`, `tree.rs`, `commit.rs`), `src/needle.rs`, & `src/regex_valid.rs`: Zero-copy mmap packfile (`.idx` v1/v2 + `.pack`), `alternates`, split `CommitGraph`, `MIDX` v1/v2, SHA-1-verified loose object reader, tree/commit parsers, and literal / POSIX BRE / ERE / PCRE2 (`-P`) CNF gram compilers.
- `src/index/` (`mod.rs`, `probe.rs`, `cache.rs`, `refs.rs`, `repo.rs`, `mapped.rs`, `reach.rs`, `walk.rs`, `walk_treesame.rs`, `extract.rs`, `build.rs`): External `ZGITIDX1` (`v41`) 9-domain Bloom + `16 B/commit` 30-bit generation-number DAG index, `reftable`/`shallow`/worktree/`DIRC` scanners, lazy `64 KiB` core-block and `4 KiB` Bloom-page authentication, `.zgfp` post-fetch memoization, and parallel streaming builder.
- `src/plumbing/` (`mod.rs`, `odb_fast.rs`, `pruned.rs`, `pruned_grep.rs`), `src/log_engine/` (`mod.rs`, `zero_hit.rs`), & `src/render.rs`: In-process ODB (`diff-tree`, `show`, `ls-tree`, `cat-file`, `rev-parse`) and DAG-pruned shortcuts, accelerated `log`/`rev-list`/`shortlog` orchestrator with `quiet-setups` & `rename-warns` memoization, and bounded-backpressure streaming renderer.
- `src/guard/` (`mod.rs`, `orphan.rs`, `singleflight.rs`), `src/companions.rs`, `src/stats.rs`, & `src/tools.rs`: TTY `execvp` handoff, `pidfd`/`kqueue`/`SIGCHLD`/Windows Job Object orphan reaper, `ZGITFLT8` singleflight, swarm worker-token pool, optional `ZenFind`/`ZenGrep` bridges, redacted `stats.bin` telemetry, and `--doctor` / `--verify` / `--rebuild-index` / `--bench` / `--cache` / `--audit-agents`.
- `tests/`: `tests/cross_platform_parity.rs` and `tests/differential_parity.rs` + `tests/parity/{harness,core_and_fuzz,cache_pty_and_shims,treesame_ranges_and_regex,filters_worktrees_and_plumbing,odb_submodules_and_resilience,regex_ini_and_rename_limits,companions,edge_case_regressions,fault_and_concurrency}.rs` (58 automated parity, fault-injection, multi-worktree concurrency, swarm-stampede, and cross-platform tests).

## Invariants

1. Never write anything inside `.git/` or `/tmp`.
2. Uncertain flags, custom diff drivers (`diff.external`), `log.follow`, promisor partial clones, unknown `extensions.*`, `extensions.objectFormat = sha256`, walk-dependent pretty formats, foreign-owned repos, or corrupt caches must fall back cleanly to stock `git` with identical exit status, `stdout`, and `stderr`.
3. Run `./scripts/set-repo-url.sh --check`, `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, and `CARGO_BIN_EXE_zgit="$PWD/target/release/zgit" cargo test --locked` after every change.
