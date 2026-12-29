---
name: zengit
description: Use ZenGit (zgit) for instant git log -S/-G commit history searches (whole-repo and path-scoped), multi-worktree rebase/bisect scale, differential verification (--verify), interleaved ABBA benchmark gates (--bench --json --min-speedup), index diagnostics (--doctor), and safe drop-in coding-agent wiring (--audit-agents --fix).
---

# ZenGit (`zgit`) Agent Guide

`zgit` is a read-only drop-in `git` accelerator and headless process guard engineered for both interactive developers and high-concurrency multi-agent worktree fleets. When installed at `~/.local/bin/git` ahead of `/usr/bin/git`, every `git` command in shells and coding agents (Claude Code, Codex, Cursor, Grok Build, Grok CLI, OpenCode, Aider) automatically routes through `zgit` with zero workflow changes.

## Core Guarantees

1. **Zero repository mutation:** `zgit` never writes inside `.git/`. Every mutating command (`commit`, `push`, `pull`, `rebase`, `checkout`, `merge`, `reset`, `stash`, `bisect`, `gc`) immediately `execvp`s into the real `git` binary on Unix.
2. **Byte-identical `git log`, `git rev-list`, `git shortlog`, `git show <rev>:<path>`, `git cat-file`, `git show-ref --verify`, `git grep <revs>`, `git merge-base`, `git tag/branch/for-each-ref`, `git blame`, `git last-modified`, `git diff [--name-only|--name-status|-S|-G]`, & `git log -L`/`--follow` acceleration:** `zgit` uses an external memory-mapped 7-domain Bloom + 30-bit generation-number DAG graph index (`ZGITIDX1` v38 under `${XDG_CACHE_HOME:-~/.cache}/zgit/v1`, authenticated via lazy per-`4 KiB` page 8-lane NH-SipHash-2-4 with `MADV_RANDOM`, supporting thousands of linked agent worktrees with zero-sidecar in-memory linear and non-linear branch/bisect walk resolution, rebased worktree pending windows, `A..B` / `A...B` / `--left-right --count`, per-worktree `refs/bisect/*` isolation, `.git/shallow`, and Git 2.45+ `reftable` repos, with SHA-1-verified loose/pack object reads, adaptive folded `<= 2 MiB` per-commit Bloom capping, `512 MiB` default LRU cache budgeting via `ZGIT_CACHE_MAX_MB`, detached background auto-warming, and `zgit --cache [--json|--gc|--warm]` workspace management) as a zero-false-negative candidate filter, then lets stock `git` compute and format exact output.
3. **Headless orphan guard, linearizable storm singleflight, & interleaved ABBA benchmark gate:** Detached non-TTY read-only `git` children whose parent agent died on a stalled pipe are reaped cleanly (`pidfd`/`SIGCHLD`/`kqueue` on Unix; `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Objects on Windows) without false-killing cold-disk reads, `| head -N` pipelines ramp up progressively from a 20-OID lead batch, concurrent `git status`, `git ls-files`, `git grep`, and working-tree or commit-pair `git diff` storms share one Herlihy-Wing linearizable execution via `ZGITFLT8` singleflight (invalidating immediately on `.git/index` SHA-1 checksum, tracked worktree file/parent-dir mtime, `.gitignore`, or submodule changes), `zgit --bench [--json] [--min-speedup <X>]` runs 3-round interleaved ABBA benchmarks with Peak RSS and 56/56 byte-identical parity checks, and `zgit --stats [--enable|--disable|--reset|--json]` inspects local-only route/latency counters.

## Useful Commands

- Check whether coding agents route `git` through `zgit`:
  ```bash
  zgit --audit-agents
  zgit --audit-agents --fix
  ```
- Inspect index status, `commit-graph`, `multi-pack-index`, and cache permissions:
  ```bash
  zgit -C /path/to/repo --doctor
  ```
- Prove byte-for-byte parity and measure speedup against stock `git` on any query:
  ```bash
  zgit -C /path/to/repo --verify log --oneline -S symbol_name
  zgit -C /path/to/repo --verify log -p -G 'regex_pattern' -- src/
  ```
- Run the interleaved ABBA benchmark & parity gate:
  ```bash
  zgit --bench --json --min-speedup 1.5 /path/to/repo
  ```
- Bypass `zgit` for a single command:
  ```bash
  ZGIT_BYPASS=1 git log -S symbol_name
  ```
