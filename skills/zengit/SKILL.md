---
name: zengit
description: Use ZenGit (zgit) for instant git log -S/-G commit history searches (whole-repo and path-scoped), differential verification (--verify), index diagnostics (--doctor), and safe drop-in coding-agent wiring (--audit-agents --fix).
---

# ZenGit (`zgit`) Agent Guide

`zgit` is a read-only drop-in `git` accelerator and headless process guard. When installed at `~/.local/bin/git` ahead of `/usr/bin/git`, every `git` command in shells and coding agents (Claude Code, Codex, Cursor, Grok CLI, OpenCode, Aider) automatically routes through `zgit` with zero workflow changes.

## Core Guarantees

1. **Zero repository mutation:** `zgit` never writes inside `.git/`. Every mutating command (`commit`, `push`, `pull`, `rebase`, `checkout`, `merge`, `reset`, `stash`, `gc`) immediately `execvp`s into the real `git` binary on Unix.
2. **Byte-identical `git log`, `git rev-list`, `git shortlog`, `git show <rev>:<path>`, `git cat-file`, `git show-ref --verify`, `git grep <revs>`, `git merge-base`, `git tag/branch/for-each-ref`, `git blame`, `git last-modified`, `git diff [-S|-G]`, & `git log -L`/`--follow` acceleration:** `zgit` uses an external memory-mapped 7-domain Bloom + DAG graph index (`ZGITIDX1` v36 under `${XDG_CACHE_HOME:-~/.cache}/zgit/v1`, authenticated via lazy per-`4 KiB` page 8-lane NH-SipHash-2-4 with `MADV_RANDOM`, supporting primary & linked worktrees, `.git/shallow`, and Git 2.45+ `reftable` repos, with adaptive folded `<= 2 MiB` per-commit Bloom capping, conjoined `DOM_LINE_G3` short-symbol pruning, keyed `rename-warns` stderr caching, `512 MiB` default LRU cache budgeting via `ZGIT_CACHE_MAX_MB`, detached background auto-warming, and `zgit --cache [--json|--gc|--warm]` workspace management) as a zero-false-negative candidate filter, then lets stock `git` compute and format exact output.
3. **Headless orphan guard across read-only `git`, `| head` backpressure, 1,024-slot striped storm singleflight, & opt-in local telemetry:** Detached non-TTY read-only `git` children (`log`, `diff`, `show`, `status`, `ls-files`, `grep`, `blame`, `ls-tree`, `worktree list`, `reflog`, read-only `branch`/`tag`/`config`) whose parent agent died on a stalled pipe are reaped cleanly, `| head -N` pipelines ramp up progressively from a 20-OID lead batch, concurrent `git status`, `git ls-files`, `git grep`, and working-tree or commit-pair `git diff` storms share one linearizable execution via `ZGITFLT8` singleflight, common read-only ODB/ref queries (`rev-parse`, `cat-file`, `show <rev>:<path>`, `symbolic-ref HEAD`, `ls-tree`, `merge-base`, `for-each-ref`) answer directly from memory-mapped tables with transparent `execvp` fallback, and `zgit --stats [--enable|--disable|--reset|--json]` inspects local-only route/latency counters and recent events.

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
- Bypass `zgit` for a single command:
  ```bash
  ZGIT_BYPASS=1 git log -S symbol_name
  ```
