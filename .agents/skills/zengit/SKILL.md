---
name: zengit
description: Use ZenGit (zgit) for millisecond git log -S/-G commit history searches, multi-worktree rebase/bisect scale, differential verification (--verify), interleaved ABBA benchmark gates (--bench --json --min-speedup), index diagnostics (--doctor), and safe drop-in coding-agent wiring (--audit-agents --fix).
---

# ZenGit (`zgit`) Agent Guide

`zgit` is a read-only drop-in `git` accelerator and headless process supervisor (`https://github.com/PedroACFerreira/ZenGit`). When linked at `~/.local/bin/git` ahead of `/usr/bin/git`, shells and coding agents (Claude Code, Codex, Cursor, Grok Build, Grok CLI, OpenCode, Aider) route `git` through `zgit` automatically.

## Core Guarantees

1. **Zero repository mutation:** `zgit` never writes inside `.git/`. Every write command (`commit`, `push`, `pull`, `rebase`, `checkout`, `merge`, `reset`, `stash`, `bisect`, `gc`) immediately `execvp`s into stock `git` on Unix.
2. **Byte-identical read-only acceleration (`ZGITIDX1 v41`):** Uses an external `0600` 9-domain Bloom + 30-bit generation-number DAG cache (`~/.cache/zgit/v1`, authenticated lazily per `64 KiB` core block and `4 KiB` Bloom page via SipHash-2-4) to prune non-matching commits on `git log` (`-S`, `-G`, `-P`, `--grep`, `--author`, `--diff-filter`, `--follow`, `-L`, `-- <path>`), `rev-list`, `shortlog`, `blame`, `merge-base`, `tag/branch --contains|--merged`, `for-each-ref`, `last-modified`, `cat-file`, `ls-tree`, `diff-tree`, `show`, `rev-parse`, `show-ref --verify`, `diff [--name-only|--name-status|-S|-G]`, and `git grep <revs>`, then formats exact matches via stock `git`.
3. **Headless orphan reaping, singleflight, & swarm worker budgeting:** Reaps detached non-TTY `git` children abandoned on wedged pipes (`pidfd`/`kqueue`/`SIGCHLD` on Unix; Job Objects on Windows), shares a cross-process worker-token pool across 256+ concurrent agents, coalesces concurrent headless `status`/`ls-files`/`grep`/`diff` bursts via `ZGITFLT8` singleflight, and auto-warms unindexed repos in the background at idle priority.

## Useful Commands

```bash
# Audit and wire ~/.local/bin/git for coding agents
zgit --audit-agents --fix

# Check index health, cache size, GitHub self-update, or batch-warm a workspace
zgit -C /path/to/repo --doctor
zgit --cache --warm ~/projects
zgit --update --check
zgit --auto-update status

# Verify byte-identical output and measure speedup against stock git
zgit -C /path/to/repo --verify log --oneline -S symbol_name
zgit --bench --json --min-speedup 1.5 /path/to/repo

# Bypass zgit for a single command
ZGIT_BYPASS=1 git log -S symbol_name
```
