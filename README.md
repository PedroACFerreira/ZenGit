<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-lockup-dark.svg">
  <img alt="ZenGit" src="assets/brand/logo-lockup-light.svg" height="52">
</picture>

**A drop-in git that remembers your repo's history.**

[![ci](https://github.com/PedroACFerreira/ZenGit/actions/workflows/ci.yml/badge.svg)](https://github.com/PedroACFerreira/ZenGit/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/PedroACFerreira/ZenGit)](https://github.com/PedroACFerreira/ZenGit/releases)
[![license](https://img.shields.io/badge/license-MIT%20%2F%20Unlicense-blue)](#credits-and-license)

</div>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/bench-hero-dark.svg">
    <img alt="Searching 25,131 commits with zgit vs stock git 2.56.1: string search 1 match takes 7.8 ms vs 642.6 ms (82x faster), regex line search takes 31.1 ms vs 907.0 ms (29x faster), and proving a string was never committed takes 3.7 ms vs 658.7 ms (177x faster)." src="assets/brand/bench-hero-light.svg" width="760">
  </picture>
</p>

`zgit` sits in front of your existing `git` as a `~1.8 MiB` Rust binary. History searches (`git log -S`, `git log -G`, `-P`, `--grep`, `--author`, `--diff-filter`, `-- <path>`, `blame`, `rev-list`, `shortlog`, `merge-base`, `tag --contains`, `diff-tree`, `show --name-only|--name-status`, and multi-revision `git grep`) skip commits that could not match and hand the survivors to stock `git` to format byte for byte. Every write command (`commit`, `rebase`, `merge`, `push`, `checkout`, `reset`, `gc`) `exec`s straight into your real `git` — `zgit` itself never writes inside `.git/`.

- **Millisecond history search.** Finding which commit added, removed, or changed a symbol across 12,000–25,000 commits drops from `0.64–28.55 s` to `2.0–569 ms` (`13×` to `1,008×` faster), using `1.6×` to `21×` less peak memory than stock `git`.
- **Zero wait on first run, instant after.** On an unindexed repo, `git log` returns immediately at stock `git` speed while warming a compact cache in `~/.cache/zgit` in the background at idle priority (`~258 ms` on a 25,000-commit pack, or build inline anytime with `zgit --rebuild-index` or `zgit --cache --warm`).
- **Built for heavy terminal and massive coding-agent swarms.** On Unix (Linux, macOS, FreeBSD, OpenBSD, NetBSD) and Windows, `zgit` reaps orphaned child groups blocked on closed or stalled pipes, shares a cross-process kernel worker-token pool so 256+ concurrent agents never oversubscribe CPU cores (`78×` faster wall / `88×` less total CPU on a 256-agent swarm), and coalesces identical `status`, `ls-files`, `grep`, and `diff` storms.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.sh | bash
```

This installs `zgit` into `~/.local/bin` without changing your `git` binary. To also link `~/.local/bin/git -> zgit` so shells and coding agents (Claude Code, Codex, Cursor, Grok CLI, OpenCode, Aider) pick it up automatically, pass `--auto`:

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.sh | bash -s -- --auto
```

On Windows (`x86_64` or `ARM64`), run in PowerShell:

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.ps1 | iex
```

It installs `zgit.exe` into `%USERPROFILE%\.local\bin` and adds that folder to your user `PATH` (to also link `git.exe`, run `& ([scriptblock]::Create((irm https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.ps1))) -Mode auto`; if `C:\Program Files\Git\cmd` sits in Machine `PATH` ahead of User `PATH`, `zgit --doctor` shows how to place `%USERPROFILE%\.local\bin` first).

Other ways to install (Homebrew installs prebuilt macOS and Linux binaries in `~1s`):

```sh
brew tap pedroacferreira/zengit https://github.com/PedroACFerreira/ZenGit
brew install pedroacferreira/zengit/zengit
cargo install --locked --git https://github.com/PedroACFerreira/ZenGit zengit
nix profile install github:PedroACFerreira/ZenGit
```

Prebuilt binaries for Linux (`x86_64` and `aarch64`, both static `musl` and `gnu`), macOS 11+ (`arm64` and `x86_64`), and Windows (`x86_64` and `aarch64`) are attached to each [release](https://github.com/PedroACFerreira/ZenGit/releases).

## Quick tour

```sh
# Find every commit that added or removed a symbol
zgit log --oneline -S LegacyTypeParameterLookup

# Verify byte-for-byte parity against stock git and measure speedup on your own repo
zgit --verify log --oneline -S LegacyTypeParameterLookup
zgit -C /path/to/repo --bench

# Inspect cache health, batch-warm a workspace, view local stats, update, or wire coding agents
zgit --doctor
zgit --cache --warm ~/projects
zgit --stats
zgit --update
zgit --audit-agents --fix
```

Standalone installs check GitHub Releases in the background at most once every 24 hours and verify `SHA256SUMS` before replacing the binary (opt out anytime via `zgit --auto-update off` or `ZGIT_NO_AUTO_UPDATE=1`; package-manager installs such as Homebrew and Cargo skip background self-update automatically). Re-running `curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.sh | bash -s -- --uninstall` (or `install.ps1 -Uninstall` on Windows) removes the `git` shim, restores any `.bak-pre-zgit` backup, and deletes `zgit`. Set `ZGIT_BYPASS=1` on any command to bypass `zgit` for a single run.

## Benchmarks

| Query | Repository | `git` 2.56.1 | `zgit` 0.1.5 | Speedup |
| :--- | :--- | ---: | ---: | ---: |
| `-S <missing>` / `-G 'BiomeDiagnostic.*severity'` | `biomejs/biome` (12,050) | 15.39 s / 28.55 s | **15.0 ms / 1.46 s** | **1,008× / 19.6×** |
| `-S <missing>` (string never committed) | `facebook/pyrefly` (20,055) | 2,603 ms | **11.0 ms** | **237×** |
| `-S LegacyTypeParameterLookup` (rare symbol) | `facebook/pyrefly` (20,055) | 2,578 ms | **141.0 ms** | **18.3×** |
| `-G 'TypeInfo::.*arc'` (regex diff search) | `facebook/pyrefly` (20,055) | 7,543 ms | **569.0 ms** | **13.3×** |
| `-S TypeInfo` (ubiquitous core type) | `facebook/pyrefly` (20,055) | 3,943 ms | **309.0 ms** | **12.8×** |
| `-S <missing>` / `-S TantivyError` | `quickwit-oss/tantivy` (3,956) | 369.0 ms / 411.0 ms | **2.0 ms / 69.0 ms** | **185× / 6.0×** |
| 256-agent concurrent swarm (wall / total CPU) | `pyrefly` + `biome` | 76.28 s / 1,721 s CPU | **0.98 s / 19.6 s CPU** | **78× / 88× less CPU** |

AMD Ryzen 9 9950X3D on Linux, `hyperfine` mean on a warm index, verified byte for byte across 58 automated parity, fault-injection, multi-worktree concurrency, swarm-stampede, and cross-platform tests. Against `git` pre-tuned with `commit-graph --changed-paths` (`BDAT`) and `multi-pack-index`, `zgit` remains `15×` to `36×` faster in wall time with `29×` to `78×` less total CPU time because path Bloom filters still diff every commit that touched a matching file. Full methodology, CPU accounting, and competitor notes live in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/how-it-works-dark.svg">
    <img alt="Across 25,131 commits, ZenGit's external cache in ~/.cache/zgit rules out 25,130 commits and passes the single candidate commit to your own git binary for identical output." src="assets/brand/how-it-works-light.svg" width="760">
  </picture>
</p>

1. **An authenticated cache outside `.git/`.** Per-repo index files live in `~/.cache/zgit/v1` (or `%LOCALAPPDATA%\zgit\v1` on Windows; `0700`/`0600` on Unix), lazily verifying `4 KiB` pages with keyed SipHash-2-4 so corrupted or foreign cache pages fall back cleanly to stock `git`.
2. **Per-commit content, copy-source, path, and metadata filters (`ZGITIDX1 v40`).** Memory-mapped packfiles, split `commit-graph` chains, and `multi-pack-index` v1/v2 tables index exact net-changed 4-byte line grams, diff junctions, copy-candidate sources, binary printable-ASCII runs, 2/3-byte short lines, file paths, commit message/author trigrams, and `--diff-filter` status bits alongside a `16 B/commit` 30-bit generation-number revision graph (`0` saturated commits across `pyrefly`, `biome`, and `tantivy`).
3. **Stock `git` formats every match.** Surviving commit IDs stream into `git log --no-walk=unsorted --stdin` with bounded channel backpressure, keeping Git's exact pickaxe count rules, rename detection, color config, and custom `--format` strings intact.
4. **Zero-overhead handoff on writes and non-indexed sessions.** Mutating subcommands and non-indexed interactive commands `execvp` straight into `git` on Unix; non-TTY agent pipes get `pidfd` / `kqueue` / `SIGCHLD` orphan reaping (and Windows Job Objects) plus 1,024-slot singleflight coalescing.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) covers the binary format and parity invariants in detail.

## When zgit won't help

- **Tiny repos.** When `git log -S` already finishes in 2 ms on a 100-commit repo, there is nothing left to win.
- **1-byte needles or unconstrained regexes.** `-S` indexes down to 2-byte and 3-byte strings; 1-byte `-S x` or unconstrained `-G '.*'` skip the index cleanly and stream stock `git`.
- **Tokens touched by most of history.** Searching `-S return` when 70% of commits genuinely changed it still spends most of its time formatting output (`~1.5×` to `4.8×`).
- **Custom diff drivers, partial clones, or SHA-256 repos.** Repos with `diff.external`, `log.follow`, promisor remotes, walk-dependent formats (`%m`, `%S`), or `extensions.objectFormat = sha256` route straight to stock `git`.

## Companion tools

ZenGit is part of a small family of drop-in Rust CLI accelerators with external caches and strict parity:

- **[ZenGrep (`zrg`)](https://github.com/PedroACFerreira/ZenGrep)** — drop-in `rg` accelerator with an automatic trigram cache (`1 ms` warm symbol searches).
- **[ZenFind (`zf` / `zfd`)](https://github.com/PedroACFerreira/ZenFind)** — sub-millisecond file discovery and `fd`-compatible search.

Running `zgit --audit-agents --fix` wires `~/.local/bin/git` alongside `rg` and `fd` shims if `zrg` or `zf` are installed.

## Credits and license

ZenGit delegates commit rendering and all write operations to [Git](https://git-scm.com/). Thank you to the Git maintainers for the packfile, `commit-graph`, and `multi-pack-index` formats that make fast external indexing possible.

ZenGit is copyright (c) 2026 Pedro Ferreira and is dual-licensed under the [MIT license](LICENSE-MIT) or [The Unlicense](UNLICENSE), at your option (see [COPYING](COPYING)).
