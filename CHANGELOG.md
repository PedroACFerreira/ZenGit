# Changelog

All notable changes to ZenGit (`zgit`) are documented in this file.

## Unreleased

- **Telemetry Wave 1 & Wave 2 zero-spawn plumbing expansion:** Adds zero-spawn in-process fast paths for clean unstaged `git diff` / `git diff HEAD` (`DIRC` v2/v3/v4 stat-cache + racy-git SHA-1 verification), clean `git diff --cached`, `.zgidx`-free & split-`commit-graph` `merge-base` (`<A> <B>`, `--all`, `--is-ancestor`) and `rev-list --count` (`<rev>`, `A..B`, `A...B`, `--left-right`, `--first-parent`) via sparse `CommitGraphPainter`, mixed worktree + ref `rev-parse` (`--is-inside-work-tree --show-toplevel --abbrev-ref HEAD`), `show :<path>`, `ls-files`, `%ad`/`%aD`/`%as`/`%cd`/`%cD`/`%cs`/`%e` + `--date=` commit formatting (`37.8×` faster `show -s` on `Bounty`), and merge-crossing `log -n <k>` / `log A..B` (`--decorate=no` + generation-verified clock-skew safety).
- **Broader repo & worktree eligibility:** Honors `extensions.worktreeConfig = true` in both `repositoryformatversion = 0` and `1` repositories (`config.worktree`), implements canonical `GIT_CEILING_DIRECTORIES` discovery semantics, and caches CPU parallelism lazily.
- **Dynamic slow-tier singleflight & unstaged/two-rev `diff` reuse:** Scales singleflight worktree stamp caps dynamically when `git` runs `>= 40 ms`, adds fixed-deadline 48-bit cooldown tags, stamps linked `reftable` worktrees (`reftable/tables.list`), and enables 5s unchanged-repo reuse across unstaged `git diff`, `git diff HEAD`, and 2-dot/two-rev `git diff <A> <B>`.

## v0.1.6 (2026-12-30)

Default-on 24h GitHub Releases auto-update, `ZGITIDX1 v41` lazy `64 KiB` block authentication, `1.40×–1.95×` faster piped coding-agent rendering, `3.81×` faster large-monorepo swarm status coalescing, hardware SHA-1 intrinsics, and illumos / Solaris / BSD / lockless-FS hardening.

### Packaging & Self-Updating

- **Default-on GitHub Releases background auto-update (`src/self_update.rs`):** Standalone installs check GitHub Releases in the background at most once every 24 hours (`~1 µs` single `stat` on normal Git calls), verify 256-bit FIPS 180-4 SHA-256 digests against `SHA256SUMS` with zero external crates, reject unsafe tar/zip paths and links before unpacking, smoke-test the staged binary (falling back from `-gnu` to static `-musl` on older Linux distributions), co-update copied sibling `git` shims before swapping `zgit`, and automatically skip Homebrew, Cargo, Nix, Scoop, Chocolatey, Winget, and local `target/` builds (`zgit --update [--check|--force]` and `zgit --auto-update [on|off|status]`).

### Engine, Piped Agent Latency, & Swarm Scale (`ZGITIDX1 v41`)

- **Parallel piped rendering after 16-commit early-close probe (`src/render.rs`):** Replaces the 128-commit single-core serial lead on non-TTY pipes with a 16-commit probe that fans the tail out across parallel workers as soon as 2 chunks flush without `EPIPE`, cutting piped coding-agent `git log -S/-G` latency by **`1.40×–1.95×`** (`502 ms -> 257 ms` on `pyrefly -S TypeInfo`, `1,129 ms -> 689 ms` on `pyrefly -G 'TypeInfo::.*arc'`, `3,777 ms -> 2,454 ms` on `biome -G 'BiomeDiagnostic.*severity'`) while still spawning only `1` child `git` on `| head -n 5`.
- **`ZGITIDX1 v41` lazy `64 KiB` `ctags` block authentication, `.zgfp` memoization, `FICLONE` reflinks, & hardware SHA-1:** Verifies only touched `64 KiB` core OID/DAG blocks on point queries (`merge-base`, `blame`, `log -L`, `last-modified`), memoizes post-fetch pack fingerprint checks in a 32-byte authenticated `.zgfp` sidecar, uses Linux `FICLONE` copy-on-write reflinks when refreshing metadata, prefetches exact Bloom target words (`_mm_prefetch` / `prfm`), adds 8-byte SWAR case-folding & binary detection, and accelerates pack SHA-1 with `x86_64` SHA-NI and `aarch64` ARMv8 SHA-1 intrinsics.
- **Unbounded large-monorepo singleflight coalescing & 14-shard `stats.bin`:** Moves `batch_{stripe}.lock` ahead of worktree stamping with linearizable `started_mono >= arrival` burst coalescing on repositories of any size (`128`-agent `pyrefly status --porcelain` storm: `247.7 ms -> 65.0 ms`, **`3.81×` faster**) and shards `stats.bin` counters across 14 cache-line-disjoint 512-byte stripes.

### Cross-OS Hardening

- **Lockless filesystems, `/dev`-less containers, Windows handle isolation, & BSD/illumos/Solaris portability:** Falls back in `0 ms` on lockless NFS/Lustre (`LockTry::Unsupported`), adds Linux `SYS_getrandom` and BSD/macOS `arc4random_buf` CSPRNG support, clears `HANDLE_FLAG_INHERIT` around detached Windows spawns, supports Windows elevated `TokenOwner` / `BUILTIN\Administrators` cache ownership and Scoop/WinGet `gitconfig` discovery, converts Git Bash `install.sh --auto` prefixes via `cygpath`, validates FreeBSD `kinfo_proc` struct size, and enforces native Apple Silicon `macos-15` Bash 3.2, Debian Bookworm, FreeBSD, NetBSD, and illumos in CI.

## v0.1.5 (2026-12-30)

9-domain `ZGITIDX1 v40` Bloom architecture (`0` saturated commits on `biome`), `1,008×` faster rename-heavy 0-hit probes, 256-agent swarm worker budgeting (`88×` less CPU), zero-spawn `diff-tree` / `show` plumbing, and older-Debian / BSD / ancient-Git portability.

### Engine, Memory, & Speed (`ZGITIDX1 v40`)

- **9-domain Bloom architecture & zero content saturation (`ZGITIDX1 v40`):** Splits exact net-changed 4-grams (`DOM_DIFF_LINE_G4`) and copy-candidate source blobs (`DOM_COPY_G4`) from diff junction grams (`DOM_JUNCTION_G4`), indexes printable ASCII runs inside binary blobs (`COMMIT_FLAG_BIN_ASCII`), expands exact thread-local gram deduplication (`131,072` slots), and orders query probes by English 4-gram rarity — eliminating `100%` of saturated commits on `biomejs/biome` (`4.79 s -> 1.46 s`, **`19.6×` faster** than stock `git` on `-G 'BiomeDiagnostic.*severity'`).
- **Needle-invariant `rename-warns` memoization (`1,008×` faster on `biome`):** Pre-filters `RENAME_HEAVY` / `COPY_HEAVY` commits (`<= 4,096` OIDs) and caches locale-aware, `zgit.key`-authenticated `diff.renameLimit` stderr warnings across 16 singleflight lock stripes, dropping 0-hit `-S` on `biomejs/biome` from `15.39 s` (`0.46 s` in `v0.1.4`) to **`15.0 ms` (`1,008×` faster, `6.8×` less RAM)**.
- **Zero-spawn `diff-tree` & `show` plumbing:** Answers `git diff-tree --no-commit-id -r [--root] (--name-only|--name-status) [-z] <commit> [-- <paths...>]` (with $O(\text{depth})$ subtree pathspec pruning) and `git show [--no-renames] [--root] (--name-only|--name-status) --format=<fmt> <commit>` directly from memory-mapped trees (`1.0 ms`, `5.9 MiB` RSS vs `10.2 MiB` stock `git`).

### Massive-Swarm Concurrency & Cross-OS Portability

- **Self-regulating swarm worker budget & rolling-upgrade guard:** Leases cross-process `flock` / `LockFileEx` worker tokens (`singleflight/wtoken_<NN>.lock`) so 256+ concurrent agents never oversubscribe host cores (`0.98 s` wall / `19.6 s` total CPU vs `76.28 s` wall / `1,721 s` CPU on stock `git`, `0/256` mismatches), skips full-file `.zgidx` verification on lock convoys, and preserves authenticated newer-version `.zgidx` files during rolling multi-agent upgrades.
- **Universal OS, BSD, & older-Debian/Git compatibility:** Extends zero-CPU `kqueue` (`EVFILT_PROC | NOTE_EXIT`) supervision across macOS, FreeBSD, OpenBSD, and DragonFlyBSD (plus NetBSD/Solaris/illumos portability), replaces Git 2.10+ `--no-show-signature` / `--no-use-mailmap` CLI flags with Git 1.8+-compatible `-c log.showSignature=false` / `-c log.mailmap=false`, hardens `stock-git-bins` against transient `EMFILE` errors and `<= 128 MiB` unstripped shims, and adds Bash 3.2 `set -u` + BusyBox `wget`/`tar` + `fetch`/`ftp` support in `scripts/install.sh`.

## v0.1.4 (2026-12-29)

Prebuilt Homebrew packaging, modular architecture split, `-32.5%` codebase compaction, and public OSS benchmark refresh.

### Packaging & Documentation

- **1-second prebuilt Homebrew installs (`HomebrewFormula/zengit.rb`):** `brew install pedroacferreira/zengit/zengit` now downloads prebuilt macOS (`arm64` / `x86_64`) and static Linux `musl` (`aarch64` / `x86_64`) release tarballs instead of compiling Rust from source (`--HEAD` continues to build from source via `cargo`).
- **Reproducible public OSS benchmarks:** Added `hyperfine` wall-time and memory benchmarks on `facebook/pyrefly` (20,043 commits, up to `290×` faster), `biomejs/biome` (12,046 commits, up to `38×` faster), and `quickwit-oss/tantivy` (3,950 commits, up to `161×` faster) across `README.md`, `docs/BENCHMARKS.md`, and the interactive project site.

### Modular Architecture & Codebase Diet

- **Modularized core subsystems (`-17,369` lines, `-32.5%` total Rust LOC):** Split the 6 largest files (`cli`, `odb`, `guard`, `log_engine`, `plumbing/pruned`, `index/walk`) so all 37 Rust files in `src/` are `<= 1,152` lines, unified the `.git/index` (`DIRC` v2/v3/v4 + `link`/`sdir`) parser across index stamping and singleflight, and verified 56 automated parity, fault-injection, concurrency, and cross-platform tests.

## v0.1.3 (2026-12-29)

30-bit generation-number DAG walks, symmetric-diff (`A...B`) and implicit-`HEAD` fast paths, and cross-OS process supervision (`ZGITIDX1 v38`).

### Engine & Fast Paths

- **30-bit topological generation numbers (`ZGITIDX1 v38`):** Packs generation numbers (`1..=GEN_MAX`) into the existing `16 B/commit` graph word, accelerating `merge-base [--is-ancestor|--all]`, `branch/tag --merged|--contains`, and `A...B` symmetric diffs via priority-queue painting across clock-skewed histories, with hoisted per-`4 KiB`-page NH-SipHash verification.
- **Symmetric-diff, generalized `TREESAME` ranges, & implicit-`HEAD` shortcuts:** Accelerates `rev-list [--left-right] --count A...B` / `A..B`, `log -S/-G A...B`, `p0`/`p1` `TREESAME` path walks, zero-sidecar non-linear `HEAD` walks, rebased linked-worktree pending windows, implicit-`HEAD` `git blame`, in-process `git diff [--no-renames] --name-only|--name-status [-z]`, cached stock-`git` `.rodata` checks, and parallel chunked `stream_render` on `>= 1,500`-commit unindexed `-S`/`-G` walks.

### Parity & Supervision

- **Git edge-case parity & ODB safety:** Preserves `--follow --diff-filter=A|D|R` across merge renames, literal `\E` in `-F` fixed-string grep, nested `.gitattributes` `[attr]` macro warnings on 0-hit exits, `git` shim (`argv[0] = "git"`) passthrough on `--verify`/`--doctor`/`--bench`/`--stats`/`--cache`, post-`prune` live ODB verification on 40-hex OIDs, `info/commit-graph` precedence, and `MIDX` pack mapping on unique prefix lookups.
- **Worktree-aware singleflight & Windows Job Objects:** Stamps tracked `DIRC` v2/v3/v4 working-tree files, parent directories, and `.gitignore` / `info/exclude` contents on worktree singleflight commands (`status`, `ls-files`, unstaged `diff`), polls `SIGINT`/`SIGTERM` every `50 ms` on contended leaders, attaches Windows child `git` processes to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object, and expands `zgit --bench` to 8 workloads.

## v0.1.2 (2026-12-29)

Multi-worktree scale, trunk fast-forwards, object SHA-1 verification, and `ZGITFLT8` singleflight (`ZGITIDX1 v37`, `ZGITWLK5`).

- **Zero-sidecar linear worktrees & trunk fast-forwards (`ZGITIDX1 v37`):** Linked worktrees on linear `main` or detached on `main~k` during `git bisect` resolve walks directly in memory with zero `.zgwalk` writes; `try_linear_fast_forward` advances up to `1,000,000` linear commits, inline pending tip resolution scales to `256` commits, non-linear branch sidecars (`ZGITWLK5`) key on `(common_git_dir, head_oid)`, and Windows live-mapped `.zgidx` updates rename active files aside cleanly.
- **Cryptographic ODB & submodule parity:** Full SHA-1 verification on loose objects and pack trailers, submodule `160000` gitlink `--diff-filter=A/D` and mode-transition parity, non-ASCII regex & Turkic locale guards, `@` revision resolution, external `mailmap.file` / `grafts` / `info/attributes` stamps, and symlinked `.git` `rev-parse` parity.
- **Headless supervision & `ZGITFLT8` singleflight:** Synchronized `SIGTERM -> SIGKILL` orphan reaping with Linux `D`-state I/O protection, orthogonal `4,096`-file singleflight batch locks with `.git/index` trailer + submodule stamps, streaming `.rodata` companion checks, and interleaved ABBA `zgit --bench [--json] [--min-speedup <X>]`.

## v0.1.1 (2026-12-29)

Short-needle Bloom conjunction, decoupled metadata saturation, zero-spawn plumbing, and mobile documentation site (`ZGITIDX1 v36`).

- **Sharper short-needle & `--pickaxe-regex` filtering (`ZGITIDX1 v36`):** Conjoins `DOM_LINE_G3` 3-grams onto single-line `4..=7`-byte `-S` and `--pickaxe-regex -S` queries (`29×`–`84×` fewer false candidates), extracts literal runs across `--pickaxe-regex -S` wildcards/classes (`10.4×` faster), and isolates legacy non-UTF-8 commit encodings to `COMMIT_FLAG_META_SAT`.
- **Expanded `odb_fast` plumbing & `--follow` merge parity:** Batched in-process `git rev-parse` (`1..=8` queries), `git show-ref --verify [-q] [-s]`, memoized `--follow` merge-tree rename checks with 0-hit whole-DAG pruning, wildcard-free `[includeIf "gitdir:..."]`, and race-free concurrent `pack-refs` resolution.
- **Hardened installers & documentation site:** Validated pack/MIDX/loose bounds, exact 32-byte `zgit.key` checks, tar/zip symlink rejection in `scripts/install.sh`, read-only `-DryRun` + backup recovery in `scripts/install.ps1`, and responsive mobile/desktop documentation in `site/index.html`.

## v0.1.0 (2026-12-28)

Initial public release of **ZenGit (`zgit`)**, a drop-in read-only `git` accelerator and headless coding-agent supervisor (sibling to [ZenGrep](https://github.com/PedroACFerreira/ZenGrep) and [ZenFind](https://github.com/PedroACFerreira/ZenFind)).

- **7-domain `ZGITIDX1` Bloom + `16 B/commit` DAG index:** External `0600` cache under `~/.cache/zgit/v1` (or `%LOCALAPPDATA%\zgit\v1` on Windows; zero `.git/` writes) accelerating `git log` (`-S` down to 2-byte strings, `-G`, `-P`, `--grep`, `--author`, `--diff-filter`, `--follow`, `-L`), `rev-list`, `shortlog`, `merge-base`, `tag/branch --contains`, `for-each-ref`, `last-modified`, `blame`, `cat-file`, `ls-tree`, `show`, `rev-parse`, `diff -S/-G`, and historical `git grep <revs>` across standard, `shallow`, linked-worktree, and `reftable` repos.
- **Zero-barrier auto-warming & bounded `-p` streaming:** Unindexed repos return immediately at stock `git` speed while warming `.zgidx` in the background at idle priority; candidate OIDs stream into `git log --no-walk=unsorted --stdin` across `1..=8` bounded workers with progressive `20 -> 108 -> parallel` lead batches for fast `| head -N` exits and SipHash-2-4 `4 KiB` page authentication.
- **Cross-platform supervision & 8 release targets:** Direct `execvp` handoff on writes and interactive TTYs, Unix `pidfd` / `SIGCHLD` / `kqueue` orphan reaping, singleflight storm coalescing, redacted opt-in `--stats`, optional `ZenFind`/`ZenGrep` `--cache --warm` integration, and prebuilt archives for Linux (`gnu` + static `musl`), macOS (`arm64` + `x86_64`), and Windows (`x86_64` + `aarch64`).
