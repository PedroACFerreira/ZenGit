# Changelog

All notable changes to ZenGit (`zgit`) are documented in this file.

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
