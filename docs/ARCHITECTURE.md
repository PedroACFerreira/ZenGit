# ZenGit Architecture

`ZenGit` (`zgit`) accelerates read-only Git history searches (`git log -S`, `git log -G`, `--grep`, `--author`, `--diff-filter`, `-- <path>`, `rev-list`, `shortlog`, `blame`, `merge-base`, `tag/branch --contains`, and historical `git grep`) and supervises headless agent pipes across 37 focused Rust modules in `src/` (every file `<= 1,250` lines) with 3 direct crate dependencies (`flate2` with `zlib-rs`, `memmap2`, and `libc` on Unix).

---

## 1. Command Routing (`src/main.rs`, `src/wrapper.rs`, `src/cli/`)

Every invocation is classified in `<0.1 ms` into one of four routes:

1. **`DirectExec` (zero-risk passthrough):** Every mutating command (`commit`, `push`, `pull`, `rebase`, `merge`, `checkout`, `reset`, `stash`, `gc`, `fetch`, `tag <new>`, `branch -d`), interactive TTY sessions on non-accelerated commands, and unrecognized flags hand off immediately to stock `git` (`execvp` on Unix; direct child spawn on Windows).
2. **`ZgitMeta` (`src/tools.rs`, `src/companions.rs`):** Built-in diagnostics, cache management, and optional sibling Zen-suite bridges (`--doctor`, `--verify`, `--rebuild-index`, `--cache`, `--bench`, `--stats`, `--audit-agents`, `--zgit-version`). When invoked via the `git` shim (`argv[0] = "git"`), `zgit` meta-flags pass straight through to stock `git`.
3. **`GuardedReadOnly` (`src/plumbing/`, `src/guard/`):** Read-only `git` commands run under the Unix orphan supervisor (`src/guard/orphan.rs`) or Windows `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Objects. Memory-mapped ODB/DAG shortcuts (`src/plumbing/odb_fast.rs`, `pruned.rs`, `pruned_grep.rs`) answer `rev-parse`, `show-ref --verify`, `cat-file`, `show`, `ls-tree`, `diff --name-only|--name-status|-S|-G`, `merge-base`, `tag/branch --contains|--merged`, `for-each-ref`, `last-modified`, untouched-chain `blame` and `log -L`, and historical `git grep <revs>`; headless pipe bursts coalesce via `ZGITFLT8` singleflight (`src/guard/singleflight.rs`).
4. **`AcceleratedLog` (`src/log_engine/`, `src/render.rs`):** Read-only `git log`, `git rev-list`, and `git shortlog` queries prune non-matching commits in memory and stream survivors into `git`. Cold same-owner repositories return immediately at stock `git` speed while spawning an idle-priority background warmer (`src/index/probe.rs`).

Wrapper loops (`~/.local/bin/git -> zgit` alongside custom `PATH` wrappers) are prevented via a 16-byte `.rodata` self-marker (`ZGIT_SELF_9F4A2C`) plus 8-hop PID-chain-verified `ZGIT_SEEN_BINS` tracking (`src/wrapper.rs`).

---

## 2. `ZGITIDX1` (`v41`) 9-Domain Bloom + Generation DAG Index (`src/index/`, `src/odb/`, `src/needle.rs`, `src/auth.rs`)

Stock `git log -S` / `-G` walks reachable commits, unpacks trees, and diffs blob pairs sequentially even when 99%+ of commits never touched the queried token. `zgit` stores an external sidecar index under `${XDG_CACHE_HOME:-~/.cache}/zgit/v1/<repo_hash>.zgidx` (`%LOCALAPPDATA%\zgit\v1` on Windows — never inside `.git/`):

1. **Zero-copy ODB & streaming builder (`src/odb/`, `src/index/extract.rs`, `src/index/build.rs`):** Reads packfiles (`.idx` v1/v2 + `.pack` with SHA-1 trailer checks and hardware SHA-NI / ARMv8 SHA-1 verification), 5-hop `alternates`, split `commit-graph` chains (`CGPH` + `BDAT` + `EDGE`), `MIDX` v1/v2 (`RIDX`), and SHA-1-verified loose objects via `memmap2` and `zlib-rs`. Cold builds stream commits through bounded `2 MiB`-stack worker threads leased via `singleflight/wtoken_<NN>.lock` directly into page-aligned blocks.
2. **Nine-domain tagged Bloom + rarity-ordered regex CNF (`src/needle.rs`, `src/regex_valid.rs`):** Skips identical subtrees in $O(1)$ by OID equality, trims shared blob prefixes/suffixes, scans printable ASCII inside binary blobs (`COMMIT_FLAG_BIN_ASCII`), and hashes grams into nine tagged domains:
   - `DOM_JUNCTION_G4`: 4-byte grams over trimmed edit regions and merge conflict hunks.
   - `DOM_DIFF_LINE_G4`: exact net-changed (`net != 0`) single-line 4-grams for `-S` and single-line `-G` pruning.
   - `DOM_COPY_G4`: modified copy-candidate source blob 4-grams (`COMMIT_FLAG_MOD_COPY_SRC`), probed only when `-C` / `diff.renames=copies` is active and a commit also added files.
   - `DOM_LINE_G3` & `DOM_LINE_G2`: 3-byte and dual-probed 2-byte single-line grams (also conjoined onto `4..=7`-byte `-S` queries).
   - `DOM_PATH_FILE` & `DOM_PATH_DIR`: 4-gram 12-bit changed file and directory hashes with evil-merge and `TREESAME` support.
   - `DOM_META_G3`: lowercased 3-byte trigrams across `author`, `committer`, and commit message body (isolated via `COMMIT_FLAG_META_SAT` on non-UTF-8 encodings).
   - `DOM_DIFF_META`: commit-level change-status markers (`A`/`C`, `D`, `M`, `R`, `T`) and per-path Add/Delete origin markers.
3. **Lazy block authentication & 30-bit generation DAG (`src/index/mapped.rs`, `reach.rs`, `walk.rs`, `walk_treesame.rs`):** Core OID/metadata/DAG tables are authenticated lazily in `64 KiB` blocks (`ctags`) and Bloom bitsets in `4 KiB` OS-page-aligned 8-lane NH-SipHash-2-4 blocks (`btags`, `zgit.key`), with exact-word lead-hash prefetching and sequential OS readahead on full walks. Upper timestamp bits in the `16 B/commit` `graph` table store 30-bit topological generation numbers (`1..=GEN_MAX`) for $O(k \log k)$ priority-queue `merge-base`, `--merged`, `--contains`, and `A...B` symmetric diffs, plus memoized `p0`/`p1` `TREESAME` path walks and `--follow` merge-rename checks.
4. **Worktree scale & incremental updates (`src/index/repo.rs`, `refs.rs`, `cache.rs`, `src/log_engine/zero_hit.rs`):** Resolves classic `files`, `.git/shallow`, per-worktree `refs/bisect/*`, and Git 2.45+ `reftable` refs (including Windows NTFS same-owner SID verification for zero-spawn plumbing). Up to `256` pending `HEAD` commits merge inline without rewriting `.zgidx`; post-fetch packfile fingerprint changes memoize reachability in `.zgfp` and refresh headers via `FICLONE` reflinks where supported; 0-hit fast exits memoize verified config/attribute setups in `quiet-setups` and locale-aware `rename-warns`.
5. **Bounded-backpressure `stream_render` (`src/render.rs`):** Surviving candidate OIDs stream into `git log --no-walk=unsorted --stdin` across `1..=8` adaptive workers with recycled `64 KiB` read buffers, overlapping parallel tail workers immediately after a 16-commit lead probe confirms an open consumer pipe (preserving instant `| head -N` exits without serializing piped AI-agent queries).

---

## 3. Orphan Supervision, Singleflight, & Telemetry (`src/guard/`, `src/sys.rs`, `src/stats.rs`)

- **Interactive TTY handoff (`src/guard/mod.rs`):** Non-accelerated commands on interactive terminals `execvp` straight into stock `git` so pagers, colors, GPG prompts, and job control behave identically to bare `git`.
- **Headless orphan reaping & swarm worker budget (`src/guard/orphan.rs`, `src/sys.rs`):** Detects parent death (`pidfd_open` on Linux 5.3+, `kqueue` `EVFILT_PROC` on macOS/FreeBSD/OpenBSD/DragonFlyBSD, `SIGCHLD` self-pipe + `getppid` on NetBSD/Solaris/older Unix) alongside pipe/CPU/I/O progress and terminates wedged orphan process groups cleanly (`SIGTERM -> SIGKILL`), while `acquire_swarm_worker_budget` coordinates cross-process worker tokens across `singleflight/wtoken_<NN>.lock`.
- **Linearizable storm singleflight (`src/guard/singleflight.rs`):** Coalesces concurrent headless `status`, `ls-files`, `grep`, and `diff` bursts across a 1,024-slot lock table (`started_mono >= arrival_mono`), stamping `.git/index` (`DIRC` v2/v3/v4 + `link`/`sdir` extensions), tracked working-tree files/parents, submodules, and `.gitignore` / `info/exclude`.
- **Redacted local telemetry (`src/stats.rs`):** Opt-in `zgit --stats` records route/latency counters in `0600` `stats.bin` using finite subcommand/flag allowlists and `zgit.key`-hashed `repo#<hex>` tokens so search needles, paths, and config values never touch disk.
