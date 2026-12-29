# ZenGit Benchmarks, CPU Accounting, & Competitor Comparison

All measurements below were recorded on the shipped `zgit 0.1.1` release binary (`~1.7 MiB` stripped LTO `gnu` / `~1.8 MiB` static `musl`) against **Stock `git 2.56.1`** and **Fully-Tuned `git 2.56.1`** (`git maintenance` / `repack -ad --write-bitmap-index --write-midx` + `commit-graph write --reachable --changed-paths` `BDAT` filters) on an AMD Ryzen 9 9950X3D (Fedora Linux `x86_64`, NVMe Btrfs), with `diff.renames = copies` active.

Every accelerated query was verified byte-for-byte (`stdout`, `stderr` across locales, and exit code) against stock `git`, and total CPU time (`ru_utime + ru_stime` summed across `zgit` and all waited child processes via Linux `wait4`) was measured alongside wall-clock latency and Peak RSS.

---

## 1. 25,000-Commit & 50,000-Commit Monorepo Head-to-Head: Wall Time, Total CPU (`user + sys`), & Peak RSS

- **Index footprint (`ZGITIDX1` `v36`):** `~190–265 B/commit` (7-domain Bloom covering diff junctions + conflict-resolved merge blobs, 2B/3B lines conjoined onto `2..=7B` single-line `-S` queries, 4-gram file/dir paths, commit-message/author metadata with independent `COMMIT_FLAG_META_SAT`, and `--diff-filter` file-status/path-origin markers + `16 B/commit` DAG graph + clock-skew safety flag + `4 KiB` OS-page-aligned per-page lazy 8-lane NH-SipHash-2-4 authentication), stored outside `.git/` under `${XDG_CACHE_HOME:-~/.cache}/zgit/v1` (`0600` on Unix; `%LOCALAPPDATA%\zgit\v1` on Windows), supporting classic `files`, `shallow`, and Git 2.45+ `reftable` repositories.
- **Streaming cold index build (`zgit --rebuild-index` + silent background auto-warming):**
  - **25,131-commit single-pack repo (`hyperfine` 20-run direct CLI):** **`257.5 ms` cold build (`85.4 MiB` Peak RSS, `2.64 MiB` `.zgidx`)**; warm `-S <missing>` runs in **`3.7 ms`** (`6.5 MiB` RSS) vs stock `git` `658.7 ms` (`137.2 MiB` RSS, **177x faster**); `-S <rare>` (1 hit) runs in **`7.8 ms`** vs `642.6 ms` (**82x faster**); `-G 'sym_035[0-3]_005'` runs in **`31.1 ms`** vs `907.0 ms` (**29x faster**).
  - **25,000-commit heavy-diff repo (`wait4` CPU + pipe harness):** **`417 ms` wall / `688 ms` total CPU / `76–84 MiB` Peak RSS** (less CPU and RAM than a single stock `git log -G`).
  - **50,000-commit multi-package monorepo (smaller per-commit diff hunks than the 25k heavy-diff fixture):** **`186–218 ms` wall / `78.6 MiB` Peak RSS** (`9.22–9.92 MiB` `.zgidx`); warm whole-repo 0-hit runs in **`4.36 ms` (`10.5 MiB` RSS)** vs `git` `441.4 ms` (`103.6 MiB` RSS) (**101.3x faster, 9.9x less RAM**); regex hunk search `log -P -G '<regex>'` runs in **`10.2 ms`** vs `git` `854.0 ms` (**83.7x faster**); `log -S <sym> --grep=WIP --invert-grep` runs in **`8.1 ms` (`28.0 MiB` RSS)** vs `git` `451.8 ms` (**56.1x faster, 4.0x less RAM**); PCRE2 message search `log -P --grep='<regex>'` runs in **`10.8 ms`** vs `git` `121.0 ms` (**11.2x faster**); `log --follow -S <sym> -- <file>` runs in **`10.2 ms`** vs `git` `108.1 ms` (**10.6x faster**); `tag --contains` across 2,000 packed tags runs in **`4.4 ms`** vs `git` `39.5 ms` (**8.9x faster**); multi-tag historical `git grep <pat> v020..v495` (20 tags) runs in **`11.1–15.9 ms`** vs `git` `84.3–85.7 ms` (**5.3x–7.7x faster**); pure `rev-list --count v005..HEAD` runs in **`2.2 ms`** vs `git` `9.9 ms` (**4.5x faster**); `merge-base v005 HEAD` runs in **`2.2 ms`** vs `git` `7.7 ms` (**3.5x faster**); untouched-chain `blame HEAD -- <file>` and `log -L :<func>:<file>` run in **`10.2–10.4 ms`** vs `BDAT`-enabled `git` `25.7–29.0 ms` (**2.5x–2.8x faster**); `log --author=<rare> --grep=WIP --invert-grep` runs in **`5.3 ms`** vs `git` `116.0 ms` (**21.9x faster**); `rev-list --count --grep=<tok> HEAD` runs in **`4.9 ms` (`22.5 MiB` RSS)** vs `git` `103.1 ms` (**21.1x faster**); `rev-list --count HEAD -- <path>` runs in **`8.4 ms` (`33.1 MiB` RSS)** vs `git` `108.5 ms` (`112.8 MiB` RSS) (**12.8x faster, 3.4x less RAM**); `shortlog -sne --grep=<tok> HEAD` runs in **`6.1 ms`** vs `git` `111.8 ms` (**18.4x faster**); `shortlog -sne HEAD -- <path>` runs in **`9.0 ms` (`33.2 MiB` RSS)** vs `git` `102.8 ms` (`112.5 MiB` RSS) (**11.4x faster, 3.4x less RAM**); `--diff-filter=D` runs in **`5.0 ms` (`16.4 MiB` RSS)** vs `git` `162.3 ms` (**32.8x faster, 6.9x less RAM**); `--diff-filter=R --name-status` runs in **`5.7 ms`** vs `git` `158.0 ms` (**27.7x faster**); `--diff-filter=A -- <path>` runs in **`4.9 ms`** vs `git` `84.5 ms` (**17.4x faster**); sparse `--author + --since + -n 10 --skip=5` runs in **`5.5 ms`** vs `git` `109.9 ms` (**20.1x faster**); `--since..--until -- <path>` runs in **`5.3 ms`** vs `git` `57.4 ms` (**10.7x faster**); `git log --grep` rare/0-hit runs in **`3.5–4.1 ms`** vs `git` `123–128 ms` (**31x–35x faster**); standalone `git log -- <path>` runs in **`3.2–7.4 ms`** vs `git` `122–130 ms` (**17.5x–38x faster**); combined `--grep + -- <path>` runs in **`5.6 ms`** vs `git` `248.5 ms` (**44.2x faster**).

| Workload (25,000 commits) | Stock `git` (Wall / Total CPU) | Tuned `git` `BDAT`+`MIDX` (Wall / CPU) | `zgit 0.1.1` (Wall / Total CPU) | Speedup vs Stock (Wall / CPU) | Speedup vs Tuned (Wall / CPU) | Peak RSS (`git` -> `zgit`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `log --oneline -S <missing>` (0 hits) | `733.0 ms` / `667.0 ms` | `627.8 ms` / `588.5 ms` | **`26.2 ms` / `8.36 ms`** (`3.7 ms` CLI) | **28.0x / 79.8x less CPU** | **24.0x / 70.4x less CPU** | `116.0` -> **`9.0 MiB`** |
| `log --oneline -S <rare>` (5 hits) | `706.9 ms` / `660.1 ms` | `627.6 ms` / `589.0 ms` | **`21.2 ms` / `7.88 ms`** | **33.4x / 83.7x less CPU** | **29.6x / 74.7x less CPU** | `115.9` -> **`9.0 MiB`** |
| `log --oneline -S 'q7'` (2-byte needle) | `867.6 ms` / `792.0 ms` | `808.6 ms` / `681.2 ms` | **`27.9 ms` / `11.72 ms`** | **31.2x / 67.6x less CPU** | **29.0x / 58.1x less CPU** | `116.1` -> **`16.2 MiB`** |
| `log --oneline -S 'q7x'` (3-byte needle) | `847.4 ms` / `770.2 ms` | `775.9 ms` / `686.1 ms` | **`44.1 ms` / `20.37 ms`** | **19.2x / 37.8x less CPU** | **17.6x / 33.7x less CPU** | `116.2` -> **`16.8 MiB`** |
| `log --oneline -G '<regex>'` (10 hits) | `1192.2 ms` / `1048.7 ms` | `1096.4 ms` / `972.3 ms` | **`30.6 ms` / `12.39 ms`** | **38.9x / 84.6x less CPU** | **35.8x / 78.4x less CPU** | `117.1` -> **`15.5 MiB`** |
| `log --oneline -S <tok> -- crates/mod_2` | `439.2 ms` / `370.3 ms` | `340.0 ms` / `262.7 ms` | **`22.1 ms` / `9.05 ms`** | **19.8x / 40.9x less CPU** | **15.4x / 29.0x less CPU** | `107.5` -> **`9.0 MiB`** |
| `log -p -S <medium>` (166 full patches) | `854.9 ms` / `675.5 ms` | `651.6 ms` / `590.3 ms` | **`22.4 ms` / `8.23 ms`+** | **38.1x faster wall** | **29.0x faster wall** | bounded `<= 8` workers |
| `log -p -S <medium> \| head -n 5` (pipe) | `873.6 ms` / `692.9 ms` | `780.3 ms` / `594.1 ms` | **`50.8 ms` / `10.37 ms`** | **17.2x / 66.8x less CPU** | **15.4x / 57.3x less CPU** | progressive 20-OID lead |

*(Note: `hyperfine` direct CLI timing on warm 0-hit / rare `-S` measures `3.7 to 9.5 ms` wall time; the table above uses identical Python `fork`+`pipe`+`wait4` harnesses across all three columns so wall and kernel `rusage` CPU accounting are strictly apples-to-apples.)*

---

## 2. Real-World Repositories (`ZenGrep` 2,395 Commits, 6,076-Commit Parallel `-p` Repo, & 1,640-Commit Heavy Repo)

| Workload | Stock `git 2.56.1` | `zgit 0.1.1` (`ZGITIDX1 v36`) | Speedup | Peak RSS (`git` -> `zgit`) |
| :--- | ---: | ---: | ---: | ---: |
| `ZenGrep`: `log --oneline -S <missing_symbol>` (0 hits) | `141.6 ms` | **`4.2 ms`** | **33.7x faster** | `84.2 MiB` -> **`6.8 MiB` (12.3x less)** |
| `ZenGrep`: `log --oneline -G 'never_exists_[0-9]+'` (0 hits) | `322.2 ms` | **`3.8 ms`** | **84.8x faster** | `84.6 MiB` -> **`11.2 MiB` (7.6x less)** |
| `ZenGrep`: `log --oneline -G 'WalkParallel'` (regex hits) | `314.8 ms` | **`65.9 ms`** | **4.8x faster** | `84.6 MiB` -> **`44.1 MiB` (1.9x less)** |
| `ZenGrep`: `log --oneline -S WalkParallel` (7 hits) | `160.7 ms` | **`62.0 ms`** | **2.6x faster** | `84.5 MiB` -> **`43.9 MiB` (1.9x less)** |
| `ZenGrep`: `log -p -S WalkParallel` (full patches) | `178.6 ms` | **`64.9 ms`** | **2.8x faster** | `84.4 MiB` -> **`44.2 MiB` (1.9x less)** |
| 6,076-commit repo: `log -p -S token_mod03_` (30 full patches) | `629.5 ms` | **`52.2 ms`** | **12.1x faster** | bounded adaptive `-p` workers |
| 6,076-commit repo: `log -p -S token_mod02_` (120 full patches) | `664.9 ms` | **`124.2 ms`** | **5.4x faster** | bounded adaptive `-p` workers |
| 6,076-commit repo: `log -p -S token_mod00_` (600 full patches) | `742.5 ms` | **`453.1 ms`** | **1.6x faster** | bounded `64 KiB x 16` pipe channel |
| Heavy repo (`12.76 MiB` `.zgidx`): `log --oneline -G 'never_exists_[0-9]+_zz99'` | `1,417.0 ms` | **`7.9 ms`** | **178.1x faster** | `135.7 MiB` -> **`15.6 MiB` (8.7x less)** |
| Heavy repo (`12.76 MiB` `.zgidx`): `log --oneline -G '\bsandbox_runner\b'` (hits) | `1,510.0 ms` | **`85.0 ms`** | **17.8x faster** | `136.2 MiB` -> **`54.5 MiB` (2.5x less)** |
| Heavy repo (`12.76 MiB` `.zgidx`): `log --oneline -S <missing>` (0 hits) | `514.8 ms` | **`4.3–7.0 ms`** | **74x–120x faster** | `135.9 MiB` -> **`15.7 MiB` (8.6x less)** |
| Heavy repo (`12.76 MiB` `.zgidx`): `log --oneline -S <sym> HEAD~50..HEAD -- src` | `43.0 ms` | **`2.0–2.6 ms`** | **16x–21.5x faster** | `34.0 MiB` -> **`5.3 MiB` (6.4x less)** |
| Heavy repo cold build (`zgit --rebuild-index`, 2-layer split `CGPH` + `MIDX`) | — | **`436.0 ms`** | `< 1` query payback | **`76.1 MiB` Peak RSS** |

---

## 3. How `zgit` Compares to Existing Alternatives

| Tool / Approach | Whole-Repo `-S` / `-G` | Path-Scoped `-S <sym> -- <path>` | 2B / 3B `-S` Needles | Byte-Identical `git` Output | Zero `.git/` Writes & Zero Daemon |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Stock `git`** | `1x` (diffs all commits) | `1x` (walks trees) | `1x` | Baseline | Yes |
| **Tuned `git` (`commit-graph --changed-paths` `BDAT`)** | `~1.1x` (no content index) | `~1.4x` (still diffs all touches to path) | `~1.1x` | Yes | Mutates `.git/objects/info/` |
| **`gitoxide` (`gix`) / `libgit2` CLI tools** | No pickaxe Bloom index | No pickaxe Bloom index | No | Partial CLI coverage | Yes |
| **Zoekt / `ripgrep` / `ZenGrep`** | Indexes `HEAD` tree, not commit diffs | `HEAD` only | `HEAD` only | Different query model | Yes |
| **Sourcegraph Commit Search** | Unindexed linear scan or multi-GB server | Server-hosted | Server-hosted | Web/API format | Requires server stack |
| **`ZenGit` (`zgit 0.1.1`)** | **38x–85x less CPU (`29x–78x` vs Tuned)** | **29x less CPU than Tuned `git` `BDAT`** | **38x–68x less CPU** | **100% (`git` renders hits)** | **Yes (`~1.7 MiB` binary)** |

---

## 4. Non-History `git` Overhead & Headless Agent Protection

- **Zero-overhead interactive TTY & sub-millisecond ODB plumbing:** Interactive terminal commands on non-accelerated routes hand off directly via `execvp` on Unix with zero extra resident process, while read-only `rev-parse`, `cat-file -e/-t/-s/-p`, `ls-tree`, `show -s`/`<rev>:<path>`, `merge-base`, `for-each-ref`, and `branch/tag --contains` answer directly from memory-mapped ODB/ref tables without spawning `git`.
- **Orphaned full-pipe hang recovery (Unix):** A detached non-TTY `git log -p` whose parent agent died on a wedged pipe is reaped cleanly (`ZGIT_ORPHAN_STALL_SECS`, default `30s`; `<25 ms` when the read end is already closed).
- **Linearizable storm coalescing (`ZGITFLT8`, Unix headless pipes):** Concurrent headless `git status`, `git ls-files`, `git grep`, and working-tree or commit-pair `git diff` bursts execute stock `git` once per linearizable batch (`started_mono >= arrival_mono`) across a 1,024-slot `0600` lock table and replay authenticated output zero-copy to every concurrent follower.

---

## Reproducing Locally

```bash
# Built-in differential & latency check on any repository:
zgit -C /path/to/repo --bench
zgit -C /path/to/repo --verify log --oneline -S your_symbol_here
```
