# ZenGit Benchmarks, CPU Accounting, & Competitor Comparison

All Section 1 public open-source measurements below were recorded directly on the release `zgit 0.1.4` binary (`~1.8 MiB` stripped LTO `gnu` / static `musl`, `ZGITIDX1 v38`) against **Stock `git 2.56.1`** on an AMD Ryzen 9 9950X3D (Fedora Linux `x86_64`, NVMe Btrfs). Section 2 reports the controlled 25,000- and 50,000-commit CPU-accounting and monorepo reference tables (including **Fully-Tuned `git`** with `repack -ad --write-bitmap-index --write-midx` + `commit-graph write --reachable --changed-paths` `BDAT` filters), verified byte-for-byte on `zgit 0.1.4`.

Every accelerated query was verified byte-for-byte (`stdout`, `stderr`, and exit code) via `zgit --verify`, and total CPU time (`ru_utime + ru_stime` summed across `zgit` and all waited child processes via Linux `wait4`) was measured alongside wall-clock latency and Peak RSS.

---

## 1. Public Open-Source Repositories (`hyperfine -N`, Warm Index)

Measured directly on unmodified upstream clones of [`facebook/pyrefly`](https://github.com/facebook/pyrefly) (`20,043` commits, `2.95 s` cold index build — roughly one unindexed `-S` search and `3.0×` faster than a single `-G`), [`biomejs/biome`](https://github.com/biomejs/biome) (`12,046` commits, 535 merges), and [`quickwit-oss/tantivy`](https://github.com/quickwit-oss/tantivy) (`3,950` commits, 368 merges):

| Repository & Query | Stock `git 2.56.1` | `zgit 0.1.4` (`ZGITIDX1 v38`) | Speedup | Peak RSS (`git` -> `zgit`) |
| :--- | ---: | ---: | ---: | ---: |
| `facebook/pyrefly`: `log --oneline -S <missing_symbol>` (0 hits) | `2,836.0 ms` | **`9.8 ms`** | **290× faster** | `278.8 MiB` -> **`88.1 MiB` (3.2× less)** |
| `facebook/pyrefly`: `log --oneline -S LegacyTypeParameterLookup` (rare) | `2,772.0 ms` | **`174.0 ms`** | **15.9× faster** | `281.2 MiB` -> **`137.5 MiB` (2.0× less)** |
| `facebook/pyrefly`: `log --oneline -G 'TypeInfo::.*arc'` (regex diff) | `8,793.0 ms` | **`587.0 ms`** | **15.0× faster** | `279.0 MiB` -> **`144.2 MiB` (1.9× less)** |
| `facebook/pyrefly`: `log --oneline -S TypeInfo` (ubiquitous core type) | `4,388.0 ms` | **`402.0 ms`** | **10.9× faster** | `282.2 MiB` -> **`148.1 MiB` (1.9× less)** |
| `biomejs/biome`: `log --oneline -S <missing_symbol>` (0 hits) | `17.36 s` | **`0.46 s`** | **37.6× faster** | `546.7 MiB` -> **`109.5 MiB` (5.0× less)** |
| `biomejs/biome`: `log --oneline -G 'BiomeDiagnostic.*severity'` | `31.94 s` | **`4.79 s`** | **6.7× faster** | `533.1 MiB` -> **`390.0 MiB` (1.4× less)** |
| `biomejs/biome`: `log --oneline -S JsSyntaxNode` (core AST type) | `18.19 s` | **`4.54 s`** | **4.0× faster** | `549.5 MiB` -> **`299.1 MiB` (1.8× less)** |
| `quickwit-oss/tantivy`: `log --oneline -S <missing_symbol>` (0 hits) | `431.6 ms` | **`2.7 ms`** | **161× faster** | `123.9 MiB` -> **`15.5 MiB` (8.0× less)** |
| `quickwit-oss/tantivy`: `log --oneline -S TantivyError` | `458.0 ms` | **`59.0 ms`** | **7.8× faster** | `125.1 MiB` -> **`34.2 MiB` (3.7× less)** |
| `quickwit-oss/tantivy`: `log --oneline -S TopDocs` | `524.0 ms` | **`79.0 ms`** | **6.6× faster** | `124.5 MiB` -> **`44.3 MiB` (2.8× less)** |
| `ZenGrep` (`2,395` commits): `log --oneline -S <missing_symbol>` | `141.6 ms` | **`4.2 ms`** | **33.7× faster** | `84.2 MiB` -> **`6.8 MiB` (12.3× less)** |
| `ZenGrep` (`2,395` commits): `log -p -S WalkParallel` (7 patches) | `178.6 ms` | **`64.9 ms`** | **2.8× faster** | `84.4 MiB` -> **`44.2 MiB` (1.9× less)** |

---

## 2. 25,000-Commit & 50,000-Commit Head-to-Head: Wall Time, Total CPU (`user + sys`), & Peak RSS

- **Index footprint (`ZGITIDX1 v38`):** `~190–265 B/commit` outside `.git/` (`~/.cache/zgit/v1` on Unix, `%LOCALAPPDATA%\zgit\v1` on Windows), packing 7-domain Bloom filters (diff junctions, 2B/3B lines, 4-gram file/dir paths, commit metadata trigrams, and `--diff-filter` status markers), a `16 B/commit` 30-bit generation-number DAG table, and lazy `4 KiB` NH-SipHash-2-4 page authentication tags.
- **Cold index build (`zgit --rebuild-index` + background idle auto-warmer):**
  - **25,131-commit single-pack repo (`hyperfine` 20-run CLI):** **`257.5 ms` cold build (`85.4 MiB` Peak RSS, `2.64 MiB` `.zgidx`)**; warm `-S <missing>` runs in **`3.7 ms`** vs `658.7 ms` (**177× faster**); `-S <rare>` runs in **`7.8 ms`** vs `642.6 ms` (**82× faster**); `-G 'sym_035[0-3]_005'` runs in **`31.1 ms`** vs `907.0 ms` (**29× faster**).
  - **50,000-commit multi-package monorepo:** **`186–218 ms` cold build (`78.6 MiB` Peak RSS, `9.2–9.9 MiB` `.zgidx`)**.

### 25,000-Commit CPU Accounting (`wait4` `ru_utime + ru_stime` vs Tuned `git` `BDAT`+`MIDX`)

| Workload (25,000 commits) | Stock `git` (Wall / CPU) | Tuned `git` `BDAT`+`MIDX` (Wall / CPU) | `zgit 0.1.4` (Wall / CPU) | vs Stock (Wall / CPU) | vs Tuned (Wall / CPU) | Peak RSS (`git` -> `zgit`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `log --oneline -S <missing>` (0 hits) | `733.0 ms` / `667.0 ms` | `627.8 ms` / `588.5 ms` | **`26.2 ms` / `8.36 ms`** (`3.7 ms` CLI) | **28.0× / 79.8× less CPU** | **24.0× / 70.4× less CPU** | `116.0 MiB` -> **`9.0 MiB`** |
| `log --oneline -S <rare>` (5 hits) | `706.9 ms` / `660.1 ms` | `627.6 ms` / `589.0 ms` | **`21.2 ms` / `7.88 ms`** | **33.4× / 83.7× less CPU** | **29.6× / 74.7× less CPU** | `115.9 MiB` -> **`9.0 MiB`** |
| `log --oneline -S 'q7'` (2-byte needle) | `867.6 ms` / `792.0 ms` | `808.6 ms` / `681.2 ms` | **`27.9 ms` / `11.72 ms`** | **31.2× / 67.6× less CPU** | **29.0× / 58.1× less CPU** | `116.1 MiB` -> **`16.2 MiB`** |
| `log --oneline -S 'q7x'` (3-byte needle) | `847.4 ms` / `770.2 ms` | `775.9 ms` / `686.1 ms` | **`44.1 ms` / `20.37 ms`** | **19.2× / 37.8× less CPU** | **17.6× / 33.7× less CPU** | `116.2 MiB` -> **`16.8 MiB`** |
| `log --oneline -G '<regex>'` (10 hits) | `1192.2 ms` / `1048.7 ms` | `1096.4 ms` / `972.3 ms` | **`30.6 ms` / `12.39 ms`** | **38.9× / 84.6× less CPU** | **35.8× / 78.4× less CPU** | `117.1 MiB` -> **`15.5 MiB`** |
| `log --oneline -S <tok> -- crates/mod_2` | `439.2 ms` / `370.3 ms` | `340.0 ms` / `262.7 ms` | **`22.1 ms` / `9.05 ms`** | **19.8× / 40.9× less CPU** | **15.4× / 29.0× less CPU** | `107.5 MiB` -> **`9.0 MiB`** |
| `log -p -S <medium>` (166 full patches) | `854.9 ms` / `675.5 ms` | `651.6 ms` / `590.3 ms` | **`22.4 ms` / `8.23 ms`** (pruning) | **38.1× faster wall** | **29.0× faster wall** | bounded `<= 8` workers |
| `log -p -S <medium> \| head -n 5` (pipe) | `873.6 ms` / `692.9 ms` | `780.3 ms` / `594.1 ms` | **`50.8 ms` / `10.37 ms`** | **17.2× / 66.8× less CPU** | **15.4× / 57.3× less CPU** | progressive 20-OID lead |

*(Note: `wait4` CPU harness wall times include ~`18 ms` of wrapper measurement overhead; direct `hyperfine -N` CLI latency on the same 25k-commit index is `3.7 ms` on 0-hit `-S` and `7.8 ms` on rare `-S`. On a 6,076-commit multi-file repo with large patches, bounded parallel `-p` streaming cuts `log -p -S` with 28 patches from `59.9 ms` to **`9.9 ms` (`6.1×`)** and 64 patches from `69.1 ms` to **`15.3 ms` (`4.5×`)**.)*

### 50,000-Commit Monorepo Subcommand Matrix

| Query (50,000 commits) | Stock `git 2.56.1` | `zgit 0.1.4` | Speedup |
| :--- | ---: | ---: | ---: |
| `log --oneline -S <missing>` (0 hits) | `441.4 ms` (`103.6 MiB`) | **`4.36 ms` (`10.5 MiB`)** | **101.3× (9.9× less RAM)** |
| `log -P -G '<regex>'` (PCRE2 diff search) | `854.0 ms` | **`10.2 ms`** | **83.7×** |
| `log -S <sym> --grep=WIP --invert-grep` | `451.8 ms` | **`8.1 ms`** | **56.1×** |
| `log --grep=<tok> -- <path>` | `248.5 ms` | **`5.6 ms`** | **44.2×** |
| `log --diff-filter=D` / `--diff-filter=R --name-status` | `162.3 ms` / `158.0 ms` | **`5.0 ms` / `5.7 ms`** | **32.8× / 27.7×** |
| `log --author=<rare> --grep=WIP --invert-grep` | `116.0 ms` | **`5.3 ms`** | **21.9×** |
| `rev-list --count --grep=<tok> HEAD` / `shortlog -sne --grep=<tok>` | `103.1 ms` / `111.8 ms` | **`4.9 ms` / `6.1 ms`** | **21.1× / 18.4×** |
| `rev-list --count HEAD -- <path>` / `shortlog -sne HEAD -- <path>` | `108.5 ms` / `102.8 ms` | **`8.4 ms` / `9.0 ms`** | **12.8× / 11.4×** |
| `log --follow -S <sym> -- <file>` | `108.1 ms` | **`10.2 ms`** | **10.6×** |
| `tag --contains` (2,000 packed tags) / historical `grep <pat> <20 tags>` | `39.5 ms` / `85.0 ms` | **`4.4 ms` / `11.1 ms`** | **8.9× / 7.7×** |
| `rev-list --count v005..HEAD` / `merge-base v005 HEAD` | `9.9 ms` / `7.7 ms` | **`2.2 ms` / `2.2 ms`** | **4.5× / 3.5×** |
| Untouched-chain `blame HEAD -- <file>` / `log -L :<func>:<file>` (vs `BDAT`) | `25.7–29.0 ms` | **`10.2–10.4 ms`** | **2.5×–2.8×** |

---

## 3. How `zgit` Compares to Existing Alternatives

| Tool / Approach | Whole-Repo `-S` / `-G` | Path-Scoped `-S <sym> -- <path>` | 2B / 3B `-S` Needles | Byte-Identical `git` Output | Zero `.git/` Writes & Zero Daemon |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Stock `git`** | `1×` (diffs all commits) | `1×` (walks trees) | `1×` | Baseline | Yes |
| **Tuned `git` (`commit-graph --changed-paths` `BDAT`)** | `~1.1×` (no content index) | `~1.4×` (diffs all touches to path) | `~1.1×` | Yes | Mutates `.git/objects/info/` |
| **`gitoxide` (`gix`) / `libgit2` CLI tools** | No pickaxe Bloom index | No pickaxe Bloom index | No | Partial CLI coverage | Yes |
| **Zoekt / `ripgrep` / `ZenGrep`** | Indexes `HEAD` tree, not commit diffs | `HEAD` only | `HEAD` only | Different query model | Yes |
| **Sourcegraph Commit Search** | Unindexed scan or multi-GB server | Server-hosted | Server-hosted | Web/API format | Requires server stack |
| **`ZenGit` (`zgit 0.1.4`)** | **38×–85× less CPU (`29×–78×` vs Tuned)** | **29× less CPU than Tuned `git` `BDAT`** | **38×–68× less CPU** | **100% (`git` renders hits)** | **Yes (`~1.8 MiB` binary)** |

---

## 4. Non-History Overhead & Headless Agent Protection

- **Zero-overhead interactive TTY & sub-millisecond ODB plumbing:** Interactive terminal commands on non-accelerated routes hand off directly via `execvp` on Unix with zero extra resident process, while read-only `rev-parse`, `show-ref --verify`, `cat-file`, `ls-tree`, `show`, `diff --name-only|--name-status`, `merge-base`, `for-each-ref`, and `branch/tag --contains|--merged` answer directly from memory-mapped ODB/ref tables.
- **Orphaned full-pipe hang recovery:** Detached non-TTY `git` children whose parent agent died on a stalled pipe are reaped cleanly (`ZGIT_ORPHAN_STALL_SECS`, default `30s`; `<25 ms` when pipes are already closed; Windows Job Objects reap child trees on supervisor exit).
- **Linearizable storm coalescing (`ZGITFLT8`):** Concurrent headless `git status`, `git ls-files`, `git grep`, and working-tree or commit-pair `git diff` bursts share one `git` execution per linearizable batch across a 1,024-slot `0600` lock table.

---

## Reproducing Locally

```bash
zgit -C /path/to/repo --bench
zgit -C /path/to/repo --verify log --oneline -S your_symbol_here
```
