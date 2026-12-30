# Security Policy

## Threat Model & Safety Boundaries

`ZenGit` (`zgit`) sits on `PATH` ahead of stock `git` for developers and autonomous coding agents. Security and repository safety take priority over speed:

- **Read-only `.git` invariant:** `zgit` never creates, modifies, or deletes files inside `.git/`. All index, singleflight, and worktree sidecar state lives under user-private `${XDG_CACHE_HOME:-~/.cache}/zgit/v1` (or `%LOCALAPPDATA%\zgit\v1` on Windows, with automatic per-UID subdirectory isolation when `ZGIT_CACHE_DIR` points to a directory owned by another user) with `0700` directory permissions on dedicated cache directories and `0600` file permissions.
- **Refusal of shared `/tmp`, `/var/tmp`, and `/dev/shm` caches:** `zgit` refuses cache paths resolving into `/tmp`, `/private/tmp`, `/var/tmp`, `/dev/shm`, or `/run/shm`, and `scripts/install.sh` refuses volatile RAM tmpfs prefixes (`/tmp`, `/dev/shm`, `/run/shm`), preventing symlink and shared-tmpfs pre-creation attacks on multi-user hosts.
- **Keyed cache authentication (`zgit.key`):** `ZGITIDX1` (`v40`), `.zgmeta` (`ZGITMET2`), `.zgwalk` (`ZGITWLK5`), `quiet-setups`, `rename-warns`, `stock-git-bins`, and singleflight (`ZGITFLT8`) files authenticate headers, index tables (`core_tag`), and `4 KiB` OS-page-aligned Bloom bitset blocks (`words_tag` + per-page 8-lane NH-SipHash-2-4 tags) using a `0600` user-owned exact 32-byte (256-bit) OS CSPRNG secret (`zgit.key` from `/dev/urandom` on Unix and `BCryptGenRandom` on Windows). Cache readers and GC routines open files with `O_NOFOLLOW | O_NONBLOCK` on Unix, publish new keys via non-clobbering atomic hardlinks, heal drifted `0700`/`0600` permissions via descriptor `fchmod`, and verify file ownership (`st_uid == geteuid()`) before trusting cached offsets. Any unauthenticated or corrupted cache block is discarded and self-healed or falls back cleanly to stock `git`.
- **Repository ownership, config, & extension enforcement:** In-process shortcuts and zero-hit fast exits enforce same-owner worktree checks (`st_uid == geteuid()`, `SUDO_UID` under `euid == 0`, and `GIT_TEST_ASSUME_DIFFERENT_OWNER` on Unix; `git config` `safe.directory` repository-trust verification on Windows), bare-repo rules (`safe.bareRepository`), repository extension allowlists (`extensions.*`), 5-hop `objects/info/alternates` existence and nesting limits, external `core.attributesFile` / `.gitattributes` / `.mailmap` stamps, `refs/notes/*` and `refs/replace/*` safety, and strict Git 2.56-compatible `.git/config` + `packed-refs` validation — deferring directly to stock `git` whenever `safe.directory`, `trace2`, custom pager subcommands, or descriptor errors could alter behavior.
- **Bounded packfile, MIDX, & loose-object decoding:** Pack delta chains cap depth (`2,048`), `MIDX` pack fanout counts (`65,536` with strict `PNAM` traversal rejection), single decompressed object size (`64 MiB` checked before inflating — marking oversize or damaged historical objects saturated without aborting index builds), and cumulative delta-chain bytes (`128 MiB`) so crafted `.pack`, `.midx`, or loose inputs cannot trigger unbounded memory growth or path traversal.
- **Zero network access & allowlist-redacted opt-in local counters:** `zgit` opens no network sockets and transmits nothing. Opt-in `zgit --stats` (`~/.cache/zgit/v1/stats.bin`, `0600` on Unix, off by default) records only local atomic route/latency counters, hashes repository basenames into anonymous `repo#<hex>` tokens, and uses finite subcommand and flag allowlists so `-c` config values, `-S`/`-G`/`-I`/`-e`/`-f`/`-m`/`-F`/`-x`/`-X`/`--grep`/`--author`/`--committer`/`--message` arguments, attached short-flag payloads, unknown flags, and path/folder names are never written to disk.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/PedroACFerreira/ZenGit/security/advisories/new) on `PedroACFerreira/ZenGit` rather than opening a public issue. Include reproduction steps and the output of `zgit --zgit-version`. You can expect an initial response within 72 hours.
