//! Opt-in, zero-network, lock-free local usage telemetry (`~/.cache/zgit/v1/stats.bin`).
//!
//! Off by default: when `stats.bin` is absent, recording is a single failed `open` (`ENOENT`, ~1 µs)
//! with zero disk writes. When enabled (`zgit --stats --enable`), a fixed `32 KiB` `0600` `MAP_SHARED`
//! table tracks atomic route/subcommand/latency counters plus a 128-slot seqlock ring of sanitized
//! notable invocations (redacting search strings, `-c` config values, and path literals).

use std::{
    env,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering, fence},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use memmap2::MmapRaw;

use crate::{
    auth::{cache_secret_for_file, siphash24_keyed},
    sys::{
        atomic_replace_file, cache_root_dir, create_private_dir_all, le_i32, le_u16, le_u32,
        le_u64, open_private_ro, open_private_temp,
    },
};

const STATS_MAGIC: &[u8; 8] = b"ZGITSTS1";
const STATS_VERSION: u32 = 1;
const STATS_FILE_LEN: usize = 32_768;
const COUNTERS_OFF: usize = 64;
const NUM_COUNTERS: usize = 64;
const CURSOR_OFF: usize = 576;
const RING_OFF: usize = 640;
const RING_SLOTS: usize = 128;
const SLOT_BYTES: usize = 192;

// Counter indices (`0..64`)
pub const CNT_TOTAL: usize = 0;
pub const CNT_DIRECT_EXEC: usize = 1;
pub const CNT_FAST_PLUMBING: usize = 2;
pub const CNT_ACCEL_LOG: usize = 3;
pub const CNT_ZERO_HIT_FAST: usize = 4;
pub const CNT_SF_LEADER: usize = 5;
pub const CNT_SF_FOLLOWER: usize = 6;
pub const CNT_GUARDED_RO: usize = 7;
pub const CNT_GUARDED_FALLBACK: usize = 8;
pub const CNT_ORPHAN_REAPED: usize = 9;
pub const CNT_BYPASS: usize = 10;

pub const CNT_SUB_STATUS: usize = 16;
pub const CNT_SUB_DIFF: usize = 17;
pub const CNT_SUB_LOG: usize = 18;
pub const CNT_SUB_REV_PARSE: usize = 19;
pub const CNT_SUB_SHOW: usize = 20;
pub const CNT_SUB_BLAME: usize = 21;
pub const CNT_SUB_GREP: usize = 22;
pub const CNT_SUB_REFS: usize = 23;
pub const CNT_SUB_REMOTE_NET: usize = 24;
pub const CNT_SUB_WRITE: usize = 25;
pub const CNT_SUB_OTHER: usize = 26;

pub const CNT_LOG_PICKAXE: usize = 32;
pub const CNT_LOG_GREP_AUTHOR: usize = 33;
pub const CNT_LOG_PATH_ONLY: usize = 34;
pub const CNT_LOG_LINE_L: usize = 35;
pub const CNT_LOG_PLAIN: usize = 36;
pub const CNT_STATUS_PORCELAIN: usize = 37;

pub const CNT_ACCEL_TIMED: usize = 44;
pub const CNT_ACCEL_WALL_US: usize = 45;
pub const CNT_GUARDED_TIMED: usize = 46;
pub const CNT_GUARDED_WALL_US: usize = 47;
pub const CNT_LAT_LT_5MS: usize = 48;
pub const CNT_LAT_5_50MS: usize = 49;
pub const CNT_LAT_50_250MS: usize = 50;
pub const CNT_LAT_250_1000MS: usize = 51;
pub const CNT_LAT_GE_1S: usize = 52;

pub const ROUTE_DIRECT_EXEC: u16 = 1;
pub const ROUTE_FAST_PLUMBING: u16 = 2;
pub const ROUTE_ACCEL_LOG: u16 = 3;
pub const ROUTE_ZERO_HIT_FAST: u16 = 4;
pub const ROUTE_SF_LEADER: u16 = 5;
pub const ROUTE_SF_FOLLOWER: u16 = 6;
pub const ROUTE_GUARDED_RO: u16 = 7;
pub const ROUTE_GUARDED_FALLBACK: u16 = 8;
pub const ROUTE_ORPHAN_REAPED: u16 = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatsAction {
    Show { json: bool },
    Enable,
    Disable,
    Reset,
}

struct SharedStats {
    mmap: MmapRaw,
}

static ACTIVE_STATS: OnceLock<Option<SharedStats>> = OnceLock::new();
static ALREADY_RECORDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn stats_file_path() -> Option<PathBuf> {
    Some(cache_root_dir()?.join("stats.bin"))
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn open_stats_file_options(writable: bool) -> OpenOptions {
    let mut opts = OpenOptions::new();
    opts.read(true).write(writable);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    opts
}

fn open_active_stats() -> Option<SharedStats> {
    if std::env::var_os("ZGIT_NO_STATS").is_some() {
        return None;
    }
    let path = stats_file_path()?;
    let file = open_stats_file_options(true).open(&path).ok()?;
    let meta = file.metadata().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if !meta.is_file() || meta.uid() != crate::sys::euid() {
            return None;
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    if meta.len() != STATS_FILE_LEN as u64 {
        return None;
    }
    let mmap = MmapRaw::map_raw(&file).ok()?;
    if mmap.len() != STATS_FILE_LEN {
        return None;
    }
    let w0 = unsafe { &*(mmap.as_mut_ptr() as *const AtomicU64) }
        .load(Ordering::Relaxed)
        .to_le_bytes();
    let w1 = unsafe { &*(mmap.as_mut_ptr().add(8) as *const AtomicU64) }
        .load(Ordering::Relaxed)
        .to_le_bytes();
    if &w0 != STATS_MAGIC || u32::from_le_bytes([w1[0], w1[1], w1[2], w1[3]]) != STATS_VERSION {
        return None;
    }
    Some(SharedStats { mmap })
}

#[inline]
fn stats_handle() -> Option<&'static SharedStats> {
    ACTIVE_STATS.get_or_init(open_active_stats).as_ref()
}

impl SharedStats {
    #[inline]
    fn counter(&self, idx: usize) -> &AtomicU64 {
        assert!(idx < NUM_COUNTERS);
        let off = COUNTERS_OFF + idx * 8;
        unsafe { &*(self.mmap.as_mut_ptr().add(off) as *const AtomicU64) }
    }

    #[inline]
    fn cursor(&self) -> &AtomicU64 {
        unsafe { &*(self.mmap.as_mut_ptr().add(CURSOR_OFF) as *const AtomicU64) }
    }

    #[inline]
    fn bump(&self, idx: usize) {
        self.counter(idx).fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn add(&self, idx: usize, val: u64) {
        self.counter(idx).fetch_add(val, Ordering::Relaxed);
    }

    fn push_event(
        &self,
        route_kind: u16,
        dur_us: u64,
        exit_code: i32,
        repo: &[u8],
        summary: &[u8],
    ) {
        let ts = now_epoch_secs();
        let ts32 = ts as u32;
        let ticket = self
            .cursor()
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let slot = (ticket as usize) & (RING_SLOTS - 1);
        let base = unsafe { self.mmap.as_mut_ptr().add(RING_OFF + slot * SLOT_BYTES) };
        let seq_atom = unsafe { &*(base as *const AtomicU64) };
        let cur = seq_atom.load(Ordering::Acquire);
        if (cur & 1) != 0 {
            let lock_ts32 = (cur >> 32) as u32;
            if ts32.wrapping_sub(lock_ts32) < 60 {
                return;
            }
        }
        let seq30 = ((ticket as u32) & 0x3fff_ffff).max(1);
        let odd = ((ts32 as u64) << 32) | ((seq30 as u64) << 1) | 1;
        if seq_atom
            .compare_exchange(cur, odd, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }

        const REPO_OFF: usize = 24;
        const REPO_CAP: usize = 32;
        const SUMM_OFF: usize = REPO_OFF + REPO_CAP;
        const SUMM_CAP: usize = 128;
        const _: () = assert!(SUMM_OFF + SUMM_CAP <= SLOT_BYTES - 8);

        let mut payload = [0u8; SLOT_BYTES - 8];
        let rlen = repo.len().min(REPO_CAP);
        let slen = summary.len().min(SUMM_CAP);
        payload[0..8].copy_from_slice(&ts.to_le_bytes());
        payload[8..16].copy_from_slice(&dur_us.to_le_bytes());
        payload[16..20].copy_from_slice(&exit_code.to_le_bytes());
        payload[20..22].copy_from_slice(&route_kind.to_le_bytes());
        payload[22] = rlen as u8;
        payload[23] = slen as u8;
        payload[REPO_OFF..REPO_OFF + rlen].copy_from_slice(&repo[..rlen]);
        payload[SUMM_OFF..SUMM_OFF + slen].copy_from_slice(&summary[..slen]);

        let words = (SLOT_BYTES - 8) / 8;
        for w in 0..words {
            let word = le_u64(&payload, w * 8);
            let dst = unsafe { &*(base.add(8 + w * 8) as *const AtomicU64) };
            dst.store(word, Ordering::Relaxed);
        }
        let _ = seq_atom.compare_exchange(
            odd,
            odd.wrapping_add(1),
            Ordering::Release,
            Ordering::Relaxed,
        );
    }
}

pub struct ParsedShape {
    pub sub_counter: usize,
    pub log_counter: Option<usize>,
    pub is_status_porcelain: bool,
    hint_name: Option<Vec<u8>>,
    pub summary: [u8; 128],
    pub summary_len: usize,
}

impl ParsedShape {
    fn anonymized_repo_label(&self) -> ([u8; 32], usize) {
        let mut repo_name = [0u8; 32];
        let mut repo_len = 0usize;
        if let Some(ref nb) = self.hint_name
            && !nb.is_empty()
            && let Some(sp) = stats_file_path()
            && let Some(secret) = cache_secret_for_file(&sp)
        {
            let mut domain_in = Vec::with_capacity(11 + nb.len());
            domain_in.extend_from_slice(b"stats-repo:");
            domain_in.extend_from_slice(nb);
            let h = siphash24_keyed(&secret, &domain_in);
            let anon = format!("repo#{:012x}", h & 0xffff_ffff_ffff);
            let ab = anon.as_bytes();
            repo_len = ab.len().min(32);
            repo_name[..repo_len].copy_from_slice(&ab[..repo_len]);
        }
        (repo_name, repo_len)
    }
}

fn push_tok(buf: &mut [u8; 128], len: &mut usize, tok: &[u8]) {
    if *len > 0 && *len < 127 {
        buf[*len] = b' ';
        *len += 1;
    }
    let avail = 128usize.saturating_sub(*len);
    let n = tok.len().min(avail);
    buf[*len..*len + n].copy_from_slice(&tok[..n]);
    *len += n;
}

pub fn classify_and_sanitize_args(args: &[OsString]) -> ParsedShape {
    let mut cwd_hint: Option<&[u8]> = None;
    let mut i = 0usize;
    while i < args.len() {
        let b = args[i].as_encoded_bytes();
        if !b.starts_with(b"-") || b == b"-" {
            break;
        }
        if matches!(
            b,
            b"-C" | b"-c" | b"--git-dir" | b"--work-tree" | b"--namespace" | b"--config-env"
        ) {
            if b == b"-C" {
                cwd_hint = args.get(i + 1).map(|s| s.as_encoded_bytes());
            }
            i += 2;
        } else {
            if let Some(rest) = b.strip_prefix(b"-C").filter(|r| !r.is_empty()) {
                cwd_hint = Some(rest);
            }
            i += 1;
        }
    }

    let hint_name = cwd_hint
        .map(|b| unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(b) })
        .and_then(|os| std::path::Path::new(os).file_name())
        .map(|n| n.as_encoded_bytes().to_vec())
        .or_else(|| {
            env::current_dir()
                .ok()
                .and_then(|d| d.file_name().map(|n| n.as_encoded_bytes().to_vec()))
        })
        .filter(|b| !b.is_empty());

    let sub = args.get(i).map(|s| s.as_encoded_bytes()).unwrap_or(b"");
    let sub_counter = match sub {
        b"status" => CNT_SUB_STATUS,
        b"diff" | b"diff-tree" | b"diff-index" | b"diff-files" | b"range-diff" => CNT_SUB_DIFF,
        b"log" | b"shortlog" | b"whatchanged" | b"last-modified" => CNT_SUB_LOG,
        b"rev-parse" | b"rev-list" | b"merge-base" | b"describe" | b"symbolic-ref"
        | b"name-rev" => CNT_SUB_REV_PARSE,
        b"show" | b"cat-file" | b"ls-tree" | b"ls-files" => CNT_SUB_SHOW,
        b"blame" | b"annotate" => CNT_SUB_BLAME,
        b"grep" => CNT_SUB_GREP,
        b"branch" | b"tag" | b"for-each-ref" | b"show-ref" | b"refs" => CNT_SUB_REFS,
        b"fetch" | b"pull" | b"push" | b"ls-remote" | b"clone" => CNT_SUB_REMOTE_NET,
        b"commit" | b"add" | b"rm" | b"mv" | b"reset" | b"checkout" | b"switch" | b"restore"
        | b"merge" | b"rebase" | b"cherry-pick" | b"stash" | b"clean" | b"gc" | b"repack" => {
            CNT_SUB_WRITE
        }
        _ => CNT_SUB_OTHER,
    };

    let mut summary = [0u8; 128];
    let mut summary_len = 0usize;
    if is_allowed_subcmd_name(sub) {
        push_tok(&mut summary, &mut summary_len, sub);
    } else if sub.is_empty() {
        push_tok(&mut summary, &mut summary_len, b"<git>");
    } else {
        push_tok(&mut summary, &mut summary_len, b"<other>");
    }

    let mut has_pickaxe = false;
    let mut has_grep_or_author = false;
    let mut has_line_l = false;
    let mut has_dashdash_paths = false;
    let mut is_status_porcelain = false;

    let mut k = (i + 1).min(args.len());
    let mut pos_count = 0usize;
    while k < args.len() {
        let b = args[k].as_encoded_bytes();
        if b == b"--" {
            let n_paths = args.len().saturating_sub(k + 1);
            if n_paths > 0 {
                has_dashdash_paths = true;
                let lbl = format!("-- <{n_paths}p>");
                push_tok(&mut summary, &mut summary_len, lbl.as_bytes());
            } else {
                push_tok(&mut summary, &mut summary_len, b"--");
            }
            break;
        }
        if matches!(b, b"-S" | b"-G") {
            has_pickaxe = true;
            let n = args
                .get(k + 1)
                .map(|v| v.as_encoded_bytes().len())
                .unwrap_or(0);
            let lbl = format!("{}<{n}B>", if b == b"-S" { "-S" } else { "-G" });
            push_tok(&mut summary, &mut summary_len, lbl.as_bytes());
            k += 2;
            continue;
        }
        if (b.starts_with(b"-S") || b.starts_with(b"-G")) && b.len() > 2 {
            has_pickaxe = true;
            let pfx = if b[1] == b'S' { "-S" } else { "-G" };
            let lbl = format!("{pfx}<{}B>", b.len() - 2);
            push_tok(&mut summary, &mut summary_len, lbl.as_bytes());
            k += 1;
            continue;
        }
        if matches!(
            b,
            b"--grep" | b"--author" | b"--committer" | b"--grep-reflog"
        ) {
            has_grep_or_author = true;
            push_tok(&mut summary, &mut summary_len, b);
            k += 2;
            continue;
        }
        if b.starts_with(b"--grep=")
            || b.starts_with(b"--author=")
            || b.starts_with(b"--committer=")
            || b.starts_with(b"--grep-reflog=")
        {
            has_grep_or_author = true;
            let eq = b.iter().position(|&c| c == b'=').unwrap_or(b.len());
            push_tok(&mut summary, &mut summary_len, &b[..eq]);
            k += 1;
            continue;
        }
        if b == b"-L" || b.starts_with(b"-L") {
            has_line_l = true;
            push_tok(&mut summary, &mut summary_len, b"-L");
            k += if b == b"-L" { 2 } else { 1 };
            continue;
        }
        if b == b"-F" {
            push_tok(&mut summary, &mut summary_len, b);
            k += if matches!(sub, b"log" | b"rev-list" | b"shortlog" | b"grep") {
                1
            } else {
                2
            };
            continue;
        }
        if b == b"-m" {
            push_tok(&mut summary, &mut summary_len, b);
            k += if matches!(
                sub,
                b"log" | b"rev-list" | b"shortlog" | b"diff-tree" | b"show" | b"whatchanged"
            ) {
                1
            } else {
                2
            };
            continue;
        }
        if matches!(
            b,
            b"--branches" | b"--tags" | b"--remotes" | b"--notes" | b"--pretty"
        ) {
            push_tok(&mut summary, &mut summary_len, b);
            k += 1;
            continue;
        }
        if matches!(
            b,
            b"-e"
                | b"-f"
                | b"-O"
                | b"-I"
                | b"-x"
                | b"-X"
                | b"--message"
                | b"--file"
                | b"--reuse-message"
                | b"--reedit-message"
                | b"--fixup"
                | b"--squash"
                | b"--trailer"
                | b"--open-files-in-pager"
                | b"--ignore-matching-lines"
                | b"--exclude"
                | b"--exclude-from"
                | b"--exclude-per-directory"
                | b"--exclude-hidden"
                | b"--find-object"
                | b"--output"
                | b"--glob"
                | b"--decorate-refs"
                | b"--decorate-refs-exclude"
                | b"--format"
        ) {
            push_tok(&mut summary, &mut summary_len, b);
            k += 2;
            continue;
        }
        if (b.starts_with(b"-e")
            || b.starts_with(b"-f")
            || b.starts_with(b"-m")
            || b.starts_with(b"-F")
            || b.starts_with(b"-O")
            || b.starts_with(b"-I")
            || b.starts_with(b"-x")
            || b.starts_with(b"-X"))
            && b.len() > 2
        {
            push_tok(&mut summary, &mut summary_len, &b[..2]);
            k += 1;
            continue;
        }
        if sub == b"grep"
            && b.len() > 2
            && b[1] != b'-'
            && matches!(b.last(), Some(b'e' | b'f'))
            && b[1..b.len() - 1].iter().all(|c| {
                matches!(
                    c,
                    b'i' | b'n'
                        | b'r'
                        | b'F'
                        | b'E'
                        | b'G'
                        | b'P'
                        | b'w'
                        | b'v'
                        | b'l'
                        | b'L'
                        | b'c'
                        | b'h'
                        | b'H'
                        | b'I'
                        | b'z'
                )
            })
        {
            push_tok(
                &mut summary,
                &mut summary_len,
                if b.last() == Some(&b'e') {
                    b"-e"
                } else {
                    b"-f"
                },
            );
            k += 2;
            continue;
        }
        if matches!(
            b,
            b"-n"
                | b"--max-count"
                | b"--skip"
                | b"-U"
                | b"--since"
                | b"--since-as-filter"
                | b"--after"
                | b"--until"
                | b"--before"
                | b"--max-age"
                | b"--min-age"
                | b"--diff-filter"
                | b"--date"
                | b"--encoding"
        ) {
            push_tok(&mut summary, &mut summary_len, b);
            k += 2;
            continue;
        }
        if sub == b"status"
            && (b == b"-s"
                || b == b"--short"
                || b == b"--porcelain"
                || b.starts_with(b"--porcelain=")
                || (b.len() >= 2
                    && b[0] == b'-'
                    && b[1] != b'-'
                    && b[1..].contains(&b's')
                    && b[1..].iter().all(|c| matches!(c, b's' | b'b' | b'z'))))
        {
            is_status_porcelain = true;
        }
        if b.starts_with(b"--") {
            let eq = b.iter().position(|&c| c == b'=');
            let name = eq.map(|e| &b[2..e]).unwrap_or(&b[2..]);
            if is_allowed_long_flag(name) {
                let flag_head = eq.map(|e| &b[..=e]).unwrap_or(b);
                push_tok(&mut summary, &mut summary_len, flag_head);
            } else {
                push_tok(
                    &mut summary,
                    &mut summary_len,
                    if eq.is_some() {
                        b"--<opt>="
                    } else {
                        b"--<opt>"
                    },
                );
            }
        } else if b.starts_with(b"-") {
            if b.len() > 1 && b[1..].iter().all(u8::is_ascii_digit) {
                push_tok(&mut summary, &mut summary_len, b"-n");
            } else if (b.starts_with(b"-n") || b.starts_with(b"-U"))
                && b.len() > 2
                && b[2..].iter().all(u8::is_ascii_digit)
            {
                push_tok(&mut summary, &mut summary_len, &b[..2]);
            } else if (b.len() == 2 && b[1].is_ascii_alphanumeric())
                || matches!(
                    b,
                    b"-sb"
                        | b"-bs"
                        | b"-sbn"
                        | b"-rn"
                        | b"-nr"
                        | b"-in"
                        | b"-ni"
                        | b"-rin"
                        | b"-rni"
                        | b"-irn"
                        | b"-sn"
                        | b"-ns"
                        | b"-sne"
                        | b"-snc"
                        | b"-stat"
                        | b"-vv"
                )
            {
                push_tok(&mut summary, &mut summary_len, b);
            } else if b.len() > 2 && b[1].is_ascii_alphabetic() {
                // Never emit arbitrary attached short-flag payloads (`-ISecret`, `-x*.pem`, `-neSecret`).
                push_tok(&mut summary, &mut summary_len, &b[..2]);
            } else {
                push_tok(&mut summary, &mut summary_len, b"<-f>");
            }
        } else {
            pos_count += 1;
        }
        k += 1;
    }
    if pos_count > 0 {
        let lbl = format!("<{pos_count}a>");
        push_tok(&mut summary, &mut summary_len, lbl.as_bytes());
    }

    let log_counter = (sub == b"log").then_some(if has_pickaxe {
        CNT_LOG_PICKAXE
    } else if has_line_l {
        CNT_LOG_LINE_L
    } else if has_grep_or_author {
        CNT_LOG_GREP_AUTHOR
    } else if has_dashdash_paths {
        CNT_LOG_PATH_ONLY
    } else {
        CNT_LOG_PLAIN
    });

    ParsedShape {
        sub_counter,
        log_counter,
        is_status_porcelain,
        hint_name,
        summary,
        summary_len,
    }
}

fn is_allowed_subcmd_name(sub: &[u8]) -> bool {
    matches!(
        sub,
        b"status"
            | b"diff"
            | b"diff-tree"
            | b"diff-index"
            | b"diff-files"
            | b"range-diff"
            | b"log"
            | b"shortlog"
            | b"whatchanged"
            | b"last-modified"
            | b"rev-parse"
            | b"rev-list"
            | b"merge-base"
            | b"describe"
            | b"symbolic-ref"
            | b"name-rev"
            | b"show"
            | b"cat-file"
            | b"ls-tree"
            | b"ls-files"
            | b"blame"
            | b"annotate"
            | b"grep"
            | b"branch"
            | b"tag"
            | b"for-each-ref"
            | b"show-ref"
            | b"refs"
            | b"reflog"
            | b"worktree"
            | b"submodule"
            | b"config"
            | b"cherry"
            | b"verify-commit"
            | b"verify-tag"
            | b"fetch"
            | b"pull"
            | b"push"
            | b"ls-remote"
            | b"clone"
            | b"remote"
            | b"commit"
            | b"add"
            | b"rm"
            | b"mv"
            | b"reset"
            | b"checkout"
            | b"switch"
            | b"restore"
            | b"merge"
            | b"rebase"
            | b"cherry-pick"
            | b"revert"
            | b"stash"
            | b"clean"
            | b"gc"
            | b"repack"
            | b"maintenance"
            | b"commit-graph"
            | b"multi-pack-index"
            | b"init"
            | b"bisect"
            | b"notes"
            | b"am"
            | b"apply"
            | b"format-patch"
            | b"archive"
            | b"bundle"
            | b"fsck"
            | b"prune"
            | b"version"
            | b"help"
    )
}

fn is_allowed_long_flag(name: &[u8]) -> bool {
    matches!(
        name,
        b"all"
            | b"oneline"
            | b"graph"
            | b"stat"
            | b"numstat"
            | b"shortstat"
            | b"name-only"
            | b"name-status"
            | b"raw"
            | b"patch"
            | b"no-patch"
            | b"summary"
            | b"merges"
            | b"no-merges"
            | b"first-parent"
            | b"reverse"
            | b"follow"
            | b"count"
            | b"header"
            | b"timestamp"
            | b"topo-order"
            | b"date-order"
            | b"author-date-order"
            | b"ancestry-path"
            | b"boundary"
            | b"left-right"
            | b"cherry-pick"
            | b"cherry-mark"
            | b"full-history"
            | b"simplify-merges"
            | b"simplify-by-decoration"
            | b"dense"
            | b"sparse"
            | b"no-walk"
            | b"do-walk"
            | b"stdin"
            | b"not"
            | b"invert-grep"
            | b"regexp-ignore-case"
            | b"basic-regexp"
            | b"extended-regexp"
            | b"fixed-strings"
            | b"perl-regexp"
            | b"pickaxe-regex"
            | b"pickaxe-all"
            | b"find-renames"
            | b"no-renames"
            | b"find-copies"
            | b"find-copies-harder"
            | b"full-index"
            | b"binary"
            | b"abbrev"
            | b"no-abbrev"
            | b"abbrev-commit"
            | b"no-abbrev-commit"
            | b"abbrev-ref"
            | b"symbolic-full-name"
            | b"verify"
            | b"quiet"
            | b"short"
            | b"porcelain"
            | b"long"
            | b"branch"
            | b"untracked-files"
            | b"ignored"
            | b"ignore-submodules"
            | b"cached"
            | b"staged"
            | b"others"
            | b"deleted"
            | b"modified"
            | b"exclude-standard"
            | b"deduplicate"
            | b"full-name"
            | b"full-tree"
            | b"show-toplevel"
            | b"show-prefix"
            | b"show-cdup"
            | b"git-dir"
            | b"git-common-dir"
            | b"is-inside-work-tree"
            | b"is-inside-git-dir"
            | b"is-bare-repository"
            | b"is-shallow-repository"
            | b"show-current"
            | b"contains"
            | b"no-contains"
            | b"merged"
            | b"no-merged"
            | b"points-at"
            | b"sort"
            | b"color"
            | b"no-color"
            | b"decorate"
            | b"no-decorate"
            | b"ext-diff"
            | b"no-ext-diff"
            | b"textconv"
            | b"no-textconv"
            | b"use-mailmap"
            | b"no-use-mailmap"
            | b"mailmap"
            | b"no-mailmap"
            | b"show-signature"
            | b"no-show-signature"
            | b"line-number"
            | b"files-with-matches"
            | b"files-without-match"
            | b"word-regexp"
            | b"ignore-case"
            | b"untracked"
            | b"no-index"
            | b"recurse-submodules"
            | b"is-ancestor"
            | b"fork-point"
            | b"independent"
            | b"octopus"
            | b"batch"
            | b"batch-check"
            | b"batch-all-objects"
            | b"unordered"
            | b"tags"
            | b"heads"
            | b"dereference"
            | b"list"
            | b"global"
            | b"local"
            | b"system"
            | b"worktree"
            | b"includes"
            | b"null"
            | b"dry-run"
            | b"force"
            | b"force-with-lease"
            | b"amend"
            | b"no-edit"
            | b"signoff"
            | b"gpg-sign"
            | b"no-gpg-sign"
            | b"no-verify"
            | b"ff-only"
            | b"no-ff"
            | b"autostash"
            | b"Continue"
            | b"continue"
            | b"abort"
            | b"quit"
            | b"hard"
            | b"soft"
            | b"mixed"
            | b"reachable"
            | b"changed-paths"
            | b"version"
            | b"help"
    )
}

/// Records an immediate `execvp` handoff (`DirectExec`, `fast-plumbing`, or `ZGIT_BYPASS`).
#[inline]
pub fn record_exec_handoff(args: &[OsString], route_counter: usize, route_kind: u16) {
    if ALREADY_RECORDED.swap(true, Ordering::Relaxed) {
        return;
    }
    let Some(st) = stats_handle() else { return };
    let sh = classify_and_sanitize_args(args);
    st.bump(CNT_TOTAL);
    st.bump(route_counter);
    st.bump(sh.sub_counter);
    if let Some(lc) = sh.log_counter {
        st.bump(lc);
    }
    if sh.is_status_porcelain {
        st.bump(CNT_STATUS_PORCELAIN);
    }
    if sh.sub_counter == CNT_SUB_LOG && route_kind != ROUTE_FAST_PLUMBING {
        let (repo_name, repo_len) = sh.anonymized_repo_label();
        st.push_event(
            route_kind,
            0,
            0,
            &repo_name[..repo_len],
            &sh.summary[..sh.summary_len],
        );
    }
}

/// Ensures any internal `direct_exec_git` fast-handoff (e.g. TTY or `/dev/null` stdout inside
/// `run_git_supervised`) still records its exact subcommand and route before `execvp`.
#[inline]
pub fn ensure_recorded_before_exec(fallback_args: &[OsString]) {
    if ALREADY_RECORDED.load(Ordering::Relaxed) || stats_handle().is_none() {
        return;
    }
    let orig: Vec<OsString> = env::args_os().skip(1).collect();
    let args = if orig.is_empty() {
        fallback_args
    } else {
        orig.as_slice()
    };
    let sh = classify_and_sanitize_args(args);
    let prior_rk = crate::tools::get_recorded_route_kind();
    let (cnt, rk) = if matches!(prior_rk, ROUTE_ACCEL_LOG | ROUTE_ZERO_HIT_FAST) {
        (CNT_ACCEL_LOG, prior_rk)
    } else if sh.sub_counter == CNT_SUB_LOG {
        (CNT_GUARDED_FALLBACK, ROUTE_GUARDED_FALLBACK)
    } else {
        (CNT_DIRECT_EXEC, ROUTE_DIRECT_EXEC)
    };
    record_exec_handoff(args, cnt, rk);
}

/// Records a completed non-`execvp` invocation with wall-clock duration and exit code.
pub fn record_completed(
    args: &[OsString],
    route_counter: usize,
    route_kind: u16,
    dur_us: u64,
    exit_code: i32,
) {
    if ALREADY_RECORDED.swap(true, Ordering::Relaxed) {
        return;
    }
    let Some(st) = stats_handle() else { return };
    let sh = classify_and_sanitize_args(args);
    st.bump(CNT_TOTAL);
    st.bump(route_counter);
    st.bump(sh.sub_counter);
    if let Some(lc) = sh.log_counter {
        st.bump(lc);
    }
    if sh.is_status_porcelain {
        st.bump(CNT_STATUS_PORCELAIN);
    }
    if matches!(route_counter, CNT_ACCEL_LOG | CNT_ZERO_HIT_FAST) {
        st.bump(CNT_ACCEL_TIMED);
        st.add(CNT_ACCEL_WALL_US, dur_us);
    } else {
        st.bump(CNT_GUARDED_TIMED);
        st.add(CNT_GUARDED_WALL_US, dur_us);
    }
    let bucket = if dur_us < 5_000 {
        CNT_LAT_LT_5MS
    } else if dur_us < 50_000 {
        CNT_LAT_5_50MS
    } else if dur_us < 250_000 {
        CNT_LAT_50_250MS
    } else if dur_us < 1_000_000 {
        CNT_LAT_250_1000MS
    } else {
        CNT_LAT_GE_1S
    };
    st.bump(bucket);

    let notable = dur_us >= 50_000
        || matches!(
            route_kind,
            ROUTE_ACCEL_LOG | ROUTE_ZERO_HIT_FAST | ROUTE_SF_FOLLOWER | ROUTE_ORPHAN_REAPED
        )
        || (route_kind == ROUTE_GUARDED_FALLBACK && (dur_us >= 10_000 || exit_code != 0));
    if notable {
        let (repo_name, repo_len) = sh.anonymized_repo_label();
        st.push_event(
            route_kind,
            dur_us,
            exit_code,
            &repo_name[..repo_len],
            &sh.summary[..sh.summary_len],
        );
    }
}

#[cfg(unix)]
pub fn record_orphan_reap() {
    let Some(st) = stats_handle() else { return };
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let sh = classify_and_sanitize_args(&args);
    let (repo_name, repo_len) = sh.anonymized_repo_label();
    st.bump(CNT_ORPHAN_REAPED);
    st.push_event(
        ROUTE_ORPHAN_REAPED,
        0,
        143,
        &repo_name[..repo_len],
        &sh.summary[..sh.summary_len],
    );
}

fn has_valid_stats_file(path: &Path) -> bool {
    let Some(mut f) = open_private_ro(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else { return false };
    if meta.len() != STATS_FILE_LEN as u64 {
        return false;
    }
    let mut hdr = [0u8; 12];
    std::io::Read::read_exact(&mut f, &mut hdr).is_ok()
        && &hdr[0..8] == STATS_MAGIC
        && le_u32(&hdr, 8) == STATS_VERSION
}

fn init_fresh_stats_file(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        create_private_dir_all(parent)?;
    }
    let (mut f, tmp) = open_private_temp(path, "stats")?;
    let mut buf = vec![0u8; STATS_FILE_LEN];
    buf[0..8].copy_from_slice(STATS_MAGIC);
    buf[8..12].copy_from_slice(&STATS_VERSION.to_le_bytes());
    buf[16..24].copy_from_slice(&now_epoch_secs().to_le_bytes());
    if let Err(e) = f.write_all(&buf).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    if let Err(e) = atomic_replace_file(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn route_label(kind: u16) -> &'static str {
    match kind {
        ROUTE_DIRECT_EXEC => "direct-exec",
        ROUTE_FAST_PLUMBING => "fast-plumbing",
        ROUTE_ACCEL_LOG => "accelerated-log",
        ROUTE_ZERO_HIT_FAST => "zero-hit-fast",
        ROUTE_SF_LEADER => "singleflight-leader",
        ROUTE_SF_FOLLOWER => "singleflight-coalesced",
        ROUTE_GUARDED_RO => "guarded-readonly",
        ROUTE_GUARDED_FALLBACK => "log-fallback",
        ROUTE_ORPHAN_REAPED => "orphan-reaped",
        _ => "other",
    }
}

pub fn run_stats_cli(action: StatsAction) -> i32 {
    let Some(path) = stats_file_path() else {
        let _ = writeln!(
            std::io::stderr(),
            "zgit: cannot resolve private cache directory for stats"
        );
        return 1;
    };
    match action {
        StatsAction::Enable | StatsAction::Reset => {
            if matches!(action, StatsAction::Enable) && has_valid_stats_file(&path) {
                let _ = writeln!(
                    std::io::stdout(),
                    "zgit local stats already enabled at {} (0600, local-only, zero network)",
                    path.display()
                );
                return 0;
            }
            if let Err(e) = init_fresh_stats_file(&path) {
                let _ = writeln!(
                    std::io::stderr(),
                    "zgit: failed to initialize {}: {e}",
                    path.display()
                );
                return 1;
            }
            let verb = if matches!(action, StatsAction::Enable) {
                "enabled"
            } else {
                "reset"
            };
            let _ = writeln!(
                std::io::stdout(),
                "zgit local stats {verb} at {} (32 KiB fixed mmap, 0600, zero network)",
                path.display()
            );
            0
        }
        StatsAction::Disable => match fs::remove_file(&path) {
            Ok(()) => {
                let _ = writeln!(
                    std::io::stdout(),
                    "zgit local stats disabled and removed ({})",
                    path.display()
                );
                0
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let _ = writeln!(
                    std::io::stdout(),
                    "zgit local stats disabled ({})",
                    path.display()
                );
                0
            }
            Err(e) => {
                #[cfg(windows)]
                {
                    let retired = path.with_extension(format!("bin.retire.{}", std::process::id()));
                    if fs::rename(&path, &retired).is_ok() {
                        let _ = fs::remove_file(&retired);
                        let _ = writeln!(
                            std::io::stdout(),
                            "zgit local stats disabled and retired ({})",
                            path.display()
                        );
                        return 0;
                    }
                }
                let _ = writeln!(
                    std::io::stderr(),
                    "zgit: failed to remove {}: {e}",
                    path.display()
                );
                1
            }
        },
        StatsAction::Show { json } => {
            if !path.exists() {
                if json {
                    let _ = writeln!(std::io::stdout(), "{{\"enabled\":false}}");
                } else {
                    let _ = writeln!(
                        std::io::stdout(),
                        "zgit local stats: disabled (off by default)\n  run `zgit --stats --enable` to record local-only usage metrics in {}",
                        path.display()
                    );
                }
                return 0;
            }
            enum StatsBacking {
                Shared(MmapRaw),
                Snapshot(Vec<u64>),
            }
            impl StatsBacking {
                #[inline]
                fn len_bytes(&self) -> usize {
                    match self {
                        Self::Shared(m) => m.len(),
                        Self::Snapshot(w) => w.len() * 8,
                    }
                }
                #[inline]
                fn load_u64(&self, byte_off: usize, ord: Ordering) -> u64 {
                    debug_assert!((byte_off & 7) == 0 && byte_off + 8 <= STATS_FILE_LEN);
                    match self {
                        Self::Shared(m) => {
                            unsafe { &*(m.as_mut_ptr().add(byte_off) as *const AtomicU64) }
                                .load(ord)
                        }
                        Self::Snapshot(w) => w[byte_off / 8],
                    }
                }
            }
            let backing = if let Ok(file) = open_stats_file_options(true).open(&path) {
                let Ok(meta) = file.metadata() else { return 1 };
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if !meta.is_file() || meta.uid() != crate::sys::euid() {
                        let _ = writeln!(
                            std::io::stderr(),
                            "zgit: stats file owner mismatch or untrusted handle; refusing to read"
                        );
                        return 1;
                    }
                }
                if meta.len() != STATS_FILE_LEN as u64 {
                    let _ = writeln!(
                        std::io::stderr(),
                        "zgit: invalid stats file (run `zgit --stats --reset`)"
                    );
                    return 1;
                }
                let Ok(mmap) = MmapRaw::map_raw(&file) else {
                    return 1;
                };
                StatsBacking::Shared(mmap)
            } else {
                let Some(mut file) = open_private_ro(&path) else {
                    let _ = writeln!(
                        std::io::stderr(),
                        "zgit: stats file owner mismatch or untrusted handle; refusing to read"
                    );
                    return 1;
                };
                if !file
                    .metadata()
                    .is_ok_and(|m| m.len() == STATS_FILE_LEN as u64)
                {
                    let _ = writeln!(
                        std::io::stderr(),
                        "zgit: invalid stats file (run `zgit --stats --reset`)"
                    );
                    return 1;
                }
                let mut raw = vec![0u8; STATS_FILE_LEN];
                if std::io::Read::read_exact(&mut file, &mut raw).is_err() {
                    let _ = writeln!(
                        std::io::stderr(),
                        "zgit: invalid stats file (run `zgit --stats --reset`)"
                    );
                    return 1;
                }
                let words: Vec<u64> = raw
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .copied()
                    .map(u64::from_le_bytes)
                    .collect();
                StatsBacking::Snapshot(words)
            };
            let base_len = backing.len_bytes();
            let hdr_w0 = if base_len == STATS_FILE_LEN {
                backing.load_u64(0, Ordering::Relaxed).to_le_bytes()
            } else {
                [0u8; 8]
            };
            let hdr_w1 = if base_len == STATS_FILE_LEN {
                backing.load_u64(8, Ordering::Relaxed).to_le_bytes()
            } else {
                [0u8; 8]
            };
            if base_len != STATS_FILE_LEN
                || &hdr_w0 != STATS_MAGIC
                || u32::from_le_bytes([hdr_w1[0], hdr_w1[1], hdr_w1[2], hdr_w1[3]]) != STATS_VERSION
            {
                let _ = writeln!(
                    std::io::stderr(),
                    "zgit: invalid stats file (run `zgit --stats --reset`)"
                );
                return 1;
            }
            let since_s = backing.load_u64(16, Ordering::Relaxed);
            let age_s = now_epoch_secs().saturating_sub(since_s);
            let rd =
                |idx: usize| -> u64 { backing.load_u64(COUNTERS_OFF + idx * 8, Ordering::Relaxed) };

            let mut events = Vec::new();
            for slot in 0..RING_SLOTS {
                let base = RING_OFF + slot * SLOT_BYTES;
                let s1 = backing.load_u64(base, Ordering::Acquire);
                if s1 == 0 || (s1 & 1) != 0 {
                    continue;
                }
                let mut payload = [0u8; SLOT_BYTES - 8];
                let words = (SLOT_BYTES - 8) / 8;
                for w in 0..words {
                    let word = backing.load_u64(base + 8 + w * 8, Ordering::Relaxed);
                    payload[w * 8..w * 8 + 8].copy_from_slice(&word.to_le_bytes());
                }
                fence(Ordering::Acquire);
                if backing.load_u64(base, Ordering::Relaxed) != s1 {
                    continue;
                }
                let ts = le_u64(&payload, 0);
                let dur_us = le_u64(&payload, 8);
                let code = le_i32(&payload, 16);
                let rkind = le_u16(&payload, 20);
                let rlen = (payload[22] as usize).min(32);
                let slen = (payload[23] as usize).min(128);
                let repo = String::from_utf8_lossy(&payload[24..24 + rlen]).into_owned();
                let summ = String::from_utf8_lossy(&payload[56..56 + slen]).into_owned();
                // Sort by `(ts, s1)` so both pre-existing per-slot sequence slots and global ticket
                // sequence slots order chronologically.
                events.push(((ts, s1), ts, dur_us, code, rkind, repo, summ));
            }
            events.sort_by_key(|e| e.0);

            if json {
                let ac = rd(CNT_ACCEL_TIMED);
                let gc = rd(CNT_GUARDED_TIMED);
                let accel_avg_ms = if ac > 0 {
                    (rd(CNT_ACCEL_WALL_US) as f64 / 1000.0) / ac as f64
                } else {
                    0.0
                };
                let guarded_avg_ms = if gc > 0 {
                    (rd(CNT_GUARDED_WALL_US) as f64 / 1000.0) / gc as f64
                } else {
                    0.0
                };
                let mut ev_json = String::from("[");
                for (idx, (_, ts, dur_us, code, rkind, repo, summ)) in
                    events.iter().rev().take(32).enumerate()
                {
                    if idx > 0 {
                        ev_json.push(',');
                    }
                    use std::fmt::Write as _;
                    let _ = write!(
                        ev_json,
                        "{{\"ts\":{},\"dur_us\":{},\"exit_code\":{},\"route\":\"{}\",\"repo\":\"{}\",\"summary\":\"{}\"}}",
                        ts,
                        dur_us,
                        code,
                        json_escape_str(route_label(*rkind)),
                        json_escape_str(repo),
                        json_escape_str(summ),
                    );
                }
                ev_json.push(']');
                let _ = writeln!(
                    std::io::stdout(),
                    "{{\"enabled\":true,\"uptime_secs\":{age_s},\"total\":{0},\"total_calls\":{0},\"routes\":{{\"direct_exec\":{1},\"fast_plumbing\":{2},\"accelerated_log\":{3},\"zero_hit_fast\":{4},\"singleflight_leader\":{5},\"singleflight_coalesced\":{6},\"guarded_readonly\":{7},\"log_fallback\":{8},\"orphan_reaped\":{9},\"bypass\":{10}}},\"subcommands\":{{\"status\":{11},\"status_porcelain\":{12},\"diff\":{13},\"log\":{14},\"rev_parse\":{15},\"show\":{16},\"blame\":{17},\"grep\":{18},\"refs\":{19},\"remote\":{20},\"write\":{21},\"other\":{22}}},\"log_shapes\":{{\"pickaxe\":{23},\"grep_author\":{24},\"path_only\":{25},\"line_L\":{26},\"plain\":{27}}},\"latency\":{{\"accel_timed\":{ac},\"accel_avg_ms\":{accel_avg_ms:.3},\"guarded_timed\":{gc},\"guarded_avg_ms\":{guarded_avg_ms:.3},\"lt_5ms\":{28},\"ms_5_50\":{29},\"ms_50_250\":{30},\"ms_250_1000\":{31},\"ge_1s\":{32}}},\"recent_events\":{ev_json}}}",
                    rd(CNT_TOTAL),
                    rd(CNT_DIRECT_EXEC),
                    rd(CNT_FAST_PLUMBING),
                    rd(CNT_ACCEL_LOG),
                    rd(CNT_ZERO_HIT_FAST),
                    rd(CNT_SF_LEADER),
                    rd(CNT_SF_FOLLOWER),
                    rd(CNT_GUARDED_RO),
                    rd(CNT_GUARDED_FALLBACK),
                    rd(CNT_ORPHAN_REAPED),
                    rd(CNT_BYPASS),
                    rd(CNT_SUB_STATUS),
                    rd(CNT_STATUS_PORCELAIN),
                    rd(CNT_SUB_DIFF),
                    rd(CNT_SUB_LOG),
                    rd(CNT_SUB_REV_PARSE),
                    rd(CNT_SUB_SHOW),
                    rd(CNT_SUB_BLAME),
                    rd(CNT_SUB_GREP),
                    rd(CNT_SUB_REFS),
                    rd(CNT_SUB_REMOTE_NET),
                    rd(CNT_SUB_WRITE),
                    rd(CNT_SUB_OTHER),
                    rd(CNT_LOG_PICKAXE),
                    rd(CNT_LOG_GREP_AUTHOR),
                    rd(CNT_LOG_PATH_ONLY),
                    rd(CNT_LOG_LINE_L),
                    rd(CNT_LOG_PLAIN),
                    rd(CNT_LAT_LT_5MS),
                    rd(CNT_LAT_5_50MS),
                    rd(CNT_LAT_50_250MS),
                    rd(CNT_LAT_250_1000MS),
                    rd(CNT_LAT_GE_1S),
                );
                return 0;
            }

            let mut out = std::io::stdout().lock();
            let _ = writeln!(
                out,
                "zgit local usage telemetry (window: {}m {}s, file: {})",
                age_s / 60,
                age_s % 60,
                path.display()
            );
            let _ = writeln!(out, "  total git calls      : {}", rd(CNT_TOTAL));
            let _ = writeln!(
                out,
                "  routes               : accel-log={} (0-hit-fast={}) | sf-leader={} sf-coalesced={} | guarded-ro={} | log-fallback={} | fast-plumb={} | direct-exec={} | orphan-reaps={}",
                rd(CNT_ACCEL_LOG) + rd(CNT_ZERO_HIT_FAST),
                rd(CNT_ZERO_HIT_FAST),
                rd(CNT_SF_LEADER),
                rd(CNT_SF_FOLLOWER),
                rd(CNT_GUARDED_RO),
                rd(CNT_GUARDED_FALLBACK),
                rd(CNT_FAST_PLUMBING),
                rd(CNT_DIRECT_EXEC),
                rd(CNT_ORPHAN_REAPED),
            );
            let _ = writeln!(
                out,
                "  subcommands          : status={} (porcelain={}) | rev-parse={} | diff={} | log={} | show={} | refs={} | blame={} | grep={} | write={} | net={} | other={}",
                rd(CNT_SUB_STATUS),
                rd(CNT_STATUS_PORCELAIN),
                rd(CNT_SUB_REV_PARSE),
                rd(CNT_SUB_DIFF),
                rd(CNT_SUB_LOG),
                rd(CNT_SUB_SHOW),
                rd(CNT_SUB_REFS),
                rd(CNT_SUB_BLAME),
                rd(CNT_SUB_GREP),
                rd(CNT_SUB_WRITE),
                rd(CNT_SUB_REMOTE_NET),
                rd(CNT_SUB_OTHER),
            );
            let _ = writeln!(
                out,
                "  git log shapes       : -S/-G={} | --grep/--author={} | -- <path>={} | -L={} | plain={}",
                rd(CNT_LOG_PICKAXE),
                rd(CNT_LOG_GREP_AUTHOR),
                rd(CNT_LOG_PATH_ONLY),
                rd(CNT_LOG_LINE_L),
                rd(CNT_LOG_PLAIN),
            );
            let ac = rd(CNT_ACCEL_TIMED);
            let gc = rd(CNT_GUARDED_TIMED);
            let _ = writeln!(
                out,
                "  observed latency     : accel avg {:.2} ms ({ac} calls) | guarded avg {:.2} ms ({gc} calls) | <5ms={} 5-50ms={} 50-250ms={} 250ms-1s={} >=1s={}",
                if ac > 0 {
                    (rd(CNT_ACCEL_WALL_US) as f64 / 1000.0) / ac as f64
                } else {
                    0.0
                },
                if gc > 0 {
                    (rd(CNT_GUARDED_WALL_US) as f64 / 1000.0) / gc as f64
                } else {
                    0.0
                },
                rd(CNT_LAT_LT_5MS),
                rd(CNT_LAT_5_50MS),
                rd(CNT_LAT_50_250MS),
                rd(CNT_LAT_250_1000MS),
                rd(CNT_LAT_GE_1S),
            );
            if !events.is_empty() {
                let _ = writeln!(
                    out,
                    "  recent notable calls (last {}):",
                    events.len().min(16)
                );
                for (_, _, dur_us, code, rkind, repo, summ) in events.iter().rev().take(16) {
                    let rdisp = if repo.is_empty() { "-" } else { repo.as_str() };
                    if *dur_us == 0 && *rkind != ROUTE_ORPHAN_REAPED {
                        let _ = writeln!(
                            out,
                            "    [{:<22}]     execvp  rc={:<3}  {:<18}  {}",
                            route_label(*rkind),
                            code,
                            rdisp,
                            summ
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "    [{:<22}] {:>7.2} ms  rc={:<3}  {:<18}  {}",
                            route_label(*rkind),
                            *dur_us as f64 / 1000.0,
                            code,
                            rdisp,
                            summ
                        );
                    }
                }
            }
            0
        }
    }
}

pub(crate) fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}
