//! Opt-in, zero-network, lock-free local usage telemetry (`~/.cache/zgit/v1/stats.bin`).
//! Off by default (`ENOENT` fast-path); when enabled, uses a `32 KiB` `0600` `MAP_SHARED` table.

use std::{
    env,
    ffi::OsString,
    fmt::Write as _,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering, fence},
    },
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(target_has_atomic = "64")]
use std::{fs::OpenOptions, sync::atomic::AtomicU64};

#[cfg(target_has_atomic = "64")]
use memmap2::MmapRaw;

#[cfg(target_has_atomic = "64")]
use crate::auth::{cache_secret_for_file, mix64, siphash24_keyed};
use crate::sys::{
    atomic_replace_file, cache_root_dir, create_private_dir_all, le_i32, le_u16, le_u64,
    open_private_ro, open_private_temp,
};

const STATS_MAGIC: &[u8; 8] = b"ZGITSTS1";
const STATS_VERSION: u32 = 1;
const STATS_FILE_LEN: usize = 32_768;
const COUNTERS_OFF: usize = 64;
const NUM_COUNTERS: usize = 64;
#[cfg_attr(not(target_has_atomic = "64"), allow(dead_code))]
const CURSOR_OFF: usize = 576;
const RING_OFF: usize = 640;
const RING_SLOTS: usize = 128;
const SLOT_BYTES: usize = 192;
/// Per-process counter shards in the zeroed tail of every v1 file. Totals are `COUNTERS_OFF` plus all shards.
const SHARDS_OFF: usize = 25_600;
const NUM_SHARDS: usize = 14;
const SHARD_STRIDE: usize = 512;
const _: () = assert!(
    RING_OFF + RING_SLOTS * SLOT_BYTES <= SHARDS_OFF
        && SHARD_STRIDE == NUM_COUNTERS * 8
        && SHARDS_OFF + NUM_SHARDS * SHARD_STRIDE == STATS_FILE_LEN
);

#[cfg_attr(not(target_has_atomic = "64"), allow(dead_code))]
pub const CNT_TOTAL: usize = 0;
pub const CNT_DIRECT_EXEC: usize = 1;
pub const CNT_FAST_PLUMBING: usize = 2;
pub const CNT_ACCEL_LOG: usize = 3;
pub const CNT_ZERO_HIT_FAST: usize = 4;
pub const CNT_SF_LEADER: usize = 5;
pub const CNT_SF_FOLLOWER: usize = 6;
pub const CNT_GUARDED_RO: usize = 7;
pub const CNT_GUARDED_FALLBACK: usize = 8;
#[cfg(unix)]
pub const CNT_ORPHAN_REAPED: usize = 9;
pub const CNT_BYPASS: usize = 10;
/// Accelerated plumbing answered in-process: no `git` child was spawned.
pub const CNT_INPROC_PLUMB: usize = 11;
/// Long-lived pipe/protocol sessions (`cat-file --batch`, pack transports) tracked outside per-call latency.
pub const CNT_STREAM_TIMED: usize = 12;
pub const CNT_STREAM_WALL_US: usize = 13;
/// Process user+system CPU microseconds sampled via `getrusage(RUSAGE_SELF)` at exit.
pub const CNT_SELF_CPU_US: usize = 14;
pub const CNT_SELF_CPU_SAMPLES: usize = 15;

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
// Detail counters: each call also counts in its `CNT_SUB_{SHOW,OTHER,WRITE}` family above.
pub const CNT_SUB_CAT_FILE: usize = 27;
pub const CNT_SUB_LS_FILES: usize = 28;
pub const CNT_SUB_CONFIG: usize = 29;
pub const CNT_SUB_WORKTREE: usize = 30;
pub const CNT_SUB_STASH: usize = 31;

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
pub const CNT_INPROC_TIMED: usize = 53;
pub const CNT_INPROC_WALL_US: usize = 54;

pub const ROUTE_DIRECT_EXEC: u16 = 1;
pub const ROUTE_FAST_PLUMBING: u16 = 2;
pub const ROUTE_ACCEL_LOG: u16 = 3;
pub const ROUTE_ZERO_HIT_FAST: u16 = 4;
pub const ROUTE_SF_LEADER: u16 = 5;
pub const ROUTE_SF_FOLLOWER: u16 = 6;
pub const ROUTE_GUARDED_RO: u16 = 7;
pub const ROUTE_GUARDED_FALLBACK: u16 = 8;
pub const ROUTE_ORPHAN_REAPED: u16 = 9;
pub const ROUTE_INPROC_PLUMBING: u16 = 10;
/// Set on a ring event's route when `zgit` `execvp`ed stock `git`, so no duration or exit code was
/// ever observed. Older builds label such events `other`; the file layout is unchanged.
const ROUTE_EXEC_HANDOFF_BIT: u16 = 0x8000;

macro_rules! outln { ($($t:tt)*) => {{ let _ = writeln!(std::io::stdout(), $($t)*); }}; }
macro_rules! errln { ($($t:tt)*) => {{ let _ = writeln!(std::io::stderr(), $($t)*); }}; }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatsAction {
    Show { json: bool },
    Enable,
    Disable,
    Reset,
}

#[cfg(target_has_atomic = "64")]
struct SharedStats {
    mmap: MmapRaw,
    /// Byte offset of this process's counter shard.
    shard_off: usize,
}

#[cfg(not(target_has_atomic = "64"))]
enum SharedStats {}

static ACTIVE_STATS: OnceLock<Option<SharedStats>> = OnceLock::new();
static ALREADY_RECORDED: AtomicBool = AtomicBool::new(false);

#[inline]
fn in_words(tok: &[u8], words: &str) -> bool {
    words.as_bytes().split(u8::is_ascii_whitespace).any(|w| !w.is_empty() && w == tok)
}

#[inline]
fn is_short_combo(b: &[u8], allowed: &[u8]) -> bool {
    b.len() >= 2 && b[0] == b'-' && b[1] != b'-' && b[1..].iter().all(|c| allowed.contains(c))
}

pub fn stats_file_path() -> Option<PathBuf> {
    Some(cache_root_dir()?.join("stats.bin"))
}

fn now_epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[cfg(target_has_atomic = "64")]
fn open_stats_rw(path: &Path, heal_mode: bool) -> Option<(fs::File, MmapRaw)> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if !meta.is_file() || meta.uid() != crate::sys::euid() {
            return None;
        }
        if heal_mode && (meta.permissions().mode() & 0o077) != 0 {
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    let _ = heal_mode;
    if meta.len() != STATS_FILE_LEN as u64 {
        return None;
    }
    let mmap = MmapRaw::map_raw(&file).ok().filter(|m| m.len() == STATS_FILE_LEN)?;
    Some((file, mmap))
}

#[cfg(target_has_atomic = "64")]
fn open_active_stats() -> Option<SharedStats> {
    if env::var_os("ZGIT_NO_STATS").is_some() {
        return None;
    }
    let (_, mmap) = open_stats_rw(&stats_file_path()?, true)?;
    let ptr = mmap.as_mut_ptr();
    let w0 = unsafe { &*(ptr as *const AtomicU64) }.load(Ordering::Relaxed).to_ne_bytes();
    let w1 = unsafe { &*(ptr.add(8) as *const AtomicU64) }.load(Ordering::Relaxed).to_ne_bytes();
    let shard = (mix64(u64::from(std::process::id())) % NUM_SHARDS as u64) as usize;
    let shard_off = SHARDS_OFF + shard * SHARD_STRIDE;
    let ver_ok = u32::from_ne_bytes(w1[0..4].try_into().unwrap()) == STATS_VERSION;
    (&w0 == STATS_MAGIC && ver_ok).then_some(SharedStats { mmap, shard_off })
}

#[cfg(not(target_has_atomic = "64"))]
fn open_active_stats() -> Option<SharedStats> {
    None
}

#[inline]
fn stats_handle() -> Option<&'static SharedStats> {
    ACTIVE_STATS.get_or_init(open_active_stats).as_ref()
}

#[cfg(target_has_atomic = "64")]
impl SharedStats {
    #[inline]
    fn add(&self, idx: usize, val: u64) -> u64 {
        assert!(idx < NUM_COUNTERS);
        let p = unsafe { self.mmap.as_mut_ptr().add(self.shard_off + idx * 8) as *const AtomicU64 };
        unsafe { &*p }.fetch_add(val, Ordering::Relaxed)
    }

    #[inline]
    /// Returns this shard's `route_counter` value from before the bump.
    fn bump_shape(&self, sh: &ParsedShape, route_counter: usize) -> u64 {
        self.add(CNT_TOTAL, 1);
        let prior = self.add(route_counter, 1);
        self.add(sh.sub_counter, 1);
        for c in [sh.detail_counter, sh.log_counter].into_iter().flatten() {
            self.add(c, 1);
        }
        if sh.is_status_porcelain {
            self.add(CNT_STATUS_PORCELAIN, 1);
        }
        prior
    }

    fn push_shape(&self, sh: &ParsedShape, rkind: u16, dur_us: u64, code: i32) {
        let (repo, rlen) = sh.anonymized_repo_label();
        let (repo_s, summary, ts) =
            (&repo[..rlen], &sh.summary[..sh.summary_len], now_epoch_secs());
        let ts32 = ts as u32;
        let cursor = unsafe { &*(self.mmap.as_mut_ptr().add(CURSOR_OFF) as *const AtomicU64) };
        let ticket = cursor.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        let off = RING_OFF + ((ticket as usize) & (RING_SLOTS - 1)) * SLOT_BYTES;
        let base = unsafe { self.mmap.as_mut_ptr().add(off) };
        let seq_atom = unsafe { &*(base as *const AtomicU64) };
        let cur = seq_atom.load(Ordering::Acquire);
        if (cur & 1) != 0 && ts32.wrapping_sub((cur >> 32) as u32) < 60 {
            return;
        }
        let seq30 = ((ticket as u32) & 0x3fff_ffff).max(1) as u64;
        let odd = ((ts32 as u64) << 32) | (seq30 << 1) | 1;
        if seq_atom.compare_exchange(cur, odd, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            return;
        }
        fence(Ordering::Release);

        let mut payload = [0u8; SLOT_BYTES - 8];
        let (rl, sl) = (repo_s.len().min(32), summary.len().min(128));
        payload[0..8].copy_from_slice(&ts.to_le_bytes());
        payload[8..16].copy_from_slice(&dur_us.to_le_bytes());
        payload[16..20].copy_from_slice(&code.to_le_bytes());
        payload[20..22].copy_from_slice(&rkind.to_le_bytes());
        (payload[22], payload[23]) = (rl as u8, sl as u8);
        payload[24..24 + rl].copy_from_slice(&repo_s[..rl]);
        payload[56..56 + sl].copy_from_slice(&summary[..sl]);

        for w in 0..(SLOT_BYTES - 8) / 8 {
            let dst = unsafe { &*(base.add(8 + w * 8) as *const AtomicU64) };
            let word = u64::from_ne_bytes(payload[w * 8..w * 8 + 8].try_into().unwrap());
            dst.store(word, Ordering::Relaxed);
        }
        let _ = seq_atom.compare_exchange(odd, odd + 1, Ordering::Release, Ordering::Relaxed);
    }
}

#[cfg(not(target_has_atomic = "64"))]
impl SharedStats {
    fn add(&self, _idx: usize, _val: u64) -> u64 {
        let _ = ROUTE_EXEC_HANDOFF_BIT;
        match *self {}
    }

    fn bump_shape(&self, _sh: &ParsedShape, _route_counter: usize) -> u64 {
        match *self {}
    }

    fn push_shape(&self, _sh: &ParsedShape, _rkind: u16, _dur_us: u64, _code: i32) {
        match *self {}
    }
}

#[cfg_attr(not(target_has_atomic = "64"), allow(dead_code))]
pub struct ParsedShape {
    pub sub_counter: usize,
    pub detail_counter: Option<usize>,
    pub log_counter: Option<usize>,
    pub is_status_porcelain: bool,
    pub is_streaming: bool,
    hint_from_dash_c: Option<Vec<u8>>,
    hint_needs_cwd: bool,
    pub summary: [u8; 128],
    pub summary_len: usize,
}

#[cfg(target_has_atomic = "64")]
impl ParsedShape {
    fn anonymized_repo_label(&self) -> ([u8; 32], usize) {
        let (mut repo_name, mut repo_len) = ([0u8; 32], 0usize);
        let hint = self.hint_from_dash_c.clone().or_else(|| {
            self.hint_needs_cwd
                .then(|| {
                    env::current_dir().ok()?.file_name().map(|n| n.as_encoded_bytes().to_vec())
                })
                .flatten()
        });
        if let Some(ref nb) = hint
            && !nb.is_empty()
            && let Some(sp) = stats_file_path()
            && let Some(secret) = cache_secret_for_file(&sp)
        {
            let mut din = Vec::with_capacity(11 + nb.len());
            din.extend_from_slice(b"stats-repo:");
            din.extend_from_slice(nb);
            let anon = format!("repo#{:012x}", siphash24_keyed(&secret, &din) & 0xffff_ffff_ffff);
            repo_len = anon.len().min(32);
            repo_name[..repo_len].copy_from_slice(&anon.as_bytes()[..repo_len]);
        }
        (repo_name, repo_len)
    }
}

fn push_tok(buf: &mut [u8; 128], len: &mut usize, tok: &[u8]) {
    if *len > 0 && *len < 127 {
        buf[*len] = b' ';
        *len += 1;
    }
    let n = tok.len().min(128usize.saturating_sub(*len));
    buf[*len..*len + n].copy_from_slice(&tok[..n]);
    *len += n;
}

/// Skips Git's global options, returning the `-C` directory (if any) and the subcommand's index.
fn skip_global_options(args: &[OsString]) -> (Option<&[u8]>, usize) {
    const GLOBAL_2TOK: &str =
        "-C -c --git-dir --work-tree --namespace --config-env --super-prefix --attr-source";
    let (mut cwd_hint, mut i) = (None, 0usize);
    while i < args.len() {
        let b = args[i].as_encoded_bytes();
        if !b.starts_with(b"-") || b == b"-" {
            break;
        }
        if in_words(b, GLOBAL_2TOK) {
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
    (cwd_hint, i)
}

/// Whether the subcommand itself (not a ref, path, or pattern argument) is `log` or `shortlog`.
pub fn is_log_subcommand(args: &[OsString]) -> bool {
    args.get(skip_global_options(args).1)
        .is_some_and(|a| matches!(a.as_encoded_bytes(), b"log" | b"shortlog"))
}

pub fn classify_and_sanitize_args(args: &[OsString]) -> ParsedShape {
    const META_FLAGS: &str = "--grep --author --committer --grep-reflog";
    const WRITE_SUBCMDS: &str = "commit add rm mv reset checkout switch restore merge rebase cherry-pick stash clean gc repack";
    const VALUE_TAKING_FLAGS: &str = "
        -e -f -O -I -x -X --message --file --reuse-message --reedit-message --fixup --squash
        --trailer --open-files-in-pager --ignore-matching-lines --exclude --exclude-from
        --exclude-per-directory --exclude-hidden --find-object --output --glob --decorate-refs
        --decorate-refs-exclude --format -n --max-count --skip -U --since --since-as-filter --after
        --until --before --max-age --min-age --diff-filter --date --encoding
    ";
    const SAFE_COMBINED_SHORT: &str = "-sb -bs -sbn -rn -nr -in -ni -rin -rni -irn -sn -ns -sne -snc -stat -vv -uno -unormal -uall";
    const ALLOWED_SUBCMDS: &str = "
        status diff diff-tree diff-index diff-files range-diff log shortlog whatchanged
        last-modified rev-parse rev-list merge-base describe symbolic-ref name-rev show cat-file
        ls-tree ls-files blame annotate grep branch tag for-each-ref show-ref refs reflog worktree
        submodule config cherry verify-commit verify-tag fetch pull push ls-remote clone remote
        commit add rm mv reset checkout switch restore merge rebase cherry-pick revert stash clean
        gc repack maintenance commit-graph multi-pack-index init bisect notes am apply format-patch
        archive bundle fsck prune version help
    ";
    const ALLOWED_LONG_FLAGS: &str = "
        all oneline graph stat numstat shortstat name-only name-status raw patch no-patch summary
        merges no-merges first-parent reverse follow count header timestamp topo-order date-order
        author-date-order ancestry-path boundary left-right cherry-pick cherry-mark full-history
        simplify-merges simplify-by-decoration dense sparse no-walk do-walk stdin not invert-grep
        regexp-ignore-case basic-regexp extended-regexp fixed-strings perl-regexp pickaxe-regex
        pickaxe-all find-renames no-renames find-copies find-copies-harder full-index binary abbrev
        no-abbrev abbrev-commit no-abbrev-commit abbrev-ref symbolic-full-name verify quiet short
        porcelain long branch untracked-files ignored ignore-submodules cached staged others deleted
        modified exclude-standard deduplicate full-name full-tree show-toplevel show-prefix
        show-cdup git-dir git-common-dir absolute-git-dir show-object-format show-ref-format
        show-superproject-working-tree local-env-vars format pretty max-count since until get
        get-all get-regexp get-urlmatch
        is-inside-work-tree is-inside-git-dir is-bare-repository
        is-shallow-repository show-current contains no-contains merged no-merged points-at sort
        color no-color decorate no-decorate ext-diff no-ext-diff textconv no-textconv use-mailmap
        no-use-mailmap mailmap no-mailmap show-signature no-show-signature line-number
        files-with-matches files-without-match word-regexp ignore-case untracked no-index
        recurse-submodules is-ancestor fork-point independent octopus batch batch-check
        batch-all-objects unordered tags heads dereference list global local system worktree
        includes null dry-run force force-with-lease amend no-edit signoff gpg-sign no-gpg-sign
        no-verify ff-only no-ff autostash Continue continue abort quit hard soft mixed reachable
        changed-paths version help
    ";
    const SAFE_ENUM_FLAGS: &str = "
        --porcelain=v1 --porcelain=v2 --porcelain=1 --porcelain=2
        --untracked-files=no --untracked-files=normal --untracked-files=all
        --ignore-submodules=all --ignore-submodules=none
        --ignore-submodules=dirty --ignore-submodules=untracked
        --color=always --color=never --color=auto
    ";

    let (cwd_hint, i) = skip_global_options(args);

    let (hint_from_dash_c, hint_needs_cwd) = match cwd_hint {
        Some(b) => (
            Path::new(unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(b) })
                .file_name()
                .map(|n| n.as_encoded_bytes().to_vec())
                .filter(|v| !v.is_empty()),
            false,
        ),
        None => (None, true),
    };

    let sub = args.get(i).map_or(&b""[..], |s| s.as_encoded_bytes());
    let sub_counter = match sub {
        b"status" => CNT_SUB_STATUS,
        s if in_words(s, "diff diff-tree diff-index diff-files range-diff") => CNT_SUB_DIFF,
        s if in_words(s, "log shortlog whatchanged last-modified") => CNT_SUB_LOG,
        s if in_words(s, "rev-parse rev-list merge-base describe symbolic-ref name-rev") => {
            CNT_SUB_REV_PARSE
        }
        s if in_words(s, "show cat-file ls-tree ls-files") => CNT_SUB_SHOW,
        b"blame" | b"annotate" => CNT_SUB_BLAME,
        b"grep" => CNT_SUB_GREP,
        s if in_words(s, "branch tag for-each-ref show-ref refs") => CNT_SUB_REFS,
        s if in_words(s, "fetch pull push ls-remote clone") => CNT_SUB_REMOTE_NET,
        s if in_words(s, WRITE_SUBCMDS) => CNT_SUB_WRITE,
        _ => CNT_SUB_OTHER,
    };
    let detail_counter = match sub {
        b"cat-file" => Some(CNT_SUB_CAT_FILE),
        b"ls-files" => Some(CNT_SUB_LS_FILES),
        b"config" => Some(CNT_SUB_CONFIG),
        b"worktree" => Some(CNT_SUB_WORKTREE),
        b"stash" => Some(CNT_SUB_STASH),
        _ => None,
    };
    let is_streaming = matches!(
        sub,
        b"upload-pack"
            | b"receive-pack"
            | b"index-pack"
            | b"unpack-objects"
            | b"fast-import"
            | b"http-backend"
    ) || (sub == b"cat-file"
        && args.get(i + 1..).unwrap_or_default().iter().any(|a| {
            let ab = a.as_encoded_bytes();
            ab == b"--batch"
                || ab.starts_with(b"--batch=")
                || ab == b"--batch-check"
                || ab.starts_with(b"--batch-check=")
                || ab == b"--batch-command"
                || ab.starts_with(b"--batch-command=")
                || ab == b"--batch-all-objects"
        }));

    let (mut summary, mut summary_len) = ([0u8; 128], 0usize);
    let mut push = |tok: &[u8]| push_tok(&mut summary, &mut summary_len, tok);
    push(match sub {
        b"" => b"<git>",
        s if in_words(s, ALLOWED_SUBCMDS) => s,
        _ => b"<other>",
    });

    let (mut has_pickaxe, mut has_grep_or_author, mut has_line_l) = (false, false, false);
    let (mut has_dashdash_paths, mut is_status_porcelain) = (false, false);
    let (mut k, mut pos_count) = ((i + 1).min(args.len()), 0usize);

    while k < args.len() {
        let b = args[k].as_encoded_bytes();
        if b == b"--" {
            let n = args.len().saturating_sub(k + 1);
            has_dashdash_paths |= n > 0;
            let ds = format!("-- <{n}p>");
            push(if n > 0 { ds.as_bytes() } else { b"--" });
            break;
        }
        let is_grep_ef = sub == b"grep"
            && b.len() > 2
            && b[1] != b'-'
            && matches!(b.last(), Some(b'e' | b'f'))
            && b[1..b.len() - 1].iter().all(|c| b"inrFEGPwvlLchHIz".contains(c));
        let step = if b.len() >= 2 && (b.starts_with(b"-S") || b.starts_with(b"-G")) {
            has_pickaxe = true;
            let (n, st) = if b.len() == 2 {
                (args.get(k + 1).map_or(0, |v| v.as_encoded_bytes().len()), 2)
            } else {
                (b.len() - 2, 1)
            };
            push(format!("{}<{n}B>", if b[1] == b'S' { "-S" } else { "-G" }).as_bytes());
            st
        } else if in_words(b, META_FLAGS) {
            has_grep_or_author = true;
            push(b);
            2
        } else if let Some(eq) =
            b.iter().position(|&c| c == b'=').filter(|&e| in_words(&b[..e], META_FLAGS))
        {
            has_grep_or_author = true;
            push(&b[..eq]);
            1
        } else if b.starts_with(b"-L") {
            has_line_l = true;
            push(b"-L");
            if b == b"-L" { 2 } else { 1 }
        } else if b == b"-F" {
            push(b);
            if in_words(sub, "log rev-list shortlog grep") { 1 } else { 2 }
        } else if b == b"-m" {
            push(b);
            if in_words(sub, "log rev-list shortlog diff-tree show whatchanged") { 1 } else { 2 }
        } else if in_words(b, "--branches --tags --remotes --notes --pretty") {
            push(b);
            1
        } else if in_words(b, VALUE_TAKING_FLAGS) {
            push(b);
            2
        } else if b.len() > 2 && b[0] == b'-' && b"efmFOIxX".contains(&b[1]) {
            push(&b[..2]);
            1
        } else if is_grep_ef {
            push(if b.last() == Some(&b'e') { b"-e" } else { b"-f" });
            2
        } else {
            let short_s = is_short_combo(b, b"sbz") && b[1..].contains(&b's');
            is_status_porcelain |= sub == b"status"
                && (in_words(b, "-s --short --porcelain")
                    || b.starts_with(b"--porcelain=")
                    || short_s);
            if in_words(b, SAFE_ENUM_FLAGS) {
                push(b);
            } else if let Some(rest) = b.strip_prefix(b"--") {
                let eq = rest.iter().position(|&c| c == b'=');
                let ok = in_words(eq.map_or(rest, |e| &rest[..e]), ALLOWED_LONG_FLAGS);
                push(match (ok, eq) {
                    (true, Some(e)) => &b[..e + 3],
                    (true, None) => b,
                    (false, Some(_)) => b"--<opt>=",
                    (false, None) => b"--<opt>",
                });
            } else if b.starts_with(b"-") {
                let n_or_u = b.len() > 2
                    && matches!(b[1], b'n' | b'U')
                    && b[2..].iter().all(u8::is_ascii_digit);
                let safe_short = (b.len() == 2 && b[1].is_ascii_alphanumeric())
                    || in_words(b, SAFE_COMBINED_SHORT);
                let tok: &[u8] = if b.len() > 1 && b[1..].iter().all(u8::is_ascii_digit) {
                    b"-n"
                } else if n_or_u {
                    &b[..2]
                } else if safe_short {
                    b
                } else if b.len() > 2 && b[1].is_ascii_alphabetic() {
                    &b[..2]
                } else {
                    b"<-f>"
                };
                push(tok);
            } else {
                pos_count += 1;
            }
            1
        };
        k += step;
    }
    if pos_count > 0 {
        push(format!("<{pos_count}a>").as_bytes());
    }

    let log_counter = (sub == b"log").then_some(match () {
        _ if has_pickaxe => CNT_LOG_PICKAXE,
        _ if has_line_l => CNT_LOG_LINE_L,
        _ if has_grep_or_author => CNT_LOG_GREP_AUTHOR,
        _ if has_dashdash_paths => CNT_LOG_PATH_ONLY,
        _ => CNT_LOG_PLAIN,
    });
    ParsedShape {
        sub_counter,
        detail_counter,
        log_counter,
        is_status_porcelain,
        is_streaming,
        hint_from_dash_c,
        hint_needs_cwd,
        summary,
        summary_len,
    }
}

/// Records an immediate `execvp` handoff (`DirectExec`, `fast-plumbing`, or `ZGIT_BYPASS`).
#[inline]
pub fn record_exec_handoff(args: &[OsString], route_counter: usize, route_kind: u16) {
    if ALREADY_RECORDED.swap(true, Ordering::Relaxed) {
        return;
    }
    let Some(st) = stats_handle() else { return };
    let sh = classify_and_sanitize_args(args);
    let prior = st.bump_shape(&sh, route_counter);
    // Sample 1 in 32 (per shard) fast-plumbing handoffs so the remaining `execvp` shapes stay visible.
    let notable = match route_kind {
        ROUTE_FAST_PLUMBING => prior % 32 == 0,
        _ => sh.sub_counter == CNT_SUB_LOG,
    };
    if notable {
        st.push_shape(&sh, route_kind | ROUTE_EXEC_HANDOFF_BIT, 0, 0);
    }
}

/// Ensures internal `direct_exec_git` handoffs inside `run_git_supervised` record before `execvp`.
#[inline]
pub fn ensure_recorded_before_exec(fallback_args: &[OsString]) {
    if ALREADY_RECORDED.load(Ordering::Relaxed) || stats_handle().is_none() {
        return;
    }
    let orig: Vec<OsString> = env::args_os().skip(1).collect();
    let args = if orig.is_empty() { fallback_args } else { orig.as_slice() };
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
pub fn record_completed(args: &[OsString], rcnt: usize, rk: u16, dur_us: u64, code: i32) {
    if ALREADY_RECORDED.swap(true, Ordering::Relaxed) {
        return;
    }
    let Some(st) = stats_handle() else { return };
    // The plumbing dispatcher marks zero-spawn answers; callers pass their guarded default for it.
    let (rcnt, rk) = match crate::tools::get_recorded_route_kind() {
        ROUTE_INPROC_PLUMBING => (CNT_INPROC_PLUMB, ROUTE_INPROC_PLUMBING),
        _ => (rcnt, rk),
    };
    let sh = classify_and_sanitize_args(args);
    let prior = st.bump_shape(&sh, rcnt);
    #[cfg(unix)]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
            if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) } == 0 {
                let us = |t: libc::timeval| {
                    #[allow(clippy::unnecessary_cast)]
                    let (sec, usec) =
                        ((t.tv_sec as i64).max(0) as u64, (t.tv_usec as i64).max(0) as u64);
                    sec.saturating_mul(1_000_000).saturating_add(usec)
                };
                st.add(CNT_SELF_CPU_US, us(ru.ru_utime).saturating_add(us(ru.ru_stime)));
                st.add(CNT_SELF_CPU_SAMPLES, 1);
            }
        });
    }
    let (tc, wc) = if sh.is_streaming {
        (CNT_STREAM_TIMED, CNT_STREAM_WALL_US)
    } else {
        match rcnt {
            CNT_INPROC_PLUMB => (CNT_INPROC_TIMED, CNT_INPROC_WALL_US),
            CNT_ACCEL_LOG | CNT_ZERO_HIT_FAST => (CNT_ACCEL_TIMED, CNT_ACCEL_WALL_US),
            _ => (CNT_GUARDED_TIMED, CNT_GUARDED_WALL_US),
        }
    };
    st.add(tc, 1);
    st.add(wc, dur_us);
    if !sh.is_streaming {
        st.add(
            match dur_us {
                0..5_000 => CNT_LAT_LT_5MS,
                5_000..50_000 => CNT_LAT_5_50MS,
                50_000..250_000 => CNT_LAT_50_250MS,
                250_000..1_000_000 => CNT_LAT_250_1000MS,
                _ => CNT_LAT_GE_1S,
            },
            1,
        );
    }
    let notable = match rk {
        ROUTE_ACCEL_LOG | ROUTE_ZERO_HIT_FAST | ROUTE_SF_FOLLOWER | ROUTE_ORPHAN_REAPED => true,
        // In-process answers dominate agent sessions, so after the first few keep 1 in 32 (per shard):
        // the shared ring stays uncontended and other routes stay visible.
        ROUTE_INPROC_PLUMBING => prior < 8 || prior.is_multiple_of(32) || code != 0,
        ROUTE_GUARDED_FALLBACK => dur_us >= 10_000 || code != 0,
        _ => false,
    };
    if (!sh.is_streaming && dur_us >= 50_000) || notable {
        st.push_shape(&sh, rk, dur_us, code);
    }
}

#[cfg(unix)]
pub fn record_orphan_reap() {
    if ALREADY_RECORDED.swap(true, Ordering::Relaxed) {
        return;
    }
    let Some(st) = stats_handle() else { return };
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let sh = classify_and_sanitize_args(&args);
    let _ = st.bump_shape(&sh, CNT_ORPHAN_REAPED);
    st.push_shape(&sh, ROUTE_ORPHAN_REAPED, 0, 143);
}

fn has_valid_stats_file(path: &Path) -> bool {
    let Some(mut f) = open_private_ro(path) else { return false };
    let mut hdr = [0u8; 12];
    f.metadata().is_ok_and(|m| m.len() == STATS_FILE_LEN as u64)
        && std::io::Read::read_exact(&mut f, &mut hdr).is_ok()
        && &hdr[0..8] == STATS_MAGIC
        && u32::from_ne_bytes(hdr[8..12].try_into().unwrap()) == STATS_VERSION
}

fn init_fresh_stats_file(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        create_private_dir_all(parent)?;
    }
    let (mut f, tmp) = open_private_temp(path, "stats")?;
    let mut buf = vec![0u8; STATS_FILE_LEN];
    buf[0..8].copy_from_slice(STATS_MAGIC);
    buf[8..12].copy_from_slice(&STATS_VERSION.to_ne_bytes());
    buf[16..24].copy_from_slice(&now_epoch_secs().to_ne_bytes());
    if let Err(e) = f.write_all(&buf).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    atomic_replace_file(&tmp, path).inspect_err(|_| drop(fs::remove_file(&tmp)))
}

/// Splits a ring event's stored route into its base kind and whether it was an `execvp` handoff.
/// Events written before the bit existed are recognised by their route and zero duration.
#[inline]
fn split_exec_handoff(stored: u16, dur_us: u64) -> (u16, bool) {
    let base = stored & !ROUTE_EXEC_HANDOFF_BIT;
    let legacy = dur_us == 0 && matches!(base, ROUTE_DIRECT_EXEC | ROUTE_FAST_PLUMBING);
    (base, base != stored || legacy)
}

#[inline]
fn route_label(kind: u16) -> &'static str {
    "other direct-exec fast-plumbing accelerated-log zero-hit-fast singleflight-leader \
     singleflight-coalesced guarded-readonly log-fallback orphan-reaped inproc-plumb"
        .split_whitespace()
        .nth(kind as usize)
        .unwrap_or("other")
}

enum StatsBacking {
    #[cfg(target_has_atomic = "64")]
    Shared(MmapRaw),
    Snapshot(Vec<u64>),
}

impl StatsBacking {
    #[inline]
    fn load_u64(&self, off: usize, ord: Ordering) -> u64 {
        debug_assert!((off & 7) == 0 && off + 8 <= STATS_FILE_LEN);
        match self {
            #[cfg(target_has_atomic = "64")]
            Self::Shared(m) => unsafe { &*(m.as_mut_ptr().add(off) as *const AtomicU64) }.load(ord),
            Self::Snapshot(w) => {
                let _ = ord;
                w[off / 8]
            }
        }
    }
}

fn open_stats_backing(path: &Path) -> Result<StatsBacking, &'static str> {
    const ERR_OWNER: &str = "zgit: stats file owner mismatch or untrusted handle; refusing to read";
    const ERR_INVALID: &str = "zgit: invalid stats file (run `zgit --stats --reset`)";
    #[cfg(target_has_atomic = "64")]
    if let Some((_, mmap)) = open_stats_rw(path, false) {
        let backing = StatsBacking::Shared(mmap);
        let w1 = backing.load_u64(8, Ordering::Relaxed).to_ne_bytes();
        let ok_hdr = &backing.load_u64(0, Ordering::Relaxed).to_ne_bytes() == STATS_MAGIC
            && u32::from_ne_bytes(w1[0..4].try_into().unwrap()) == STATS_VERSION;
        return ok_hdr.then_some(backing).ok_or(ERR_INVALID);
    }
    let mut file = open_private_ro(path).ok_or(ERR_OWNER)?;
    if !file.metadata().is_ok_and(|m| m.len() == STATS_FILE_LEN as u64) {
        return Err(ERR_INVALID);
    }
    let mut raw = vec![0u8; STATS_FILE_LEN];
    std::io::Read::read_exact(&mut file, &mut raw).map_err(|_| ERR_INVALID)?;
    let words = raw.as_chunks::<8>().0.iter().copied().map(u64::from_ne_bytes).collect();
    let backing = StatsBacking::Snapshot(words);
    let w1 = backing.load_u64(8, Ordering::Relaxed).to_ne_bytes();
    let ok_hdr = &backing.load_u64(0, Ordering::Relaxed).to_ne_bytes() == STATS_MAGIC
        && u32::from_ne_bytes(w1[0..4].try_into().unwrap()) == STATS_VERSION;
    ok_hdr.then_some(backing).ok_or(ERR_INVALID)
}

fn show_stats(path: &Path, json: bool) -> i32 {
    const _: () = assert!(
        CNT_INPROC_PLUMB == 11
            && CNT_STREAM_TIMED == 12
            && CNT_SELF_CPU_SAMPLES == 15
            && CNT_SUB_OTHER == 26
            && CNT_SUB_STASH == 31
            && CNT_LOG_PLAIN == 36
            && CNT_INPROC_WALL_US == 54
    );
    let disp = path.display();
    if !path.exists() {
        let msg = format!(
            "zgit local stats: disabled (off by default)\n  run `zgit --stats --enable` to record local-only usage metrics in {disp}"
        );
        outln!("{}", if json { "{\"enabled\":false}" } else { &msg });
        return 0;
    }
    let backing = match open_stats_backing(path) {
        Ok(b) => b,
        Err(msg) => {
            errln!("{msg}");
            return 1;
        }
    };
    let age_s = now_epoch_secs().saturating_sub(backing.load_u64(16, Ordering::Relaxed));
    let c: [u64; NUM_COUNTERS] = std::array::from_fn(|i| {
        (0..NUM_SHARDS)
            .map(|shard| SHARDS_OFF + shard * SHARD_STRIDE)
            .chain([COUNTERS_OFF])
            .map(|base| backing.load_u64(base + i * 8, Ordering::Relaxed))
            .fold(0, u64::wrapping_add)
    });

    let mut events = Vec::new();
    for slot in 0..RING_SLOTS {
        let base = RING_OFF + slot * SLOT_BYTES;
        let s1 = backing.load_u64(base, Ordering::Acquire);
        if s1 == 0 || (s1 & 1) != 0 {
            continue;
        }
        let mut payload = [0u8; SLOT_BYTES - 8];
        for w in 0..(SLOT_BYTES - 8) / 8 {
            let word = backing.load_u64(base + 8 + w * 8, Ordering::Relaxed);
            payload[w * 8..w * 8 + 8].copy_from_slice(&word.to_ne_bytes());
        }
        fence(Ordering::Acquire);
        if backing.load_u64(base, Ordering::Relaxed) != s1 {
            continue;
        }
        let (ts, dur_us, code, rkind) =
            (le_u64(&payload, 0), le_u64(&payload, 8), le_i32(&payload, 16), le_u16(&payload, 20));
        let (rlen, slen) = ((payload[22] as usize).min(32), (payload[23] as usize).min(128));
        let repo = String::from_utf8_lossy(&payload[24..24 + rlen]).into_owned();
        let summ = String::from_utf8_lossy(&payload[56..56 + slen]).into_owned();
        events.push(((ts, s1), ts, dur_us, code, rkind, repo, summ));
    }
    events.sort_by_key(|e| e.0);

    let [tot, dex, fp, al, zf, sfl, sff, gro, gfb, orp, byp, ipl]: [u64; 12] =
        c[0..12].try_into().unwrap();
    let [st, df, lg, rp, shw, bl, gr, rf, net, wr, oth]: [u64; 11] = c[16..27].try_into().unwrap();
    let [cat, lsf, cfg, wkt, sth]: [u64; 5] = c[27..32].try_into().unwrap();
    let [lpk, lga, lpo, lln, lpl]: [u64; 5] = c[32..37].try_into().unwrap();
    let [ac, aw, gc, gw, lt5, m50, m250, m1k, ge1s]: [u64; 9] = c[44..53].try_into().unwrap();
    let (stp, ic, iw) = (c[CNT_STATUS_PORCELAIN], c[CNT_INPROC_TIMED], c[CNT_INPROC_WALL_US]);
    let (sc, sw, cpu_us, cpu_n) =
        (c[CNT_STREAM_TIMED], c[CNT_STREAM_WALL_US], c[CNT_SELF_CPU_US], c[CNT_SELF_CPU_SAMPLES]);
    let accel_avg = if ac > 0 { (aw as f64 / 1000.0) / ac as f64 } else { 0.0 };
    let guard_avg = if gc > 0 { (gw as f64 / 1000.0) / gc as f64 } else { 0.0 };
    let inproc_avg = if ic > 0 { (iw as f64 / 1000.0) / ic as f64 } else { 0.0 };
    let self_cpu_avg = if cpu_n > 0 { (cpu_us as f64 / 1000.0) / cpu_n as f64 } else { 0.0 };

    if json {
        let mut ev_json = String::from("[");
        for (idx, (_, ts, dur_us, code, rkind, repo, summ)) in
            events.iter().rev().take(32).enumerate()
        {
            if idx > 0 {
                ev_json.push(',');
            }
            let (base_kind, handed_off) = split_exec_handoff(*rkind, *dur_us);
            let (rl, rp_s, sm_s) = (
                json_escape_str(route_label(base_kind)),
                json_escape_str(repo),
                json_escape_str(summ),
            );
            let _ = write!(
                ev_json,
                "{{\"ts\":{ts},\"dur_us\":{dur_us},\"exit_code\":{code},\"exec_handoff\":{handed_off},\"route\":\"{rl}\",\"repo\":\"{rp_s}\",\"summary\":\"{sm_s}\"}}"
            );
        }
        ev_json.push(']');
        outln!(
            "{{\"enabled\":true,\"uptime_secs\":{age_s},\"total\":{tot},\"total_calls\":{tot},\
             \"routes\":{{\"direct_exec\":{dex},\"fast_plumbing\":{fp},\"accelerated_log\":{al},\"zero_hit_fast\":{zf},\"singleflight_leader\":{sfl},\"singleflight_coalesced\":{sff},\"guarded_readonly\":{gro},\"log_fallback\":{gfb},\"orphan_reaped\":{orp},\"bypass\":{byp},\"inproc_plumbing\":{ipl}}},\
             \"subcommands\":{{\"status\":{st},\"status_porcelain\":{stp},\"diff\":{df},\"log\":{lg},\"rev_parse\":{rp},\"show\":{shw},\"blame\":{bl},\"grep\":{gr},\"refs\":{rf},\"remote\":{net},\"write\":{wr},\"other\":{oth},\"cat_file\":{cat},\"ls_files\":{lsf},\"config\":{cfg},\"worktree\":{wkt},\"stash\":{sth}}},\
             \"log_shapes\":{{\"pickaxe\":{lpk},\"grep_author\":{lga},\"path_only\":{lpo},\"line_L\":{lln},\"plain\":{lpl}}},\
             \"latency\":{{\"accel_timed\":{ac},\"accel_avg_ms\":{accel_avg:.3},\"guarded_timed\":{gc},\"guarded_avg_ms\":{guard_avg:.3},\"inproc_timed\":{ic},\"inproc_avg_ms\":{inproc_avg:.3},\"stream_timed\":{sc},\"stream_wall_us\":{sw},\"self_cpu_samples\":{cpu_n},\"self_cpu_avg_ms\":{self_cpu_avg:.3},\"lt_5ms\":{lt5},\"ms_5_50\":{m50},\"ms_50_250\":{m250},\"ms_250_1000\":{m1k},\"ge_1s\":{ge1s}}},\"recent_events\":{ev_json}}}"
        );
        return 0;
    }

    let mut out = std::io::stdout().lock();
    let (mins, secs, al_tot) = (age_s / 60, age_s % 60, al + zf);
    let _ = writeln!(
        out,
        "zgit local usage telemetry (window: {mins}m {secs}s, file: {disp})\n  \
         total git calls      : {tot}\n  \
         routes               : inproc-plumb={ipl} | accel-log={al_tot} (0-hit-fast={zf}) | sf-leader={sfl} sf-coalesced={sff} | guarded-ro={gro} | log-fallback={gfb} | fast-exec={fp} (plumbing handed to git) | direct-exec={dex} | bypass={byp} | orphan-reaps={orp}\n  \
         subcommands          : status={st} (porcelain={stp}) | rev-parse={rp} | diff={df} | log={lg} | show={shw} (cat-file={cat} ls-files={lsf}) | refs={rf} | blame={bl} | grep={gr} | write={wr} (stash={sth}) | net={net} | other={oth} (config={cfg} worktree={wkt})\n  \
         git log shapes       : -S/-G={lpk} | --grep/--author={lga} | -- <path>={lpo} | -L={lln} | plain={lpl}\n  \
         observed latency     : inproc avg {inproc_avg:.2} ms ({ic} calls) | accel avg {accel_avg:.2} ms ({ac} calls) | guarded avg {guard_avg:.2} ms ({gc} calls) | <5ms={lt5} 5-50ms={m50} 50-250ms={m250} 250ms-1s={m1k} >=1s={ge1s}"
    );
    if !events.is_empty() {
        let _ = writeln!(out, "  recent notable calls (last {}):", events.len().min(16));
        for (_, _, dur_us, code, rkind, repo, summ) in events.iter().rev().take(16) {
            let (base_kind, handed_off) = split_exec_handoff(*rkind, *dur_us);
            let (rdisp, rl) =
                (if repo.is_empty() { "-" } else { repo.as_str() }, route_label(base_kind));
            let (col, rc) = if handed_off {
                ("    execvp".to_string(), "-".to_string())
            } else {
                (format!("{:>7.2} ms", *dur_us as f64 / 1000.0), code.to_string())
            };
            let _ = writeln!(out, "    [{rl:<22}] {col}  rc={rc:<3}  {rdisp:<18}  {summ}");
        }
    }
    0
}

pub fn run_stats_cli(action: StatsAction) -> i32 {
    let Some(path) = stats_file_path() else {
        errln!("zgit: cannot resolve private cache directory for stats");
        return 1;
    };
    let disp = path.display();
    match action {
        StatsAction::Enable | StatsAction::Reset => {
            if matches!(action, StatsAction::Enable) && has_valid_stats_file(&path) {
                let sfx = "(0600, local-only, zero network)";
                outln!("zgit local stats already enabled at {disp} {sfx}");
                return 0;
            }
            if let Err(e) = init_fresh_stats_file(&path) {
                errln!("zgit: failed to initialize {disp}: {e}");
                return 1;
            }
            let verb = if matches!(action, StatsAction::Enable) { "enabled" } else { "reset" };
            outln!("zgit local stats {verb} at {disp} (32 KiB fixed mmap, 0600, zero network)");
            0
        }
        StatsAction::Disable => {
            match fs::remove_file(&path) {
                Ok(()) => outln!("zgit local stats disabled and removed ({disp})"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    outln!("zgit local stats disabled ({disp})")
                }
                Err(e) => {
                    #[cfg(windows)]
                    {
                        let retired =
                            path.with_extension(format!("bin.retire.{}", std::process::id()));
                        if fs::rename(&path, &retired).is_ok() {
                            let _ = fs::remove_file(&retired);
                            outln!("zgit local stats disabled and retired ({disp})");
                            return 0;
                        }
                    }
                    errln!("zgit: failed to remove {disp}: {e}");
                    return 1;
                }
            }
            0
        }
        StatsAction::Show { json } => show_stats(&path, json),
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
            c if (c as u32) < 0x20 => drop(write!(out, "\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
