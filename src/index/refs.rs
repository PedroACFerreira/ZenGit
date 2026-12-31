//! Zero-copy `packed-refs` binary search, `reftable` fallback loader, Git DWIM ref/revision
//! resolver (`HEAD`, tags, `~N`, `^N`, `^{type}`), and multi-worktree tip enumerator.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

#[cfg(not(windows))]
use memmap2::Mmap;

use crate::odb::{
    GitOdb, ObjKind, Oid20, ZERO_OID, parse_hex_oid, peel_loose_tag_oid, peel_tag_oid_with_odb,
};

use super::{RepoContext, repo::apply_git_context};

type PackedRefRec<'a> = (usize, usize, &'a [u8], Oid20, Option<Oid20>);

#[inline]
fn parse_packed_ref_line(line: &[u8]) -> Option<(Oid20, &[u8])> {
    if line.len() <= 41 || line.ends_with(b"\r") || line[40] != b' ' {
        return None;
    }
    let ref_b = &line[41..];
    (ref_b.starts_with(b"refs/") && !ref_b.contains(&0))
        .then(|| parse_hex_oid(&line[..40]).map(|o| (o, ref_b)))
        .flatten()
}

fn seek_packed_ref_record(body: &[u8], pos: usize) -> Option<PackedRefRec<'_>> {
    if body.is_empty() || body.last() != Some(&b'\n') {
        return None;
    }
    let rewind_sol = |mut p: usize| {
        while p > 0 && body[p - 1] != b'\n' {
            p -= 1;
        }
        p
    };
    let mut p = rewind_sol(pos.min(body.len() - 1));
    let nl0 = body[p..].iter().position(|&b| b == b'\n')?;
    let l0 = &body[p..p + nl0];
    let (rec_s, line_end, line) = if l0.starts_with(b"^") {
        if p == 0 {
            return None;
        }
        p = rewind_sol(p - 1);
        let nl1 = body[p..].iter().position(|&b| b == b'\n')?;
        (p, p + nl1, &body[p..p + nl1])
    } else {
        (p, p + nl0, l0)
    };
    let (oid, ref_b) = parse_packed_ref_line(line)?;
    let (mut next_p, mut peeled) = ((line_end + 1).min(body.len()), None);
    if next_p < body.len() {
        let le = next_p + body[next_p..].iter().position(|&b| b == b'\n')?;
        let l = &body[next_p..le];
        if l.is_empty() || l.starts_with(b"#") || l.ends_with(b"\r") {
            return None;
        }
        if let Some(rest) = l.strip_prefix(b"^") {
            peeled = Some(parse_hex_oid(rest)?);
            next_p = (le + 1).min(body.len());
            if next_p < body.len() && body[next_p] == b'^' {
                return None;
            }
        }
    }
    Some((rec_s, next_p, ref_b, oid, peeled))
}

fn mmap_packed_refs_partition_point(body: &[u8], target: &[u8]) -> Option<usize> {
    let (mut lo, mut hi) = (0usize, body.len());
    while lo < hi {
        let (rec_s, rec_e, ref_b, _, _) = seek_packed_ref_record(body, lo + (hi - lo) / 2)?;
        if rec_s < lo || rec_e <= rec_s || rec_e > hi {
            return None;
        }
        if ref_b < target {
            lo = rec_e
        } else {
            hi = rec_s
        };
    }
    Some(lo)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PackedRefsStamp {
    present: bool,
    dev: u64,
    ino: u64,
    len: u64,
    mtime_ns: u128,
}

fn packed_refs_stamp_from_meta(m: &fs::Metadata) -> PackedRefsStamp {
    let mtime_ns = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (m.dev(), m.ino())
    };
    #[cfg(not(unix))]
    let (dev, ino) = (0u64, 0u64);
    PackedRefsStamp { present: true, dev, ino, len: m.len(), mtime_ns }
}

fn read_packed_refs_stamp(common: &Path) -> PackedRefsStamp {
    fs::symlink_metadata(common.join("packed-refs"))
        .map_or_else(|_| PackedRefsStamp::default(), |m| packed_refs_stamp_from_meta(&m))
}

#[derive(Debug)]
enum PackedRefsBacking {
    #[cfg(not(windows))]
    Mmap(Mmap),
    #[cfg(windows)]
    Owned(Vec<u8>),
}

impl std::ops::Deref for PackedRefsBacking {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        match self {
            #[cfg(not(windows))]
            Self::Mmap(m) => m,
            #[cfg(windows)]
            Self::Owned(v) => v,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct PackedRefsCache {
    mmap: Option<Arc<PackedRefsBacking>>,
    body_off: usize,
    entries: Vec<(Vec<u8>, Oid20, Option<Oid20>)>,
    stamp: PackedRefsStamp,
    pub valid: bool,
    pub ambiguous_head: bool,
    pub fully_peeled: bool,
    reftable_ctx: Option<Arc<ReftableCtx>>,
}

/// How to ask stock `git` about a `reftable` repository's refs again after the initial load.
#[derive(Debug)]
struct ReftableCtx {
    git_bin: PathBuf,
    global_args: Vec<OsString>,
    work_base: PathBuf,
    memo: Mutex<HashMap<(String, bool), Option<Oid20>>>,
}

pub(super) const AMBIG_HEAD_REFS: [&str; 5] = [
    "refs/HEAD",
    "refs/heads/HEAD",
    "refs/tags/HEAD",
    "refs/remotes/HEAD",
    "refs/remotes/HEAD/HEAD",
];

#[inline]
fn is_ambig_head_ref_bytes(b: &[u8]) -> bool {
    AMBIG_HEAD_REFS.iter().any(|h| h.as_bytes() == b)
}

impl PackedRefsCache {
    #[inline]
    pub(super) fn empty_valid() -> Self {
        Self { valid: true, fully_peeled: true, ..Self::default() }
    }

    pub(super) fn load(common: &Path) -> Self {
        let p = common.join("packed-refs");
        let check_reg = |m: &fs::Metadata| m.file_type().is_file() && m.len() <= 64 * 1024 * 1024;
        let open_res = fs::symlink_metadata(&p).and_then(|sm| {
            if !check_reg(&sm) {
                return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
            }
            crate::sys::open_nonblocking_ro(&p)
        });
        let file = match open_res {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Self::empty_valid(),
            Err(_) => return Self::default(),
        };
        let Some(m) = file.metadata().ok().filter(check_reg) else { return Self::default() };
        let empty_stamped = |stamp| Self { stamp, ..Self::empty_valid() };
        let stamp = packed_refs_stamp_from_meta(&m);
        if m.len() == 0 {
            return empty_stamped(stamp);
        }
        #[cfg(not(windows))]
        let Ok(mmap) = (unsafe { Mmap::map(&file) }).map(PackedRefsBacking::Mmap) else {
            return Self::default();
        };
        #[cfg(windows)]
        let mmap = {
            use std::io::Read as _;
            let mut buf = Vec::with_capacity(m.len() as usize);
            if file.take(64 * 1024 * 1024 + 1).read_to_end(&mut buf).is_err()
                || buf.len() > 64 * 1024 * 1024
            {
                return Self::default();
            }
            PackedRefsBacking::Owned(buf)
        };
        if mmap.is_empty() {
            return empty_stamped(stamp);
        }
        if mmap.last() != Some(&b'\n') {
            return Self::default();
        }

        let (mut pos, mut declared_sorted, mut fully_peeled) = (0usize, false, false);
        while pos < mmap.len() {
            let Some(nl_rel) = mmap[pos..].iter().position(|&b| b == b'\n') else {
                return Self::default();
            };
            let l = &mmap[pos..pos + nl_rel];
            if l.ends_with(b"\r") {
                return Self::default();
            }
            if !l.is_empty() && !l.starts_with(b"#") {
                break;
            }
            if l.starts_with(b"# pack-refs with:") {
                for tok in l.split(u8::is_ascii_whitespace) {
                    declared_sorted |= tok == b"sorted";
                    fully_peeled |= tok == b"fully-peeled";
                }
            }
            pos += nl_rel + 1;
        }
        if pos >= mmap.len() {
            return empty_stamped(stamp);
        }

        if declared_sorted {
            let body = &mmap[pos..];
            if seek_packed_ref_record(body, 0).is_some_and(|r| r.0 == 0)
                && seek_packed_ref_record(body, body.len() - 1).is_some_and(|r| r.1 == body.len())
            {
                let mut c = Self {
                    mmap: Some(Arc::new(mmap)),
                    body_off: pos,
                    stamp,
                    valid: true,
                    fully_peeled,
                    ..Self::default()
                };
                c.ambiguous_head =
                    AMBIG_HEAD_REFS.iter().any(|h| !matches!(c.lookup(h.as_bytes()), Ok(None)));
                return c;
            }
        }

        let mut entries: Vec<(Vec<u8>, Oid20, Option<Oid20>)> =
            Vec::with_capacity(mmap[pos..].len() / 64);
        let (mut ambiguous_head, mut sorted) = (false, true);
        for l in mmap[pos..mmap.len() - 1].split(|&b| b == b'\n') {
            if let Some(peeled) = l.strip_prefix(b"^") {
                let (Some(p_oid), Some(last)) = (parse_hex_oid(peeled), entries.last_mut()) else {
                    return Self::default();
                };
                if last.2.replace(p_oid).is_some() {
                    return Self::default();
                }
                continue;
            }
            let Some((oid, ref_b)) = parse_packed_ref_line(l) else { return Self::default() };
            ambiguous_head |= is_ambig_head_ref_bytes(ref_b);
            sorted &= entries.last().is_none_or(|prev| prev.0.as_slice() < ref_b);
            entries.push((ref_b.to_vec(), oid, None));
        }
        if !sorted {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            if entries.windows(2).any(|w| w[0].0 == w[1].0) {
                return Self::default();
            }
        }
        Self { entries, stamp, valid: true, ambiguous_head, fully_peeled, ..Self::default() }
    }

    fn scan_from(
        &self,
        start_key: &[u8],
        mut visit: impl FnMut(&[u8], Oid20, Option<Oid20>) -> bool,
    ) -> Result<(), ()> {
        if !self.valid {
            return Err(());
        }
        if let Some(ref mm) = self.mmap {
            let body = &mm[self.body_off..];
            let (mut pos, mut prev_ref) =
                (mmap_packed_refs_partition_point(body, start_key).ok_or(())?, None::<&[u8]>);
            while pos < body.len() {
                let (_, rec_e, ref_b, oid, peeled) = seek_packed_ref_record(body, pos).ok_or(())?;
                if prev_ref.replace(ref_b).is_some_and(|pr| pr >= ref_b) {
                    return Err(());
                }
                if !visit(ref_b, oid, peeled) {
                    break;
                }
                pos = rec_e;
            }
            return Ok(());
        }
        let start = self.entries.partition_point(|(k, _, _)| k.as_slice() < start_key);
        for (k, oid, peeled) in &self.entries[start..] {
            if !visit(k.as_slice(), *oid, *peeled) {
                break;
            }
        }
        Ok(())
    }

    #[inline]
    pub(super) fn lookup(&self, target: &[u8]) -> Result<Option<(Oid20, Option<Oid20>)>, ()> {
        let mut found = None;
        self.scan_from(target, |k, oid, peeled| {
            let hit = found.is_none() && k == target;
            if hit {
                found = Some((oid, peeled));
            }
            hit
        })?;
        Ok(found)
    }

    #[inline]
    pub fn has_prefix(&self, prefix: &[u8]) -> bool {
        let mut hit = false;
        let res = self.scan_from(prefix, |k, _, _| {
            hit = k.starts_with(prefix);
            false
        });
        res.is_err() || hit
    }

    fn for_each_with_prefix(
        &self,
        prefix: &[u8],
        mut visit: impl FnMut(&[u8], Oid20, Option<Oid20>) -> bool,
    ) -> bool {
        let mut aborted = false;
        let res = self.scan_from(prefix, |k, oid, peeled| {
            k.starts_with(prefix) && {
                aborted = !visit(k, oid, peeled);
                !aborted
            }
        });
        res.is_ok() && !aborted
    }

    pub(super) fn load_from_reftable(
        git_bin: &Path,
        global_args: &[OsString],
        work_base: &Path,
    ) -> (Self, Option<Oid20>, bool) {
        let mut cmd = Command::new(git_bin);
        apply_git_context(&mut cmd, global_args, work_base);
        let Ok(out) = cmd
            .args(["show-ref", "--head", "--dereference"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        else {
            return (Self::default(), None, false);
        };
        if !out.status.success() {
            let empty = out.status.code() == Some(1) && out.stdout.is_empty();
            return (if empty { Self::empty_valid() } else { Self::default() }, None, false);
        }
        let mut entries: Vec<(Vec<u8>, Oid20, Option<Oid20>)> = Vec::new();
        let (mut ambig, mut head_oid, mut has_replace, mut sorted) = (false, None, false, true);
        for l in out.stdout.split(|&b| b == b'\n').map(|r| r.strip_suffix(b"\r").unwrap_or(r)) {
            if l.is_empty() {
                continue;
            }
            let Some(oid) =
                (l.len() > 41 && l[40] == b' ').then(|| parse_hex_oid(&l[..40])).flatten()
            else {
                return (Self::default(), None, false);
            };
            let ref_b = &l[41..];
            if ref_b == b"HEAD" {
                head_oid = Some(oid);
            } else if let Some(base_ref) = ref_b.strip_suffix(b"^{}") {
                if let Some(last) = entries.last_mut().filter(|e| e.0.as_slice() == base_ref) {
                    last.2 = Some(oid);
                }
            } else if ref_b.starts_with(b"refs/")
                || [b"ORIG_HEAD".as_slice(), b"MERGE_HEAD", b"CHERRY_PICK_HEAD", b"REVERT_HEAD"]
                    .contains(&ref_b)
            {
                has_replace |= ref_b.starts_with(b"refs/replace/");
                ambig |= is_ambig_head_ref_bytes(ref_b);
                sorted &= entries.last().is_none_or(|prev| prev.0.as_slice() < ref_b);
                entries.push((ref_b.to_vec(), oid, None));
            }
        }
        if !sorted {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.dedup_by(|a, b| a.0 == b.0);
        }
        let cache = Self {
            entries,
            valid: true,
            ambiguous_head: ambig,
            fully_peeled: true,
            reftable_ctx: Some(Arc::new(ReftableCtx {
                git_bin: git_bin.to_path_buf(),
                global_args: global_args.to_vec(),
                work_base: work_base.to_path_buf(),
                memo: Mutex::new(HashMap::new()),
            })),
            ..Self::default()
        };
        (cache, head_oid, has_replace)
    }

    /// Resolves `name` via stock `git rev-parse --verify` on `reftable` repositories,
    /// memoizing per `(name, peel_tags)` and rejecting any warning (`ambiguous`, `dangling symref`).
    pub(super) fn resolve_reftable_dwim(&self, name: &str, peel_tags: bool) -> Option<Oid20> {
        if name.is_empty()
            || name.starts_with('-')
            || name.starts_with(':')
            || ["..", "\\", "@{", "^{", "~", "^"].iter().any(|p| name.contains(p))
        {
            return None;
        }
        let ctx = self.reftable_ctx.as_deref()?;
        let key = (name.to_string(), peel_tags);
        if let Ok(guard) = ctx.memo.lock()
            && let Some(&cached) = guard.get(&key)
        {
            return cached;
        }
        let spec = if peel_tags { format!("{name}^{{}}") } else { format!("{name}^{{object}}") };
        let mut cmd = Command::new(&ctx.git_bin);
        apply_git_context(&mut cmd, &ctx.global_args, &ctx.work_base);
        let res = cmd
            .args(["rev-parse", "--verify", &spec])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .ok()
            .filter(|out| out.status.success() && out.stderr.is_empty())
            .and_then(|out| parse_hex_oid(out.stdout.trim_ascii_end()))
            .filter(|&o| o != ZERO_OID);
        if let Ok(mut guard) = ctx.memo.lock() {
            guard.insert(key, res);
        }
        res
    }
}

#[inline]
fn reload_packed_if_changed(common: &Path, cached: &PackedRefsCache) -> Option<PackedRefsCache> {
    (read_packed_refs_stamp(common) != cached.stamp).then(|| PackedRefsCache::load(common))
}

fn is_valid_ref_component(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('.')
        && !seg.ends_with('.')
        && !seg.ends_with(".lock")
        && !seg.contains("..")
        && !seg.contains("@{")
        && seg.bytes().all(|b| {
            b > 0x20 && b != 0x7f && !matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
}

pub fn is_valid_git_ref_name(name: &str) -> bool {
    ["HEAD", "ORIG_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD"].contains(&name)
        || ["REVERT_HEAD", "BISECT_HEAD", "AUTO_MERGE", "FETCH_HEAD"].contains(&name)
        || (!name.is_empty()
            && !name.starts_with('/')
            && !name.ends_with('/')
            && name.contains('/')
            && name.split('/').all(is_valid_ref_component))
}

#[inline]
fn is_per_worktree_ref(ref_name: &str) -> bool {
    ref_name == "HEAD"
        || ["refs/bisect/", "refs/worktree/", "refs/rewritten/"]
            .iter()
            .any(|p| ref_name.starts_with(p))
        || (!ref_name.contains('/') && (ref_name == "AUTO_MERGE" || ref_name.ends_with("_HEAD")))
}

#[inline]
pub(super) fn next_rev_hop(suffix: &mut &[u8]) -> Option<(u8, usize)> {
    let op = *suffix.first().filter(|&&b| matches!(b, b'~' | b'^'))?;
    *suffix = &suffix[1..];
    let num_len = suffix.iter().take_while(|b| b.is_ascii_digit()).count();
    let n = if num_len == 0 {
        1
    } else {
        std::str::from_utf8(&suffix[..num_len]).ok()?.parse().ok()?
    };
    *suffix = &suffix[num_len..];
    (suffix.is_empty() || matches!(suffix[0], b'~' | b'^')).then_some((op, n))
}

struct RefResolveEnv<'a> {
    git_dir: &'a Path,
    common: &'a Path,
    packed_refs: &'a PackedRefsCache,
    is_reftable: bool,
    cached_head: Option<Oid20>,
    peel_tags: bool,
}

/// Unified ref resolver covering both `RepoContext` queries (with optional tag peeling and
/// `reftable` handling) and per-worktree raw `HEAD` resolution (`SYMLOOP_MAX = 5`).
fn resolve_ref_at(
    env: &RefResolveEnv<'_>,
    ref_name: &str,
    depth: usize,
) -> Result<Option<Oid20>, bool> {
    if depth >= 5 {
        return Err(false);
    }
    if !is_valid_git_ref_name(ref_name) {
        return if depth == 0 { Ok(None) } else { Err(false) };
    }
    if depth == 0
        && ref_name == "HEAD"
        && let Some(hd) = env.cached_head
    {
        return Ok(Some(hd));
    }
    let per_wt = is_per_worktree_ref(ref_name);
    if env.is_reftable {
        return if ref_name == "HEAD" && depth == 0 {
            Ok(None)
        } else if !ref_name.starts_with("refs/") {
            Err(false)
        } else {
            resolve_packed_only(env, ref_name).map_err(|()| false)
        };
    }
    let base = if per_wt || env.git_dir == env.common { env.git_dir } else { env.common };
    let p = base.join(ref_name);
    match p.symlink_metadata() {
        Ok(sm) if sm.file_type().is_symlink() => return Err(false),
        Ok(sm) if sm.file_type().is_dir() => {}
        Ok(_) => match fs::read_to_string(&p) {
            Ok(txt) => {
                let t = txt.trim_ascii_end();
                if let Some(rest) = t.strip_prefix("ref:") {
                    return resolve_ref_at(env, rest.trim_ascii(), depth + 1)?
                        .map(Some)
                        .ok_or(true);
                }
                let oid = parse_hex_oid(t.as_bytes()).ok_or(false)?;
                return Ok(Some(if env.peel_tags && ref_name.starts_with("refs/tags/") {
                    peel_loose_tag_oid(env.common, &oid)
                } else {
                    oid
                }));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(false),
        },
        Err(e) => {
            use std::io::ErrorKind::{NotADirectory, NotFound};
            if !matches!(e.kind(), NotFound | NotADirectory) {
                return Err(false);
            }
        }
    }
    if per_wt { Ok(None) } else { resolve_packed_only(env, ref_name).map_err(|()| false) }
}

fn resolve_packed_only(env: &RefResolveEnv<'_>, ref_name: &str) -> Result<Option<Oid20>, ()> {
    let fresh =
        (!env.is_reftable).then(|| reload_packed_if_changed(env.common, env.packed_refs)).flatten();
    let pr = fresh.as_ref().unwrap_or(env.packed_refs);
    let Some((oid, peeled)) = pr.lookup(ref_name.as_bytes())? else {
        return Ok(None);
    };
    if !env.peel_tags {
        return Ok(Some(oid));
    }
    Ok(Some(match peeled {
        Some(p) => p,
        None if pr.fully_peeled || !ref_name.starts_with("refs/tags/") => oid,
        None => peel_loose_tag_oid(env.common, &oid),
    }))
}

#[inline]
pub(super) fn resolve_worktree_head_raw(
    git_dir: &Path,
    common: &Path,
    packed_refs: &PackedRefsCache,
) -> Option<Oid20> {
    let env = RefResolveEnv {
        git_dir,
        common,
        packed_refs,
        is_reftable: false,
        cached_head: None,
        peel_tags: false,
    };
    resolve_ref_at(&env, "HEAD", 0).ok().flatten()
}

#[inline]
fn resolve_ref_repo_detail(
    repo: &RepoContext,
    ref_name: &str,
    peel_tags: bool,
) -> Result<Option<Oid20>, bool> {
    if ref_name == "HEAD" {
        return Ok(repo.head_oid);
    }
    let env = RefResolveEnv {
        git_dir: &repo.git_dir,
        common: &repo.common_git_dir,
        packed_refs: &repo.packed_refs,
        is_reftable: repo.cfg.is_reftable,
        cached_head: repo.head_oid,
        peel_tags,
    };
    resolve_ref_at(&env, ref_name, 0)
}

#[inline]
fn resolve_ref_repo(
    repo: &RepoContext,
    ref_name: &str,
    peel_tags: bool,
) -> Result<Option<Oid20>, ()> {
    resolve_ref_repo_detail(repo, ref_name, peel_tags).map_err(|_| ())
}

/// Evaluates Git's DWIM rule 0 (`"%.*s"`) and rules 1..5 (`refs/*`, `refs/tags/*`, `refs/heads/*`,
/// `refs/remotes/*`, `refs/remotes/*/HEAD`), catching root-level loose refs while ignoring
/// non-ref `.git/` metadata files (`config`, `index`, `description`, etc.).
fn resolve_dwim_candidate(
    repo: &RepoContext,
    cand: &str,
    is_rule0: bool,
    peel_tags: bool,
) -> Result<Option<Oid20>, ()> {
    if is_rule0 && !cand.contains('/') {
        if cand == "HEAD" {
            return Ok(repo.head_oid);
        }
        if !is_valid_ref_component(cand) {
            return Ok(None);
        }
        if repo.cfg.is_reftable {
            return Err(());
        }
        let is_git_meta = ["config", "config.worktree", "index", "description"].contains(&cand)
            || ["packed-refs", "commondir", "gitdir"].contains(&cand)
            || ["COMMIT_EDITMSG", "TAG_EDITMSG", "MERGE_MSG", "SQUASH_MSG"].contains(&cand);
        if is_git_meta {
            return Ok(None);
        }
        let hit = |d: &Path| fs::symlink_metadata(d.join(cand)).is_ok_and(|m| !m.is_dir());
        let found = hit(&repo.git_dir)
            || (repo.git_dir != repo.common_git_dir && hit(&repo.common_git_dir));
        return if found { Err(()) } else { Ok(None) };
    }
    resolve_ref_repo(repo, cand, peel_tags)
}

fn for_each_dwim_candidate(base: &str, mut f: impl FnMut(&str, bool) -> bool) {
    const RULES: [(&[u8], &[u8]); 5] = [
        (b"refs/", b""),
        (b"refs/tags/", b""),
        (b"refs/heads/", b""),
        (b"refs/remotes/", b""),
        (b"refs/remotes/", b"/HEAD"),
    ];
    if !f(base, !base.starts_with("refs/")) {
        return;
    }
    let (bb, mut stack) = (base.as_bytes(), [0u8; 256]);
    for (pfx, sfx) in RULES {
        let total = pfx.len() + bb.len() + sfx.len();
        let mut heap;
        let buf: &mut [u8] = if total <= stack.len() {
            &mut stack[..total]
        } else {
            heap = vec![0u8; total];
            &mut heap
        };
        buf[..pfx.len()].copy_from_slice(pfx);
        buf[pfx.len()..pfx.len() + bb.len()].copy_from_slice(bb);
        buf[pfx.len() + bb.len()..].copy_from_slice(sfx);
        if !f(unsafe { std::str::from_utf8_unchecked(buf) }, false) {
            return;
        }
    }
}

pub(super) fn resolve_unique_dwim(
    repo: &RepoContext,
    name: &str,
    mut hit_oid: Option<Oid20>,
    peel_tags: bool,
) -> Option<Oid20> {
    if repo.cfg.is_reftable {
        return repo.packed_refs.resolve_reftable_dwim(name, peel_tags);
    }
    let mut ambig_err = false;
    for_each_dwim_candidate(name, |cand, r0| {
        match resolve_dwim_candidate(repo, cand, r0, peel_tags) {
            Ok(Some(oid)) if hit_oid.is_none() => {
                hit_oid = Some(oid);
                true
            }
            Ok(None) => true,
            _ => {
                ambig_err = true;
                false
            }
        }
    });
    (!ambig_err).then_some(hit_oid).flatten().filter(|&o| o != ZERO_OID)
}

/// Visits non-ZERO `HEAD` OIDs across the primary common `.git` dir (when running from a linked
/// worktree) and every `.git/worktrees/*/` directory.
pub(super) fn for_each_other_worktree_head(
    repo: &RepoContext,
    strict_all: bool,
    mut visit: impl FnMut(Oid20) -> Option<()>,
) -> Option<()> {
    if strict_all && repo.cfg.is_reftable && repo.git_dir != repo.common_git_dir {
        return None;
    }
    if repo.git_dir != repo.common_git_dir
        && let Some(hd) =
            resolve_worktree_head_raw(&repo.common_git_dir, &repo.common_git_dir, &repo.packed_refs)
                .filter(|&o| o != ZERO_OID)
    {
        visit(hd)?;
    }
    if let Ok(wrd) = fs::read_dir(repo.common_git_dir.join("worktrees")) {
        for wt_gd in wrd.flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
            if !wt_gd.join("gitdir").is_file() {
                continue;
            }
            if strict_all
                && (repo.cfg.is_reftable
                    || wt_gd
                        .join("HEAD")
                        .symlink_metadata()
                        .is_ok_and(|m| m.file_type().is_symlink())
                    || ["refs/bisect", "refs/rewritten", "refs/worktree"]
                        .iter()
                        .any(|s| wt_gd.join(s).exists()))
            {
                return None;
            }
            if let Some(hd) =
                resolve_worktree_head_raw(&wt_gd, &repo.common_git_dir, &repo.packed_refs)
                    .filter(|&o| o != ZERO_OID)
            {
                visit(hd)?;
            }
        }
    }
    Some(())
}

struct LooseScan<'a> {
    repo: &'a RepoContext,
    strict_symrefs: bool,
    out: BTreeMap<String, Oid20>,
    suppressed: HashSet<String>,
}

impl LooseScan<'_> {
    fn walk(
        &mut self,
        dir: &Path,
        rel_prefix: &str,
        depth: usize,
        only_per_wt: Option<bool>,
    ) -> Option<()> {
        if depth > 8 {
            return None;
        }
        let rd = match fs::read_dir(dir) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(()),
            Err(_) => return None,
        };
        for ent in rd {
            let ent = ent.ok()?;
            let name_os = ent.file_name();
            let name = name_os.to_str()?;
            if name.starts_with('.') || name.ends_with(".lock") {
                continue;
            }
            let (full_ref, ft) = (format!("{rel_prefix}{name}"), ent.file_type().ok()?);
            if ft.is_dir() {
                if !is_valid_ref_component(name) {
                    return None;
                }
                let next_prefix = format!("{full_ref}/");
                let skip = only_per_wt.is_some_and(|want| {
                    let sub = is_per_worktree_ref(&next_prefix);
                    (!want && sub) || (want && next_prefix != "refs/" && !sub)
                });
                if !skip {
                    self.walk(&ent.path(), &next_prefix, depth + 1, only_per_wt)?;
                }
            } else if ft.is_file() && is_valid_git_ref_name(&full_ref) {
                if only_per_wt.is_some_and(|want| is_per_worktree_ref(&full_ref) != want) {
                    continue;
                }
                match resolve_ref_repo_detail(self.repo, &full_ref, true) {
                    Ok(Some(oid)) => {
                        self.out.insert(full_ref, oid);
                    }
                    Err(true) if !self.strict_symrefs => {
                        self.suppressed.insert(full_ref);
                    }
                    _ => return None,
                }
            } else {
                return None;
            }
        }
        Some(())
    }
}

impl RepoContext {
    pub fn list_refs_under_prefix(&self, prefix: &str) -> Option<Vec<(String, Oid20)>> {
        self.list_refs_under_prefix_opts(prefix, false)
    }

    pub fn list_refs_strict(&self, prefix: &str) -> Option<Vec<(String, Oid20)>> {
        self.list_refs_under_prefix_opts(prefix, true)
    }

    pub fn resolve_exact_ref_unpeeled(&self, ref_name: &str) -> Result<Option<Oid20>, ()> {
        resolve_ref_repo(self, ref_name, false)
    }

    fn list_refs_under_prefix_opts(
        &self,
        prefix: &str,
        strict_symrefs: bool,
    ) -> Option<Vec<(String, Oid20)>> {
        if !self.packed_refs.valid || self.cfg.is_reftable {
            return None;
        }
        let mut scan = LooseScan {
            repo: self,
            strict_symrefs,
            out: BTreeMap::new(),
            suppressed: HashSet::new(),
        };
        let is_linked_wt = self.git_dir != self.common_git_dir;
        let bases: &[(&Path, Option<bool>)] = if is_linked_wt {
            &[(&self.git_dir, Some(true)), (&self.common_git_dir, Some(false))]
        } else {
            &[(&self.common_git_dir, None)]
        };
        for &(base, filter) in bases {
            scan.walk(&base.join(prefix), prefix, 0, filter)?;
        }

        let fresh_pr = reload_packed_if_changed(&self.common_git_dir, &self.packed_refs);
        let pr = fresh_pr.as_ref().unwrap_or(&self.packed_refs);
        if !pr.valid {
            return None;
        }
        let (fully_peeled, mut odb_slot) = (
            pr.fully_peeled,
            if strict_symrefs {
                Some(Some(GitOdb::open_fast(&self.common_git_dir)?))
            } else {
                None
            },
        );
        if let Some(Some(odb)) = odb_slot.as_ref()
            && !scan.out.values().all(|o| odb.object_exists_fast(o))
        {
            return None;
        }
        let ok = pr.for_each_with_prefix(prefix.as_bytes(), |k, oid, peeled| {
            let Ok(s) = std::str::from_utf8(k) else { return false };
            if !is_valid_git_ref_name(s) {
                return false;
            }
            if !(is_linked_wt && is_per_worktree_ref(s))
                && !scan.out.contains_key(s)
                && !scan.suppressed.contains(s)
            {
                let target = match peeled {
                    Some(p) => p,
                    None if fully_peeled || !k.starts_with(b"refs/tags/") => oid,
                    None => peel_tag_oid_with_odb(&self.common_git_dir, &oid, &mut odb_slot),
                };
                if strict_symrefs
                    && let Some(Some(odb)) = odb_slot.as_ref()
                    && (!odb.object_exists_fast(&oid)
                        || (target != oid && !odb.object_exists_fast(&target)))
                {
                    return false;
                }
                scan.out.insert(s.to_string(), target);
            }
            true
        });
        ok.then(|| scan.out.into_iter().collect())
    }

    pub fn has_any_dwim_ref_for(&self, base: &str) -> bool {
        if self.cfg.is_reftable {
            return true;
        }
        let mut any = false;
        for_each_dwim_candidate(base, |cand, r0| {
            any = !matches!(resolve_dwim_candidate(self, cand, r0, true), Ok(None));
            !any
        });
        any
    }

    /// Resolves `<rev>` (including `HEAD`, refs, tags, `~N`, `^N`, `^{commit}`, `^{tree}`,
    /// `^{blob}`, `^{}`, 40-hex OIDs, and unambiguous `4..39`-char hex prefixes) to its object
    /// `Oid20` directly through `GitOdb`.
    pub fn resolve_rev_to_oid(&self, odb: &GitOdb, spec: &str) -> Option<Oid20> {
        let sfx_map = [
            ("^{commit}", &b"commit"[..]),
            ("^{tree}", b"tree"),
            ("^{blob}", b"blob"),
            ("^{}", b""),
        ];
        let (peel_target, core_spec) = sfx_map
            .into_iter()
            .find_map(|(sfx, kind)| spec.strip_suffix(sfx).map(|s| (Some(kind), s)))
            .unwrap_or((None, spec));
        if core_spec.is_empty()
            || core_spec.starts_with('-')
            || core_spec.starts_with(':')
            || ["..", "\\", "@{", "^{"].iter().any(|p| core_spec.contains(p))
        {
            return None;
        }
        let sb = core_spec.as_bytes();
        let split_pos = sb.iter().position(|&b| b == b'~' || b == b'^').unwrap_or(sb.len());
        let base = (!core_spec[..split_pos].is_empty()).then_some(&core_spec[..split_pos])?;
        let mut suffix = &sb[split_pos..];

        let start_oid = if !self.cfg.is_reftable
            && matches!(base, "HEAD" | "@")
            && !self.has_ambiguous_head_ref()
        {
            self.head_oid.filter(|&o| o != ZERO_OID)?
        } else {
            let hex_seed =
                if (4..=40).contains(&base.len()) && base.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let found = odb.lookup_unique_prefix_oid(base.as_bytes()).ok()?;
                    if base.len() == 40 && found.is_none() {
                        return None;
                    }
                    found
                } else {
                    None
                };
            resolve_unique_dwim(self, base, hex_seed, false)?
        };
        let cur_oid = if suffix.is_empty() {
            start_oid
        } else {
            let mut c = odb.peel_any_tag(&start_oid)?;
            let _ = odb.read_tree_oid_fast(&c)?;
            while !suffix.is_empty() {
                match next_rev_hop(&mut suffix)? {
                    (b'~', n) => {
                        for _ in 0..n {
                            c = odb.read_commit(&c)?.first_parent?;
                        }
                    }
                    (_, 0) => _ = odb.read_tree_oid_fast(&c)?,
                    (_, 1) => c = odb.read_commit(&c)?.first_parent?,
                    (_, 2) => c = odb.read_commit_full(&c)?.0.p1?,
                    (_, k) => c = *odb.read_all_parents_and_tree(&c)?.1.get(k - 1)?,
                }
            }
            c
        };

        match peel_target {
            None => Some(cur_oid),
            Some(b"tree") => odb.peel_to_tree_oid(&cur_oid),
            Some(b"commit") => {
                odb.peel_any_tag(&cur_oid).filter(|p| odb.read_tree_oid_fast(p).is_some())
            }
            Some(b"blob") => odb.peel_any_tag(&cur_oid).filter(|p| {
                odb.read_object_header_info(p).is_some_and(|(k, _)| k == ObjKind::Blob)
            }),
            Some(b"") => odb.peel_any_tag(&cur_oid),
            _ => None,
        }
    }

    /// Resolves `<rev>` to its root `tree` `Oid20` directly through `GitOdb` (even when `.zgidx` is cold).
    pub fn resolve_rev_to_tree_oid(&self, odb: &GitOdb, spec: &str) -> Option<Oid20> {
        odb.peel_to_tree_oid(&self.resolve_rev_to_oid(odb, spec)?)
    }

    /// Reads `.git/HEAD` directly if it is a symbolic ref (`ref: <target>`), returning `<target>`.
    pub fn read_head_symref_target(&self) -> Result<Option<String>, ()> {
        if self.cfg.is_reftable {
            return Err(());
        }
        let head_p = self.git_dir.join("HEAD");
        if head_p.symlink_metadata().map_err(|_| ())?.file_type().is_symlink() {
            return Err(());
        }
        let raw = fs::read_to_string(&head_p).map_err(|_| ())?;
        let trimmed = raw.trim_ascii_end();
        let Some(rest) = trimmed.strip_prefix("ref:") else {
            return parse_hex_oid(trimmed.as_bytes()).map(|_| None).ok_or(());
        };
        let rest = rest.trim_ascii();
        if !is_valid_git_ref_name(rest) {
            return Err(());
        }
        let dirs = [
            Some(&self.git_dir),
            (self.git_dir != self.common_git_dir).then_some(&self.common_git_dir),
        ];
        for tp in dirs.into_iter().flatten().map(|d| d.join(rest)) {
            match tp.symlink_metadata() {
                Ok(sm) if sm.file_type().is_file() => {
                    let t_raw = fs::read_to_string(&tp).map_err(|_| ())?;
                    parse_hex_oid(t_raw.trim_ascii_end().as_bytes()).ok_or(())?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(()),
            }
        }
        Ok(Some(rest.to_string()))
    }

    /// Returns unambiguous shortened branch name for `refs/heads/<bname>` (matching
    /// `git symbolic-ref --short HEAD` and `git rev-parse --abbrev-ref HEAD`), or `None` if
    /// another ref namespace collides with `<bname>`.
    pub fn unambiguous_short_head_branch(&self, full: &str) -> Option<String> {
        if self.cfg.is_reftable {
            return None;
        }
        let short = full.strip_prefix("refs/heads/").filter(|s| !s.is_empty() && *s != "HEAD")?;
        let collides = |c: &str, r0| !matches!(resolve_dwim_candidate(self, c, r0, true), Ok(None));
        (!collides(short, true)
            && !["refs/", "refs/tags/", "refs/remotes/"]
                .iter()
                .any(|p| collides(&format!("{p}{short}"), false))
            && !collides(&format!("refs/remotes/{short}/HEAD"), false))
        .then(|| short.to_string())
    }
}
