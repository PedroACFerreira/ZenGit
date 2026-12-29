//! Zero-copy `packed-refs` binary search, `reftable` fallback loader, Git DWIM ref/revision
//! resolver (`HEAD`, tags, `~N`, `^N`, `^{type}`), and multi-worktree tip enumerator.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File},
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
};

#[cfg(not(windows))]
use memmap2::Mmap;

use crate::odb::{
    GitOdb, ObjKind, Oid20, ZERO_OID, parse_hex_oid, peel_loose_tag_oid, peel_tag_oid_with_odb,
};

use super::{RepoContext, repo::apply_git_context};

type PackedRefRec<'a> = (usize, usize, &'a [u8], Oid20, Option<Oid20>);

fn seek_packed_ref_record(body: &[u8], pos: usize) -> Option<PackedRefRec<'_>> {
    if body.is_empty() || body.last() != Some(&b'\n') {
        return None;
    }
    let mut p = pos.min(body.len() - 1);
    while p > 0 && body[p - 1] != b'\n' {
        p -= 1;
    }
    let nl0 = body[p..].iter().position(|&b| b == b'\n')?;
    let l0 = &body[p..p + nl0];
    let (rec_s, line_end, line) = if l0.starts_with(b"^") {
        if p == 0 {
            return None;
        }
        p -= 1;
        while p > 0 && body[p - 1] != b'\n' {
            p -= 1;
        }
        let nl1 = body[p..].iter().position(|&b| b == b'\n')?;
        (p, p + nl1, &body[p..p + nl1])
    } else {
        (p, p + nl0, l0)
    };
    if line.len() <= 41
        || line.ends_with(b"\r")
        || line[40] != b' '
        || !line[41..].starts_with(b"refs/")
    {
        return None;
    }
    let oid = parse_hex_oid(&line[..40])?;
    let ref_b = &line[41..];
    if ref_b.contains(&0) {
        return None;
    }
    let mut next_p = (line_end + 1).min(body.len());
    let mut peeled = None;
    if next_p < body.len() {
        let nl_rel = body[next_p..].iter().position(|&b| b == b'\n')?;
        let le = next_p + nl_rel;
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
        let mid = lo + (hi - lo) / 2;
        let (rec_s, rec_e, ref_b, _, _) = seek_packed_ref_record(body, mid)?;
        if rec_s < lo || rec_e <= rec_s || rec_e > hi {
            return None;
        }
        if ref_b < target {
            lo = rec_e;
        } else {
            hi = rec_s;
        }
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
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (m.dev(), m.ino())
    };
    #[cfg(not(unix))]
    let (dev, ino) = (0u64, 0u64);
    PackedRefsStamp {
        present: true,
        dev,
        ino,
        len: m.len(),
        mtime_ns,
    }
}

fn read_packed_refs_stamp(common: &Path) -> PackedRefsStamp {
    let Ok(m) = fs::symlink_metadata(common.join("packed-refs")) else {
        return PackedRefsStamp::default();
    };
    packed_refs_stamp_from_meta(&m)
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
}

const AMBIG_HEAD_REFS: [&str; 5] = [
    "refs/HEAD",
    "refs/heads/HEAD",
    "refs/tags/HEAD",
    "refs/remotes/HEAD",
    "refs/remotes/HEAD/HEAD",
];

#[inline]
pub(super) fn is_ambig_head_ref_bytes(b: &[u8]) -> bool {
    AMBIG_HEAD_REFS.iter().any(|h| h.as_bytes() == b)
}

impl PackedRefsCache {
    pub(super) fn invalid() -> Self {
        Self::default()
    }

    pub(super) fn empty_valid() -> Self {
        Self {
            mmap: None,
            body_off: 0,
            entries: Vec::new(),
            stamp: PackedRefsStamp::default(),
            valid: true,
            ambiguous_head: false,
            fully_peeled: true,
        }
    }

    pub(super) fn load(common: &Path) -> Self {
        let p = common.join("packed-refs");
        let lstat_m = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Self::empty_valid(),
            Err(_) => return Self::invalid(),
        };
        if !lstat_m.file_type().is_file() || lstat_m.len() > 64 * 1024 * 1024 {
            return Self::invalid();
        }
        let file = match File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Self::empty_valid(),
            Err(_) => return Self::invalid(),
        };
        let Ok(m) = file.metadata() else {
            return Self::invalid();
        };
        if !m.is_file() || m.len() > 64 * 1024 * 1024 {
            return Self::invalid();
        }
        let stamp = packed_refs_stamp_from_meta(&m);
        if m.len() == 0 {
            let mut ev = Self::empty_valid();
            ev.stamp = stamp;
            return ev;
        }
        #[cfg(not(windows))]
        let Ok(mmap) = (unsafe { Mmap::map(&file) }).map(PackedRefsBacking::Mmap) else {
            return Self::invalid();
        };
        #[cfg(windows)]
        let mmap = {
            use std::io::Read as _;
            let mut buf = Vec::with_capacity(m.len() as usize);
            let mut bounded = file.take(64 * 1024 * 1024 + 1);
            if bounded.read_to_end(&mut buf).is_err() || buf.len() > 64 * 1024 * 1024 {
                return Self::invalid();
            }
            PackedRefsBacking::Owned(buf)
        };
        if mmap.is_empty() {
            let mut ev = Self::empty_valid();
            ev.stamp = stamp;
            return ev;
        }
        if mmap.last() != Some(&b'\n') {
            return Self::invalid();
        }

        let mut pos = 0usize;
        let mut declared_sorted = false;
        let mut fully_peeled = false;
        while pos < mmap.len() {
            let Some(nl_rel) = mmap[pos..].iter().position(|&b| b == b'\n') else {
                return Self::invalid();
            };
            let le = pos + nl_rel;
            let l = &mmap[pos..le];
            if l.ends_with(b"\r") {
                return Self::invalid();
            }
            if l.is_empty() {
                pos = le + 1;
                continue;
            }
            if l.starts_with(b"#") {
                if l.starts_with(b"# pack-refs with:") {
                    for tok in l.split(|&b| b.is_ascii_whitespace()) {
                        if tok == b"sorted" {
                            declared_sorted = true;
                        } else if tok == b"fully-peeled" {
                            fully_peeled = true;
                        }
                    }
                }
                pos = le + 1;
                continue;
            }
            break;
        }
        if pos >= mmap.len() {
            let mut ev = Self::empty_valid();
            ev.stamp = stamp;
            return ev;
        }

        if declared_sorted {
            let body = &mmap[pos..];
            if seek_packed_ref_record(body, 0).is_some_and(|(s, _, _, _, _)| s == 0)
                && seek_packed_ref_record(body, body.len() - 1)
                    .is_some_and(|(_, e, _, _, _)| e == body.len())
            {
                let mut cache = Self {
                    mmap: Some(Arc::new(mmap)),
                    body_off: pos,
                    entries: Vec::new(),
                    stamp,
                    valid: true,
                    ambiguous_head: false,
                    fully_peeled,
                };
                cache.ambiguous_head = AMBIG_HEAD_REFS
                    .iter()
                    .any(|h| !matches!(cache.lookup_bytes(h.as_bytes()), Ok(None)));
                return cache;
            }
        }

        let mut entries: Vec<(Vec<u8>, Oid20, Option<Oid20>)> =
            Vec::with_capacity(mmap[pos..].len() / 64);
        let mut ambiguous_head = false;
        let mut sorted = true;
        for l in mmap[pos..mmap.len() - 1].split(|&b| b == b'\n') {
            if l.is_empty() || l.starts_with(b"#") || l.ends_with(b"\r") {
                return Self::invalid();
            }
            if let Some(peeled) = l.strip_prefix(b"^") {
                let Some(p_oid) = parse_hex_oid(peeled) else {
                    return Self::invalid();
                };
                let Some(last) = entries.last_mut() else {
                    return Self::invalid();
                };
                if last.2.is_some() {
                    return Self::invalid();
                }
                last.2 = Some(p_oid);
                continue;
            }
            if l.len() <= 41 || l[40] != b' ' || !l[41..].starts_with(b"refs/") {
                return Self::invalid();
            }
            let Some(oid) = parse_hex_oid(&l[..40]) else {
                return Self::invalid();
            };
            let ref_b = &l[41..];
            if ref_b.contains(&0) {
                return Self::invalid();
            }
            if is_ambig_head_ref_bytes(ref_b) {
                ambiguous_head = true;
            }
            if let Some(prev) = entries.last()
                && prev.0.as_slice() >= ref_b
            {
                sorted = false;
            }
            entries.push((ref_b.to_vec(), oid, None));
        }
        if !sorted {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            if entries.windows(2).any(|w| w[0].0 == w[1].0) {
                return Self::invalid();
            }
        }
        Self {
            mmap: None,
            body_off: 0,
            entries,
            stamp,
            valid: true,
            ambiguous_head,
            fully_peeled,
        }
    }

    #[inline]
    fn lookup_bytes(&self, target: &[u8]) -> Result<Option<(Oid20, Option<Oid20>)>, ()> {
        if !self.valid {
            return Err(());
        }
        if let Some(ref mm) = self.mmap {
            let body = &mm[self.body_off..];
            let pos = mmap_packed_refs_partition_point(body, target).ok_or(())?;
            if pos >= body.len() {
                return Ok(None);
            }
            let (_, rec_e, ref_b, oid, peeled) = seek_packed_ref_record(body, pos).ok_or(())?;
            if ref_b != target {
                return Ok(None);
            }
            if rec_e < body.len()
                && seek_packed_ref_record(body, rec_e)
                    .is_none_or(|(_, _, next_ref, _, _)| next_ref == target)
            {
                return Err(());
            }
            return Ok(Some((oid, peeled)));
        }
        Ok(self
            .entries
            .binary_search_by(|(k, _, _)| k.as_slice().cmp(target))
            .ok()
            .map(|idx| (self.entries[idx].1, self.entries[idx].2)))
    }

    #[inline]
    pub(super) fn lookup(&self, ref_name: &str) -> Result<Option<(Oid20, Option<Oid20>)>, ()> {
        self.lookup_bytes(ref_name.as_bytes())
    }

    #[inline]
    pub fn has_prefix(&self, prefix: &[u8]) -> bool {
        if !self.valid {
            return true;
        }
        if let Some(ref mm) = self.mmap {
            let body = &mm[self.body_off..];
            let Some(pos) = mmap_packed_refs_partition_point(body, prefix) else {
                return true;
            };
            if pos >= body.len() {
                return false;
            }
            return seek_packed_ref_record(body, pos)
                .is_none_or(|(_, _, ref_b, _, _)| ref_b.starts_with(prefix));
        }
        let idx = self
            .entries
            .partition_point(|(k, _, _)| k.as_slice() < prefix);
        self.entries
            .get(idx)
            .is_some_and(|(k, _, _)| k.starts_with(prefix))
    }

    fn for_each_with_prefix(
        &self,
        prefix: &[u8],
        mut visit: impl FnMut(&[u8], Oid20, Option<Oid20>) -> bool,
    ) -> bool {
        if !self.valid {
            return false;
        }
        if let Some(ref mm) = self.mmap {
            let body = &mm[self.body_off..];
            let Some(mut pos) = mmap_packed_refs_partition_point(body, prefix) else {
                return false;
            };
            let mut prev_ref: Option<&[u8]> = None;
            while pos < body.len() {
                let Some((_, rec_e, ref_b, oid, peeled)) = seek_packed_ref_record(body, pos) else {
                    return false;
                };
                if let Some(pr) = prev_ref
                    && pr >= ref_b
                {
                    return false;
                }
                prev_ref = Some(ref_b);
                if !ref_b.starts_with(prefix) {
                    break;
                }
                if !visit(ref_b, oid, peeled) {
                    return false;
                }
                pos = rec_e;
            }
            return true;
        }
        let start = self
            .entries
            .partition_point(|(k, _, _)| k.as_slice() < prefix);
        for (k, oid, peeled) in &self.entries[start..] {
            if !k.starts_with(prefix) {
                break;
            }
            if !visit(k.as_slice(), *oid, *peeled) {
                return false;
            }
        }
        true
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
            return (Self::invalid(), None, false);
        };
        if !out.status.success() {
            if out.status.code() == Some(1) && out.stdout.is_empty() {
                return (Self::empty_valid(), None, false);
            }
            return (Self::invalid(), None, false);
        }
        let mut entries: Vec<(Vec<u8>, Oid20, Option<Oid20>)> = Vec::new();
        let mut ambiguous_head = false;
        let mut head_oid = None;
        let mut has_replace = false;
        let mut sorted = true;
        for raw in out.stdout.split(|&b| b == b'\n') {
            let l = raw.strip_suffix(b"\r").unwrap_or(raw);
            if l.is_empty() {
                continue;
            }
            if l.len() <= 41 || l[40] != b' ' {
                return (Self::invalid(), None, false);
            }
            let Some(oid) = parse_hex_oid(&l[..40]) else {
                return (Self::invalid(), None, false);
            };
            let ref_b = &l[41..];
            if ref_b == b"HEAD" {
                head_oid = Some(oid);
                continue;
            }
            if let Some(base_ref) = ref_b.strip_suffix(b"^{}") {
                if let Some(last) = entries.last_mut()
                    && last.0.as_slice() == base_ref
                {
                    last.2 = Some(oid);
                }
                continue;
            }
            if !ref_b.starts_with(b"refs/")
                && !matches!(
                    ref_b,
                    b"ORIG_HEAD" | b"MERGE_HEAD" | b"CHERRY_PICK_HEAD" | b"REVERT_HEAD"
                )
            {
                continue;
            }
            if ref_b.starts_with(b"refs/replace/") {
                has_replace = true;
            }
            if is_ambig_head_ref_bytes(ref_b) {
                ambiguous_head = true;
            }
            if let Some(prev) = entries.last()
                && prev.0.as_slice() >= ref_b
            {
                sorted = false;
            }
            entries.push((ref_b.to_vec(), oid, None));
        }
        if !sorted {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries.dedup_by(|a, b| a.0 == b.0);
        }
        (
            Self {
                mmap: None,
                body_off: 0,
                entries,
                stamp: PackedRefsStamp::default(),
                valid: true,
                ambiguous_head,
                fully_peeled: true,
            },
            head_oid,
            has_replace,
        )
    }
}

pub(super) fn is_valid_ref_component(seg: &str) -> bool {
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
    if matches!(
        name,
        "HEAD"
            | "ORIG_HEAD"
            | "MERGE_HEAD"
            | "CHERRY_PICK_HEAD"
            | "REVERT_HEAD"
            | "BISECT_HEAD"
            | "AUTO_MERGE"
            | "FETCH_HEAD"
    ) {
        return true;
    }
    if name.is_empty() || name.starts_with('/') || name.ends_with('/') || !name.contains('/') {
        return false;
    }
    name.split('/').all(is_valid_ref_component)
}

#[inline]
fn is_per_worktree_ref(ref_name: &str) -> bool {
    ref_name == "HEAD"
        || ref_name.starts_with("refs/bisect/")
        || ref_name.starts_with("refs/worktree/")
        || ref_name.starts_with("refs/rewritten/")
        || (!ref_name.contains('/') && (ref_name == "AUTO_MERGE" || ref_name.ends_with("_HEAD")))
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
) -> Result<Option<Oid20>, ()> {
    if depth >= 5 {
        return Err(());
    }
    if !is_valid_git_ref_name(ref_name) {
        return Ok(None);
    }
    if depth == 0
        && ref_name == "HEAD"
        && let Some(hd) = env.cached_head
    {
        return Ok(Some(hd));
    }
    let per_wt = is_per_worktree_ref(ref_name);
    if env.is_reftable {
        if ref_name == "HEAD" && depth == 0 {
            return Ok(None);
        }
        if !ref_name.starts_with("refs/") {
            return Err(());
        }
    } else {
        let base = if per_wt || env.git_dir == env.common {
            env.git_dir
        } else {
            env.common
        };
        match fs::read_to_string(base.join(ref_name)) {
            Ok(txt) => {
                let t = txt.trim_ascii_end();
                if let Some(rest) = t.strip_prefix("ref:") {
                    return match resolve_ref_at(env, rest.trim_ascii(), depth + 1)? {
                        Some(oid) => Ok(Some(oid)),
                        None => Err(()),
                    };
                }
                let oid = parse_hex_oid(t.as_bytes()).ok_or(())?;
                return Ok(Some(
                    if env.peel_tags && ref_name.starts_with("refs/tags/") {
                        peel_loose_tag_oid(env.common, &oid)
                    } else {
                        oid
                    },
                ));
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::NotADirectory
                        | std::io::ErrorKind::IsADirectory
                ) => {}
            Err(_) => return Err(()),
        }
        if per_wt {
            return Ok(None);
        }
    }
    let fresh_packed =
        if !env.is_reftable && read_packed_refs_stamp(env.common) != env.packed_refs.stamp {
            Some(PackedRefsCache::load(env.common))
        } else {
            None
        };
    let pr = fresh_packed.as_ref().unwrap_or(env.packed_refs);
    let Some((oid, peeled)) = pr.lookup(ref_name)? else {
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
fn resolve_ref_repo(
    repo: &RepoContext,
    ref_name: &str,
    peel_tags: bool,
) -> Result<Option<Oid20>, ()> {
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
pub(super) fn resolve_ref_peeled(repo: &RepoContext, ref_name: &str) -> Option<Oid20> {
    resolve_ref_repo(repo, ref_name, true).ok().flatten()
}

/// Evaluates Git's DWIM rule 0 (`"%.*s"`) and rules 1..5 (`refs/*`, `refs/tags/*`, `refs/heads/*`,
/// `refs/remotes/*`, `refs/remotes/*/HEAD`), catching root-level loose refs while ignoring
/// non-ref `.git/` metadata files (`config`, `index`, `description`, etc.).
pub(super) fn resolve_dwim_candidate(
    repo: &RepoContext,
    cand: &str,
    is_rule0: bool,
) -> Result<Option<Oid20>, ()> {
    resolve_dwim_candidate_mode(repo, cand, is_rule0, true)
}

fn resolve_dwim_candidate_mode(
    repo: &RepoContext,
    cand: &str,
    is_rule0: bool,
    peel_tags: bool,
) -> Result<Option<Oid20>, ()> {
    if is_rule0 && !cand.contains('/') {
        if cand == "HEAD" {
            return Ok(repo.head_oid);
        }
        if !is_valid_ref_component(cand)
            || matches!(
                cand,
                "config"
                    | "config.worktree"
                    | "index"
                    | "description"
                    | "packed-refs"
                    | "commondir"
                    | "gitdir"
                    | "COMMIT_EDITMSG"
                    | "TAG_EDITMSG"
                    | "MERGE_MSG"
                    | "SQUASH_MSG"
            )
        {
            return Ok(None);
        }
        if repo.cfg.is_reftable {
            return if is_valid_git_ref_name(cand) {
                Err(())
            } else {
                Ok(None)
            };
        }
        let hit = |d: &Path| fs::symlink_metadata(d.join(cand)).is_ok_and(|m| !m.is_dir());
        if hit(&repo.git_dir) || (repo.git_dir != repo.common_git_dir && hit(&repo.common_git_dir))
        {
            return Err(());
        }
        return Ok(None);
    }
    resolve_ref_repo(repo, cand, peel_tags)
}

pub(super) fn for_each_dwim_candidate(base: &str, mut f: impl FnMut(&str, bool) -> bool) {
    let is_r0 = !base.starts_with("refs/");
    if !f(base, is_r0) || !is_r0 {
        return;
    }
    const RULES: [(&[u8], &[u8]); 5] = [
        (b"refs/", b""),
        (b"refs/tags/", b""),
        (b"refs/heads/", b""),
        (b"refs/remotes/", b""),
        (b"refs/remotes/", b"/HEAD"),
    ];
    let bb = base.as_bytes();
    if bb.len() <= 230 {
        let mut stack = [0u8; 256];
        for (pfx, sfx) in RULES {
            let total = pfx.len() + bb.len() + sfx.len();
            stack[..pfx.len()].copy_from_slice(pfx);
            stack[pfx.len()..pfx.len() + bb.len()].copy_from_slice(bb);
            stack[pfx.len() + bb.len()..total].copy_from_slice(sfx);
            let s = unsafe { std::str::from_utf8_unchecked(&stack[..total]) };
            if !f(s, false) {
                return;
            }
        }
    } else {
        for cand in [
            format!("refs/{base}"),
            format!("refs/tags/{base}"),
            format!("refs/heads/{base}"),
            format!("refs/remotes/{base}"),
            format!("refs/remotes/{base}/HEAD"),
        ] {
            if !f(&cand, false) {
                return;
            }
        }
    }
}

/// Visits non-ZERO `HEAD` OIDs across the primary common `.git` dir (when running from a linked
/// worktree) and every `.git/worktrees/*/` directory. When `strict_all` is true (for `--all`
/// walks), returns `None` if `reftable` or per-worktree `refs/{bisect,rewritten,worktree}` exist.
pub(super) fn for_each_other_worktree_head(
    repo: &RepoContext,
    strict_all: bool,
    mut visit: impl FnMut(Oid20) -> Option<()>,
) -> Option<()> {
    if strict_all && repo.cfg.is_reftable && repo.git_dir != repo.common_git_dir {
        return None;
    }
    if repo.git_dir != repo.common_git_dir
        && let Some(main_hd) = resolve_worktree_head_raw(
            &repo.common_git_dir,
            &repo.common_git_dir,
            &repo.packed_refs,
        )
        .filter(|&o| o != ZERO_OID)
    {
        visit(main_hd)?;
    }
    if let Ok(wrd) = fs::read_dir(repo.common_git_dir.join("worktrees")) {
        for ent in wrd.flatten() {
            let wt_gd = ent.path();
            if !wt_gd.is_dir() {
                continue;
            }
            if strict_all {
                if repo.cfg.is_reftable {
                    return None;
                }
                for sub in ["refs/bisect", "refs/rewritten", "refs/worktree"] {
                    if wt_gd.join(sub).exists() {
                        return None;
                    }
                }
            }
            if let Some(wt_hd) =
                resolve_worktree_head_raw(&wt_gd, &repo.common_git_dir, &repo.packed_refs)
                    .filter(|&o| o != ZERO_OID)
            {
                visit(wt_hd)?;
            }
        }
    }
    Some(())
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
        let pb = prefix.as_bytes();
        let mut map: BTreeMap<String, Oid20> = BTreeMap::new();
        let mut suppressed: std::collections::HashSet<String> = std::collections::HashSet::new();
        #[allow(clippy::too_many_arguments)]
        fn walk_loose_dir(
            repo: &RepoContext,
            dir: &Path,
            rel_prefix: &str,
            depth: usize,
            only_per_wt: Option<bool>,
            strict_symrefs: bool,
            out: &mut BTreeMap<String, Oid20>,
            suppressed: &mut std::collections::HashSet<String>,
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
                let full_ref = format!("{rel_prefix}{name}");
                let ft = ent.file_type().ok()?;
                if ft.is_dir() {
                    if !is_valid_ref_component(name) {
                        return None;
                    }
                    let next_prefix = format!("{full_ref}/");
                    if let Some(want_per_wt) = only_per_wt {
                        let is_pwt_sub = is_per_worktree_ref(&next_prefix);
                        if !want_per_wt && is_pwt_sub {
                            continue;
                        }
                        if want_per_wt && next_prefix != "refs/" && !is_pwt_sub {
                            continue;
                        }
                    }
                    walk_loose_dir(
                        repo,
                        &ent.path(),
                        &next_prefix,
                        depth + 1,
                        only_per_wt,
                        strict_symrefs,
                        out,
                        suppressed,
                    )?;
                } else if ft.is_file() {
                    if !is_valid_git_ref_name(&full_ref) {
                        return None;
                    }
                    if let Some(want_per_wt) = only_per_wt
                        && is_per_worktree_ref(&full_ref) != want_per_wt
                    {
                        continue;
                    }
                    match resolve_ref_peeled(repo, &full_ref) {
                        Some(oid) => {
                            out.insert(full_ref, oid);
                        }
                        None => {
                            if !strict_symrefs
                                && let Ok(txt) = fs::read_to_string(ent.path())
                                && txt.trim_start().starts_with("ref:")
                            {
                                suppressed.insert(full_ref);
                                continue;
                            }
                            return None;
                        }
                    }
                } else {
                    return None;
                }
            }
            Some(())
        }
        // Walk loose refs FIRST, then read `packed-refs` (reloading if `git pack-refs` updated
        // `packed-refs` during the loose scan) so concurrent `pack-refs --all --prune` can never
        // hide or drop a ref!
        let is_linked_wt = self.git_dir != self.common_git_dir;
        if is_linked_wt {
            walk_loose_dir(
                self,
                &self.git_dir.join(prefix),
                prefix,
                0,
                Some(true),
                strict_symrefs,
                &mut map,
                &mut suppressed,
            )?;
            walk_loose_dir(
                self,
                &self.common_git_dir.join(prefix),
                prefix,
                0,
                Some(false),
                strict_symrefs,
                &mut map,
                &mut suppressed,
            )?;
        } else {
            walk_loose_dir(
                self,
                &self.common_git_dir.join(prefix),
                prefix,
                0,
                None,
                strict_symrefs,
                &mut map,
                &mut suppressed,
            )?;
        }

        let fresh_pr = if read_packed_refs_stamp(&self.common_git_dir) != self.packed_refs.stamp {
            Some(PackedRefsCache::load(&self.common_git_dir))
        } else {
            None
        };
        let pr = fresh_pr.as_ref().unwrap_or(&self.packed_refs);
        if !pr.valid {
            return None;
        }
        let fully_peeled = pr.fully_peeled;
        let mut odb_slot = None;
        let ok = pr.for_each_with_prefix(pb, |k, oid, peeled| {
            let Ok(s) = std::str::from_utf8(k) else {
                return false;
            };
            if !is_valid_git_ref_name(s) {
                return false;
            }
            if (is_linked_wt && is_per_worktree_ref(s))
                || map.contains_key(s)
                || suppressed.contains(s)
            {
                return true;
            }
            let target = match peeled {
                Some(p) => p,
                None if fully_peeled || !k.starts_with(b"refs/tags/") => oid,
                None => peel_tag_oid_with_odb(&self.common_git_dir, &oid, &mut odb_slot),
            };
            map.insert(s.to_string(), target);
            true
        });
        if !ok {
            return None;
        }
        Some(map.into_iter().collect())
    }

    pub fn has_any_dwim_ref_for(&self, base: &str) -> bool {
        let mut any = false;
        for_each_dwim_candidate(base, |cand, r0| {
            if !matches!(resolve_dwim_candidate(self, cand, r0), Ok(None)) {
                any = true;
                false
            } else {
                true
            }
        });
        any
    }

    /// Resolves `<rev>` (including `HEAD`, refs, tags, `~N`, `^N`, `^{commit}`, `^{tree}`,
    /// `^{blob}`, `^{}`, 40-hex OIDs, and unambiguous `4..39`-char hex prefixes) to its object
    /// `Oid20` directly through `GitOdb`.
    pub fn resolve_rev_to_oid(&self, odb: &GitOdb, spec: &str) -> Option<Oid20> {
        let (peel_target, core_spec) = if let Some(s) = spec.strip_suffix("^{commit}") {
            (Some(b"commit".as_slice()), s)
        } else if let Some(s) = spec.strip_suffix("^{tree}") {
            (Some(b"tree".as_slice()), s)
        } else if let Some(s) = spec.strip_suffix("^{blob}") {
            (Some(b"blob".as_slice()), s)
        } else if let Some(s) = spec.strip_suffix("^{}") {
            (Some(b"".as_slice()), s)
        } else {
            (None, spec)
        };
        if core_spec.is_empty()
            || core_spec.starts_with('-')
            || core_spec.starts_with(':')
            || core_spec.contains("..")
            || core_spec.contains('\\')
            || core_spec.contains("@{")
            || core_spec.contains("^{")
        {
            return None;
        }
        let sb = core_spec.as_bytes();
        let split_pos = sb
            .iter()
            .position(|&b| b == b'~' || b == b'^')
            .unwrap_or(sb.len());
        let base = &core_spec[..split_pos];
        if base.is_empty() {
            return None;
        }
        let mut suffix = &sb[split_pos..];

        let mut hit_oid: Option<Oid20> = None;
        if (base == "HEAD" || base == "@") && !self.has_ambiguous_head_ref() {
            hit_oid = self.head_oid;
        } else {
            if (4..=40).contains(&base.len()) && base.bytes().all(|b| b.is_ascii_hexdigit()) {
                match odb.lookup_unique_prefix_oid(base.as_bytes()) {
                    Ok(Some(hex_oid)) => hit_oid = Some(hex_oid),
                    Ok(None) => {}
                    Err(()) => return None,
                }
            }
            let mut ambig_err = false;
            for_each_dwim_candidate(base, |cand, r0| {
                match resolve_dwim_candidate_mode(self, cand, r0, false) {
                    Ok(Some(raw_oid)) => {
                        if hit_oid.is_some() {
                            ambig_err = true;
                            false
                        } else {
                            hit_oid = Some(raw_oid);
                            true
                        }
                    }
                    Ok(None) => true,
                    Err(()) => {
                        ambig_err = true;
                        false
                    }
                }
            });
            if ambig_err {
                return None;
            }
        }
        let start_oid = hit_oid.filter(|&o| o != ZERO_OID)?;
        let mut cur_oid = if suffix.is_empty() {
            start_oid
        } else {
            let mut c = odb.peel_any_tag(&start_oid)?;
            let _ = odb.read_tree_oid_fast(&c)?;
            while !suffix.is_empty() {
                let op = suffix[0];
                if op != b'~' && op != b'^' {
                    return None;
                }
                suffix = &suffix[1..];
                let num_len = suffix.iter().take_while(|b| b.is_ascii_digit()).count();
                let n: usize = if num_len == 0 {
                    1
                } else {
                    std::str::from_utf8(&suffix[..num_len]).ok()?.parse().ok()?
                };
                suffix = &suffix[num_len..];
                if !suffix.is_empty() && !matches!(suffix[0], b'~' | b'^') {
                    return None;
                }
                if op == b'~' {
                    for _ in 0..n {
                        c = odb.read_commit(&c)?.first_parent?;
                    }
                } else {
                    match n {
                        0 => {
                            let _ = odb.read_tree_oid_fast(&c)?;
                        }
                        1 => {
                            c = odb.read_commit(&c)?.first_parent?;
                        }
                        2 => {
                            let (meta, _) = odb.read_commit_full(&c)?;
                            c = meta.p1?;
                        }
                        k => {
                            let (_, parents) = odb.read_all_parents_and_tree(&c)?;
                            c = *parents.get(k - 1)?;
                        }
                    }
                }
            }
            c
        };

        match peel_target {
            None => Some(cur_oid),
            Some(b"tree") => odb.peel_to_tree_oid(&cur_oid),
            Some(b"commit") => {
                cur_oid = odb.peel_any_tag(&cur_oid)?;
                let _ = odb.read_tree_oid_fast(&cur_oid)?;
                Some(cur_oid)
            }
            Some(b"blob") => {
                cur_oid = odb.peel_any_tag(&cur_oid)?;
                odb.read_object_header_info(&cur_oid)
                    .filter(|(k, _)| *k == ObjKind::Blob)
                    .map(|_| cur_oid)
            }
            Some(b"") => odb.peel_any_tag(&cur_oid),
            _ => None,
        }
    }

    /// Resolves `<rev>` to its root `tree` `Oid20` directly through `GitOdb` (even when `.zgidx` is cold).
    pub fn resolve_rev_to_tree_oid(&self, odb: &GitOdb, spec: &str) -> Option<Oid20> {
        let oid = self.resolve_rev_to_oid(odb, spec)?;
        odb.peel_to_tree_oid(&oid)
    }

    /// Reads `.git/HEAD` directly if it is a symbolic ref (`ref: <target>`), returning `<target>`.
    pub fn read_head_symref_target(&self) -> Result<Option<String>, ()> {
        if self.cfg.is_reftable {
            return Err(());
        }
        let head_p = self.git_dir.join("HEAD");
        if head_p
            .symlink_metadata()
            .map_err(|_| ())?
            .file_type()
            .is_symlink()
        {
            return Err(());
        }
        let raw = fs::read_to_string(&head_p).map_err(|_| ())?;
        let trimmed = raw.trim_ascii_end();
        let Some(rest) = trimmed.strip_prefix("ref:") else {
            return if parse_hex_oid(trimmed.as_bytes()).is_some() {
                Ok(None)
            } else {
                Err(())
            };
        };
        let rest = rest.trim_ascii();
        if !is_valid_git_ref_name(rest) {
            return Err(());
        }
        let bases = [
            Some(&self.git_dir),
            (self.git_dir != self.common_git_dir).then_some(&self.common_git_dir),
        ];
        for base in bases.into_iter().flatten() {
            let tp = base.join(rest);
            match tp.symlink_metadata() {
                Ok(sm) => {
                    if !sm.file_type().is_file() {
                        return Err(());
                    }
                    let t_raw = fs::read_to_string(&tp).map_err(|_| ())?;
                    if parse_hex_oid(t_raw.trim_ascii_end().as_bytes()).is_none() {
                        return Err(());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(()),
            }
        }
        Ok(Some(rest.to_string()))
    }

    /// Returns unambiguous shortened branch name for `refs/heads/<bname>` (matching
    /// `git symbolic-ref --short HEAD` and `git rev-parse --abbrev-ref HEAD`), or `None` if
    /// another ref namespace collides with `<bname>`.
    pub fn unambiguous_short_head_branch(&self, full: &str) -> Option<String> {
        let short = full.strip_prefix("refs/heads/")?;
        if short.is_empty() || short == "HEAD" {
            return None;
        }
        for collide in [
            short.to_string(),
            format!("refs/{short}"),
            format!("refs/tags/{short}"),
            format!("refs/remotes/{short}"),
            format!("refs/remotes/{short}/HEAD"),
        ] {
            if !matches!(
                resolve_dwim_candidate(self, &collide, collide == short),
                Ok(None)
            ) {
                return None;
            }
        }
        Some(short.to_string())
    }
}
