//! Zero-copy read-only Git Object Database (`GitOdb`) for Pack v2 + loose objects.

use std::{
    cell::RefCell,
    cmp::Ordering,
    collections::HashMap,
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering as AtomicOrdering},
    },
};

use crate::{
    auth::fnv1a_32,
    sys::{be_u32, read_bounded_regular_file},
};
use flate2::Decompress;
use memmap2::Mmap;

pub type Oid20 = [u8; 20];
pub const ZERO_OID: Oid20 = [0u8; 20];
pub const EMPTY_TREE_OID: Oid20 = [
    0x4b, 0x82, 0x5d, 0xc6, 0x42, 0xcb, 0x6e, 0xb9, 0xa0, 0x60, 0xe5, 0x4b, 0xf8, 0xd6, 0x92, 0x88,
    0xfb, 0xee, 0x49, 0x04,
];

const MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024;
const MAX_DELTA_CHAIN_BYTES: usize = 128 * 1024 * 1024;
const MAX_CACHED_SINGLE_OBJ: usize = 1024 * 1024;
const MAX_TLS_PACK_CACHE_BYTES: usize = 3 * 1024 * 1024;
const MAX_TLS_TREE_CACHE_BYTES: usize = 1536 * 1024;
const MAX_DELTA_DEPTH: usize = 2048;
const MAX_TREE_DEPTH: usize = 1024;

static NEXT_ODB_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjKind {
    Commit,
    Tree,
    Blob,
    Tag,
}

pub enum ReadObjOutcome {
    Data(ObjKind, Arc<Vec<u8>>),
    Oversize,
    Missing,
}

#[derive(Clone, Debug)]
pub struct ParsedCommit {
    pub tree: Oid20,
    pub first_parent: Option<Oid20>,
    pub is_merge: bool,
}

#[derive(Clone, Debug)]
pub struct FullCommitMeta {
    pub tree: Oid20,
    pub p0: Option<Oid20>,
    pub p1: Option<Oid20>,
    pub extra_parents: bool,
    pub commit_time: u64,
}

#[derive(Clone, Debug)]
pub enum FileChange {
    Added {
        mode: u32,
        new_oid: Oid20,
    },
    Deleted {
        mode: u32,
        old_oid: Oid20,
    },
    Modified {
        old_mode: u32,
        new_mode: u32,
        old_oid: Oid20,
        new_oid: Oid20,
    },
}

pub enum CommitMetaText {
    Ok {
        text: Vec<u8>,
        custom_encoding: bool,
    },
    Saturated,
    Missing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeDiffOutcome {
    Ok,
    Saturated,
    MissingObject,
}

#[derive(Clone, Debug)]
pub struct PathFileChange {
    pub path: Vec<u8>,
    pub change: FileChange,
}

struct PackEntry {
    pack_path: PathBuf,
    idx: Option<Mmap>,
    pack: std::sync::OnceLock<Option<Mmap>>,
    num_objects: u32,
    idx_version: u8,
}

struct CommitGraphLayer {
    mmap: Mmap,
    oidf_off: usize,
    oidl_off: usize,
    cdat_off: usize,
    edge_range: Option<(usize, usize)>,
    base_count: usize,
    num_commits: usize,
}

struct CommitGraph {
    layers: Vec<CommitGraphLayer>,
}

struct MultiPackIdx {
    mmap: Mmap,
    oidf_off: usize,
    oidl_off: usize,
    ooff_off: usize,
    loff_off: Option<(usize, usize)>,
    num_objects: usize,
    pack_map: Vec<Option<usize>>,
}

pub struct GitOdb {
    odb_id: u64,
    object_dirs: Vec<PathBuf>,
    packs: Vec<PackEntry>,
    midxes: Vec<MultiPackIdx>,
    fallback_packs: Vec<usize>,
    commit_graphs: Vec<CommitGraph>,
    shallow_oids: Vec<Oid20>,
    cached_fp: Option<u32>,
}

#[derive(Default, Clone, Copy)]
struct FxHasher(u64);

impl std::hash::Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517cc1b727220a95);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_u64(i as u64);
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for c in chunks {
            self.write_u64(u64::from_le_bytes(*c));
        }
        for &b in rem {
            self.write_u64(u64::from(b));
        }
    }
}

type FxBuildHasher = std::hash::BuildHasherDefault<FxHasher>;
type CachedObj = (ObjKind, Arc<Vec<u8>>);

struct ThreadCache {
    odb_id: u64,
    pack_bases: HashMap<(usize, u64), CachedObj, FxBuildHasher>,
    pack_old: HashMap<(usize, u64), CachedObj, FxBuildHasher>,
    pack_bytes: usize,
    trees: HashMap<Oid20, Arc<Vec<u8>>, FxBuildHasher>,
    trees_old: HashMap<Oid20, Arc<Vec<u8>>, FxBuildHasher>,
    tree_bytes: usize,
    decomp: Decompress,
}

impl Default for ThreadCache {
    fn default() -> Self {
        Self {
            odb_id: 0,
            pack_bases: HashMap::default(),
            pack_old: HashMap::default(),
            pack_bytes: 0,
            trees: HashMap::default(),
            trees_old: HashMap::default(),
            tree_bytes: 0,
            decomp: Decompress::new(true),
        }
    }
}

impl ThreadCache {
    #[inline]
    fn bind(&mut self, id: u64) {
        if self.odb_id != id {
            self.pack_bases.clear();
            self.pack_old.clear();
            self.pack_bytes = 0;
            self.trees.clear();
            self.trees_old.clear();
            self.tree_bytes = 0;
            self.odb_id = id;
        }
    }
}

thread_local! {
    static TLS_CACHE: RefCell<ThreadCache> = RefCell::new(ThreadCache::default());
}

pub fn clear_tls_cache() {
    TLS_CACHE.with(|cell| {
        *cell.borrow_mut() = ThreadCache::default();
    });
}

pub fn compute_shallow_fingerprint(common_git_dir: &Path) -> Option<u32> {
    let p = common_git_dir.join("shallow");
    let m = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(0),
        Err(_) => return None,
    };
    if !m.file_type().is_file() || m.len() > 64 * 1024 * 1024 {
        return None;
    }
    let bytes = fs::read(&p).ok()?;
    Some(fnv1a_32(&bytes) | 1)
}

/// Stack-allocated 40-character lowercase ASCII hex OID (`Deref<Target = str>` + `AsRef<OsStr>`).
#[derive(Clone, Copy)]
pub struct HexOid([u8; 40]);

impl HexOid {
    #[inline]
    pub fn as_str(&self) -> &str {
        // SAFETY: `format_hex_oid` writes exclusively lowercase ASCII hex digits (`0..9`, `a..f`).
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }
}

impl std::ops::Deref for HexOid {
    type Target = str;
    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for HexOid {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for HexOid {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<std::ffi::OsStr> for HexOid {
    #[inline]
    fn as_ref(&self) -> &std::ffi::OsStr {
        std::ffi::OsStr::new(self.as_str())
    }
}

impl std::fmt::Display for HexOid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[inline]
pub fn hex_oid(oid: &Oid20) -> HexOid {
    HexOid(format_hex_oid(oid))
}

pub fn serialize_oids_hex_lines(oids: &[Oid20]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(oids.len() * 41);
    for oid in oids {
        payload.extend_from_slice(&format_hex_oid(oid));
        payload.push(b'\n');
    }
    payload
}

pub fn parse_oid_lines_strict(bytes: &[u8]) -> Option<Vec<Oid20>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if !bytes.ends_with(b"\n") {
        return None;
    }
    let body = &bytes[..bytes.len() - 1];
    let mut out = Vec::with_capacity(bytes.len() / 41);
    for line in body.split(|&b| b == b'\n') {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        out.push(parse_hex_oid(trimmed)?);
    }
    Some(out)
}

#[inline]
fn loose_obj_path(obj_dir: &Path, oid: &Oid20) -> PathBuf {
    let hex = hex_oid(oid);
    obj_dir.join(&hex[0..2]).join(&hex[2..40])
}

#[inline]
fn canon_mode_type_prefix(cm: u32) -> Option<&'static [u8]> {
    match cm {
        0o040000 => Some(b"040000 tree "),
        0o100644 => Some(b"100644 blob "),
        0o100755 => Some(b"100755 blob "),
        0o120000 => Some(b"120000 blob "),
        0o160000 => Some(b"160000 commit "),
        _ => None,
    }
}

pub fn parse_hex_oid(hex: &[u8]) -> Option<Oid20> {
    if hex.len() != 40 {
        return None;
    }
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = (hex_val(hex[i * 2])? << 4) | hex_val(hex[i * 2 + 1])?;
    }
    Some(out)
}

pub fn format_hex_oid(oid: &Oid20) -> [u8; 40] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 40];
    for (i, &b) in oid.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
pub fn is_gitlink_mode(mode: u32) -> bool {
    (mode & 0o170000) == 0o160000
}

#[inline]
pub fn is_tree_mode(mode: u32) -> bool {
    (mode & 0o170000) == 0o040000
}

#[inline]
pub fn canon_git_mode(mode: u32) -> u32 {
    match mode & 0o170000 {
        0o040000 => 0o040000,
        0o120000 => 0o120000,
        0o100000 => {
            if (mode & 0o100) != 0 {
                0o100755
            } else {
                0o100644
            }
        }
        _ => 0o160000,
    }
}

fn collect_object_dirs(obj_dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 5 || !obj_dir.is_dir() || out.iter().any(|p| p == obj_dir) {
        return;
    }
    out.push(obj_dir.to_path_buf());
    if let Ok(alt_raw) = read_bounded_regular_file(&obj_dir.join("info/alternates"), 256 * 1024)
        && let Ok(alt_txt) = std::str::from_utf8(&alt_raw)
    {
        for line in alt_txt
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let p = Path::new(line);
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else {
                obj_dir.join(p)
            };
            collect_object_dirs(&resolved, depth + 1, out);
        }
    }
}

pub fn count_usable_object_dirs(common_git_dir: &Path) -> usize {
    let mut out = Vec::new();
    collect_object_dirs(&common_git_dir.join("objects"), 0, &mut out);
    out.len()
}

pub fn has_missing_alternates(common_git_dir: &Path) -> bool {
    fn check(obj_dir: &Path, depth: usize, seen: &mut Vec<PathBuf>) -> bool {
        if depth > 5 {
            return true;
        }
        if seen.iter().any(|p| p == obj_dir) {
            return false;
        }
        seen.push(obj_dir.to_path_buf());
        let alt_path = obj_dir.join("info/alternates");
        match read_bounded_regular_file(&alt_path, 256 * 1024) {
            Ok(alt_raw) => {
                let Ok(alt_txt) = std::str::from_utf8(&alt_raw) else {
                    return true;
                };
                for line in alt_txt
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                {
                    let p = Path::new(line);
                    let resolved = if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        obj_dir.join(p)
                    };
                    if !resolved.is_dir() || check(&resolved, depth + 1, seen) {
                        return true;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
        false
    }
    let mut seen = Vec::new();
    check(&common_git_dir.join("objects"), 0, &mut seen)
}

#[derive(Clone, Copy, Debug)]
pub struct LsTreeOpts {
    pub recurse: bool,
    pub only_trees: bool,
    pub show_trees_on_recurse: bool,
    pub name_only: bool,
    pub nul_term: bool,
    pub max_entries: usize,
}

fn split_strict_ident(raw: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let lt = raw.iter().position(|&b| b == b'<')?;
    if lt == 0 || raw[lt - 1] != b' ' {
        return None;
    }
    let name = &raw[..lt - 1];
    if name.last().is_some_and(u8::is_ascii_whitespace)
        || name.contains(&b'<')
        || name.contains(&b'>')
    {
        return None;
    }
    let gt_rel = raw[lt + 1..].iter().position(|&b| b == b'>')?;
    let email = &raw[lt + 1..lt + 1 + gt_rel];
    if email.contains(&b'<') {
        return None;
    }
    let after_gt = raw.get(lt + 1 + gt_rel + 1..)?;
    let rest = after_gt.strip_prefix(b" ")?;
    let sp = rest.iter().position(|&b| b == b' ')?;
    let ts = &rest[..sp];
    let tz = &rest[sp + 1..];
    if ts.is_empty()
        || ts.len() > 12
        || !ts.iter().all(u8::is_ascii_digit)
        || (ts.len() > 1 && ts[0] == b'0')
        || tz.len() != 5
        || !matches!(tz[0], b'+' | b'-')
        || !tz[1..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    Some((name, email, ts))
}

fn parse_commit_msg_parts(msg: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    if msg.contains(&b'\r') || msg.starts_with(b"\n") {
        return None;
    }
    if msg.is_empty() {
        return Some((b"", b"", b""));
    }
    if !msg.ends_with(b"\n") {
        return None;
    }
    let nl0 = msg.iter().position(|&b| b == b'\n')?;
    let s = &msg[..nl0];
    if s.ends_with(b" ") || s.ends_with(b"\t") {
        return None;
    }
    if nl0 + 1 == msg.len() {
        Some((s, b"", msg))
    } else if msg.get(nl0 + 1) == Some(&b'\n') && msg.get(nl0 + 2) != Some(&b'\n') {
        let body = &msg[nl0 + 2..];
        if body
            .split(|&b| b == b'\n')
            .next()
            .is_some_and(|l| !l.is_empty() && l.trim_ascii().is_empty())
        {
            return None;
        }
        Some((s, body, msg))
    } else {
        None
    }
}

pub fn format_raw_commit_pretty(
    commit_oid: &Oid20,
    raw: &[u8],
    pattern: &[u8],
    use_terminator: bool,
    allow_parents: bool,
    allow_ident_names: bool,
) -> Option<Vec<u8>> {
    if pattern.is_empty() {
        return Some(Vec::new());
    }
    if raw.contains(&0) || std::str::from_utf8(raw).is_err() {
        return None;
    }
    let sep = raw.windows(2).position(|w| w == b"\n\n")?;
    let hdr = &raw[..sep];
    let msg = &raw[sep + 2..];

    let mut tree_hex: Option<[u8; 40]> = None;
    let mut parents_hex: Vec<[u8; 40]> = Vec::new();
    let mut author_parts: Option<(&[u8], &[u8], &[u8])> = None;
    let mut committer_parts: Option<(&[u8], &[u8], &[u8])> = None;
    let mut in_skip_multiline = false;
    for line in hdr.split(|&b| b == b'\n') {
        if in_skip_multiline {
            if line.starts_with(b" ") {
                continue;
            }
            in_skip_multiline = false;
        }
        if let Some(t) = line.strip_prefix(b"tree ") {
            if tree_hex.is_some()
                || t.len() != 40
                || !t
                    .iter()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return None;
            }
            tree_hex = Some(t.try_into().ok()?);
        } else if let Some(p) = line.strip_prefix(b"parent ") {
            if p.len() != 40
                || !p
                    .iter()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return None;
            }
            parents_hex.push(p.try_into().ok()?);
        } else if let Some(a) = line.strip_prefix(b"author ") {
            if author_parts.is_some() {
                return None;
            }
            author_parts = Some(split_strict_ident(a)?);
        } else if let Some(c) = line.strip_prefix(b"committer ") {
            if committer_parts.is_some() {
                return None;
            }
            committer_parts = Some(split_strict_ident(c)?);
        } else if let Some(enc) = line.strip_prefix(b"encoding ") {
            if !enc.trim_ascii().eq_ignore_ascii_case(b"utf-8") {
                return None;
            }
        } else if line.starts_with(b"gpgsig ")
            || line.starts_with(b"gpgsig-sha256 ")
            || line.starts_with(b"mergetag ")
        {
            in_skip_multiline = true;
        } else {
            return None;
        }
    }
    let tree_hex = tree_hex?;
    let (an, ae, at) = author_parts?;
    let (cn, ce, ct) = committer_parts?;

    let mut msg_parts: Option<(&[u8], &[u8], &[u8])> = None;

    let mut out = Vec::with_capacity(pattern.len().saturating_add(64));
    let mut i = 0usize;
    while i < pattern.len() {
        if pattern[i] != b'%' {
            out.push(pattern[i]);
            i += 1;
            continue;
        }
        let code = *pattern.get(i + 1)?;
        match code {
            b'%' => {
                out.push(b'%');
                i += 2;
            }
            b'n' => {
                out.push(b'\n');
                i += 2;
            }
            b'H' => {
                out.extend_from_slice(&format_hex_oid(commit_oid));
                i += 2;
            }
            b'T' => {
                out.extend_from_slice(&tree_hex);
                i += 2;
            }
            b'P' => {
                if !allow_parents {
                    return None;
                }
                for (pi, ph) in parents_hex.iter().enumerate() {
                    if pi > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(ph);
                }
                i += 2;
            }
            b's' => {
                let (s, _, _) = match msg_parts {
                    Some(p) => p,
                    None => *msg_parts.insert(parse_commit_msg_parts(msg)?),
                };
                out.extend_from_slice(s);
                i += 2;
            }
            b'b' => {
                let (_, b, _) = match msg_parts {
                    Some(p) => p,
                    None => *msg_parts.insert(parse_commit_msg_parts(msg)?),
                };
                out.extend_from_slice(b);
                i += 2;
            }
            b'B' => {
                let (_, _, rb) = match msg_parts {
                    Some(p) => p,
                    None => *msg_parts.insert(parse_commit_msg_parts(msg)?),
                };
                out.extend_from_slice(rb);
                i += 2;
            }
            b'a' => {
                match *pattern.get(i + 2)? {
                    b'n' if allow_ident_names => out.extend_from_slice(an),
                    b'e' if allow_ident_names => out.extend_from_slice(ae),
                    b't' => out.extend_from_slice(at),
                    _ => return None,
                }
                i += 3;
            }
            b'c' => {
                match *pattern.get(i + 2)? {
                    b'n' if allow_ident_names => out.extend_from_slice(cn),
                    b'e' if allow_ident_names => out.extend_from_slice(ce),
                    b't' => out.extend_from_slice(ct),
                    _ => return None,
                }
                i += 3;
            }
            b'x' => {
                let h1 = *pattern.get(i + 2)?;
                let h2 = *pattern.get(i + 3)?;
                out.push((hex_val(h1)? << 4) | hex_val(h2)?);
                i += 4;
            }
            _ => return None,
        }
    }
    if use_terminator {
        out.push(b'\n');
    }
    Some(out)
}

impl GitOdb {
    pub fn open(common_git_dir: &Path) -> Option<Self> {
        Self::open_inner(common_git_dir, None, true, true)
    }

    /// Fast read-only ODB open for point lookups (`blame` existence check, `show <rev>:<path>`,
    /// tag peeling): validates magic, versions, chunk tables, and monotonic fanouts in O(1)
    /// without hashing full multi-MB `.idx`/`commit-graph`/`multi-pack-index` trailers.
    pub fn open_fast(common_git_dir: &Path) -> Option<Self> {
        Self::open_inner(common_git_dir, Some(0), false, true)
    }

    pub fn open_fast_blobs_only(common_git_dir: &Path) -> Option<Self> {
        Self::open_inner(common_git_dir, Some(0), false, false)
    }

    pub fn open_with_verified_fp(common_git_dir: &Path, verified_fp: Option<u32>) -> Option<Self> {
        Self::open_inner(common_git_dir, verified_fp, true, true)
    }

    fn open_inner(
        common_git_dir: &Path,
        verified_fp: Option<u32>,
        check_unverified_sha1: bool,
        need_commit_graphs: bool,
    ) -> Option<Self> {
        let primary_obj = common_git_dir.join("objects");
        if !primary_obj.is_dir() {
            return None;
        }
        let shallow_oids = load_shallow_oids(common_git_dir)?;
        let mut object_dirs = Vec::new();
        collect_object_dirs(&primary_obj, 0, &mut object_dirs);

        let (verify_sha1, cached_fp) = if !check_unverified_sha1 {
            (false, None)
        } else {
            let cur_fp =
                compute_odb_meta_fingerprint_with_shallow(&object_dirs, Some(common_git_dir));
            (!(verified_fp.is_some() && verified_fp == cur_fp), cur_fp)
        };

        let mut packs: Vec<PackEntry> = Vec::new();
        let mut covered_packs: Vec<bool> = Vec::new();
        let mut midxes = Vec::new();
        let mut commit_graphs = Vec::new();

        for obj_dir in &object_dirs {
            if need_commit_graphs {
                // Match stock Git (`commit-graph.c`) precedence (`info/commit-graph` over
                // `info/commit-graphs/commit-graph-chain`), and fail closed (`?`) if an existing
                // commit-graph is corrupt so `zgit` never builds or trusts an index over a poisoned
                // graph (falling back cleanly to stock `git` until deleted or repaired).
                let cg_single = obj_dir.join("info/commit-graph");
                let chain_file = obj_dir.join("info/commit-graphs/commit-graph-chain");
                if cg_single.is_file() {
                    commit_graphs.push(CommitGraph::open_single(&cg_single, verify_sha1)?);
                } else if chain_file.is_file() {
                    commit_graphs.push(CommitGraph::open_chain(obj_dir, verify_sha1)?);
                }
            }
            let pack_dir = obj_dir.join("pack");
            let midx_file = pack_dir.join("multi-pack-index");
            if midx_file.is_file()
                && let Some(midx) =
                    MultiPackIdx::open(&pack_dir, &mut packs, &mut covered_packs, verify_sha1)
                        .ok()?
            {
                midxes.push(midx);
            }
            let base_pack_idx = packs.len();
            if let Ok(entries) = fs::read_dir(&pack_dir) {
                let mut idx_paths: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|x| x.path()))
                    .filter(|p| {
                        p.extension().and_then(|s| s.to_str()) == Some("idx") && {
                            let pack_path = p.with_extension("pack");
                            !packs[..base_pack_idx]
                                .iter()
                                .any(|pe| pe.pack_path == pack_path)
                        }
                    })
                    .collect();
                if idx_paths.len() > 1 {
                    idx_paths.sort_by_cached_key(|p| {
                        std::cmp::Reverse(p.metadata().map(|m| m.len()).unwrap_or(0))
                    });
                }
                for idx_path in idx_paths {
                    let pack_path = idx_path.with_extension("pack");
                    let idx_f = match File::open(&idx_path) {
                        Ok(f) => f,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(_) => return None,
                    };
                    if !pack_path.is_file() {
                        continue;
                    }
                    let Ok(idx) = (unsafe { Mmap::map(&idx_f) }) else {
                        return None;
                    };
                    let (idx_version, num_objects) = validate_pack_idx(&idx)?;
                    packs.push(PackEntry {
                        pack_path,
                        idx: Some(idx),
                        pack: std::sync::OnceLock::new(),
                        num_objects,
                        idx_version,
                    });
                    covered_packs.push(false);
                }
            }
        }
        let fallback_packs: Vec<usize> = covered_packs
            .iter()
            .enumerate()
            .filter_map(|(i, &cov)| (!cov && packs[i].idx.is_some()).then_some(i))
            .collect();

        Some(Self {
            odb_id: NEXT_ODB_ID.fetch_add(1, AtomicOrdering::Relaxed),
            object_dirs,
            packs,
            midxes,
            fallback_packs,
            commit_graphs,
            shallow_oids,
            cached_fp,
        })
    }

    #[inline]
    pub fn is_shallow_boundary(&self, oid: &Oid20) -> bool {
        !self.shallow_oids.is_empty() && self.shallow_oids.binary_search(oid).is_ok()
    }

    pub fn commit_graph_fingerprint(&self) -> Option<u32> {
        if self.cached_fp.is_some() {
            return self.cached_fp;
        }
        let common = self.object_dirs.first().and_then(|d| d.parent());
        compute_odb_meta_fingerprint_with_shallow(&self.object_dirs, common)
    }

    pub fn read_object(&self, oid: &Oid20) -> Option<(ObjKind, Arc<Vec<u8>>)> {
        match self.read_object_bounded(oid, MAX_OBJECT_BYTES) {
            ReadObjOutcome::Data(k, b) => Some((k, b)),
            ReadObjOutcome::Oversize | ReadObjOutcome::Missing => None,
        }
    }

    pub fn read_object_bounded(&self, oid: &Oid20, max_blob_bytes: usize) -> ReadObjOutcome {
        if let Some((pid, off)) = self.lookup_any_pack(oid) {
            let res = self.read_pack_iterative(pid, off, max_blob_bytes);
            if !matches!(res, ReadObjOutcome::Missing) {
                return res;
            }
        }
        self.read_loose(oid, max_blob_bytes)
    }

    /// Resolves `(ObjKind, uncompressed_size)` across undeltified packed objects, deltified packed
    /// objects (`OFS_DELTA` / `REF_DELTA`), and loose objects (`MAX_HEADER_LEN = 32`) without
    /// decompressing object bodies.
    pub fn read_object_header_info(&self, oid: &Oid20) -> Option<(ObjKind, u64)> {
        if let Some((pid, off)) = self.lookup_any_pack(oid)
            && let Some(info) = self.read_pack_entry_header_info(pid, off)
        {
            return Some(info);
        }
        self.read_loose_header_info(oid)
    }

    fn read_pack_entry_header_info(&self, mut pid: usize, mut off: u64) -> Option<(ObjKind, u64)> {
        let pack0 = self.packs[pid].pack_bytes()?;
        let (raw0, size0, mut pos0) = decode_pack_obj_header(pack0, off)?;
        match raw0 {
            1 => return Some((ObjKind::Commit, size0)),
            2 => return Some((ObjKind::Tree, size0)),
            3 => return Some((ObjKind::Blob, size0)),
            4 => return Some((ObjKind::Tag, size0)),
            6 | 7 => {}
            _ => return None,
        }
        if raw0 == 6 {
            let mut c = *pack0.get(pos0)?;
            pos0 += 1;
            while (c & 0x80) != 0 {
                c = *pack0.get(pos0)?;
                pos0 += 1;
            }
        } else {
            pos0 = pos0.checked_add(20)?;
        }
        if pos0 >= pack0.len() {
            return None;
        }
        let mut probe = [0u8; 32];
        let got = TLS_CACHE.with(|c| -> Option<usize> {
            let mut tc = c.borrow_mut();
            tc.decomp.reset(true);
            let max_in = pack0.len().min(pos0.saturating_add(4096));
            let mut in_cur = pos0;
            while in_cur < max_in {
                let in_end = max_in.min(in_cur + 512);
                let out_pos = (tc.decomp.total_out() as usize).min(probe.len());
                if out_pos >= 20 {
                    break;
                }
                let prev_in = tc.decomp.total_in();
                let prev_out = tc.decomp.total_out();
                let st = tc
                    .decomp
                    .decompress(
                        &pack0[in_cur..in_end],
                        &mut probe[out_pos..],
                        flate2::FlushDecompress::None,
                    )
                    .ok()?;
                let adv_in = (tc.decomp.total_in() - prev_in) as usize;
                in_cur += adv_in;
                if matches!(st, flate2::Status::StreamEnd)
                    || tc.decomp.total_out() >= 20
                    || (adv_in == 0 && tc.decomp.total_out() == prev_out)
                {
                    break;
                }
            }
            Some((tc.decomp.total_out() as usize).min(probe.len()))
        })?;
        let dst_sz = peek_delta_dst_size_u64(&probe[..got])?;

        for _ in 0..=MAX_DELTA_DEPTH {
            let pack = self.packs[pid].pack_bytes()?;
            let (rt, _, mut p) = decode_pack_obj_header(pack, off)?;
            match rt {
                1 => return Some((ObjKind::Commit, dst_sz)),
                2 => return Some((ObjKind::Tree, dst_sz)),
                3 => return Some((ObjKind::Blob, dst_sz)),
                4 => return Some((ObjKind::Tag, dst_sz)),
                6 => {
                    let mut c = *pack.get(p)?;
                    p += 1;
                    let mut back_off = (c & 0x7f) as u64;
                    while (c & 0x80) != 0 {
                        c = *pack.get(p)?;
                        p += 1;
                        back_off = back_off.checked_add(1)?.checked_mul(128)? | ((c & 0x7f) as u64);
                    }
                    if back_off == 0 {
                        return None;
                    }
                    off = off.checked_sub(back_off)?;
                }
                7 => {
                    let base_oid: Oid20 = pack.get(p..p + 20)?.try_into().ok()?;
                    if let Some((npid, noff)) = self.lookup_any_pack(&base_oid) {
                        pid = npid;
                        off = noff;
                    } else {
                        let (base_kind, _) = self.read_loose_header_info(&base_oid)?;
                        return Some((base_kind, dst_sz));
                    }
                }
                _ => return None,
            }
        }
        None
    }

    fn read_loose_header_info(&self, oid: &Oid20) -> Option<(ObjKind, u64)> {
        for obj_dir in &self.object_dirs {
            let Ok(mut f) = File::open(loose_obj_path(obj_dir, oid)) else {
                continue;
            };
            let mut raw = [0u8; 1024];
            let mut n_in = 0usize;
            while n_in < 512 {
                match f.read(&mut raw[n_in..512]) {
                    Ok(0) => break,
                    Ok(r) => n_in += r,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        n_in = 0;
                        break;
                    }
                }
            }
            if n_in == 0 {
                continue;
            }
            let mut hdr_buf = [0u8; 33];
            let ok_got = TLS_CACHE.with(|c| -> Option<usize> {
                let mut tc = c.borrow_mut();
                tc.decomp.reset(true);
                let st = tc
                    .decomp
                    .decompress(&raw[..n_in], &mut hdr_buf, flate2::FlushDecompress::None)
                    .ok()?;
                let mut out_n = (tc.decomp.total_out() as usize).min(hdr_buf.len());
                if !matches!(st, flate2::Status::StreamEnd)
                    && !hdr_buf[..out_n.min(32)].contains(&0)
                    && out_n < 32
                    && n_in == 512
                {
                    let mut n2 = 512usize;
                    while n2 < raw.len() {
                        match f.read(&mut raw[n2..]) {
                            Ok(0) => break,
                            Ok(r) => n2 += r,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => return None,
                        }
                    }
                    let used = (tc.decomp.total_in() as usize).min(n2);
                    if used < n2 {
                        tc.decomp
                            .decompress(
                                &raw[used..n2],
                                &mut hdr_buf[out_n..],
                                flate2::FlushDecompress::None,
                            )
                            .ok()?;
                        out_n = (tc.decomp.total_out() as usize).min(hdr_buf.len());
                    }
                }
                Some(out_n)
            });
            let Some(got) = ok_got else {
                continue;
            };
            // Git `MAX_HEADER_LEN = 32`: `\0` must appear within the first 32 uncompressed bytes (`0..32`).
            let Some(nul) = hdr_buf[..got.min(32)].iter().position(|&b| b == 0) else {
                continue;
            };
            let hdr = &hdr_buf[..nul];
            let Some(sp) = hdr.iter().position(|&b| b == b' ') else {
                continue;
            };
            let sz_b = &hdr[sp + 1..];
            if sz_b.is_empty()
                || (sz_b.len() > 1 && sz_b[0] == b'0')
                || !sz_b.iter().all(u8::is_ascii_digit)
            {
                continue;
            }
            let Ok(sz_s) = std::str::from_utf8(sz_b) else {
                continue;
            };
            let Ok(size64) = sz_s.parse::<u64>() else {
                continue;
            };
            let kind = match &hdr[..sp] {
                b"commit" => ObjKind::Commit,
                b"tree" => ObjKind::Tree,
                b"blob" => ObjKind::Blob,
                b"tag" => ObjKind::Tag,
                _ => continue,
            };
            return Some((kind, size64));
        }
        None
    }

    #[inline]
    pub fn object_exists_fast(&self, oid: &Oid20) -> bool {
        self.read_object_header_info(oid).is_some()
    }

    /// Reads the uncompressed byte length of a blob from its pack/delta/loose header without
    /// inflating the blob body.
    pub fn read_blob_size(&self, oid: &Oid20, max_blob_bytes: usize) -> Option<usize> {
        let (kind, size64) = self.read_object_header_info(oid)?;
        if kind != ObjKind::Blob {
            return None;
        }
        let lim = max_blob_bytes.min(MAX_OBJECT_BYTES) as u64;
        (size64 <= lim).then_some(size64 as usize)
    }

    pub fn read_tree(&self, oid: &Oid20) -> Option<Arc<Vec<u8>>> {
        if let Some(hit) = TLS_CACHE.with(|c| {
            let mut tc = c.borrow_mut();
            tc.bind(self.odb_id);
            if let Some(h) = tc.trees.get(oid).cloned() {
                return Some(h);
            }
            if let Some(h) = tc.trees_old.remove(oid) {
                if tc.tree_bytes + h.len() <= MAX_TLS_TREE_CACHE_BYTES {
                    tc.tree_bytes += h.len();
                    tc.trees.insert(*oid, Arc::clone(&h));
                }
                return Some(h);
            }
            None
        }) {
            return Some(hit);
        }
        let (kind, buf) = self.read_object(oid)?;
        if kind != ObjKind::Tree {
            return None;
        }
        if buf.len() <= MAX_CACHED_SINGLE_OBJ {
            TLS_CACHE.with(|c| {
                let mut tc = c.borrow_mut();
                tc.bind(self.odb_id);
                if tc.tree_bytes + buf.len() > MAX_TLS_TREE_CACHE_BYTES {
                    tc.trees_old = std::mem::take(&mut tc.trees);
                    tc.tree_bytes = 0;
                }
                if tc.trees.insert(*oid, Arc::clone(&buf)).is_none() {
                    tc.tree_bytes += buf.len();
                }
            });
        }
        Some(buf)
    }

    pub fn read_commit(&self, oid: &Oid20) -> Option<ParsedCommit> {
        let is_shallow = self.is_shallow_boundary(oid);
        for cg in &self.commit_graphs {
            if let Some((mut pc, _)) = cg.lookup(oid) {
                if is_shallow {
                    pc.first_parent = None;
                    pc.is_merge = false;
                }
                return Some(pc);
            }
        }
        let (kind, buf) = self.read_object(oid)?;
        let mut pc = (kind == ObjKind::Commit).then(|| parse_commit_header(&buf))??;
        if is_shallow {
            pc.first_parent = None;
            pc.is_merge = false;
        }
        Some(pc)
    }

    /// Resolves only the root `tree` OID of `oid` in ~40ns via `commit-graph` `CDAT` when covered,
    /// falling back to commit object inflation otherwise.
    pub fn read_tree_oid_fast(&self, oid: &Oid20) -> Option<Oid20> {
        for cg in &self.commit_graphs {
            if let Some((meta, _)) = cg.lookup_full(oid) {
                return Some(meta.tree);
            }
        }
        Some(self.read_commit(oid)?.tree)
    }

    /// Peels annotated tag objects (packed or loose) up to depth 8 and extracts the root `tree`
    /// OID in a single pass without redundant commit inflations.
    pub fn peel_to_tree_oid(&self, start_oid: &Oid20) -> Option<Oid20> {
        let mut cur = *start_oid;
        let mut tag_hops = 0usize;
        loop {
            for cg in &self.commit_graphs {
                if let Some((meta, _)) = cg.lookup_full(&cur) {
                    return Some(meta.tree);
                }
            }
            let (kind, buf) = self.read_object(&cur)?;
            match kind {
                ObjKind::Commit => return Some(parse_commit_header(&buf)?.tree),
                ObjKind::Tree => return Some(cur),
                ObjKind::Tag => {
                    if tag_hops >= 64 {
                        return None;
                    }
                    tag_hops += 1;
                    let rest = buf.strip_prefix(b"object ")?;
                    if rest.len() < 41 || rest[40] != b'\n' {
                        return None;
                    }
                    cur = parse_hex_oid(&rest[..40])?;
                }
                ObjKind::Blob => return None,
            }
        }
    }

    /// Peels annotated tag objects (packed or loose) with a 64-hop exact cycle guard.
    pub fn peel_any_tag(&self, start_oid: &Oid20) -> Option<Oid20> {
        let mut cur = *start_oid;
        let mut seen: Vec<Oid20> = Vec::with_capacity(8);
        for _ in 0..64usize {
            for cg in &self.commit_graphs {
                if cg.lookup_full(&cur).is_some() {
                    return Some(cur);
                }
            }
            let (kind, buf) = self.read_object(&cur)?;
            if kind != ObjKind::Tag {
                return Some(cur);
            }
            if seen.contains(&cur) {
                return None;
            }
            seen.push(cur);
            let rest = buf.strip_prefix(b"object ")?;
            if rest.len() < 41 || rest[40] != b'\n' {
                return None;
            }
            cur = parse_hex_oid(&rest[..40])?;
        }
        None
    }

    /// Resolves a `4..=40`-char hex OID prefix across MIDX, fallback pack indexes, and loose objects.
    /// Returns `Ok(Some(oid))` if uniquely matched, `Ok(None)` if absent, or `Err(())` if ambiguous.
    pub fn lookup_unique_prefix_oid(&self, hex_prefix: &[u8]) -> Result<Option<Oid20>, ()> {
        if !(4..=40).contains(&hex_prefix.len()) {
            return Ok(None);
        }
        let mut lo_oid = [0u8; 20];
        let mut hi_oid = [0xffu8; 20];
        let mut hex_lower = [0u8; 40];
        for (i, &c) in hex_prefix.iter().enumerate() {
            let Some(n) = hex_val(c) else {
                return Ok(None);
            };
            hex_lower[i] = c.to_ascii_lowercase();
            let byte_idx = i >> 1;
            if (i & 1) == 0 {
                lo_oid[byte_idx] = n << 4;
                hi_oid[byte_idx] = (n << 4) | 0x0f;
            } else {
                lo_oid[byte_idx] |= n;
                hi_oid[byte_idx] = (hi_oid[byte_idx] & 0xf0) | n;
            }
        }
        let bucket = lo_oid[0] as usize;
        let found: std::cell::Cell<Option<Oid20>> = std::cell::Cell::new(None);
        let record = |cand: Oid20| -> Result<(), ()> {
            if let Some(prev) = found.get() {
                if prev != cand {
                    return Err(());
                }
            } else {
                found.set(Some(cand));
            }
            Ok(())
        };

        let scan_v2_table = |idx: &[u8],
                             oidf_off: usize,
                             oidl_off: usize,
                             total: usize,
                             midx_ref: Option<&MultiPackIdx>|
         -> Result<(), ()> {
            let b_lo = if bucket == 0 {
                0usize
            } else {
                let s = oidf_off + (bucket - 1) * 4;
                u32::from_be_bytes(idx.get(s..s + 4).ok_or(())?.try_into().map_err(|_| ())?)
                    as usize
            };
            let s_hi = oidf_off + bucket * 4;
            let b_hi = u32::from_be_bytes(
                idx.get(s_hi..s_hi + 4)
                    .ok_or(())?
                    .try_into()
                    .map_err(|_| ())?,
            ) as usize;
            if b_hi > total || b_lo > b_hi {
                return Err(());
            }
            let (mut l, mut r) = (b_lo, b_hi);
            while l < r {
                let m = l + (r - l) / 2;
                let off = oidl_off + m * 20;
                if idx[off..off + 20] < lo_oid[..] {
                    l = m + 1;
                } else {
                    r = m;
                }
            }
            for k in l..b_hi {
                let off = oidl_off + k * 20;
                let cand: Oid20 = idx[off..off + 20].try_into().unwrap();
                if cand > hi_oid {
                    break;
                }
                if let Some(m) = midx_ref {
                    let ooff = m.ooff_off + k * 8;
                    let midx_pid = u32::from_be_bytes(
                        m.mmap
                            .get(ooff..ooff + 4)
                            .ok_or(())?
                            .try_into()
                            .map_err(|_| ())?,
                    ) as usize;
                    if !m.pack_map.get(midx_pid).is_some_and(Option::is_some) {
                        continue;
                    }
                }
                record(cand)?;
            }
            Ok(())
        };

        for m in &self.midxes {
            scan_v2_table(&m.mmap, m.oidf_off, m.oidl_off, m.num_objects, Some(m))?;
            if hex_prefix.len() == 40 && found.get().is_some() {
                return Ok(found.get());
            }
        }
        for &pi in &self.fallback_packs {
            let pe = &self.packs[pi];
            let Some(ref idx) = pe.idx else { continue };
            let n = pe.num_objects as usize;
            if pe.idx_version == 1 {
                let b_lo = if bucket == 0 {
                    0usize
                } else {
                    u32::from_be_bytes(
                        idx[(bucket - 1) * 4..bucket * 4]
                            .try_into()
                            .map_err(|_| ())?,
                    ) as usize
                };
                let b_hi = u32::from_be_bytes(
                    idx[bucket * 4..(bucket + 1) * 4]
                        .try_into()
                        .map_err(|_| ())?,
                ) as usize;
                if b_hi > n || b_lo > b_hi {
                    return Err(());
                }
                let (mut l, mut r) = (b_lo, b_hi);
                while l < r {
                    let m = l + (r - l) / 2;
                    let off = 1024 + m * 24 + 4;
                    if idx[off..off + 20] < lo_oid[..] {
                        l = m + 1;
                    } else {
                        r = m;
                    }
                }
                for k in l..b_hi.min(n) {
                    let off = 1024 + k * 24 + 4;
                    let cand: Oid20 = idx[off..off + 20].try_into().unwrap();
                    if cand > hi_oid {
                        break;
                    }
                    record(cand)?;
                }
            } else {
                scan_v2_table(idx, 8, 1032, n, None)?;
            }
            if hex_prefix.len() == 40 && found.get().is_some() {
                return Ok(found.get());
            }
        }

        let dir2 = std::str::from_utf8(&hex_lower[0..2]).map_err(|_| ())?;
        let rest_pref = &hex_lower[2..hex_prefix.len()];
        for obj_dir in &self.object_dirs {
            if hex_prefix.len() == 40 {
                let rest38 = std::str::from_utf8(&hex_lower[2..40]).map_err(|_| ())?;
                if obj_dir.join(dir2).join(rest38).is_file() {
                    record(lo_oid)?;
                }
            } else if let Ok(rd) = fs::read_dir(obj_dir.join(dir2)) {
                for ent in rd.flatten() {
                    let fname = ent.file_name();
                    let fb = fname.as_encoded_bytes();
                    if fb.len() == 38
                        && fb
                            .iter()
                            .all(|&c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                        && fb.starts_with(rest_pref)
                        && ent.path().is_file()
                    {
                        let mut full40 = [0u8; 40];
                        full40[0..2].copy_from_slice(&hex_lower[0..2]);
                        full40[2..40].copy_from_slice(fb);
                        if let Some(cand) = parse_hex_oid(&full40) {
                            record(cand)?;
                        }
                    }
                }
            }
        }
        Ok(found.get())
    }

    /// Extracts `author`, `committer`, and commit message body (separated by NUL so 3-grams never
    /// bleed across fields) for `DOM_META_G3` indexing, flagging non-UTF-8 `encoding` headers.
    pub fn read_commit_meta_text(&self, oid: &Oid20) -> CommitMetaText {
        let buf = match self.read_object_bounded(oid, MAX_OBJECT_BYTES) {
            ReadObjOutcome::Data(ObjKind::Commit, b) => b,
            ReadObjOutcome::Data(_, _) | ReadObjOutcome::Missing => return CommitMetaText::Missing,
            ReadObjOutcome::Oversize => return CommitMetaText::Saturated,
        };
        if buf.len() > 256 * 1024 {
            return CommitMetaText::Saturated;
        }
        let mut out = Vec::with_capacity(buf.len());
        let mut custom_encoding = false;
        let mut pos = 0usize;
        while pos < buf.len() {
            let nl = buf[pos..]
                .iter()
                .position(|&c| c == b'\n')
                .map(|d| pos + d)
                .unwrap_or(buf.len());
            let line = &buf[pos..nl];
            pos = (nl + 1).min(buf.len());
            if line.is_empty() {
                break;
            }
            if line.starts_with(b" ") {
                continue;
            }
            if let Some(rest) = line.strip_prefix(b"author ") {
                out.extend_from_slice(rest);
                out.push(0);
            } else if let Some(rest) = line.strip_prefix(b"committer ") {
                out.extend_from_slice(rest);
                out.push(0);
            } else if let Some(enc) = line.strip_prefix(b"encoding ") {
                let e = enc.trim_ascii();
                if !e.is_empty()
                    && !e.eq_ignore_ascii_case(b"utf-8")
                    && !e.eq_ignore_ascii_case(b"utf8")
                    && !e.eq_ignore_ascii_case(b"us-ascii")
                    && !e.eq_ignore_ascii_case(b"ascii")
                {
                    custom_encoding = true;
                }
            }
        }
        if pos < buf.len() {
            out.extend_from_slice(&buf[pos..]);
        }
        CommitMetaText::Ok {
            text: out,
            custom_encoding,
        }
    }

    /// Resolves `(tree, all_parents)` from raw commit object headers (used for `>= 3`-parent octopus merges).
    pub fn read_all_parents_and_tree(&self, oid: &Oid20) -> Option<(Oid20, Vec<Oid20>)> {
        let is_shallow = self.is_shallow_boundary(oid);
        let (kind, buf) = self.read_object(oid)?;
        if kind != ObjKind::Commit {
            return None;
        }
        let mut tree = None;
        let mut parents = Vec::with_capacity(4);
        for line in buf.split(|&b| b == b'\n') {
            if line.is_empty() {
                break;
            }
            if let Some(hex) = line.strip_prefix(b"tree ") {
                tree = parse_hex_oid(hex);
            } else if !is_shallow && let Some(hex) = line.strip_prefix(b"parent ") {
                parents.push(parse_hex_oid(hex)?);
            }
        }
        Some((tree?, parents))
    }

    #[inline]
    pub fn has_commit_graph(&self) -> bool {
        !self.commit_graphs.is_empty()
    }

    #[inline]
    pub fn is_in_commit_graph(&self, oid: &Oid20) -> bool {
        self.commit_graphs.iter().any(|cg| {
            cg.layers.iter().any(|l| {
                fanout_binary_search(&l.mmap, l.oidf_off, l.oidl_off, l.num_commits, oid).is_some()
            })
        })
    }

    /// Resolves commit DAG parent + timestamp metadata without requiring tree objects to exist.
    pub fn read_commit_meta_only(&self, oid: &Oid20) -> Option<FullCommitMeta> {
        let is_shallow = self.is_shallow_boundary(oid);
        for cg in &self.commit_graphs {
            if let Some((mut meta, _)) = cg.lookup_full(oid) {
                if is_shallow {
                    meta.p0 = None;
                    meta.p1 = None;
                    meta.extra_parents = false;
                }
                return Some(meta);
            }
        }
        let (kind, buf) = self.read_object(oid)?;
        if kind != ObjKind::Commit {
            return None;
        }
        let mut meta = parse_commit_full(&buf)?;
        if is_shallow {
            meta.p0 = None;
            meta.p1 = None;
            meta.extra_parents = false;
        }
        Some(meta)
    }

    /// Resolves full parent & committer-timestamp metadata plus `first_parent_tree` in ~40ns via `commit-graph`
    /// when covered, falling back to ODB inflation for uncovered commits.
    pub fn read_commit_full(&self, oid: &Oid20) -> Option<(FullCommitMeta, Option<Oid20>)> {
        let is_shallow = self.is_shallow_boundary(oid);
        for cg in &self.commit_graphs {
            if let Some((mut meta, p0_t)) = cg.lookup_full(oid) {
                if is_shallow {
                    meta.p0 = None;
                    meta.p1 = None;
                    meta.extra_parents = false;
                    return Some((meta, None));
                }
                return Some((meta, p0_t));
            }
        }
        let (kind, buf) = self.read_object(oid)?;
        if kind != ObjKind::Commit {
            return None;
        }
        let mut meta = parse_commit_full(&buf)?;
        if is_shallow {
            meta.p0 = None;
            meta.p1 = None;
            meta.extra_parents = false;
            return Some((meta, None));
        }
        let p0_tree = match meta.p0 {
            Some(p0) => Some(self.read_commit(&p0)?.tree),
            None => None,
        };
        Some((meta, p0_tree))
    }

    fn read_pack_iterative(
        &self,
        mut pack_id: usize,
        mut offset: u64,
        max_blob_bytes: usize,
    ) -> ReadObjOutcome {
        let mut frames: Vec<(usize, u64, Vec<u8>)> = Vec::new();
        let mut total_delta_bytes = 0usize;
        let (base_kind, mut cur_buf) = loop {
            if frames.len() > MAX_DELTA_DEPTH {
                return ReadObjOutcome::Missing;
            }
            if let Some(hit) = TLS_CACHE.with(|c| {
                let mut tc = c.borrow_mut();
                tc.bind(self.odb_id);
                let k = (pack_id, offset);
                if let Some(h) = tc.pack_bases.get(&k).cloned() {
                    return Some(h);
                }
                if let Some(h) = tc.pack_old.remove(&k) {
                    if tc.pack_bytes + h.1.len() <= MAX_TLS_PACK_CACHE_BYTES {
                        tc.pack_bytes += h.1.len();
                        tc.pack_bases.insert(k, h.clone());
                    }
                    return Some(h);
                }
                None
            }) {
                break hit;
            }

            let Some(pack) = self.packs[pack_id].pack_bytes() else {
                return ReadObjOutcome::Missing;
            };
            let Some((raw_type, size64, mut pos)) = decode_pack_obj_header(pack, offset) else {
                return ReadObjOutcome::Missing;
            };
            let cap = if raw_type == 3 && frames.is_empty() {
                max_blob_bytes.min(MAX_OBJECT_BYTES) as u64
            } else {
                MAX_OBJECT_BYTES as u64
            };
            if size64 > cap {
                return ReadObjOutcome::Oversize;
            }
            let size = size64 as usize;

            match raw_type {
                1..=4 => {
                    let kind = match raw_type {
                        1 => ObjKind::Commit,
                        2 => ObjKind::Tree,
                        3 => ObjKind::Blob,
                        _ => ObjKind::Tag,
                    };
                    let Some(inflated) = inflate_exact(self.odb_id, &pack[pos..], size) else {
                        return ReadObjOutcome::Missing;
                    };
                    let obj = (kind, Arc::new(inflated));
                    self.cache_pack_base(pack_id, offset, &obj);
                    break obj;
                }
                6 | 7 => {
                    let next_base = if raw_type == 6 {
                        let Some(&first_c) = pack.get(pos) else {
                            return ReadObjOutcome::Missing;
                        };
                        let mut c = first_c;
                        pos += 1;
                        let mut back_off = (c & 0x7f) as u64;
                        while (c & 0x80) != 0 {
                            let Some(&nc) = pack.get(pos) else {
                                return ReadObjOutcome::Missing;
                            };
                            c = nc;
                            pos += 1;
                            let Some(next_bo) =
                                back_off.checked_add(1).and_then(|x| x.checked_mul(128))
                            else {
                                return ReadObjOutcome::Missing;
                            };
                            back_off = next_bo | ((c & 0x7f) as u64);
                        }
                        if back_off == 0 {
                            return ReadObjOutcome::Missing;
                        }
                        let Some(base_offset) = offset.checked_sub(back_off) else {
                            return ReadObjOutcome::Missing;
                        };
                        Ok(base_offset)
                    } else {
                        let Some(base_oid): Option<Oid20> =
                            pack.get(pos..pos + 20).and_then(|s| s.try_into().ok())
                        else {
                            return ReadObjOutcome::Missing;
                        };
                        pos += 20;
                        Err(base_oid)
                    };
                    total_delta_bytes = total_delta_bytes.saturating_add(size);
                    if total_delta_bytes > MAX_DELTA_CHAIN_BYTES {
                        return ReadObjOutcome::Oversize;
                    }
                    let Some(delta_buf) = inflate_exact(self.odb_id, &pack[pos..], size) else {
                        return ReadObjOutcome::Missing;
                    };
                    if let Some(dst_sz) = peek_delta_dst_size(&delta_buf)
                        && dst_sz > MAX_OBJECT_BYTES
                    {
                        return ReadObjOutcome::Oversize;
                    }
                    frames.push((pack_id, offset, delta_buf));
                    match next_base {
                        Ok(base_offset) => offset = base_offset,
                        Err(base_oid) => {
                            if let Some((pid, boff)) = self.lookup_any_pack(&base_oid) {
                                pack_id = pid;
                                offset = boff;
                            } else {
                                match self.read_loose(&base_oid, MAX_OBJECT_BYTES) {
                                    ReadObjOutcome::Data(k, b) => break (k, b),
                                    other => return other,
                                }
                            }
                        }
                    }
                }
                _ => return ReadObjOutcome::Missing,
            }
        };

        if base_kind == ObjKind::Blob
            && frames
                .first()
                .and_then(|(_, _, d)| peek_delta_dst_size(d))
                .is_some_and(|dst_sz| dst_sz > max_blob_bytes.min(MAX_OBJECT_BYTES))
        {
            return ReadObjOutcome::Oversize;
        }
        while let Some((f_pid, f_off, delta)) = frames.pop() {
            if let Some(dst_sz) = peek_delta_dst_size(&delta) {
                let lim = if base_kind == ObjKind::Blob && frames.is_empty() {
                    max_blob_bytes.min(MAX_OBJECT_BYTES)
                } else {
                    MAX_OBJECT_BYTES
                };
                if dst_sz > lim {
                    return ReadObjOutcome::Oversize;
                }
            }
            let Some(applied) = apply_git_delta(&cur_buf, &delta) else {
                return ReadObjOutcome::Missing;
            };
            cur_buf = Arc::new(applied);
            self.cache_pack_base(f_pid, f_off, &(base_kind, Arc::clone(&cur_buf)));
        }
        if base_kind == ObjKind::Blob && cur_buf.len() > max_blob_bytes {
            return ReadObjOutcome::Oversize;
        }
        ReadObjOutcome::Data(base_kind, cur_buf)
    }

    #[inline]
    fn lookup_any_pack(&self, oid: &Oid20) -> Option<(usize, u64)> {
        for m in &self.midxes {
            if let Some(hit) = m.lookup(oid) {
                return Some(hit);
            }
        }
        for &i in &self.fallback_packs {
            if let Some(off) = self.packs[i].lookup_offset(oid) {
                return Some((i, off));
            }
        }
        None
    }

    #[inline]
    fn cache_pack_base(&self, pack_id: usize, offset: u64, obj: &CachedObj) {
        let len = obj.1.len();
        if len > MAX_CACHED_SINGLE_OBJ {
            return;
        }
        TLS_CACHE.with(|c| {
            let mut tc = c.borrow_mut();
            tc.bind(self.odb_id);
            if tc.pack_bytes + len > MAX_TLS_PACK_CACHE_BYTES {
                tc.pack_old = std::mem::take(&mut tc.pack_bases);
                tc.pack_bytes = 0;
            }
            if tc
                .pack_bases
                .insert((pack_id, offset), obj.clone())
                .is_none()
            {
                tc.pack_bytes += len;
            }
        });
    }

    fn read_loose(&self, oid: &Oid20, max_blob_bytes: usize) -> ReadObjOutcome {
        let mut saw_oversize = false;
        for obj_dir in &self.object_dirs {
            let Ok(mut f) = File::open(loose_obj_path(obj_dir, oid)) else {
                continue;
            };
            let outcome = TLS_CACHE.with(|c| -> Option<Result<(ObjKind, Vec<u8>), ()>> {
                let mut tc = c.borrow_mut();
                tc.decomp.reset(true);
                let mut in_buf = [0u8; 8192];
                let mut raw_hdr = Vec::with_capacity(96);
                let mut body: Option<(ObjKind, usize, Vec<u8>)> = None;
                let mut reached_end = false;
                loop {
                    let n_in = match f.read(&mut in_buf) {
                        Ok(n) => n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => return None,
                    };
                    if n_in == 0 {
                        break;
                    }
                    let mut pos = 0usize;
                    while pos < n_in {
                        if reached_end {
                            // Trailing non-empty garbage after zlib stream end -> reject as corrupt!
                            return None;
                        }
                        let before_in = tc.decomp.total_in();
                        let before_out = tc.decomp.total_out();
                        let st = if let Some((_, exp_len, ref mut bvec)) = body {
                            bvec.reserve(4096.min(exp_len.saturating_sub(bvec.len()) + 16));
                            tc.decomp
                                .decompress_vec(
                                    &in_buf[pos..n_in],
                                    bvec,
                                    flate2::FlushDecompress::None,
                                )
                                .ok()?
                        } else {
                            raw_hdr.reserve(128);
                            tc.decomp
                                .decompress_vec(
                                    &in_buf[pos..n_in],
                                    &mut raw_hdr,
                                    flate2::FlushDecompress::None,
                                )
                                .ok()?
                        };
                        let consumed = (tc.decomp.total_in() - before_in) as usize;
                        pos += consumed;
                        if body.is_none() {
                            if let Some(nul) = raw_hdr.iter().position(|&b| b == 0) {
                                if nul >= 32 {
                                    return None;
                                }
                                let hdr = &raw_hdr[..nul];
                                let sp = hdr.iter().position(|&b| b == b' ')?;
                                let sz_b = &hdr[sp + 1..];
                                if sz_b.is_empty()
                                    || (sz_b.len() > 1 && sz_b[0] == b'0')
                                    || !sz_b.iter().all(u8::is_ascii_digit)
                                {
                                    return None;
                                }
                                let expected: u64 = std::str::from_utf8(sz_b).ok()?.parse().ok()?;
                                let kind = match &hdr[..sp] {
                                    b"commit" => ObjKind::Commit,
                                    b"tree" => ObjKind::Tree,
                                    b"blob" => ObjKind::Blob,
                                    b"tag" => ObjKind::Tag,
                                    _ => return None,
                                };
                                let lim = if kind == ObjKind::Blob {
                                    max_blob_bytes.min(MAX_OBJECT_BYTES) as u64
                                } else {
                                    MAX_OBJECT_BYTES as u64
                                };
                                if expected > lim {
                                    return Some(Err(()));
                                }
                                let exp_usize = expected as usize;
                                let tail = &raw_hdr[nul + 1..];
                                if tail.len() > exp_usize {
                                    return None;
                                }
                                let mut bvec =
                                    Vec::with_capacity(exp_usize.min(256 * 1024).max(tail.len()));
                                bvec.extend_from_slice(tail);
                                body = Some((kind, exp_usize, bvec));
                            } else if raw_hdr.len() >= 32 {
                                return None;
                            }
                        }
                        if let Some((_, exp_len, ref bvec)) = body
                            && bvec.len() > exp_len
                        {
                            return None;
                        }
                        match st {
                            flate2::Status::StreamEnd => {
                                reached_end = true;
                            }
                            flate2::Status::Ok | flate2::Status::BufError => {
                                if consumed == 0 && tc.decomp.total_out() == before_out {
                                    break;
                                }
                            }
                        }
                    }
                }
                while !reached_end {
                    let before_out = tc.decomp.total_out();
                    let st = if let Some((_, exp_len, ref mut bvec)) = body {
                        bvec.reserve(4096.min(exp_len.saturating_sub(bvec.len()) + 16));
                        tc.decomp
                            .decompress_vec(&[], bvec, flate2::FlushDecompress::Finish)
                            .ok()?
                    } else {
                        raw_hdr.reserve(128);
                        tc.decomp
                            .decompress_vec(&[], &mut raw_hdr, flate2::FlushDecompress::Finish)
                            .ok()?
                    };
                    if body.is_none()
                        && let Some(nul) = raw_hdr.iter().position(|&b| b == 0)
                    {
                        if nul >= 32 {
                            return None;
                        }
                        let hdr = &raw_hdr[..nul];
                        let sp = hdr.iter().position(|&b| b == b' ')?;
                        let sz_b = &hdr[sp + 1..];
                        if sz_b.is_empty()
                            || (sz_b.len() > 1 && sz_b[0] == b'0')
                            || !sz_b.iter().all(u8::is_ascii_digit)
                        {
                            return None;
                        }
                        let kind = match &hdr[..sp] {
                            b"commit" => ObjKind::Commit,
                            b"tree" => ObjKind::Tree,
                            b"blob" => ObjKind::Blob,
                            b"tag" => ObjKind::Tag,
                            _ => return None,
                        };
                        let expected: u64 = std::str::from_utf8(sz_b).ok()?.parse().ok()?;
                        let lim = if kind == ObjKind::Blob {
                            max_blob_bytes.min(MAX_OBJECT_BYTES) as u64
                        } else {
                            MAX_OBJECT_BYTES as u64
                        };
                        if expected > lim {
                            return Some(Err(()));
                        }
                        let exp_usize = expected as usize;
                        let tail = &raw_hdr[nul + 1..];
                        if tail.len() > exp_usize {
                            return None;
                        }
                        let mut bvec = Vec::with_capacity(exp_usize.min(65_536));
                        bvec.extend_from_slice(tail);
                        body = Some((kind, exp_usize, bvec));
                    }
                    if let Some((_, exp_len, ref bvec)) = body
                        && bvec.len() > exp_len
                    {
                        return None;
                    }
                    match st {
                        flate2::Status::StreamEnd => reached_end = true,
                        flate2::Status::Ok | flate2::Status::BufError => {
                            if tc.decomp.total_out() == before_out {
                                break;
                            }
                        }
                    }
                }
                if !reached_end {
                    return None;
                }
                let nul_end = raw_hdr.iter().position(|&b| b == 0)? + 1;
                let (kind, exp_len, bvec) = body?;
                if bvec.len() != exp_len || sha1_digest_2(&raw_hdr[..nul_end], &bvec) != *oid {
                    return None;
                }
                Some(Ok((kind, bvec)))
            });
            match outcome {
                Some(Ok((kind, body))) => return ReadObjOutcome::Data(kind, Arc::new(body)),
                Some(Err(())) => saw_oversize = true,
                None => continue,
            }
        }
        if saw_oversize {
            ReadObjOutcome::Oversize
        } else {
            ReadObjOutcome::Missing
        }
    }

    pub fn diff_trees_with_paths_checked(
        &self,
        old_t: Option<&Oid20>,
        new_t: Option<&Oid20>,
        max_files: usize,
        out: &mut Vec<PathFileChange>,
    ) -> TreeDiffOutcome {
        let mut path_buf = Vec::with_capacity(128);
        self.diff_trees_depth(old_t, new_t, 0, max_files, &mut path_buf, out)
    }

    /// Resolves `comps` (`["src", "core", "planner.rs"]`) under `root_tree`.
    /// Returns `None` if any tree object could not be read/parsed; `Some(None)` if the path is
    /// absent (or an empty directory); `Some(Some((mode, oid)))` if present (`dir_only` requires `040000`).
    pub fn lookup_tree_path_entry(
        &self,
        root_tree: &Oid20,
        comps: &[&[u8]],
        dir_only: bool,
    ) -> Option<Option<(u32, Oid20)>> {
        if comps.is_empty() || *root_tree == EMPTY_TREE_OID {
            return Some(None);
        }
        let mut cur_oid = *root_tree;
        for (idx, &target) in comps.iter().enumerate() {
            let is_last = idx + 1 == comps.len();
            let buf = self.read_tree(&cur_oid)?;
            let mut it = TreeIter { buf: &buf, pos: 0 };
            let mut found = None;
            loop {
                let ent = it.next_entry().ok()?;
                let Some(e) = ent else { break };
                if e.name == target {
                    found = Some((e.mode, e.oid));
                    break;
                }
                if git_tree_name_cmp(e.name, false, target, true) == Ordering::Greater {
                    break;
                }
            }
            let Some((mode, oid)) = found else {
                return Some(None);
            };
            if is_last {
                if is_tree_mode(mode) && oid == EMPTY_TREE_OID {
                    return Some(None);
                }
                if dir_only && !is_tree_mode(mode) && !is_gitlink_mode(mode) {
                    return Some(None);
                }
                return Some(Some((canon_git_mode(mode), oid)));
            }
            if !is_tree_mode(mode) || oid == EMPTY_TREE_OID {
                return Some(None);
            }
            cur_oid = oid;
        }
        Some(None)
    }

    /// Formats a parsed tree object identically to `git show <spec>` (`show_spec = Some(spec)`)
    /// or `git cat-file -p <tree>` (`show_spec = None`). Defers (`None`) if any entry name
    /// requires C-style quoting (`< 0x20`, `>= 0x7f`, `'\\'`, `'"'`).
    pub fn render_tree_entries(tree_bytes: &[u8], show_spec: Option<&[u8]>) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(tree_bytes.len().saturating_mul(2).max(64));
        if let Some(spec) = show_spec {
            out.extend_from_slice(b"tree ");
            out.extend_from_slice(spec);
            out.extend_from_slice(b"\n\n");
        }
        let mut it = TreeIter {
            buf: tree_bytes,
            pos: 0,
        };
        while let Some(e) = it.next_entry().ok()? {
            if e.name.is_empty()
                || e.name
                    .iter()
                    .any(|&b| !(0x20..0x7f).contains(&b) || b == b'\\' || b == b'"')
            {
                return None;
            }
            if show_spec.is_some() {
                out.extend_from_slice(e.name);
                if is_tree_mode(e.mode) {
                    out.push(b'/');
                }
                out.push(b'\n');
            } else {
                let mode_type = canon_mode_type_prefix(canon_git_mode(e.mode))?;
                out.extend_from_slice(mode_type);
                out.extend_from_slice(&format_hex_oid(&e.oid));
                out.push(b'\t');
                out.extend_from_slice(e.name);
                out.push(b'\n');
            }
        }
        Some(out)
    }

    pub fn render_ls_tree(&self, root_oid: &Oid20, opts: LsTreeOpts) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(512);
        let mut prefix = Vec::with_capacity(128);
        let mut count = 0usize;
        self.render_ls_tree_depth(root_oid, opts, 0, &mut prefix, &mut count, &mut out)?;
        Some(out)
    }

    fn render_ls_tree_depth(
        &self,
        tree_oid: &Oid20,
        opts: LsTreeOpts,
        depth: usize,
        prefix: &mut Vec<u8>,
        count: &mut usize,
        out: &mut Vec<u8>,
    ) -> Option<()> {
        if depth > MAX_TREE_DEPTH {
            return None;
        }
        if *tree_oid == EMPTY_TREE_OID {
            return Some(());
        }
        let tree_bytes = self.read_tree(tree_oid)?;
        let term = if opts.nul_term { b'\0' } else { b'\n' };
        let mut it = TreeIter {
            buf: &tree_bytes,
            pos: 0,
        };
        while let Some(e) = it.next_entry().ok()? {
            if e.name.is_empty()
                || e.name.contains(&b'/')
                || (!opts.nul_term
                    && e.name
                        .iter()
                        .any(|&b| !(0x20..0x7f).contains(&b) || b == b'\\' || b == b'"'))
            {
                return None;
            }
            let cm = canon_git_mode(e.mode);
            let is_tree = cm == 0o040000;
            let is_gitlink = cm == 0o160000;
            let mode_type = canon_mode_type_prefix(cm)?;
            let should_emit = if is_tree {
                !opts.recurse || opts.only_trees || opts.show_trees_on_recurse
            } else if is_gitlink {
                true
            } else {
                !opts.only_trees
            };
            if should_emit {
                *count += 1;
                if *count > opts.max_entries {
                    return None;
                }
                if !opts.name_only {
                    out.extend_from_slice(mode_type);
                    out.extend_from_slice(&format_hex_oid(&e.oid));
                    out.push(b'\t');
                }
                out.extend_from_slice(prefix);
                out.extend_from_slice(e.name);
                out.push(term);
            }
            if is_tree && opts.recurse {
                let saved = prefix.len();
                prefix.extend_from_slice(e.name);
                prefix.push(b'/');
                self.render_ls_tree_depth(&e.oid, opts, depth + 1, prefix, count, out)?;
                prefix.truncate(saved);
            }
        }
        Some(())
    }

    pub fn subtrees_treesame_canonical(
        &self,
        old_t: Option<&Oid20>,
        new_t: Option<&Oid20>,
    ) -> Option<bool> {
        self.subtrees_treesame_depth(old_t, new_t, 0)
    }

    fn subtrees_treesame_depth(
        &self,
        old_t: Option<&Oid20>,
        new_t: Option<&Oid20>,
        depth: usize,
    ) -> Option<bool> {
        if depth > MAX_TREE_DEPTH {
            return None;
        }
        let o1 = old_t.filter(|&&o| o != EMPTY_TREE_OID);
        let o2 = new_t.filter(|&&o| o != EMPTY_TREE_OID);
        if o1 == o2 {
            return Some(true);
        }
        let old_b = match o1 {
            Some(o) => Some(self.read_tree(o)?),
            None => None,
        };
        let new_b = match o2 {
            Some(o) => Some(self.read_tree(o)?),
            None => None,
        };
        let mut it_a = TreeIter {
            buf: old_b.as_deref().map_or(&[], Vec::as_slice),
            pos: 0,
        };
        let mut it_b = TreeIter {
            buf: new_b.as_deref().map_or(&[], Vec::as_slice),
            pos: 0,
        };
        let (Ok(mut cur_a), Ok(mut cur_b)) = (it_a.next_entry(), it_b.next_entry()) else {
            return None;
        };
        loop {
            let ord = match (&cur_a, &cur_b) {
                (Some(a), Some(b)) => {
                    git_tree_name_cmp(a.name, is_tree_mode(a.mode), b.name, is_tree_mode(b.mode))
                }
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => return Some(true),
            };
            match ord {
                Ordering::Less => {
                    let a = cur_a.take().unwrap();
                    if !is_tree_mode(a.mode)
                        || !self.subtrees_treesame_depth(Some(&a.oid), None, depth + 1)?
                    {
                        return Some(false);
                    }
                    cur_a = it_a.next_entry().ok()?;
                }
                Ordering::Greater => {
                    let b = cur_b.take().unwrap();
                    if !is_tree_mode(b.mode)
                        || !self.subtrees_treesame_depth(None, Some(&b.oid), depth + 1)?
                    {
                        return Some(false);
                    }
                    cur_b = it_b.next_entry().ok()?;
                }
                Ordering::Equal => {
                    let (a, b) = (cur_a.take().unwrap(), cur_b.take().unwrap());
                    if a.oid != b.oid || a.mode != b.mode {
                        match (is_tree_mode(a.mode), is_tree_mode(b.mode)) {
                            (true, true) => {
                                if !self.subtrees_treesame_depth(
                                    Some(&a.oid),
                                    Some(&b.oid),
                                    depth + 1,
                                )? {
                                    return Some(false);
                                }
                            }
                            _ => return Some(false),
                        }
                    }
                    cur_a = it_a.next_entry().ok()?;
                    cur_b = it_b.next_entry().ok()?;
                }
            }
        }
    }

    fn diff_trees_depth(
        &self,
        old_t: Option<&Oid20>,
        new_t: Option<&Oid20>,
        depth: usize,
        max_files: usize,
        path_buf: &mut Vec<u8>,
        out: &mut Vec<PathFileChange>,
    ) -> TreeDiffOutcome {
        if depth > MAX_TREE_DEPTH || out.len() > max_files {
            return TreeDiffOutcome::Saturated;
        }
        if old_t == new_t {
            return TreeDiffOutcome::Ok;
        }
        let old_b = match old_t {
            Some(o) if *o != EMPTY_TREE_OID => match self.read_tree(o) {
                Some(b) => Some(b),
                None => return TreeDiffOutcome::MissingObject,
            },
            _ => None,
        };
        let new_b = match new_t {
            Some(o) if *o != EMPTY_TREE_OID => match self.read_tree(o) {
                Some(b) => Some(b),
                None => return TreeDiffOutcome::MissingObject,
            },
            _ => None,
        };

        let mut it_a = TreeIter {
            buf: old_b.as_deref().map_or(&[], Vec::as_slice),
            pos: 0,
        };
        let mut it_b = TreeIter {
            buf: new_b.as_deref().map_or(&[], Vec::as_slice),
            pos: 0,
        };
        let (Ok(mut cur_a), Ok(mut cur_b)) = (it_a.next_entry(), it_b.next_entry()) else {
            return TreeDiffOutcome::MissingObject;
        };

        loop {
            if out.len() > max_files {
                return TreeDiffOutcome::Saturated;
            }
            let ord = match (&cur_a, &cur_b) {
                (Some(a), Some(b)) => {
                    git_tree_name_cmp(a.name, is_tree_mode(a.mode), b.name, is_tree_mode(b.mode))
                }
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => return TreeDiffOutcome::Ok,
            };
            match ord {
                Ordering::Less => {
                    let a = cur_a.take().unwrap();
                    let r = self.emit_one_side(&a, false, depth + 1, max_files, path_buf, out);
                    if r != TreeDiffOutcome::Ok {
                        return r;
                    }
                    let Ok(n) = it_a.next_entry() else {
                        return TreeDiffOutcome::MissingObject;
                    };
                    cur_a = n;
                }
                Ordering::Greater => {
                    let b = cur_b.take().unwrap();
                    let r = self.emit_one_side(&b, true, depth + 1, max_files, path_buf, out);
                    if r != TreeDiffOutcome::Ok {
                        return r;
                    }
                    let Ok(n) = it_b.next_entry() else {
                        return TreeDiffOutcome::MissingObject;
                    };
                    cur_b = n;
                }
                Ordering::Equal => {
                    let (a, b) = (cur_a.take().unwrap(), cur_b.take().unwrap());
                    if a.oid != b.oid || a.mode != b.mode {
                        match (is_tree_mode(a.mode), is_tree_mode(b.mode)) {
                            (true, true) => {
                                let saved = push_path_comp(path_buf, a.name);
                                let r = self.diff_trees_depth(
                                    Some(&a.oid),
                                    Some(&b.oid),
                                    depth + 1,
                                    max_files,
                                    path_buf,
                                    out,
                                );
                                path_buf.truncate(saved);
                                if r != TreeDiffOutcome::Ok {
                                    return r;
                                }
                            }
                            (false, false) => {
                                let saved = push_path_comp(path_buf, a.name);
                                out.push(PathFileChange {
                                    path: path_buf.clone(),
                                    change: FileChange::Modified {
                                        old_mode: a.mode,
                                        new_mode: b.mode,
                                        old_oid: a.oid,
                                        new_oid: b.oid,
                                    },
                                });
                                path_buf.truncate(saved);
                                if out.len() > max_files {
                                    return TreeDiffOutcome::Saturated;
                                }
                            }
                            _ => {
                                let r1 = self.emit_one_side(
                                    &a,
                                    false,
                                    depth + 1,
                                    max_files,
                                    path_buf,
                                    out,
                                );
                                if r1 != TreeDiffOutcome::Ok {
                                    return r1;
                                }
                                let r2 = self.emit_one_side(
                                    &b,
                                    true,
                                    depth + 1,
                                    max_files,
                                    path_buf,
                                    out,
                                );
                                if r2 != TreeDiffOutcome::Ok {
                                    return r2;
                                }
                            }
                        }
                    }
                    let (Ok(na), Ok(nb)) = (it_a.next_entry(), it_b.next_entry()) else {
                        return TreeDiffOutcome::MissingObject;
                    };
                    cur_a = na;
                    cur_b = nb;
                }
            }
        }
    }

    fn emit_one_side(
        &self,
        e: &TreeEntry<'_>,
        added: bool,
        depth: usize,
        max_files: usize,
        path_buf: &mut Vec<u8>,
        out: &mut Vec<PathFileChange>,
    ) -> TreeDiffOutcome {
        let saved = push_path_comp(path_buf, e.name);
        let r = if is_tree_mode(e.mode) {
            if added {
                self.diff_trees_depth(None, Some(&e.oid), depth, max_files, path_buf, out)
            } else {
                self.diff_trees_depth(Some(&e.oid), None, depth, max_files, path_buf, out)
            }
        } else {
            out.push(PathFileChange {
                path: path_buf.clone(),
                change: if added {
                    FileChange::Added {
                        mode: e.mode,
                        new_oid: e.oid,
                    }
                } else {
                    FileChange::Deleted {
                        mode: e.mode,
                        old_oid: e.oid,
                    }
                },
            });
            if out.len() > max_files {
                TreeDiffOutcome::Saturated
            } else {
                TreeDiffOutcome::Ok
            }
        };
        path_buf.truncate(saved);
        r
    }
}

#[inline]
fn push_path_comp(path_buf: &mut Vec<u8>, comp: &[u8]) -> usize {
    let saved = path_buf.len();
    if saved > 0 {
        path_buf.push(b'/');
    }
    path_buf.extend_from_slice(comp);
    saved
}

fn parse_chunk_table(
    mmap: &[u8],
    table_off: usize,
    num_chunks: usize,
) -> Option<Vec<(u32, usize, usize)>> {
    let end_table = table_off.checked_add((num_chunks + 1).checked_mul(12)?)?;
    if end_table > mmap.len().saturating_sub(20) {
        return None;
    }
    let mut raw = Vec::with_capacity(num_chunks + 1);
    for i in 0..=num_chunks {
        let p = table_off + i * 12;
        let id = u32::from_be_bytes(mmap[p..p + 4].try_into().ok()?);
        let off = usize::try_from(u64::from_be_bytes(mmap[p + 4..p + 12].try_into().ok()?)).ok()?;
        raw.push((id, off));
    }
    if raw[num_chunks].0 != 0 || raw[num_chunks].1 > mmap.len().saturating_sub(20) {
        return None;
    }
    let mut out = Vec::with_capacity(num_chunks);
    for i in 0..num_chunks {
        if raw[i].1 < end_table || raw[i].1 > raw[i + 1].1 {
            return None;
        }
        out.push((raw[i].0, raw[i].1, raw[i + 1].1));
    }
    Some(out)
}

#[inline]
fn fanout_binary_search(
    mmap: &[u8],
    oidf_off: usize,
    oidl_off: usize,
    total: usize,
    oid: &Oid20,
) -> Option<usize> {
    let first = oid[0] as usize;
    let lo = if first == 0 {
        0usize
    } else {
        u32::from_be_bytes(
            mmap[oidf_off + (first - 1) * 4..oidf_off + first * 4]
                .try_into()
                .ok()?,
        ) as usize
    };
    let hi = u32::from_be_bytes(
        mmap[oidf_off + first * 4..oidf_off + first * 4 + 4]
            .try_into()
            .ok()?,
    ) as usize;
    if lo >= hi || hi > total {
        return None;
    }
    let (mut left, mut right) = (lo, hi);
    while left < right {
        let mid = left + (right - left) / 2;
        let s = oidl_off + mid * 20;
        match mmap[s..s + 20].cmp(oid) {
            Ordering::Less => left = mid + 1,
            Ordering::Greater => right = mid,
            Ordering::Equal => return Some(mid),
        }
    }
    None
}

pub fn inspect_commit_graph_file(path: &Path) -> Option<bool> {
    let cg = CommitGraph::open_single(path, true)?;
    let layer = cg.layers.first()?;
    let chunks = parse_chunk_table(&layer.mmap, 8, layer.mmap[6] as usize)?;
    Some(chunk_range(&chunks, b"BIDX").is_some() && chunk_range(&chunks, b"BDAT").is_some())
}

pub fn inspect_commit_graph_chain(common_git_dir: &Path) -> Option<(bool, usize)> {
    inspect_commit_graph_chain_dir(&common_git_dir.join("objects"))
}

fn cgph_header_has_bdat(graph_path: &Path) -> bool {
    let Ok(mut f) = File::open(graph_path) else {
        return false;
    };
    let mut hdr = [0u8; 256];
    let Ok(n) = f.read(&mut hdr) else {
        return false;
    };
    if n < 20 || &hdr[0..4] != b"CGPH" || hdr[4] != 1 {
        return false;
    }
    let num_chunks = hdr[6] as usize;
    (0..num_chunks).any(|i| {
        let off = 8 + i * 12;
        off + 4 <= n && &hdr[off..off + 4] == b"BDAT"
    })
}

/// Detects in ~2-6 µs whether `.git/objects/info/commit-graph` (or every layer of `commit-graph-chain`)
/// carries a `BDAT` (`--changed-paths`) Bloom chunk without `mmap`ing or hashing the graph file.
pub fn has_commit_graph_changed_paths(common_git_dir: &Path) -> bool {
    let info = common_git_dir.join("objects/info");
    let single = info.join("commit-graph");
    if single.is_file() {
        return cgph_header_has_bdat(&single);
    }
    let Ok(chain) = fs::read_to_string(info.join("commit-graphs/commit-graph-chain")) else {
        return false;
    };
    let mut count = 0usize;
    for h in chain.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !cgph_header_has_bdat(&info.join(format!("commit-graphs/graph-{h}.graph"))) {
            return false;
        }
        count += 1;
    }
    count > 0
}

type CgphLayerLayout = (usize, usize, usize, Option<(usize, usize)>, usize, bool);

fn validate_cgph_layer(
    mmap: &[u8],
    layer_idx: usize,
    base_hashes: &[Oid20],
    verify_sha1: bool,
) -> Option<CgphLayerLayout> {
    if mmap.len() < 28
        || &mmap[0..4] != b"CGPH"
        || mmap[4] != 1
        || mmap[5] != 1
        || layer_idx > 255
        || (mmap[7] as usize) != layer_idx
    {
        return None;
    }
    if verify_sha1 && sha1_digest(&mmap[..mmap.len() - 20]) != mmap[mmap.len() - 20..] {
        return None;
    }
    let chunks = parse_chunk_table(mmap, 8, mmap[6] as usize)?;
    if layer_idx == 0 {
        if !base_hashes.is_empty() || chunk_range(&chunks, b"BASE").is_some() {
            return None;
        }
    } else {
        let (bs, be) = chunk_range(&chunks, b"BASE")?;
        if base_hashes.len() != layer_idx || be - bs != layer_idx.checked_mul(20)? {
            return None;
        }
        for (k, expected) in base_hashes.iter().enumerate() {
            if &mmap[bs + k * 20..bs + (k + 1) * 20] != expected.as_slice() {
                return None;
            }
        }
    }
    let (oidf_s, oidf_e) = chunk_range(&chunks, b"OIDF")?;
    let (oidl_s, oidl_e) = chunk_range(&chunks, b"OIDL")?;
    let (cdat_s, cdat_e) = chunk_range(&chunks, b"CDAT")?;
    let edge_range = chunk_range(&chunks, b"EDGE");
    if let Some((es, ee)) = edge_range
        && (ee - es) % 4 != 0
    {
        return None;
    }
    if oidf_e - oidf_s != 1024 {
        return None;
    }
    let layer_commits = validate_monotonic_fanout(mmap, oidf_s)? as usize;
    if oidl_e - oidl_s != layer_commits.checked_mul(20)?
        || cdat_e - cdat_s != layer_commits.checked_mul(36)?
    {
        return None;
    }
    let bloom = chunk_range(&chunks, b"BIDX").is_some() && chunk_range(&chunks, b"BDAT").is_some();
    Some((oidf_s, oidl_s, cdat_s, edge_range, layer_commits, bloom))
}

type MidxLayout = (
    usize,
    (usize, usize),
    usize,
    usize,
    usize,
    Option<(usize, usize)>,
    usize,
);

fn validate_midx_bytes(mmap: &[u8], verify_sha1: bool, allow_base: bool) -> Option<MidxLayout> {
    if mmap.len() < 32
        || &mmap[0..4] != b"MIDX"
        || !(mmap[4] == 1 || mmap[4] == 2)
        || mmap[5] != 1
        || (!allow_base && mmap[7] != 0)
    {
        return None;
    }
    if verify_sha1 && sha1_digest(&mmap[..mmap.len() - 20]) != mmap[mmap.len() - 20..] {
        return None;
    }
    let num_packs = u32::from_be_bytes(mmap[8..12].try_into().ok()?) as usize;
    let chunks = parse_chunk_table(mmap, 12, mmap[6] as usize)?;
    let (pnam_s, pnam_e) = chunk_range(&chunks, b"PNAM")?;
    if num_packs > 65_536 || num_packs > (pnam_e - pnam_s) / 2 {
        return None;
    }
    let (oidf_s, oidf_e) = chunk_range(&chunks, b"OIDF")?;
    let (oidl_s, oidl_e) = chunk_range(&chunks, b"OIDL")?;
    let (ooff_s, ooff_e) = chunk_range(&chunks, b"OOFF")?;
    let loff_off = chunk_range(&chunks, b"LOFF");
    if oidf_e - oidf_s != 1024 {
        return None;
    }
    let fanout_total = validate_monotonic_fanout(mmap, oidf_s)? as usize;
    let num_objects = if mmap[7] == 0 {
        fanout_total
    } else {
        (oidl_e - oidl_s) / 20
    };
    if oidl_e - oidl_s != num_objects.checked_mul(20)?
        || ooff_e - ooff_s != num_objects.checked_mul(8)?
    {
        return None;
    }
    if let Some((ls, le)) = loff_off
        && (le - ls) % 8 != 0
    {
        return None;
    }
    Some((
        num_packs,
        (pnam_s, pnam_e),
        oidf_s,
        oidl_s,
        ooff_s,
        loff_off,
        num_objects,
    ))
}

fn inspect_commit_graph_chain_dir(obj_dir: &Path) -> Option<(bool, usize)> {
    let chain_txt =
        fs::read_to_string(obj_dir.join("info/commit-graphs/commit-graph-chain")).ok()?;
    let mut base_hashes: Vec<Oid20> = Vec::new();
    let mut all_bloom = true;
    for (layer_idx, hash) in chain_txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .enumerate()
    {
        let layer_oid = parse_hex_oid(hash.as_bytes())?;
        let path = obj_dir.join(format!("info/commit-graphs/graph-{hash}.graph"));
        let mmap = unsafe { Mmap::map(&File::open(&path).ok()?) }.ok()?;
        let (_, _, _, _, _, bloom) = validate_cgph_layer(&mmap, layer_idx, &base_hashes, true)?;
        all_bloom &= bloom;
        base_hashes.push(layer_oid);
    }
    (!base_hashes.is_empty()).then_some((all_bloom, base_hashes.len()))
}

pub fn inspect_pack_store(common_git_dir: &Path) -> (usize, Option<(bool, bool)>) {
    let pack_dir = common_git_dir.join("objects/pack");
    let mut valid_packs = 0usize;
    if let Ok(rd) = fs::read_dir(&pack_dir) {
        for p in rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("idx"))
        {
            let pp = p.with_extension("pack");
            if let (Ok(ifd), Ok(pfd)) = (File::open(&p), File::open(&pp))
                && let (Ok(im), Ok(pm)) = (unsafe { Mmap::map(&ifd) }, unsafe { Mmap::map(&pfd) })
                && validate_pack_idx(&im).is_some()
                && pm.len() >= 32
                && &pm[0..4] == b"PACK"
                && im[im.len() - 40..im.len() - 20] == pm[pm.len() - 20..]
            {
                valid_packs += 1;
            }
        }
    }
    let midx_p = pack_dir.join("multi-pack-index");
    let has_midx_d = pack_dir.join("multi-pack-index.d").is_dir();
    let midx_ok = midx_p.is_file().then(|| {
        match File::open(&midx_p).and_then(|f| unsafe { Mmap::map(&f) }) {
            Ok(m) if validate_midx_bytes(&m, true, has_midx_d).is_some() => (true, m[7] == 0),
            _ => (false, false),
        }
    });
    (valid_packs, midx_ok)
}

fn probe_header_and_tail(
    path: &Path,
    magic: &[u8; 4],
    allow_v2: bool,
    allow_base: bool,
) -> Option<u32> {
    let mut f = File::open(path).ok()?;
    let mut hdr = [0u8; 8];
    f.read_exact(&mut hdr).ok()?;
    let ver_ok = hdr[4] == 1 || (allow_v2 && hdr[4] == 2);
    if &hdr[0..4] != magic || !ver_ok || hdr[5] != 1 || (!allow_base && hdr[7] != 0) {
        return None;
    }
    if f.seek(SeekFrom::End(-20)).ok()? < 8 {
        return None;
    }
    let mut tail = [0u8; 4];
    f.read_exact(&mut tail).ok()?;
    Some(u32::from_le_bytes(tail))
}

fn load_shallow_oids(common_git_dir: &Path) -> Option<Vec<Oid20>> {
    let shallow_path = common_git_dir.join("shallow");
    let raw = match read_bounded_regular_file(&shallow_path, 64 * 1024 * 1024) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let mut out = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        out.push(parse_hex_oid(trimmed)?);
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

/// Fast O(1) metadata + shallow fingerprint pair across all object directories in a single `.git/shallow` read.
pub fn compute_odb_and_shallow_fingerprints(common_git_dir: &Path) -> Option<(u32, u32)> {
    let primary = common_git_dir.join("objects");
    if !primary.is_dir() {
        return None;
    }
    let mut dirs = Vec::new();
    collect_object_dirs(&primary, 0, &mut dirs);
    let shallow_fp = compute_shallow_fingerprint(common_git_dir)?;
    let cg_fp = compute_odb_meta_fingerprint_inner(&dirs, (shallow_fp != 0).then_some(shallow_fp))?;
    Some((cg_fp, shallow_fp))
}

fn compute_odb_meta_fingerprint_with_shallow(
    object_dirs: &[PathBuf],
    common_git_dir: Option<&Path>,
) -> Option<u32> {
    let sh = match common_git_dir {
        Some(c) => {
            let sfp = compute_shallow_fingerprint(c)?;
            (sfp != 0).then_some(sfp)
        }
        None => None,
    };
    compute_odb_meta_fingerprint_inner(object_dirs, sh)
}

#[inline]
fn decode_pack_obj_header(pack: &[u8], off: u64) -> Option<(u8, u64, usize)> {
    let mut pos = usize::try_from(off).ok()?;
    if pos < 12 || pos >= pack.len().saturating_sub(20) {
        return None;
    }
    let mut b = *pack.get(pos)?;
    pos += 1;
    let raw_type = (b >> 4) & 0x07;
    let mut size64 = (b & 0x0f) as u64;
    let mut shift = 4u32;
    while (b & 0x80) != 0 {
        b = *pack.get(pos)?;
        pos += 1;
        if shift > 60 || (shift == 60 && (b & 0x70) != 0) {
            return None;
        }
        size64 |= ((b & 0x7f) as u64) << shift;
        shift += 7;
    }
    Some((raw_type, size64, pos))
}

fn compute_odb_meta_fingerprint_inner(
    object_dirs: &[PathBuf],
    shallow_fp: Option<u32>,
) -> Option<u32> {
    let mut h = 0u32;
    let mut saw_any = false;
    if let Some(sh) = shallow_fp {
        h = h.rotate_left(5) ^ sh ^ 0x517c_c1b7;
        saw_any = true;
    }
    for obj_dir in object_dirs {
        let cg_p = obj_dir.join("info/commit-graph");
        let chain_p = obj_dir.join("info/commit-graphs/commit-graph-chain");
        if cg_p.is_file() {
            let w = probe_header_and_tail(&cg_p, b"CGPH", false, false)?;
            h = h.rotate_left(7) ^ w ^ 0x9e37_79b9;
            saw_any = true;
        } else if chain_p.is_file() {
            let txt = fs::read_to_string(&chain_p).ok()?;
            let mut n = 0usize;
            for line in txt.lines().map(str::trim).filter(|l| !l.is_empty()) {
                if line.len() != 40 || !line.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                let gp = obj_dir.join(format!("info/commit-graphs/graph-{line}.graph"));
                let w = probe_header_and_tail(&gp, b"CGPH", false, n > 0)?;
                h = h.rotate_left(7) ^ w ^ 0x9e37_79b9;
                n += 1;
                saw_any = true;
            }
            if n == 0 {
                return None;
            }
        }
        let midx_p = obj_dir.join("pack/multi-pack-index");
        if midx_p.is_file() {
            let w = probe_header_and_tail(&midx_p, b"MIDX", true, true)?;
            h = h.rotate_left(11) ^ w ^ 0x85eb_ca6b;
            saw_any = true;
        }
        // Hash `.idx` packfile inventory `(name, byte_len)` in `objects/pack` without touching
        // loose `00..ff` directories (so ordinary `git add` / `git commit` never invalidate `.zgidx`
        // or defeat `open_pending_head_window`, while `git repack` / `git gc` / pack updates do).
        if let Ok(rd) = fs::read_dir(obj_dir.join("pack")) {
            let mut idx_list: Vec<(Vec<u8>, u64)> = rd
                .flatten()
                .filter_map(|ent| {
                    let fn_os = ent.file_name();
                    let fb = fn_os.as_encoded_bytes();
                    fb.ends_with(b".idx")
                        .then(|| ent.metadata().ok().map(|m| (fb.to_vec(), m.len())))
                        .flatten()
                })
                .collect();
            if !idx_list.is_empty() {
                idx_list.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                let mut ph = 0x811c_9dc5u32;
                for (name_b, len) in idx_list {
                    for b in name_b {
                        ph = (ph ^ (b as u32)).wrapping_mul(0x0100_0193);
                    }
                    ph = (ph ^ (len as u32) ^ ((len >> 32) as u32)).wrapping_mul(0x0100_0193);
                }
                h = h.rotate_left(9) ^ ph ^ 0x27d4_eb2d;
                saw_any = true;
            }
        }
    }
    Some(if saw_any && h == 0 { 1 } else { h })
}

#[inline]
fn chunk_range(chunks: &[(u32, usize, usize)], tag: &[u8; 4]) -> Option<(usize, usize)> {
    let id = u32::from_be_bytes(*tag);
    chunks.iter().find(|c| c.0 == id).map(|&(_, s, e)| (s, e))
}

#[inline]
pub fn hash_blob_oid(data: &[u8]) -> Oid20 {
    let hdr = format!("blob {}\0", data.len());
    sha1_digest_2(hdr.as_bytes(), data)
}

#[inline]
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    sha1_digest_2(data, &[])
}

fn sha1_digest_2(part_a: &[u8], part_b: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let process_block = |h: &mut [u32; 5], blk: &[u8; 64]| {
        let mut w = [0u32; 80];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            *slot = be_u32(blk, i * 4);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    };

    let mut carry = [0u8; 64];
    let mut carry_len = 0usize;
    for slice in [part_a, part_b] {
        let mut s = slice;
        if carry_len > 0 && !s.is_empty() {
            let take = (64 - carry_len).min(s.len());
            carry[carry_len..carry_len + take].copy_from_slice(&s[..take]);
            carry_len += take;
            s = &s[take..];
            if carry_len == 64 {
                process_block(&mut h, &carry);
                carry_len = 0;
            }
        }
        let (blocks, rem) = s.as_chunks::<64>();
        for blk in blocks {
            process_block(&mut h, blk);
        }
        if !rem.is_empty() {
            carry[carry_len..carry_len + rem.len()].copy_from_slice(rem);
            carry_len += rem.len();
        }
    }
    let mut pad = [0u8; 128];
    pad[..carry_len].copy_from_slice(&carry[..carry_len]);
    pad[carry_len] = 0x80;
    let total_len = (part_a.len() as u64).wrapping_add(part_b.len() as u64);
    let total_bits = total_len.wrapping_mul(8).to_be_bytes();
    if carry_len < 56 {
        pad[56..64].copy_from_slice(&total_bits);
        process_block(&mut h, pad[0..64].try_into().unwrap());
    } else {
        pad[120..128].copy_from_slice(&total_bits);
        process_block(&mut h, pad[0..64].try_into().unwrap());
        process_block(&mut h, pad[64..128].try_into().unwrap());
    }
    let mut out = [0u8; 20];
    for (i, &v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

impl CommitGraph {
    fn open_single(path: &Path, verify_sha1: bool) -> Option<Self> {
        let mmap = unsafe { Mmap::map(&File::open(path).ok()?).ok()? };
        let (oidf_off, oidl_off, cdat_off, edge_range, num_commits, _) =
            validate_cgph_layer(&mmap, 0, &[], verify_sha1)?;
        Some(Self {
            layers: vec![CommitGraphLayer {
                mmap,
                oidf_off,
                oidl_off,
                cdat_off,
                edge_range,
                base_count: 0,
                num_commits,
            }],
        })
    }

    fn open_chain(obj_dir: &Path, verify_sha1: bool) -> Option<Self> {
        let chain_txt =
            fs::read_to_string(obj_dir.join("info/commit-graphs/commit-graph-chain")).ok()?;
        let mut layers = Vec::new();
        let mut base_hashes: Vec<Oid20> = Vec::new();
        let mut base_count = 0usize;
        for (layer_idx, hash) in chain_txt
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .enumerate()
        {
            let layer_oid = parse_hex_oid(hash.as_bytes())?;
            let path = obj_dir.join(format!("info/commit-graphs/graph-{hash}.graph"));
            let mmap = unsafe { Mmap::map(&File::open(&path).ok()?) }.ok()?;
            let (oidf_off, oidl_off, cdat_off, edge_range, num_commits, _) =
                validate_cgph_layer(&mmap, layer_idx, &base_hashes, verify_sha1)?;
            let next_base = base_count.checked_add(num_commits)?;
            layers.push(CommitGraphLayer {
                mmap,
                oidf_off,
                oidl_off,
                cdat_off,
                edge_range,
                base_count,
                num_commits,
            });
            base_hashes.push(layer_oid);
            base_count = next_base;
        }
        (!layers.is_empty()).then_some(Self { layers })
    }

    #[inline]
    fn oid_and_tree_at(&self, global_pos: usize, max_layer: usize) -> Option<(Oid20, Oid20)> {
        for l in &self.layers[..=max_layer] {
            if global_pos >= l.base_count && global_pos < l.base_count + l.num_commits {
                let local = global_pos - l.base_count;
                let oid: Oid20 = l.mmap[l.oidl_off + local * 20..l.oidl_off + local * 20 + 20]
                    .try_into()
                    .ok()?;
                let tree: Oid20 = l.mmap[l.cdat_off + local * 36..l.cdat_off + local * 36 + 20]
                    .try_into()
                    .ok()?;
                return Some((oid, tree));
            }
        }
        None
    }

    fn lookup(&self, oid: &Oid20) -> Option<(ParsedCommit, Option<Oid20>)> {
        let (meta, p0_tree) = self.lookup_full(oid)?;
        Some((
            ParsedCommit {
                tree: meta.tree,
                first_parent: meta.p0,
                is_merge: meta.p1.is_some() || meta.extra_parents,
            },
            p0_tree,
        ))
    }

    fn lookup_full(&self, oid: &Oid20) -> Option<(FullCommitMeta, Option<Oid20>)> {
        for (k, layer) in self.layers.iter().enumerate().rev() {
            let Some(idx) = fanout_binary_search(
                &layer.mmap,
                layer.oidf_off,
                layer.oidl_off,
                layer.num_commits,
                oid,
            ) else {
                continue;
            };
            let row = &layer.mmap[layer.cdat_off + idx * 36..layer.cdat_off + idx * 36 + 36];
            let tree: Oid20 = row[0..20].try_into().ok()?;
            let edge1 = u32::from_be_bytes(row[20..24].try_into().ok()?);
            let edge2 = u32::from_be_bytes(row[24..28].try_into().ok()?);
            let gen_hi = u32::from_be_bytes(row[28..32].try_into().ok()?);
            let ts_lo = u32::from_be_bytes(row[32..36].try_into().ok()?);
            let commit_time = (((gen_hi & 0x03) as u64) << 32) | (ts_lo as u64);

            if edge1 == 0x7000_0000 {
                return Some((
                    FullCommitMeta {
                        tree,
                        p0: None,
                        p1: None,
                        extra_parents: false,
                        commit_time,
                    },
                    None,
                ));
            }
            if (edge1 & 0x8000_0000) != 0 {
                return None;
            }
            let (p0_oid, p0_tree) = self.oid_and_tree_at(edge1 as usize, k)?;

            let (p1, extra_parents) = if edge2 == 0x7000_0000 {
                (None, false)
            } else if (edge2 & 0x8000_0000) != 0 {
                let (es, ee) = layer.edge_range?;
                let off = es.checked_add(((edge2 & 0x7fff_ffff) as usize).checked_mul(4)?)?;
                if off.checked_add(8)? > ee {
                    return None;
                }
                let raw_p1 = u32::from_be_bytes(layer.mmap[off..off + 4].try_into().ok()?);
                if (raw_p1 & 0x8000_0000) != 0 {
                    return None;
                }
                let (p1_oid, _) = self.oid_and_tree_at(raw_p1 as usize, k)?;
                (Some(p1_oid), true)
            } else {
                let (p1_oid, _) = self.oid_and_tree_at(edge2 as usize, k)?;
                (Some(p1_oid), false)
            };

            return Some((
                FullCommitMeta {
                    tree,
                    p0: Some(p0_oid),
                    p1,
                    extra_parents,
                    commit_time,
                },
                Some(p0_tree),
            ));
        }
        None
    }
}

impl MultiPackIdx {
    fn open(
        pack_dir: &Path,
        packs: &mut Vec<PackEntry>,
        covered: &mut Vec<bool>,
        verify_sha1: bool,
    ) -> Result<Option<Self>, ()> {
        let mmap =
            unsafe { Mmap::map(&File::open(pack_dir.join("multi-pack-index")).map_err(|_| ())?) }
                .map_err(|_| ())?;
        if mmap.len() >= 64
            && &mmap[0..4] == b"MIDX"
            && (mmap[4] == 1 || mmap[4] == 2)
            && mmap[5] == 1
            && mmap[7] != 0
            && pack_dir.join("multi-pack-index.d").is_dir()
        {
            // Genuine incremental MIDX chain (`multi-pack-index.d/`): skip cleanly to `.idx` fallback.
            return Ok(None);
        }
        let (num_packs, (pnam_s, pnam_e), oidf_s, oidl_s, ooff_s, loff_off, num_objects) =
            validate_midx_bytes(&mmap, verify_sha1, false).ok_or(())?;
        let orig_len = packs.len();
        let mut mark_cov = Vec::with_capacity(num_packs);
        let mut pack_map = Vec::with_capacity(num_packs);
        for name_b in mmap[pnam_s..pnam_e].split(|&b| b == 0).take(num_packs) {
            if name_b.is_empty() {
                packs.truncate(orig_len);
                covered.truncate(orig_len);
                return Err(());
            }
            let Ok(name_s) = std::str::from_utf8(name_b) else {
                packs.truncate(orig_len);
                covered.truncate(orig_len);
                return Err(());
            };
            if name_s.contains('/')
                || name_s.contains('\\')
                || name_s.contains("..")
                || name_s.contains(':')
                || name_s.contains('\0')
            {
                packs.truncate(orig_len);
                covered.truncate(orig_len);
                return Err(());
            }
            let pack_path = pack_dir.join(name_s).with_extension("pack");
            if let Some(existing) = packs[..orig_len]
                .iter()
                .position(|p| p.pack_path == pack_path)
            {
                mark_cov.push(existing);
                pack_map.push(Some(existing));
            } else if pack_path.is_file() {
                let id = packs.len();
                packs.push(PackEntry {
                    pack_path,
                    idx: None,
                    pack: std::sync::OnceLock::new(),
                    num_objects: 0,
                    idx_version: 2,
                });
                covered.push(true);
                pack_map.push(Some(id));
            } else {
                pack_map.push(None);
            }
        }
        if pack_map.len() != num_packs {
            packs.truncate(orig_len);
            covered.truncate(orig_len);
            return Err(());
        }
        for id in mark_cov {
            covered[id] = true;
        }
        Ok(Some(Self {
            mmap,
            oidf_off: oidf_s,
            oidl_off: oidl_s,
            ooff_off: ooff_s,
            loff_off,
            num_objects,
            pack_map,
        }))
    }

    fn lookup(&self, oid: &Oid20) -> Option<(usize, u64)> {
        let mid = fanout_binary_search(
            &self.mmap,
            self.oidf_off,
            self.oidl_off,
            self.num_objects,
            oid,
        )?;
        let row = &self.mmap[self.ooff_off + mid * 8..self.ooff_off + mid * 8 + 8];
        let midx_pid = u32::from_be_bytes(row[0..4].try_into().ok()?) as usize;
        let pack_id = (*self.pack_map.get(midx_pid)?)?;
        let raw_off = u32::from_be_bytes(row[4..8].try_into().ok()?);
        if (raw_off & 0x8000_0000) == 0 {
            return Some((pack_id, raw_off as u64));
        }
        let (loff_s, loff_e) = self.loff_off?;
        let p = loff_s.checked_add(((raw_off & 0x7fff_ffff) as usize).checked_mul(8)?)?;
        let end = p.checked_add(8)?;
        if end > loff_e {
            return None;
        }
        Some((
            pack_id,
            u64::from_be_bytes(self.mmap[p..end].try_into().ok()?),
        ))
    }
}

fn validate_monotonic_fanout(idx: &[u8], fanout_off: usize) -> Option<u32> {
    let mut prev = 0u32;
    for b in 0..256 {
        let s = fanout_off + b * 4;
        let cur = u32::from_be_bytes(idx.get(s..s + 4)?.try_into().ok()?);
        if cur < prev {
            return None;
        }
        prev = cur;
    }
    Some(prev)
}

fn validate_pack_idx(idx: &[u8]) -> Option<(u8, u32)> {
    if idx.len() >= 8 && &idx[0..4] == b"\xfftOc" {
        if idx.len() < 1072 || &idx[4..8] != b"\x00\x00\x00\x02" {
            return None;
        }
        let total = validate_monotonic_fanout(idx, 8)?;
        let min_expected = 1032usize
            .checked_add((total as usize).checked_mul(28)?)?
            .checked_add(40)?;
        (idx.len() >= min_expected && (idx.len() - min_expected).is_multiple_of(8))
            .then_some((2, total))
    } else {
        if idx.len() < 1064 {
            return None;
        }
        let total = validate_monotonic_fanout(idx, 0)?;
        let exact_expected = 1024usize
            .checked_add((total as usize).checked_mul(24)?)?
            .checked_add(40)?;
        (idx.len() == exact_expected).then_some((1, total))
    }
}

impl PackEntry {
    #[inline]
    fn pack_bytes(&self) -> Option<&[u8]> {
        self.pack
            .get_or_init(|| {
                let f = File::open(&self.pack_path).ok()?;
                let mm = unsafe { Mmap::map(&f) }.ok()?;
                if mm.len() < 32 || &mm[0..4] != b"PACK" {
                    return None;
                }
                let ver = u32::from_be_bytes([mm[4], mm[5], mm[6], mm[7]]);
                if !(ver == 2 || ver == 3) {
                    return None;
                }
                let pack_trailer = &mm[mm.len() - 20..];
                let idx_matches = if let Some(ref idx) = self.idx {
                    idx.len() >= 40 && &idx[idx.len() - 40..idx.len() - 20] == pack_trailer
                } else {
                    match File::open(self.pack_path.with_extension("idx")) {
                        Ok(mut idx_f) => {
                            let mut idx_tail = [0u8; 20];
                            idx_f.seek(SeekFrom::End(-40)).is_ok()
                                && idx_f.read_exact(&mut idx_tail).is_ok()
                                && idx_tail == pack_trailer
                        }
                        // In a `multi-pack-index` store with standalone `.idx` files pruned,
                        // `validate_midx_bytes` already verified the MIDX SHA-1.
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                        Err(_) => false,
                    }
                };
                if !idx_matches {
                    return None;
                }
                if mm.len() <= 8 * 1024 * 1024 && sha1_digest(&mm[..mm.len() - 20]) != pack_trailer
                {
                    return None;
                }
                Some(mm)
            })
            .as_deref()
    }

    fn lookup_offset(&self, oid: &Oid20) -> Option<u64> {
        let idx = self.idx.as_ref()?;
        let n = self.num_objects as usize;
        if self.idx_version == 1 {
            let bucket = oid[0] as usize;
            let lo = if bucket == 0 {
                0usize
            } else {
                u32::from_be_bytes(idx.get((bucket - 1) * 4..bucket * 4)?.try_into().ok()?) as usize
            };
            let hi = u32::from_be_bytes(idx.get(bucket * 4..(bucket + 1) * 4)?.try_into().ok()?)
                as usize;
            if hi > n || lo > hi {
                return None;
            }
            let (mut left, mut right) = (lo, hi);
            while left < right {
                let mid = left + (right - left) / 2;
                let rec = 1024 + mid * 24;
                match idx[rec + 4..rec + 24].cmp(oid) {
                    Ordering::Less => left = mid + 1,
                    Ordering::Greater => right = mid,
                    Ordering::Equal => {
                        return Some(u32::from_be_bytes(idx[rec..rec + 4].try_into().ok()?) as u64);
                    }
                }
            }
            return None;
        }
        let mid = fanout_binary_search(idx, 8, 1032, n, oid)?;
        let off4_table = 1032 + n * 24;
        let raw_off = u32::from_be_bytes(
            idx[off4_table + mid * 4..off4_table + mid * 4 + 4]
                .try_into()
                .ok()?,
        );
        if (raw_off & 0x8000_0000) == 0 {
            return Some(raw_off as u64);
        }
        let o8 =
            (off4_table + n * 4).checked_add(((raw_off & 0x7fff_ffff) as usize).checked_mul(8)?)?;
        let end = o8.checked_add(8)?;
        if end > idx.len().saturating_sub(40) {
            return None;
        }
        Some(u64::from_be_bytes(idx[o8..end].try_into().ok()?))
    }
}

fn inflate_exact(odb_id: u64, input: &[u8], expected_size: usize) -> Option<Vec<u8>> {
    if expected_size > MAX_OBJECT_BYTES {
        return None;
    }
    TLS_CACHE.with(|c| {
        let mut tc = c.borrow_mut();
        tc.bind(odb_id);
        tc.decomp.reset(true);
        let mut out = Vec::with_capacity(expected_size.max(16));
        if matches!(
            tc.decomp
                .decompress_vec(input, &mut out, flate2::FlushDecompress::Finish),
            Ok(flate2::Status::StreamEnd)
        ) && out.len() == expected_size
        {
            return Some(out);
        }
        tc.decomp.reset(true);
        out.clear();
        let mut cur = 0usize;
        loop {
            if out.capacity() == out.len() {
                out.reserve(expected_size.saturating_sub(out.len()).max(4096));
            }
            let before = tc.decomp.total_in();
            let before_out = tc.decomp.total_out();
            let status = tc
                .decomp
                .decompress_vec(&input[cur..], &mut out, flate2::FlushDecompress::None)
                .ok()?;
            let consumed = (tc.decomp.total_in() - before) as usize;
            cur += consumed;
            match status {
                flate2::Status::StreamEnd => return (out.len() == expected_size).then_some(out),
                flate2::Status::Ok | flate2::Status::BufError => {
                    if (consumed == 0 && tc.decomp.total_out() == before_out)
                        || cur >= input.len()
                        || out.len() > expected_size
                    {
                        return None;
                    }
                }
            }
        }
    })
}

#[inline]
fn read_delta_varint_u64(data: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *data.get(pos)?;
        pos += 1;
        if shift >= 64 || (shift == 63 && (b & 0x7e) != 0) {
            return None;
        }
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift += 7;
    }
}

fn peek_delta_dst_size_u64(delta: &[u8]) -> Option<u64> {
    let (_, p1) = read_delta_varint_u64(delta, 0)?;
    let (dst_size, _) = read_delta_varint_u64(delta, p1)?;
    Some(dst_size)
}

fn peek_delta_dst_size(delta: &[u8]) -> Option<usize> {
    let (_, p1) = read_delta_varint(delta, 0)?;
    let (dst_size, _) = read_delta_varint(delta, p1)?;
    Some(dst_size)
}

pub fn peel_loose_tag_oid(common_git_dir: &Path, start_oid: &Oid20) -> Oid20 {
    peel_tag_oid_with_odb(common_git_dir, start_oid, &mut None)
}

pub fn peel_tag_oid_with_odb(
    common_git_dir: &Path,
    start_oid: &Oid20,
    odb_slot: &mut Option<Option<GitOdb>>,
) -> Oid20 {
    let mut cur = *start_oid;
    let obj_root = common_git_dir.join("objects");
    for _ in 0..8 {
        let Ok(mut f) = File::open(loose_obj_path(&obj_root, &cur)) else {
            let odb_opt = odb_slot.get_or_insert_with(|| GitOdb::open_fast(common_git_dir));
            if let Some(odb) = odb_opt.as_ref()
                && let Some(peeled) = odb.peel_any_tag(&cur)
            {
                return peeled;
            }
            break;
        };
        let mut raw = [0u8; 512];
        let mut n_in = 0usize;
        while n_in < raw.len() {
            match f.read(&mut raw[n_in..]) {
                Ok(0) => break,
                Ok(r) => n_in += r,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    n_in = 0;
                    break;
                }
            }
        }
        if n_in == 0 {
            break;
        }
        let mut buf = [0u8; 128];
        let got = TLS_CACHE.with(|c| {
            let mut tc = c.borrow_mut();
            tc.decomp.reset(true);
            let _ = tc
                .decomp
                .decompress(&raw[..n_in], &mut buf, flate2::FlushDecompress::None);
            (tc.decomp.total_out() as usize).min(buf.len())
        });
        let Some(nul) = buf[..got].iter().position(|&b| b == 0) else {
            break;
        };
        if !buf[..nul].starts_with(b"tag ") {
            break;
        }
        let body = &buf[nul + 1..got];
        let Some(rest) = body.strip_prefix(b"object ") else {
            break;
        };
        if rest.len() < 41 || rest[40] != b'\n' {
            break;
        }
        let Some(next_oid) = parse_hex_oid(&rest[..40]) else {
            break;
        };
        cur = next_oid;
    }
    cur
}

fn apply_git_delta(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
    let (src_size, p1) = read_delta_varint(delta, 0)?;
    let (dst_size, mut pos) = read_delta_varint(delta, p1)?;
    if src_size != base.len() || dst_size > MAX_OBJECT_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(dst_size);
    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;
        if (cmd & 0x80) != 0 {
            let (mut cp_off, mut cp_size) = (0usize, 0usize);
            for bit in 0..4 {
                if (cmd & (1 << bit)) != 0 {
                    cp_off |= (*delta.get(pos)? as usize) << (bit * 8);
                    pos += 1;
                }
            }
            for bit in 0..3 {
                if (cmd & (0x10 << bit)) != 0 {
                    cp_size |= (*delta.get(pos)? as usize) << (bit * 8);
                    pos += 1;
                }
            }
            if cp_size == 0 {
                cp_size = 0x10000;
            }
            if out.len().checked_add(cp_size).is_none_or(|n| n > dst_size) {
                return None;
            }
            out.extend_from_slice(base.get(cp_off..cp_off.checked_add(cp_size)?)?);
        } else if cmd != 0 {
            let n = cmd as usize;
            if out.len().checked_add(n).is_none_or(|tot| tot > dst_size) {
                return None;
            }
            let end = pos.checked_add(n)?;
            out.extend_from_slice(delta.get(pos..end)?);
            pos = end;
        } else {
            return None;
        }
    }
    (out.len() == dst_size).then_some(out)
}

#[inline]
fn read_delta_varint(buf: &[u8], pos: usize) -> Option<(usize, usize)> {
    let (val64, next) = read_delta_varint_u64(buf, pos)?;
    Some((usize::try_from(val64).ok()?, next))
}

struct TreeEntry<'a> {
    mode: u32,
    name: &'a [u8],
    oid: Oid20,
}

struct TreeIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> TreeIter<'a> {
    #[inline]
    fn next_entry(&mut self) -> Result<Option<TreeEntry<'a>>, ()> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let (mut mode, m_start) = (0u32, self.pos);
        while self.pos < self.buf.len() && self.buf[self.pos] != b' ' {
            let d = self.buf[self.pos];
            if !(b'0'..=b'7').contains(&d) {
                return Err(());
            }
            mode = (mode << 3) | ((d - b'0') as u32);
            self.pos += 1;
        }
        if self.pos == m_start
            || self.pos >= self.buf.len()
            || !matches!(mode & 0o170000, 0o040000 | 0o100000 | 0o120000 | 0o160000)
        {
            return Err(());
        }
        self.pos += 1;
        let n_start = self.pos;
        #[cfg(unix)]
        {
            let rem = &self.buf[n_start..];
            let p = unsafe { libc::memchr(rem.as_ptr() as *const libc::c_void, 0, rem.len()) };
            if p.is_null() {
                return Err(());
            }
            self.pos = n_start + (p as usize - rem.as_ptr() as usize);
        }
        #[cfg(not(unix))]
        while self.pos < self.buf.len() && self.buf[self.pos] != 0 {
            self.pos += 1;
        }
        if self.pos + 21 > self.buf.len() {
            return Err(());
        }
        let name = &self.buf[n_start..self.pos];
        let oid: Oid20 = self.buf[self.pos + 1..self.pos + 21].try_into().unwrap();
        self.pos += 21;
        Ok(Some(TreeEntry {
            mode: canon_git_mode(mode),
            name,
            oid,
        }))
    }
}

#[inline]
fn git_tree_name_cmp(n1: &[u8], dir1: bool, n2: &[u8], dir2: bool) -> Ordering {
    let common = n1.len().min(n2.len());
    n1[..common].cmp(&n2[..common]).then_with(|| {
        let c1 = n1.get(common).copied().or_else(|| dir1.then_some(b'/'));
        let c2 = n2.get(common).copied().or_else(|| dir2.then_some(b'/'));
        c1.cmp(&c2)
    })
}

fn parse_commit_header(buf: &[u8]) -> Option<ParsedCommit> {
    let meta = parse_commit_full(buf)?;
    Some(ParsedCommit {
        tree: meta.tree,
        first_parent: meta.p0,
        is_merge: meta.p1.is_some() || meta.extra_parents,
    })
}

fn parse_commit_full(buf: &[u8]) -> Option<FullCommitMeta> {
    let mut tree = None;
    let mut p0 = None;
    let mut p1 = None;
    let mut parents = 0usize;
    let mut commit_time = 0u64;
    for line in buf.split(|&b| b == b'\n') {
        if line.is_empty() {
            break;
        }
        if let Some(hex) = line.strip_prefix(b"tree ") {
            tree = parse_hex_oid(hex);
        } else if let Some(hex) = line.strip_prefix(b"parent ")
            && let Some(p) = parse_hex_oid(hex)
        {
            if parents == 0 {
                p0 = Some(p);
            } else if parents == 1 {
                p1 = Some(p);
            }
            parents += 1;
        } else if let Some(rest) = line.strip_prefix(b"committer ")
            && let Some(gt) = rest.iter().rposition(|&b| b == b'>')
        {
            let after_gt = rest[gt + 1..].trim_ascii();
            let ts_part = after_gt.split(|&b| b == b' ').next().unwrap_or(b"");
            commit_time = parse_git_timestamp_strtoumax(ts_part);
        }
    }
    Some(FullCommitMeta {
        tree: tree?,
        p0,
        p1,
        extra_parents: parents > 2,
        commit_time,
    })
}

/// Matches Git's `parse_timestamp` (`strtoumax` base-10): unsigned saturation to `u64::MAX` on
/// overflow, and two's-complement wrapping negation (`0u64.wrapping_sub(mag)`) on leading `'-'`.
fn parse_git_timestamp_strtoumax(ts_part: &[u8]) -> u64 {
    let s = ts_part.trim_ascii();
    let (neg, digits) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        Some(_) => (false, s),
        None => return 0,
    };
    let mut acc = 0u64;
    let mut any = false;
    let mut overflow = false;
    for &b in digits {
        if !b.is_ascii_digit() {
            break;
        }
        any = true;
        match acc
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u64))
        {
            Some(v) => acc = v,
            None => overflow = true,
        }
    }
    if !any {
        0
    } else if overflow {
        u64::MAX
    } else if neg {
        0u64.wrapping_sub(acc)
    } else {
        acc
    }
}
