//! Zero-copy read-only Git Object Database (`GitOdb`) for Pack v2 + loose objects.

mod commit;
mod graph;
mod tree;

pub use commit::*;
pub use graph::*;
pub use tree::*;

use std::{
    cell::RefCell,
    collections::HashMap,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering as AtomicOrdering},
    },
};

use crate::sys::{be_u32, open_nonblocking_ro, read_bounded_regular_file};
use flate2::{Decompress, FlushDecompress, Status};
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

static NEXT_ODB_ID: AtomicUsize = AtomicUsize::new(1);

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

struct PackEntry {
    pack_path: PathBuf,
    idx: Option<Mmap>,
    pack: OnceLock<Option<Mmap>>,
    num_objects: u32,
    idx_version: u8,
    verify_pack_sha1: bool,
}

impl PackEntry {
    #[inline]
    fn new_midx(pack_path: PathBuf, verify_pack_sha1: bool) -> Self {
        let pack = OnceLock::new();
        Self { pack_path, idx: None, pack, num_objects: 0, idx_version: 2, verify_pack_sha1 }
    }

    #[inline]
    fn new_idx(path: PathBuf, idx: Mmap, num_objects: u32, idx_version: u8, verify: bool) -> Self {
        let (idx, pack) = (Some(idx), OnceLock::new());
        Self { pack_path: path, idx, pack, num_objects, idx_version, verify_pack_sha1: verify }
    }
}

pub struct GitOdb {
    odb_id: usize,
    object_dirs: Vec<PathBuf>,
    packs: Vec<PackEntry>,
    midxes: Vec<graph::MultiPackIdx>,
    fallback_packs: Vec<usize>,
    commit_graphs: Vec<graph::CommitGraph>,
    shallow_oids: Vec<Oid20>,
    cached_fp: Option<u32>,
    loose_buckets: OnceLock<Box<[OnceLock<Vec<Oid20>>]>>,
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
        chunks.iter().for_each(|c| self.write_u64(u64::from_le_bytes(*c)));
        rem.iter().for_each(|&b| self.write_u64(u64::from(b)));
    }
}

type FxBuildHasher = std::hash::BuildHasherDefault<FxHasher>;
type CachedObj = (ObjKind, Arc<Vec<u8>>);

struct GenCache<K, V, const CAP: usize> {
    cur: HashMap<K, V, FxBuildHasher>,
    old: HashMap<K, V, FxBuildHasher>,
    bytes: usize,
}

impl<K, V, const CAP: usize> Default for GenCache<K, V, CAP> {
    fn default() -> Self {
        Self { cur: HashMap::default(), old: HashMap::default(), bytes: 0 }
    }
}

impl<K: Eq + std::hash::Hash + Copy, V: Clone, const CAP: usize> GenCache<K, V, CAP> {
    #[inline]
    fn clear(&mut self) {
        self.cur.clear();
        self.old.clear();
        self.bytes = 0;
    }

    #[inline]
    fn get(&mut self, k: &K, size_of: impl FnOnce(&V) -> usize) -> Option<V> {
        if let Some(v) = self.cur.get(k).cloned() {
            return Some(v);
        }
        let v = self.old.remove(k)?;
        let len = size_of(&v);
        if self.bytes + len <= CAP {
            self.bytes += len;
            self.cur.insert(*k, v.clone());
        }
        Some(v)
    }

    #[inline]
    fn put(&mut self, k: K, v: V, len: usize) {
        if len > MAX_CACHED_SINGLE_OBJ {
            return;
        }
        if self.bytes + len > CAP {
            self.old = std::mem::take(&mut self.cur);
            self.bytes = 0;
        }
        if self.cur.insert(k, v).is_none() {
            self.bytes += len;
        }
    }
}

struct ThreadCache {
    odb_id: usize,
    packs: GenCache<(usize, u64), CachedObj, MAX_TLS_PACK_CACHE_BYTES>,
    trees: GenCache<Oid20, Arc<Vec<u8>>, MAX_TLS_TREE_CACHE_BYTES>,
    decomp: Decompress,
}

impl Default for ThreadCache {
    fn default() -> Self {
        Self {
            odb_id: 0,
            packs: GenCache::default(),
            trees: GenCache::default(),
            decomp: Decompress::new(true),
        }
    }
}

impl ThreadCache {
    #[inline]
    fn bind(&mut self, id: usize) {
        if self.odb_id != id {
            self.packs.clear();
            self.trees.clear();
            self.odb_id = id;
        }
    }
}

thread_local! {
    static TLS_CACHE: RefCell<ThreadCache> = RefCell::new(ThreadCache::default());
}

#[inline]
fn cache_get_pack(id: usize, k: (usize, u64)) -> Option<CachedObj> {
    TLS_CACHE.with(|c| {
        let mut tc = c.borrow_mut();
        tc.bind(id);
        tc.packs.get(&k, |v| v.1.len())
    })
}

#[inline]
fn cache_put_pack(id: usize, k: (usize, u64), obj: CachedObj) {
    let len = obj.1.len();
    TLS_CACHE.with(|c| {
        let mut tc = c.borrow_mut();
        tc.bind(id);
        tc.packs.put(k, obj, len);
    });
}

pub fn clear_tls_cache() {
    TLS_CACHE.with(|cell| *cell.borrow_mut() = ThreadCache::default());
}

#[inline]
fn loose_obj_path(obj_dir: &Path, oid: &Oid20) -> PathBuf {
    let hex = hex_oid(oid);
    obj_dir.join(&hex[0..2]).join(&hex[2..40])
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
        (out[i * 2], out[i * 2 + 1]) = (HEX[(b >> 4) as usize], HEX[(b & 0x0f) as usize]);
    }
    out
}

#[inline]
fn common_hex_prefix_len(a: &Oid20, b: &Oid20) -> usize {
    for i in 0..20 {
        let diff = a[i] ^ b[i];
        if diff != 0 {
            return i * 2 + usize::from((diff & 0xf0) == 0);
        }
    }
    40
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
fn be_u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
#[inline]
fn be_u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

fn read_up_to(f: &mut File, buf: &mut [u8]) -> Option<usize> {
    let mut n = 0usize;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(r) => n += r,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(n)
}

fn parse_alternates_file(obj_dir: &Path) -> Result<Vec<PathBuf>, bool> {
    let raw = match read_bounded_regular_file(&obj_dir.join("info/alternates"), 256 * 1024) {
        Ok(b) => b,
        Err(e) => return Err(e.kind() != std::io::ErrorKind::NotFound),
    };
    let txt = std::str::from_utf8(&raw).map_err(|_| true)?;
    Ok(txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| if Path::new(l).is_absolute() { PathBuf::from(l) } else { obj_dir.join(l) })
        .collect())
}

fn collect_object_dirs(obj_dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 5 || !obj_dir.is_dir() || out.iter().any(|p| p == obj_dir) {
        return;
    }
    out.push(obj_dir.to_path_buf());
    if let Ok(alts) = parse_alternates_file(obj_dir) {
        for p in alts {
            collect_object_dirs(&p, depth + 1, out);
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
        match parse_alternates_file(obj_dir) {
            Ok(alts) => alts.iter().any(|p| !p.is_dir() || check(p, depth + 1, seen)),
            Err(bad) => bad,
        }
    }
    check(&common_git_dir.join("objects"), 0, &mut Vec::new())
}

fn parse_loose_header_nul(hdr: &[u8]) -> Option<(ObjKind, u64)> {
    let (ty, sz_b) = hdr.split_at(hdr.iter().position(|&b| b == b' ')?);
    let sz_b = &sz_b[1..];
    if sz_b.is_empty()
        || (sz_b.len() > 1 && sz_b[0] == b'0')
        || !sz_b.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let kind = [b"commit".as_slice(), b"tree", b"blob", b"tag"]
        .iter()
        .position(|&k| k == ty)
        .and_then(|i| raw_pack_obj_kind((i + 1) as u8))?;
    Some((kind, std::str::from_utf8(sz_b).ok()?.parse().ok()?))
}

impl GitOdb {
    pub fn open(common_git_dir: &Path) -> Option<Self> {
        Self::open_inner(common_git_dir, None, true, true)
    }
    pub fn open_fast(common_git_dir: &Path) -> Option<Self> {
        Self::open_inner(common_git_dir, Some(0), false, true)
    }
    pub fn open_fast_blobs_only(common_git_dir: &Path) -> Option<Self> {
        Self::open_inner(common_git_dir, Some(0), false, false)
    }
    pub fn open_with_verified_fp(common_git_dir: &Path, verified_fp: Option<u32>) -> Option<Self> {
        Self::open_inner(common_git_dir, verified_fp, true, true)
    }

    fn open_inner(common: &Path, vfp: Option<u32>, check_sha1: bool, cg: bool) -> Option<Self> {
        let primary_obj = common.join("objects");
        if !primary_obj.is_dir() {
            return None;
        }
        let shallow_oids = graph::load_shallow_oids(common)?;
        let mut object_dirs = Vec::new();
        collect_object_dirs(&primary_obj, 0, &mut object_dirs);

        let (verify, cached_fp) = if check_sha1 {
            let fp = graph::compute_odb_meta_fingerprint_with_shallow(&object_dirs, Some(common));
            (!(vfp.is_some() && vfp == fp), fp)
        } else {
            (false, None)
        };
        let (mut packs, mut cov, mut midxes, mut commit_graphs) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());

        for obj_dir in &object_dirs {
            if cg {
                let cg_single = obj_dir.join("info/commit-graph");
                if cg_single.is_file() {
                    commit_graphs.push(graph::CommitGraph::open_single(&cg_single, verify)?);
                } else if obj_dir.join("info/commit-graphs/commit-graph-chain").is_file() {
                    commit_graphs.push(graph::CommitGraph::open_chain(obj_dir, verify)?);
                }
            }
            let pack_dir = obj_dir.join("pack");
            if pack_dir.join("multi-pack-index").is_file()
                && let Some(m) =
                    graph::MultiPackIdx::open(&pack_dir, &mut packs, &mut cov, verify).ok()?
            {
                midxes.push(m);
            }
            let base = packs.len();
            if let Ok(entries) = fs::read_dir(&pack_dir) {
                let mut idx_paths: Vec<_> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.extension().is_some_and(|s| s == "idx")
                            && packs[..base]
                                .iter()
                                .all(|pe| pe.pack_path != p.with_extension("pack"))
                    })
                    .collect();
                idx_paths
                    .sort_by_cached_key(|p| std::cmp::Reverse(p.metadata().map_or(0, |m| m.len())));
                for idx_path in idx_paths {
                    let pack_path = idx_path.with_extension("pack");
                    let idx_f = match open_nonblocking_ro(&idx_path) {
                        Ok(f) => f,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(_) => return None,
                    };
                    if pack_path.is_file() {
                        let idx = unsafe { Mmap::map(&idx_f) }.ok()?;
                        let (ver, n) = graph::validate_pack_idx(&idx)?;
                        packs.push(PackEntry::new_idx(pack_path, idx, n, ver, verify));
                        cov.push(false);
                    }
                }
            }
        }
        let fallback_packs = cov
            .iter()
            .enumerate()
            .filter_map(|(i, &c)| (!c && packs[i].idx.is_some()).then_some(i))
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
            loose_buckets: OnceLock::new(),
        })
    }

    #[inline]
    pub fn is_shallow_boundary(&self, oid: &Oid20) -> bool {
        !self.shallow_oids.is_empty() && self.shallow_oids.binary_search(oid).is_ok()
    }

    pub fn read_object(&self, oid: &Oid20) -> Option<(ObjKind, Arc<Vec<u8>>)> {
        match self.read_object_bounded(oid, MAX_OBJECT_BYTES) {
            ReadObjOutcome::Data(k, b) => Some((k, b)),
            _ => None,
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
        let (raw0, size0, pos0) = decode_pack_obj_header(pack0, off)?;
        if let Some(k) = raw_pack_obj_kind(raw0) {
            return Some((k, size0));
        }
        let (_, z_start) = decode_delta_ref(pack0, raw0, off, pos0)?;
        let z_src = pack0
            .get(z_start..pack0.len().min(z_start.saturating_add(4096)))
            .filter(|s| !s.is_empty())?;
        let mut probe = [0u8; 32];
        let got = inflate_prefix(z_src, &mut probe, 20)?;
        let dst_sz = peek_delta_dst_size_u64(&probe[..got])?;

        for _ in 0..=MAX_DELTA_DEPTH {
            let pack = self.packs[pid].pack_bytes()?;
            let (rt, _, p) = decode_pack_obj_header(pack, off)?;
            if let Some(k) = raw_pack_obj_kind(rt) {
                return Some((k, dst_sz));
            }
            match decode_delta_ref(pack, rt, off, p)?.0 {
                Ok(base_off) => off = base_off,
                Err(base_oid) => match self.lookup_any_pack(&base_oid) {
                    Some((npid, noff)) => (pid, off) = (npid, noff),
                    None => return Some((self.read_loose_header_info(&base_oid)?.0, dst_sz)),
                },
            }
        }
        None
    }

    fn read_loose_header_info(&self, oid: &Oid20) -> Option<(ObjKind, u64)> {
        for obj_dir in &self.object_dirs {
            let Ok(mut f) = open_nonblocking_ro(&loose_obj_path(obj_dir, oid)) else { continue };
            let mut raw = [0u8; 1024];
            let Some(n_in) = read_up_to(&mut f, &mut raw).filter(|&n| n > 0) else { continue };
            let mut hdr_buf = [0u8; 33];
            let Some(got) = inflate_prefix(&raw[..n_in], &mut hdr_buf, 32) else { continue };
            if let Some(nul) = hdr_buf[..got.min(32)].iter().position(|&b| b == 0)
                && let Some(info) = parse_loose_header_nul(&hdr_buf[..nul])
            {
                return Some(info);
            }
        }
        None
    }

    #[inline]
    pub fn object_exists_fast(&self, oid: &Oid20) -> bool {
        self.read_object_header_info(oid).is_some()
    }

    pub fn read_blob_size(&self, oid: &Oid20, max_blob_bytes: usize) -> Option<usize> {
        let (kind, size64) = self.read_object_header_info(oid)?;
        (kind == ObjKind::Blob && size64 <= max_blob_bytes.min(MAX_OBJECT_BYTES) as u64)
            .then_some(size64 as usize)
    }

    pub fn lookup_unique_prefix_oid(&self, hex_prefix: &[u8]) -> Result<Option<Oid20>, ()> {
        if !(4..=40).contains(&hex_prefix.len()) {
            return Ok(None);
        }
        let (mut lo_oid, mut hi_oid) = ([0u8; 20], [0xffu8; 20]);
        for (i, &c) in hex_prefix.iter().enumerate() {
            let Some(n) = hex_val(c) else { return Ok(None) };
            let b_idx = i >> 1;
            if (i & 1) == 0 {
                (lo_oid[b_idx], hi_oid[b_idx]) = (n << 4, (n << 4) | 0x0f);
            } else {
                lo_oid[b_idx] |= n;
                hi_oid[b_idx] = (hi_oid[b_idx] & 0xf0) | n;
            }
        }
        if hex_prefix.len() == 40 {
            let exists = self.lookup_any_pack(&lo_oid).is_some()
                || self.object_dirs.iter().any(|d| loose_obj_path(d, &lo_oid).is_file());
            return Ok(exists.then_some(lo_oid));
        }
        let bucket = lo_oid[0] as usize;
        let found = std::cell::Cell::new(None);
        let record = |cand: Oid20| {
            if found.replace(Some(cand)).is_some_and(|p| p != cand) { Err(()) } else { Ok(()) }
        };

        let scan_table = |idx: &[u8],
                          [oidf_off, rec_base, stride, oid_rel, total]: [usize; 5],
                          midx_ref: Option<&graph::MultiPackIdx>|
         -> Result<(), ()> {
            let (mut l, b_hi) =
                graph::fanout_bucket_bounds(idx, oidf_off, total, bucket).ok_or(())?;
            let mut r = b_hi;
            while l < r {
                let m = l + (r - l) / 2;
                let off = rec_base + m * stride + oid_rel;
                if idx[off..off + 20] < lo_oid[..] {
                    l = m + 1;
                } else {
                    r = m;
                }
            }
            for k in l..b_hi {
                let off = rec_base + k * stride + oid_rel;
                let cand: Oid20 = idx[off..off + 20].try_into().unwrap();
                if cand > hi_oid {
                    break;
                }
                if let Some(m) = midx_ref {
                    let midx_pid = be_u32_at(&m.mmap, m.ooff_off + k * 8).ok_or(())? as usize;
                    if !m.pack_map.get(midx_pid).is_some_and(Option::is_some) {
                        continue;
                    }
                }
                record(cand)?;
            }
            Ok(())
        };

        for m in &self.midxes {
            scan_table(&m.mmap, [m.oidf_off, m.oidl_off, 20, 0, m.num_objects], Some(m))?;
        }
        for &pi in &self.fallback_packs {
            let pe = &self.packs[pi];
            let Some(ref idx) = pe.idx else { continue };
            let n = pe.num_objects as usize;
            let layout =
                if pe.idx_version == 1 { [0, 1024, 24, 4, n] } else { [8, 1032, 20, 0, n] };
            scan_table(idx, layout, None)?;
        }

        let loose = self.loose_bucket_oids(lo_oid[0]);
        let start = loose.partition_point(|c| *c < lo_oid);
        for &cand in &loose[start..] {
            if cand > hi_oid {
                break;
            }
            record(cand)?;
        }
        Ok(found.get())
    }

    fn loose_bucket_oids(&self, bucket: u8) -> &[Oid20] {
        let buckets = self.loose_buckets.get_or_init(|| {
            (0..256).map(|_| OnceLock::new()).collect::<Vec<_>>().into_boxed_slice()
        });
        buckets[bucket as usize].get_or_init(|| {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let dir_bytes = [HEX[(bucket >> 4) as usize], HEX[(bucket & 0x0f) as usize]];
            let dir2 = unsafe { std::str::from_utf8_unchecked(&dir_bytes) };
            let mut oids = Vec::new();
            for obj_dir in &self.object_dirs {
                if let Ok(rd) = fs::read_dir(obj_dir.join(dir2)) {
                    for ent in rd.flatten() {
                        let fname = ent.file_name();
                        let fb = fname.as_encoded_bytes();
                        if fb.len() == 38
                            && fb.iter().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                            && ent.path().is_file()
                        {
                            let mut full40 = [0u8; 40];
                            full40[0..2].copy_from_slice(&dir_bytes);
                            full40[2..40].copy_from_slice(fb);
                            if let Some(cand) = parse_hex_oid(&full40) {
                                oids.push(cand);
                            }
                        }
                    }
                }
            }
            oids.sort_unstable();
            oids.dedup();
            oids
        })
    }

    /// Computes the shortest unique lowercase hex prefix length (`>= start`, `<= 40`) for `oid`
    /// in a single `O(log N)` binary-search pass per fanout table + cached loose bucket.
    pub(super) fn min_unique_abbrev_len(&self, oid: &Oid20, start: usize) -> Option<usize> {
        let bucket = oid[0] as usize;
        let (mut found, mut needed) = (false, start);

        let check_table = |idx: &[u8],
                           [oidf_off, rec_base, stride, oid_rel, total]: [usize; 5],
                           midx_ref: Option<&graph::MultiPackIdx>,
                           found: &mut bool,
                           needed: &mut usize|
         -> Option<()> {
            let (b_lo, b_hi) = graph::fanout_bucket_bounds(idx, oidf_off, total, bucket)?;
            let (mut l, mut r) = (b_lo, b_hi);
            while l < r {
                let m = l + (r - l) / 2;
                let off = rec_base + m * stride + oid_rel;
                if idx[off..off + 20] < oid[..] {
                    l = m + 1;
                } else {
                    r = m;
                }
            }
            let valid_at = |k: usize| -> Option<bool> {
                match midx_ref {
                    Some(m) => {
                        let pid = be_u32_at(&m.mmap, m.ooff_off + k * 8)? as usize;
                        Some(m.pack_map.get(pid).is_some_and(Option::is_some))
                    }
                    None => Some(true),
                }
            };
            for k in (b_lo..l).rev() {
                if !valid_at(k)? {
                    continue;
                }
                let off = rec_base + k * stride + oid_rel;
                let prev: Oid20 = idx[off..off + 20].try_into().unwrap();
                *needed = (*needed).max(common_hex_prefix_len(oid, &prev) + 1);
                break;
            }
            for k in l..b_hi {
                if !valid_at(k)? {
                    continue;
                }
                let off = rec_base + k * stride + oid_rel;
                let cand: Oid20 = idx[off..off + 20].try_into().unwrap();
                if cand == *oid {
                    *found = true;
                } else {
                    *needed = (*needed).max(common_hex_prefix_len(oid, &cand) + 1);
                    break;
                }
            }
            Some(())
        };

        for m in &self.midxes {
            check_table(
                &m.mmap,
                [m.oidf_off, m.oidl_off, 20, 0, m.num_objects],
                Some(m),
                &mut found,
                &mut needed,
            )?;
        }
        for &pi in &self.fallback_packs {
            let pe = &self.packs[pi];
            let Some(ref idx) = pe.idx else { continue };
            let n = pe.num_objects as usize;
            let layout =
                if pe.idx_version == 1 { [0, 1024, 24, 4, n] } else { [8, 1032, 20, 0, n] };
            check_table(idx, layout, None, &mut found, &mut needed)?;
        }

        let loose = self.loose_bucket_oids(oid[0]);
        let pos = loose.partition_point(|x| x < oid);
        if pos > 0 {
            needed = needed.max(common_hex_prefix_len(oid, &loose[pos - 1]) + 1);
        }
        if let Some(cand) = loose.get(pos) {
            if cand == oid {
                found = true;
                if let Some(next) = loose.get(pos + 1) {
                    needed = needed.max(common_hex_prefix_len(oid, next) + 1);
                }
            } else {
                needed = needed.max(common_hex_prefix_len(oid, cand) + 1);
            }
        }
        found.then_some(needed.min(40))
    }

    fn read_pack_iterative(
        &self,
        mut pack_id: usize,
        mut offset: u64,
        max_blob_bytes: usize,
    ) -> ReadObjOutcome {
        let blob_cap = max_blob_bytes.min(MAX_OBJECT_BYTES);
        let mut run = || -> Result<CachedObj, bool> {
            let (mut frames, mut total_delta_bytes) = (Vec::new(), 0usize);
            let (base_kind, mut cur_buf) = loop {
                if frames.len() > MAX_DELTA_DEPTH {
                    return Err(false);
                }
                if let Some(hit) = cache_get_pack(self.odb_id, (pack_id, offset)) {
                    break hit;
                }
                let pack = self.packs[pack_id].pack_bytes().ok_or(false)?;
                let (raw_type, size64, pos) = decode_pack_obj_header(pack, offset).ok_or(false)?;
                let cap =
                    if raw_type == 3 && frames.is_empty() { blob_cap } else { MAX_OBJECT_BYTES };
                if size64 > cap as u64 {
                    return Err(true);
                }
                let size = size64 as usize;
                if let Some(kind) = raw_pack_obj_kind(raw_type) {
                    let inflated = inflate_exact(self.odb_id, &pack[pos..], size).ok_or(false)?;
                    let obj = (kind, Arc::new(inflated));
                    cache_put_pack(self.odb_id, (pack_id, offset), obj.clone());
                    break obj;
                }
                let (next_base, z_pos) =
                    decode_delta_ref(pack, raw_type, offset, pos).ok_or(false)?;
                total_delta_bytes = total_delta_bytes.saturating_add(size);
                if total_delta_bytes > MAX_DELTA_CHAIN_BYTES {
                    return Err(true);
                }
                let delta_buf = inflate_exact(self.odb_id, &pack[z_pos..], size).ok_or(false)?;
                if peek_delta_dst_size_u64(&delta_buf)
                    .is_some_and(|sz| sz > MAX_OBJECT_BYTES as u64)
                {
                    return Err(true);
                }
                frames.push((pack_id, offset, delta_buf));
                match next_base {
                    Ok(base_offset) => offset = base_offset,
                    Err(base_oid) => match self.lookup_any_pack(&base_oid) {
                        Some((pid, boff)) => (pack_id, offset) = (pid, boff),
                        None => match self.read_loose(&base_oid, MAX_OBJECT_BYTES) {
                            ReadObjOutcome::Data(k, b) => break (k, b),
                            ReadObjOutcome::Oversize => return Err(true),
                            ReadObjOutcome::Missing => return Err(false),
                        },
                    },
                }
            };

            if base_kind == ObjKind::Blob
                && frames
                    .first()
                    .and_then(|(_, _, d)| peek_delta_dst_size_u64(d))
                    .is_some_and(|sz| sz > blob_cap as u64)
            {
                return Err(true);
            }
            while let Some((f_pid, f_off, delta)) = frames.pop() {
                let lim = if base_kind == ObjKind::Blob && frames.is_empty() {
                    blob_cap
                } else {
                    MAX_OBJECT_BYTES
                };
                if peek_delta_dst_size_u64(&delta).is_some_and(|sz| sz > lim as u64) {
                    return Err(true);
                }
                let applied = apply_git_delta(&cur_buf, &delta).ok_or(false)?;
                cur_buf = Arc::new(applied);
                cache_put_pack(self.odb_id, (f_pid, f_off), (base_kind, Arc::clone(&cur_buf)));
            }
            if base_kind == ObjKind::Blob && cur_buf.len() > max_blob_bytes {
                return Err(true);
            }
            Ok((base_kind, cur_buf))
        };
        match run() {
            Ok((k, b)) => ReadObjOutcome::Data(k, b),
            Err(true) => ReadObjOutcome::Oversize,
            Err(false) => ReadObjOutcome::Missing,
        }
    }

    #[inline]
    fn lookup_any_pack(&self, oid: &Oid20) -> Option<(usize, u64)> {
        self.midxes.iter().find_map(|m| m.lookup(oid)).or_else(|| {
            self.fallback_packs.iter().find_map(|&i| Some((i, self.packs[i].lookup_offset(oid)?)))
        })
    }

    fn read_loose(&self, oid: &Oid20, max_blob_bytes: usize) -> ReadObjOutcome {
        let blob_cap = max_blob_bytes.min(MAX_OBJECT_BYTES);
        let mut saw_oversize = false;
        for obj_dir in &self.object_dirs {
            let Ok(mut f) = open_nonblocking_ro(&loose_obj_path(obj_dir, oid)) else { continue };
            let outcome = TLS_CACHE.with(|c| -> Option<Result<(ObjKind, Vec<u8>), ()>> {
                let mut tc = c.borrow_mut();
                tc.decomp.reset(true);
                let (mut in_buf, mut raw_hdr) = ([0u8; 8192], Vec::with_capacity(96));
                let mut body: Option<(ObjKind, usize, Vec<u8>)> = None;
                let (mut reached_end, mut eof) = (false, false);

                loop {
                    let n_in = if eof {
                        0
                    } else {
                        let n = read_up_to(&mut f, &mut in_buf)?;
                        eof = n == 0;
                        n
                    };
                    if eof && reached_end {
                        break;
                    }
                    let mut pos = 0usize;
                    while eof || pos < n_in {
                        if !eof && reached_end {
                            return None;
                        }
                        let (before_in, before_out) = (tc.decomp.total_in(), tc.decomp.total_out());
                        let flush =
                            if eof { FlushDecompress::Finish } else { FlushDecompress::None };
                        let src = if eof { &[][..] } else { &in_buf[pos..n_in] };
                        let st = if let Some((_, exp_len, ref mut bvec)) = body {
                            bvec.reserve(4096.min(exp_len.saturating_sub(bvec.len()) + 16));
                            tc.decomp.decompress_vec(src, bvec, flush).ok()?
                        } else {
                            raw_hdr.reserve(128);
                            tc.decomp.decompress_vec(src, &mut raw_hdr, flush).ok()?
                        };
                        let consumed = (tc.decomp.total_in() - before_in) as usize;
                        pos += consumed;
                        if body.is_none() {
                            if let Some(nul) = raw_hdr.iter().position(|&b| b == 0) {
                                let (kind, expected) = (nul < 32)
                                    .then(|| parse_loose_header_nul(&raw_hdr[..nul]))??;
                                let lim =
                                    if kind == ObjKind::Blob { blob_cap } else { MAX_OBJECT_BYTES };
                                if expected > lim as u64 {
                                    return Some(Err(()));
                                }
                                let (exp, tail) = (expected as usize, &raw_hdr[nul + 1..]);
                                if tail.len() > exp {
                                    return None;
                                }
                                let mut bvec =
                                    Vec::with_capacity(exp.min(256 * 1024).max(tail.len()));
                                bvec.extend_from_slice(tail);
                                body = Some((kind, exp, bvec));
                            } else if raw_hdr.len() >= 32 {
                                return None;
                            }
                        }
                        if body.as_ref().is_some_and(|(_, exp, bvec)| bvec.len() > *exp) {
                            return None;
                        }
                        if matches!(st, Status::StreamEnd) {
                            reached_end = true;
                            if eof {
                                break;
                            }
                        } else if consumed == 0 && tc.decomp.total_out() == before_out {
                            return if eof { None } else { break };
                        }
                    }
                }
                let nul_end = raw_hdr.iter().position(|&b| b == 0)? + 1;
                let (kind, exp_len, bvec) = body?;
                (bvec.len() == exp_len && sha1_digest_2(&raw_hdr[..nul_end], &bvec) == *oid)
                    .then_some(Ok((kind, bvec)))
            });
            match outcome {
                Some(Ok((kind, body))) => return ReadObjOutcome::Data(kind, Arc::new(body)),
                Some(Err(())) => saw_oversize = true,
                None => continue,
            }
        }
        if saw_oversize { ReadObjOutcome::Oversize } else { ReadObjOutcome::Missing }
    }
}

impl PackEntry {
    #[inline]
    fn pack_bytes(&self) -> Option<&[u8]> {
        self.pack
            .get_or_init(|| {
                let (idx, verify) = (self.idx.as_deref(), self.verify_pack_sha1);
                graph::open_validated_pack_mmap(&self.pack_path, idx, verify)
            })
            .as_deref()
    }

    fn lookup_offset(&self, oid: &Oid20) -> Option<u64> {
        let idx = self.idx.as_ref()?;
        let n = self.num_objects as usize;
        if self.idx_version == 1 {
            let mid = graph::fanout_binary_search_strided(idx, 0, 1024, 24, 4, n, oid)?;
            return Some(be_u32_at(idx, 1024 + mid * 24)? as u64);
        }
        let mid = graph::fanout_binary_search(idx, 8, 1032, n, oid)?;
        let off4_table = 1032 + n * 24;
        let raw_off = be_u32_at(idx, off4_table + mid * 4)?;
        if (raw_off & 0x8000_0000) == 0 {
            return Some(raw_off as u64);
        }
        let o8 =
            (off4_table + n * 4).checked_add(((raw_off & 0x7fff_ffff) as usize).checked_mul(8)?)?;
        (o8.checked_add(8)? <= idx.len().saturating_sub(40)).then(|| be_u64_at(idx, o8))?
    }
}

#[inline]
fn raw_pack_obj_kind(raw_type: u8) -> Option<ObjKind> {
    [ObjKind::Commit, ObjKind::Tree, ObjKind::Blob, ObjKind::Tag]
        .get(raw_type.wrapping_sub(1) as usize)
        .copied()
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
    let (mut size64, mut shift) = ((b & 0x0f) as u64, 4u32);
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

#[inline]
fn decode_delta_ref(
    pack: &[u8],
    raw_type: u8,
    offset: u64,
    mut pos: usize,
) -> Option<(Result<u64, Oid20>, usize)> {
    match raw_type {
        6 => {
            let mut c = *pack.get(pos)?;
            pos += 1;
            let mut back_off = (c & 0x7f) as u64;
            while (c & 0x80) != 0 {
                c = *pack.get(pos)?;
                pos += 1;
                back_off = back_off.checked_add(1)?.checked_mul(128)? | ((c & 0x7f) as u64);
            }
            (back_off != 0).then_some((Ok(offset.checked_sub(back_off)?), pos))
        }
        7 => Some((Err(pack.get(pos..pos + 20)?.try_into().ok()?), pos + 20)),
        _ => None,
    }
}

fn inflate_prefix(src: &[u8], dst: &mut [u8], min_out: u64) -> Option<usize> {
    TLS_CACHE.with(|c| {
        let mut tc = c.borrow_mut();
        tc.decomp.reset(true);
        while (tc.decomp.total_in() as usize) < src.len() && tc.decomp.total_out() < min_out {
            let (pi, po) = (tc.decomp.total_in() as usize, tc.decomp.total_out() as usize);
            let st =
                tc.decomp.decompress(&src[pi..], &mut dst[po..], FlushDecompress::None).ok()?;
            if matches!(st, Status::StreamEnd)
                || (tc.decomp.total_in() as usize == pi && tc.decomp.total_out() as usize == po)
            {
                break;
            }
        }
        Some((tc.decomp.total_out() as usize).min(dst.len()))
    })
}

fn inflate_exact(odb_id: usize, input: &[u8], expected_size: usize) -> Option<Vec<u8>> {
    if expected_size > MAX_OBJECT_BYTES {
        return None;
    }
    TLS_CACHE.with(|c| {
        let mut tc = c.borrow_mut();
        tc.bind(odb_id);
        tc.decomp.reset(true);
        let mut out = Vec::with_capacity(expected_size.max(16));
        if matches!(
            tc.decomp.decompress_vec(input, &mut out, FlushDecompress::Finish),
            Ok(Status::StreamEnd)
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
            let (bi, bo) = (tc.decomp.total_in(), tc.decomp.total_out());
            let st =
                tc.decomp.decompress_vec(&input[cur..], &mut out, FlushDecompress::None).ok()?;
            cur += (tc.decomp.total_in() - bi) as usize;
            if matches!(st, Status::StreamEnd) {
                return (out.len() == expected_size).then_some(out);
            }
            if (tc.decomp.total_in() == bi && tc.decomp.total_out() == bo)
                || cur >= input.len()
                || out.len() > expected_size
            {
                return None;
            }
        }
    })
}

#[inline]
fn read_delta_varint_u64(data: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let (mut val, mut shift) = (0u64, 0u32);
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

#[inline]
fn read_delta_varint(buf: &[u8], pos: usize) -> Option<(usize, usize)> {
    let (val64, next) = read_delta_varint_u64(buf, pos)?;
    Some((usize::try_from(val64).ok()?, next))
}
#[inline]
fn peek_delta_dst_size_u64(delta: &[u8]) -> Option<u64> {
    let (_, p1) = read_delta_varint_u64(delta, 0)?;
    Some(read_delta_varint_u64(delta, p1)?.0)
}

fn apply_git_delta(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
    let (src_size, p1) = read_delta_varint(delta, 0)?;
    let (dst_size, mut pos) = read_delta_varint(delta, p1)?;
    if src_size != base.len() || dst_size > MAX_OBJECT_BYTES {
        return None;
    }
    let read_le = |mask: u8, n: u8, p: &mut usize| -> Option<usize> {
        let mut v = 0usize;
        for bit in 0..n {
            if (mask & (1 << bit)) != 0 {
                v |= (*delta.get(*p)? as usize) << (bit * 8);
                *p += 1;
            }
        }
        Some(v)
    };
    let mut out = Vec::with_capacity(dst_size);
    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;
        if (cmd & 0x80) != 0 {
            let cp_off = read_le(cmd, 4, &mut pos)?;
            let mut cp_size = read_le(cmd >> 4, 3, &mut pos)?;
            if cp_size == 0 {
                cp_size = 0x10000;
            }
            if out.len().checked_add(cp_size).is_none_or(|n| n > dst_size) {
                return None;
            }
            out.extend_from_slice(base.get(cp_off..cp_off.checked_add(cp_size)?)?);
        } else if cmd != 0 {
            let n = cmd as usize;
            let end = pos.checked_add(n)?;
            if out.len().checked_add(n).is_none_or(|tot| tot > dst_size) {
                return None;
            }
            out.extend_from_slice(delta.get(pos..end)?);
            pos = end;
        } else {
            return None;
        }
    }
    (out.len() == dst_size).then_some(out)
}

#[inline]
pub fn hash_blob_oid(data: &[u8]) -> Oid20 {
    sha1_digest_2(format!("blob {}\0", data.len()).as_bytes(), data)
}
#[inline]
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    sha1_digest_2(data, &[])
}

fn sha1_digest_2(part_a: &[u8], part_b: &[u8]) -> [u8; 20] {
    sha1_digest_with(part_a, part_b, |h, blocks| {
        if !graph::sha1_compress_hw(h, blocks) {
            sha1_compress_scalar(h, blocks);
        }
    })
}

fn sha1_compress_scalar(h: &mut [u32; 5], blocks: &[[u8; 64]]) {
    for blk in blocks {
        let mut w = [0u32; 80];
        for (i, slot) in w[..16].iter_mut().enumerate() {
            *slot = be_u32(blk, i * 4);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let tmp =
                a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, tmp);
        }
        *h = std::array::from_fn(|i| h[i].wrapping_add([a, b, c, d, e][i]));
    }
}

fn sha1_digest_with(
    part_a: &[u8],
    part_b: &[u8],
    compress: fn(&mut [u32; 5], &[[u8; 64]]),
) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let (mut carry, mut carry_len) = ([0u8; 64], 0usize);
    for mut s in [part_a, part_b] {
        if carry_len > 0 && !s.is_empty() {
            let take = (64 - carry_len).min(s.len());
            carry[carry_len..carry_len + take].copy_from_slice(&s[..take]);
            (carry_len, s) = (carry_len + take, &s[take..]);
            if carry_len == 64 {
                compress(&mut h, std::slice::from_ref(&carry));
                carry_len = 0;
            }
        }
        let (blocks, rem) = s.as_chunks::<64>();
        compress(&mut h, blocks);
        carry[carry_len..carry_len + rem.len()].copy_from_slice(rem);
        carry_len += rem.len();
    }
    let mut pad = [0u8; 128];
    pad[..carry_len].copy_from_slice(&carry[..carry_len]);
    pad[carry_len] = 0x80;
    let end = if carry_len < 56 { 64 } else { 128 };
    let bits = (part_a.len() as u64).wrapping_add(part_b.len() as u64).wrapping_mul(8);
    pad[end - 8..end].copy_from_slice(&bits.to_be_bytes());
    compress(&mut h, pad[..end].as_chunks::<64>().0);
    let mut out = [0u8; 20];
    for (dst, &v) in out.as_chunks_mut::<4>().0.iter_mut().zip(&h) {
        *dst = v.to_be_bytes();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_sha1_matches_scalar() {
        let big: Vec<u8> = (0..10_000u32).map(|i| (i * 31 + (i >> 7)) as u8).collect();
        let nist: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let prefixes = [0, 55, 56, 64, 128, big.len()].map(|n| &big[..n]);
        for data in prefixes.into_iter().chain([b"abc".as_slice(), nist]) {
            for cut in [0, data.len().min(1), data.len() / 2, data.len()] {
                let (a, b) = data.split_at(cut);
                let scalar = sha1_digest_with(a, b, sha1_compress_scalar);
                assert_eq!(sha1_digest_2(a, b), scalar, "len {} cut {cut}", data.len());
            }
        }
        for (data, hex) in [
            (b"abc".as_slice(), b"a9993e364706816aba3e25717850c26c9cd0d89d"),
            (nist, b"84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
        ] {
            assert_eq!(Some(sha1_digest(data)), parse_hex_oid(hex));
        }
    }

    #[test]
    fn peek_delta_dst_size_u64_preserves_multi_gib() {
        fn push_varint(out: &mut Vec<u8>, mut v: u64) {
            loop {
                let mut b = (v & 0x7f) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if v == 0 {
                    break;
                }
            }
        }
        let mut hdr = Vec::new();
        push_varint(&mut hdr, 16);
        push_varint(&mut hdr, 5_000_000_000u64);
        assert_eq!(peek_delta_dst_size_u64(&hdr), Some(5_000_000_000u64));
    }
}
