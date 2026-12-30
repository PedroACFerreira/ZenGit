//! Git `commit-graph` (`CGPH` v1 single + split chain with `BDAT` / `EDGE`),
//! `multi-pack-index` (`MIDX` v1/v2), and `.idx` fanout table readers.

use std::{
    cmp::Ordering,
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

use crate::{
    auth::fnv1a_32,
    sys::{be_u32, read_bounded_regular_file},
};
use memmap2::Mmap;

use super::{
    FullCommitMeta, GitOdb, Oid20, PackEntry, be_u32_at, be_u64_at, collect_object_dirs,
    parse_hex_oid, sha1_digest,
};

struct CommitGraphLayer {
    mmap: Mmap,
    oidf_off: usize,
    oidl_off: usize,
    cdat_off: usize,
    edge_range: Option<(usize, usize)>,
    base_count: usize,
    num_commits: usize,
}

pub(super) struct CommitGraph {
    layers: Vec<CommitGraphLayer>,
}

pub(super) struct MultiPackIdx {
    pub(super) mmap: Mmap,
    pub(super) oidf_off: usize,
    pub(super) oidl_off: usize,
    pub(super) ooff_off: usize,
    loff_off: Option<(usize, usize)>,
    pub(super) num_objects: usize,
    pub(super) pack_map: Vec<Option<usize>>,
}

#[inline]
pub(super) fn fanout_bucket_bounds(
    mmap: &[u8],
    oidf_off: usize,
    total: usize,
    bucket: usize,
) -> Option<(usize, usize)> {
    let lo =
        if bucket == 0 { 0usize } else { be_u32_at(mmap, oidf_off + (bucket - 1) * 4)? as usize };
    let hi = be_u32_at(mmap, oidf_off + bucket * 4)? as usize;
    (lo <= hi && hi <= total).then_some((lo, hi))
}

#[inline]
pub(super) fn fanout_binary_search_strided(
    mmap: &[u8],
    oidf_off: usize,
    rec_off: usize,
    stride: usize,
    oid_rel: usize,
    total: usize,
    oid: &Oid20,
) -> Option<usize> {
    let (mut left, mut right) = fanout_bucket_bounds(mmap, oidf_off, total, oid[0] as usize)?;
    while left < right {
        let mid = left + (right - left) / 2;
        let s = rec_off + mid * stride + oid_rel;
        match mmap[s..s + 20].cmp(oid) {
            Ordering::Less => left = mid + 1,
            Ordering::Greater => right = mid,
            Ordering::Equal => return Some(mid),
        }
    }
    None
}

#[inline]
pub(super) fn fanout_binary_search(
    mmap: &[u8],
    oidf_off: usize,
    oidl_off: usize,
    total: usize,
    oid: &Oid20,
) -> Option<usize> {
    fanout_binary_search_strided(mmap, oidf_off, oidl_off, 20, 0, total, oid)
}

fn validate_monotonic_fanout(idx: &[u8], fanout_off: usize) -> Option<u32> {
    let mut prev = 0u32;
    for b in 0..256 {
        let cur = be_u32_at(idx, fanout_off + b * 4)?;
        if cur < prev {
            return None;
        }
        prev = cur;
    }
    Some(prev)
}

pub(super) fn validate_pack_idx(idx: &[u8]) -> Option<(u8, u32)> {
    if idx.starts_with(b"\xfftOc") {
        if idx.len() < 1072 || &idx[4..8] != b"\x00\x00\x00\x02" {
            return None;
        }
        let total = validate_monotonic_fanout(idx, 8)?;
        let min_expected =
            1032usize.checked_add((total as usize).checked_mul(28)?)?.checked_add(40)?;
        (idx.len() >= min_expected && (idx.len() - min_expected).is_multiple_of(8))
            .then_some((2, total))
    } else {
        if idx.len() < 1064 {
            return None;
        }
        let total = validate_monotonic_fanout(idx, 0)?;
        let exact_expected =
            1024usize.checked_add((total as usize).checked_mul(24)?)?.checked_add(40)?;
        (idx.len() == exact_expected).then_some((1, total))
    }
}

/// Magic, version, and `.idx`/`.pack` trailer agreement are always checked (`O(1)`); the whole
/// `<= 8 MiB` pack body is re-hashed only for callers that asked for a verified ODB.
pub(super) fn open_validated_pack_mmap(
    pack_path: &Path,
    idx: Option<&[u8]>,
    verify_pack_sha1: bool,
) -> Option<Mmap> {
    let mm = unsafe { Mmap::map(&File::open(pack_path).ok()?) }.ok()?;
    if mm.len() < 32 || &mm[0..4] != b"PACK" || be_u32(&mm, 4) != 2 {
        return None;
    }
    let pack_trailer = &mm[mm.len() - 20..];
    let idx_matches = if let Some(idx) = idx {
        idx.len() >= 40 && &idx[idx.len() - 40..idx.len() - 20] == pack_trailer
    } else {
        match File::open(pack_path.with_extension("idx")) {
            Ok(mut idx_f) => {
                let mut idx_tail = [0u8; 20];
                idx_f.seek(SeekFrom::End(-40)).is_ok()
                    && idx_f.read_exact(&mut idx_tail).is_ok()
                    && idx_tail == pack_trailer
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        }
    };
    if !idx_matches
        || (verify_pack_sha1
            && mm.len() <= 8 * 1024 * 1024
            && sha1_digest(&mm[..mm.len() - 20]) != pack_trailer)
    {
        return None;
    }
    Some(mm)
}

impl GitOdb {
    pub fn commit_graph_fingerprint(&self) -> Option<u32> {
        if self.cached_fp.is_some() {
            return self.cached_fp;
        }
        let common = self.object_dirs.first().and_then(|d| d.parent());
        compute_odb_meta_fingerprint_with_shallow(&self.object_dirs, common)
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
        let id = be_u32_at(mmap, p)?;
        let off = usize::try_from(be_u64_at(mmap, p + 4)?).ok()?;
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
fn chunk_range(chunks: &[(u32, usize, usize)], tag: &[u8; 4]) -> Option<(usize, usize)> {
    let id = u32::from_be_bytes(*tag);
    chunks.iter().find(|c| c.0 == id).map(|&(_, s, e)| (s, e))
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
    Some(fnv1a_32(&fs::read(&p).ok()?) | 1)
}

pub(super) fn load_shallow_oids(common_git_dir: &Path) -> Option<Vec<Oid20>> {
    let raw = match read_bounded_regular_file(&common_git_dir.join("shallow"), 64 * 1024 * 1024) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let mut out = Vec::new();
    for line in raw.split(|&b| b == b'\n').map(<[u8]>::trim_ascii).filter(|l| !l.is_empty()) {
        out.push(parse_hex_oid(line)?);
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

pub fn inspect_commit_graph_file(path: &Path) -> Option<bool> {
    let cg = CommitGraph::open_single(path, true)?;
    let layer = cg.layers.first()?;
    let chunks = parse_chunk_table(&layer.mmap, 8, layer.mmap[6] as usize)?;
    Some(chunk_range(&chunks, b"BIDX").is_some() && chunk_range(&chunks, b"BDAT").is_some())
}

pub fn inspect_commit_graph_chain(common_git_dir: &Path) -> Option<(bool, usize)> {
    let obj_dir = common_git_dir.join("objects");
    let chain_txt =
        fs::read_to_string(obj_dir.join("info/commit-graphs/commit-graph-chain")).ok()?;
    let mut base_hashes: Vec<Oid20> = Vec::new();
    let mut all_bloom = true;
    for (layer_idx, hash) in chain_txt.lines().map(str::trim).filter(|l| !l.is_empty()).enumerate()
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

fn cgph_header_has_bdat(graph_path: &Path) -> bool {
    let Ok(mut f) = File::open(graph_path) else { return false };
    let mut hdr = [0u8; 256];
    let Ok(n) = f.read(&mut hdr) else { return false };
    if n < 20 || &hdr[0..4] != b"CGPH" || hdr[4] != 1 {
        return false;
    }
    (0..hdr[6] as usize).any(|i| {
        let off = 8 + i * 12;
        off + 4 <= n && &hdr[off..off + 4] == b"BDAT"
    })
}

/// Detects in ~2-6 us whether `.git/objects/info/commit-graph` (or every layer of
/// `commit-graph-chain`) carries a `BDAT` (`--changed-paths`) Bloom chunk without `mmap`ing.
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
        && !(ee - es).is_multiple_of(4)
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

type MidxLayout = (usize, (usize, usize), usize, usize, usize, Option<(usize, usize)>, usize);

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
    let num_packs = be_u32_at(mmap, 8)? as usize;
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
    let num_objects = if mmap[7] == 0 { fanout_total } else { (oidl_e - oidl_s) / 20 };
    if oidl_e - oidl_s != num_objects.checked_mul(20)?
        || ooff_e - ooff_s != num_objects.checked_mul(8)?
    {
        return None;
    }
    if let Some((ls, le)) = loff_off
        && !(le - ls).is_multiple_of(8)
    {
        return None;
    }
    Some((num_packs, (pnam_s, pnam_e), oidf_s, oidl_s, ooff_s, loff_off, num_objects))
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

pub(super) fn compute_odb_meta_fingerprint_with_shallow(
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

fn compute_odb_meta_fingerprint_inner(
    object_dirs: &[PathBuf],
    shallow_fp: Option<u32>,
) -> Option<u32> {
    let (mut h, mut saw_any) = (0u32, false);
    if let Some(sh) = shallow_fp {
        h = h.rotate_left(5) ^ sh ^ 0x517c_c1b7;
        saw_any = true;
    }
    for obj_dir in object_dirs {
        let cg_p = obj_dir.join("info/commit-graph");
        let chain_p = obj_dir.join("info/commit-graphs/commit-graph-chain");
        if cg_p.is_file() {
            h = h.rotate_left(7)
                ^ probe_header_and_tail(&cg_p, b"CGPH", false, false)?
                ^ 0x9e37_79b9;
            saw_any = true;
        } else if chain_p.is_file() {
            let txt = fs::read_to_string(&chain_p).ok()?;
            let mut n = 0usize;
            for line in txt.lines().map(str::trim).filter(|l| !l.is_empty()) {
                if line.len() != 40 || !line.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                let gp = obj_dir.join(format!("info/commit-graphs/graph-{line}.graph"));
                h = h.rotate_left(7)
                    ^ probe_header_and_tail(&gp, b"CGPH", false, n > 0)?
                    ^ 0x9e37_79b9;
                n += 1;
                saw_any = true;
            }
            if n == 0 {
                return None;
            }
        }
        let midx_p = obj_dir.join("pack/multi-pack-index");
        if midx_p.is_file() {
            h = h.rotate_left(11)
                ^ probe_header_and_tail(&midx_p, b"MIDX", true, true)?
                ^ 0x85eb_ca6b;
            saw_any = true;
        }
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

impl CommitGraph {
    pub(super) fn open_single(path: &Path, verify_sha1: bool) -> Option<Self> {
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

    pub(super) fn open_chain(obj_dir: &Path, verify_sha1: bool) -> Option<Self> {
        let chain_txt =
            fs::read_to_string(obj_dir.join("info/commit-graphs/commit-graph-chain")).ok()?;
        let (mut layers, mut base_hashes, mut base_count) = (Vec::new(), Vec::new(), 0usize);
        for (layer_idx, hash) in
            chain_txt.lines().map(str::trim).filter(|l| !l.is_empty()).enumerate()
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

    pub(super) fn lookup_full(&self, oid: &Oid20) -> Option<(FullCommitMeta, Option<Oid20>)> {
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
            let edge1 = be_u32_at(row, 20)?;
            let edge2 = be_u32_at(row, 24)?;
            let gen_hi = be_u32_at(row, 28)?;
            let ts_lo = be_u32_at(row, 32)?;
            let commit_time = (((gen_hi & 0x03) as u64) << 32) | (ts_lo as u64);

            if edge1 == 0x7000_0000 {
                return Some((
                    FullCommitMeta { tree, p0: None, p1: None, extra_parents: false, commit_time },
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
                let raw_p1 = be_u32_at(&layer.mmap, off)?;
                if (raw_p1 & 0x8000_0000) != 0 {
                    return None;
                }
                (Some(self.oid_and_tree_at(raw_p1 as usize, k)?.0), true)
            } else {
                (Some(self.oid_and_tree_at(edge2 as usize, k)?.0), false)
            };

            return Some((
                FullCommitMeta { tree, p0: Some(p0_oid), p1, extra_parents, commit_time },
                Some(p0_tree),
            ));
        }
        None
    }
}

impl MultiPackIdx {
    pub(super) fn open(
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
            return Ok(None);
        }
        let (num_packs, (pnam_s, pnam_e), oidf_s, oidl_s, ooff_s, loff_off, num_objects) =
            validate_midx_bytes(&mmap, verify_sha1, false).ok_or(())?;
        let orig_len = packs.len();
        let rollback = |packs: &mut Vec<PackEntry>, covered: &mut Vec<bool>| {
            packs.truncate(orig_len);
            covered.truncate(orig_len);
            Err(())
        };
        let mut mark_cov = Vec::with_capacity(num_packs);
        let mut pack_map = Vec::with_capacity(num_packs);
        for name_b in mmap[pnam_s..pnam_e].split(|&b| b == 0).take(num_packs) {
            let Ok(name_s) = std::str::from_utf8(name_b) else { return rollback(packs, covered) };
            if name_s.is_empty() || name_s.contains(['/', '\\', ':', '\0']) || name_s.contains("..")
            {
                return rollback(packs, covered);
            }
            let pack_path = pack_dir.join(name_s).with_extension("pack");
            if let Some(existing) = packs[..orig_len].iter().position(|p| p.pack_path == pack_path)
            {
                mark_cov.push(existing);
                pack_map.push(Some(existing));
            } else if pack_path.is_file() {
                let id = packs.len();
                packs.push(PackEntry::new_midx(pack_path, verify_sha1));
                covered.push(true);
                pack_map.push(Some(id));
            } else {
                pack_map.push(None);
            }
        }
        if pack_map.len() != num_packs {
            return rollback(packs, covered);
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

    pub(super) fn lookup(&self, oid: &Oid20) -> Option<(usize, u64)> {
        let mid =
            fanout_binary_search(&self.mmap, self.oidf_off, self.oidl_off, self.num_objects, oid)?;
        let row_off = self.ooff_off + mid * 8;
        let midx_pid = be_u32_at(&self.mmap, row_off)? as usize;
        let pack_id = (*self.pack_map.get(midx_pid)?)?;
        let raw_off = be_u32_at(&self.mmap, row_off + 4)?;
        if (raw_off & 0x8000_0000) == 0 {
            return Some((pack_id, raw_off as u64));
        }
        let (loff_s, loff_e) = self.loff_off?;
        let p = loff_s.checked_add(((raw_off & 0x7fff_ffff) as usize).checked_mul(8)?)?;
        (p.checked_add(8)? <= loff_e).then(|| Some((pack_id, be_u64_at(&self.mmap, p)?)))?
    }
}

/// Hardware SHA-1 block rounds (x86 SHA-NI, ARMv8 SHA2); `false` when this CPU has neither.
pub(super) fn sha1_compress_hw(h: &mut [u32; 5], blocks: &[[u8; 64]]) -> bool {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("sha")
        && std::arch::is_x86_feature_detected!("sse4.1")
        && std::arch::is_x86_feature_detected!("ssse3")
    {
        // SAFETY: every target feature `sha1_compress_shani` enables was just detected.
        unsafe { sha1_compress_shani(h, blocks) };
        return true;
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("sha2") {
        // SAFETY: the `sha2` target feature was just detected.
        unsafe { sha1_compress_armv8(h, blocks) };
        return true;
    }
    let _ = (h, blocks);
    false
}

/// Intel SHA-NI rounds: `abcd` holds `a..d` in lanes `3..0`, `e` sits in lane `3`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sha,sse4.1,ssse3")]
fn sha1_compress_shani(h: &mut [u32; 5], blocks: &[[u8; 64]]) {
    use std::arch::x86_64::*;
    let swap = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    let [a, b, c, d, e] = h.map(|v| v as i32);
    let (mut abcd, mut e0) = (_mm_set_epi32(a, b, c, d), _mm_set_epi32(e, 0, 0, 0));
    for blk in blocks {
        let (abcd_in, mut prev) = (abcd, abcd);
        // SAFETY: the four unaligned 16-byte loads cover exactly the 64-byte block.
        let mut m = [0, 16, 32, 48].map(|o| unsafe {
            _mm_shuffle_epi8(_mm_loadu_si128(blk.as_ptr().add(o).cast()), swap)
        });
        // 20 groups of 4 rounds; `m` is the rolling 16-word message schedule.
        for i in 0..20 {
            let w = m[i % 4];
            let ew = if i == 0 { _mm_add_epi32(e0, w) } else { _mm_sha1nexte_epu32(prev, w) };
            if (3..19).contains(&i) {
                m[(i + 1) % 4] = _mm_sha1msg2_epu32(m[(i + 1) % 4], w);
            }
            prev = abcd;
            abcd = match i / 5 {
                0 => _mm_sha1rnds4_epu32::<0>(abcd, ew),
                1 => _mm_sha1rnds4_epu32::<1>(abcd, ew),
                2 => _mm_sha1rnds4_epu32::<2>(abcd, ew),
                _ => _mm_sha1rnds4_epu32::<3>(abcd, ew),
            };
            if (1..17).contains(&i) {
                m[(i + 3) % 4] = _mm_sha1msg1_epu32(m[(i + 3) % 4], w);
            }
            if (2..18).contains(&i) {
                m[(i + 2) % 4] = _mm_xor_si128(m[(i + 2) % 4], w);
            }
        }
        e0 = _mm_sha1nexte_epu32(prev, e0);
        abcd = _mm_add_epi32(abcd, abcd_in);
    }
    *h = [
        _mm_extract_epi32::<3>(abcd),
        _mm_extract_epi32::<2>(abcd),
        _mm_extract_epi32::<1>(abcd),
        _mm_extract_epi32::<0>(abcd),
        _mm_extract_epi32::<3>(e0),
    ]
    .map(|v| v as u32);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha2")]
fn sha1_compress_armv8(h: &mut [u32; 5], blocks: &[[u8; 64]]) {
    use std::arch::aarch64::*;
    // SAFETY: `h` holds at least the 4 words loaded and stored here.
    let mut abcd = unsafe { vld1q_u32(h.as_ptr()) };
    let mut e = h[4];
    for blk in blocks {
        let (abcd_in, e_in) = (abcd, e);
        // SAFETY: the four unaligned 16-byte loads cover exactly the 64-byte block.
        let mut m = [0, 16, 32, 48]
            .map(|o| unsafe { vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk.as_ptr().add(o)))) });
        for i in 0..20 {
            if i >= 4 {
                let part = vsha1su0q_u32(m[i % 4], m[(i + 1) % 4], m[(i + 2) % 4]);
                m[i % 4] = vsha1su1q_u32(part, m[(i + 3) % 4]);
            }
            let k = [0x5A82_7999, 0x6ED9_EBA1, 0x8F1B_BCDC, 0xCA62_C1D6][i / 5];
            let wk = vaddq_u32(m[i % 4], vdupq_n_u32(k));
            let next_e = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
            abcd = match i / 5 {
                0 => vsha1cq_u32(abcd, e, wk),
                2 => vsha1mq_u32(abcd, e, wk),
                _ => vsha1pq_u32(abcd, e, wk),
            };
            e = next_e;
        }
        abcd = vaddq_u32(abcd, abcd_in);
        e = e.wrapping_add(e_in);
    }
    // SAFETY: as above.
    unsafe { vst1q_u32(h.as_mut_ptr(), abcd) };
    h[4] = e;
}
