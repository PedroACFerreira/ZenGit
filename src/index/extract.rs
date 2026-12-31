//! Per-commit 9-domain gram extractor (`GramCollector`, `LineDiff`, `trimmed_junction_regions`,
//! and `build_single_commit_resilient`).

use std::{cell::RefCell, cmp::Ordering, sync::Arc};

use crate::{
    auth::fast_hash64,
    needle::{
        DIFF_META_DIR_ADD, DIFF_META_DIR_DEL, DIFF_META_KIND_ADD, DIFF_META_KIND_DEL,
        DIFF_META_KIND_MOD, DIFF_META_KIND_RENAME, DIFF_META_KIND_TYPE, DIFF_META_PATH_ADD,
        DIFF_META_PATH_DEL, DOM_COPY_G4, DOM_DIFF_LINE_G4, DOM_JUNCTION_G4, DOM_LINE_G2,
        DOM_LINE_G3, DOM_META_G3, DOM_PATH_DIR, DOM_PATH_FILE, TaggedGram, diff_meta_kind_grams4,
        diff_meta_path_grams4, tag_gram,
    },
    odb::{
        CommitMetaText, FileChange, FullCommitMeta, GitOdb, ObjKind, Oid20, PathFileChange,
        ReadObjOutcome, TreeDiffOutcome, canon_git_mode, clear_tls_cache, format_hex_oid,
        is_gitlink_mode,
    },
};

use super::{
    ADD_DEL_DIFF_LINE_BUDGET, COMMIT_FLAG_BIN_ASCII, COMMIT_FLAG_CONTENT_SAT,
    COMMIT_FLAG_COPY_HEAVY, COMMIT_FLAG_DIFF_LINE_SKIP, COMMIT_FLAG_HAS_COPIES,
    COMMIT_FLAG_HAS_RENAMES, COMMIT_FLAG_ICASE_FOLD, COMMIT_FLAG_MERGE, COMMIT_FLAG_META_SAT,
    COMMIT_FLAG_MOD_COPY_SRC, COMMIT_FLAG_RENAME_HEAVY, COMMIT_FLAG_SATURATED,
    COMMIT_FLAG_SHORT_SKIP, DIFF_LINE_BYTE_BUDGET, FAST_DEDUP_LIMIT, MAX_BLOOM_WORDS,
    MAX_CHANGED_FILES_PER_COMMIT, MAX_COMMIT_CONTENT_BYTES, MAX_INDEXED_BLOB_BYTES,
    MAX_MERGE_CONTENT_BYTES, REPO_FLAG_HAS_GITLINKS, REPO_FLAG_MAY_NEED_ASTEXTPLAIN,
    REPO_FLAG_TOUCHES_HEAVY_DIR, REPO_FLAG_WARN_GITATTR, SHORT_GRAM_BYTE_BUDGET,
    probe::{SHORT_DUAL_BIT, compile_query_gram, is_print_ws_byte, is_short_gram, path_payloads4},
};

const SAT_HEAVY_FLAGS: u16 = COMMIT_FLAG_SATURATED
    | COMMIT_FLAG_RENAME_HEAVY
    | COMMIT_FLAG_HAS_RENAMES
    | COMMIT_FLAG_COPY_HEAVY
    | COMMIT_FLAG_HAS_COPIES;
const SAT_REPO_FLAGS: u32 = REPO_FLAG_HAS_GITLINKS
    | REPO_FLAG_WARN_GITATTR
    | REPO_FLAG_MAY_NEED_ASTEXTPLAIN
    | REPO_FLAG_TOUCHES_HEAVY_DIR;

pub(super) struct BuiltCommit {
    pub oid: Oid20,
    pub flags: u16,
    pub repo_flag_bits: u32,
    pub p0: Option<Oid20>,
    pub p1: Option<Oid20>,
    pub extra_parents: bool,
    pub commit_time: u64,
    pub words: Vec<u64>,
}

impl BuiltCommit {
    #[inline]
    fn from_meta(oid: Oid20, m: &FullCommitMeta, flags: u16, rbits: u32, words: Vec<u64>) -> Self {
        let FullCommitMeta { p0, p1, extra_parents, commit_time, .. } = *m;
        Self { oid, flags, repo_flag_bits: rbits, p0, p1, extra_parents, commit_time, words }
    }
}

const DEDUP_CAP: usize = 131_072;
const DEDUP_MASK: usize = DEDUP_CAP - 1;
const LOWER_LUT: [u8; 256] = {
    let (mut t, mut i) = ([0u8; 256], 0usize);
    while i < 256 {
        t[i] = (i as u8).to_ascii_lowercase();
        i += 1;
    }
    t
};

enum StructuralSnap {
    Grams(Vec<TaggedGram>),
    Bloom(Vec<u64>),
}

impl StructuralSnap {
    fn into_words(self) -> Vec<u64> {
        match self {
            Self::Grams(g) => GramCollector::words_from_grams(&g),
            Self::Bloom(mut b) => {
                let n = GramCollector::fold_bloom_in_place(&mut b);
                b.truncate(n);
                b
            }
        }
    }
}

#[derive(Default)]
struct GramCollector {
    pslots: Vec<u64>,
    cur_gen: u32,
    unique: Vec<TaggedGram>,
    overflow_bloom: Vec<u64>,
    structural_len: Option<usize>,
    structural_spilled: Option<StructuralSnap>,
    in_overflow: bool,
    icase_fold: bool,
    bin_ascii: bool,
    short_bytes: usize,
    short_skip: bool,
    diff_line_bytes: usize,
    add_del_line_bytes: usize,
    diff_line_skip: bool,
    line_scratch: Vec<u8>,
}

impl GramCollector {
    fn clear(&mut self) {
        if self.pslots.is_empty() {
            self.pslots.resize(DEDUP_CAP, 0);
            self.unique.reserve(8192);
            self.cur_gen = 1;
        } else {
            self.cur_gen = self.cur_gen.wrapping_add(1) & 0x0fff_ffff;
            if self.cur_gen == 0 {
                self.pslots.fill(0);
                self.cur_gen = 1;
            }
        }
        self.unique.clear();
        self.line_scratch.clear();
        if self.in_overflow {
            self.overflow_bloom.fill(0);
        }
        (self.structural_len, self.structural_spilled) = (None, None);
        (self.in_overflow, self.icase_fold, self.bin_ascii) = (false, false, false);
        (self.short_bytes, self.short_skip) = (0, false);
        (self.diff_line_bytes, self.add_del_line_bytes, self.diff_line_skip) = (0, 0, false);
    }

    #[inline]
    fn set_gram_in_words(words: &mut [u64], g: TaggedGram) {
        let nw = words.len() as u64;
        let qg = compile_query_gram(g);
        words[((qg.h32 * nw) >> 32) as usize] |= qg.mask;
        if is_short_gram(g) {
            let qg2 = compile_query_gram(g | SHORT_DUAL_BIT);
            words[((qg2.h32 * nw) >> 32) as usize] |= qg2.mask;
        }
    }

    #[cold]
    #[inline(never)]
    fn spill_to_overflow(&mut self) {
        if let Some(slen) = self.structural_len.take()
            && self.structural_spilled.is_none()
        {
            self.structural_spilled = Some(StructuralSnap::Grams(self.unique[..slen].to_vec()));
        }
        if self.overflow_bloom.len() != MAX_BLOOM_WORDS {
            self.overflow_bloom.resize(MAX_BLOOM_WORDS, 0);
        }
        for &ug in &self.unique {
            Self::set_gram_in_words(&mut self.overflow_bloom, ug);
        }
        self.unique.clear();
        self.in_overflow = true;
    }

    #[inline(always)]
    fn insert(&mut self, g: TaggedGram) {
        if self.in_overflow {
            Self::set_gram_in_words(&mut self.overflow_bloom, g);
            return;
        }
        let want = ((self.cur_gen as u64) << 36) | (g & 0x0f_ffff_ffff);
        let mut idx = ((g.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 24) as usize & DEDUP_MASK;
        loop {
            let cur = self.pslots[idx];
            if cur == want {
                return;
            }
            if ((cur >> 36) as u32) != self.cur_gen {
                self.pslots[idx] = want;
                self.unique.push(g);
                if self.unique.len() >= FAST_DEDUP_LIMIT {
                    self.spill_to_overflow();
                }
                return;
            }
            idx = (idx + 1) & DEDUP_MASK;
        }
    }

    fn is_overdense(&self) -> bool {
        self.in_overflow && {
            let ones: usize = self.overflow_bloom.iter().map(|w| w.count_ones() as usize).sum();
            ones > self.overflow_bloom.len() * 42
        }
    }

    fn words_from_grams(grams: &[TaggedGram]) -> Vec<u64> {
        if grams.is_empty() {
            return Vec::new();
        }
        let short_extra = grams.iter().copied().filter(|&g| is_short_gram(g)).count();
        let n_words = ((grams.len() + short_extra) * 4).div_ceil(64).clamp(1, MAX_BLOOM_WORDS);
        let mut words = vec![0u64; n_words];
        for &g in grams {
            Self::set_gram_in_words(&mut words, g);
        }
        words
    }

    fn fold_bloom_in_place(words: &mut [u64]) -> usize {
        let mut active_len = words.len();
        while active_len >= 2 {
            let half = active_len / 2;
            let ones: usize =
                (0..half).map(|k| (words[2 * k] | words[2 * k + 1]).count_ones() as usize).sum();
            if ones > half * 34 {
                break;
            }
            for k in 0..half {
                words[k] = words[2 * k] | words[2 * k + 1];
            }
            active_len = half;
        }
        active_len
    }

    fn mark_structural(&mut self) {
        if self.is_overdense() {
            (self.structural_len, self.structural_spilled) = (None, None);
        } else if self.in_overflow {
            self.structural_spilled = Some(StructuralSnap::Bloom(self.overflow_bloom.clone()));
        } else {
            self.structural_len = Some(self.unique.len());
        }
    }

    fn finish_structural_words(&mut self) -> Option<Vec<u64>> {
        self.structural_spilled.take().map(StructuralSnap::into_words).or_else(|| {
            self.structural_len.take().map(|n| Self::words_from_grams(&self.unique[..n]))
        })
    }

    fn finalize(
        &mut self,
        flags: u16,
        meta_icase: bool,
        content_sat: bool,
        non_merge_short: bool,
    ) -> (u16, Vec<u64>) {
        if content_sat || self.is_overdense() {
            let skip_fl = if non_merge_short {
                COMMIT_FLAG_SHORT_SKIP | COMMIT_FLAG_DIFF_LINE_SKIP
            } else {
                0
            };
            return match self.finish_structural_words() {
                Some(w) => (
                    flags
                        | COMMIT_FLAG_CONTENT_SAT
                        | skip_fl
                        | if meta_icase { COMMIT_FLAG_ICASE_FOLD } else { 0 },
                    w,
                ),
                None => (flags | COMMIT_FLAG_SATURATED, Vec::new()),
            };
        }
        let out_fl = flags
            | if self.icase_fold { COMMIT_FLAG_ICASE_FOLD } else { 0 }
            | if self.bin_ascii { COMMIT_FLAG_BIN_ASCII } else { 0 }
            | if non_merge_short && self.short_skip { COMMIT_FLAG_SHORT_SKIP } else { 0 }
            | if non_merge_short && self.diff_line_skip { COMMIT_FLAG_DIFF_LINE_SKIP } else { 0 };
        let words = if self.in_overflow {
            let n = Self::fold_bloom_in_place(&mut self.overflow_bloom);
            self.overflow_bloom[..n].to_vec()
        } else {
            Self::words_from_grams(&self.unique)
        };
        (out_fl, words)
    }

    #[inline]
    fn insert_all(&mut self, gs: [TaggedGram; 4]) {
        for g in gs {
            self.insert(g);
        }
    }

    fn add_path_with_dirs(
        &mut self,
        path: &[u8],
        file_fn: impl Fn(&[u8]) -> [TaggedGram; 4],
        dir_fn: impl Fn(&[u8]) -> [TaggedGram; 4],
    ) {
        if path.is_empty() {
            return;
        }
        self.insert_all(file_fn(path));
        for (i, &b) in path.iter().enumerate() {
            if b == b'/' && i > 0 {
                self.insert_all(dir_fn(&path[..i]));
            }
        }
    }

    #[inline]
    fn add_changed_path(&mut self, path: &[u8]) {
        self.add_path_with_dirs(
            path,
            |p| path_payloads4(p).map(|x| tag_gram(DOM_PATH_FILE, x)),
            |d| path_payloads4(d).map(|x| tag_gram(DOM_PATH_DIR, x)),
        );
    }

    #[inline]
    fn add_diff_meta_path(&mut self, file_kind: u8, dir_kind: u8, path: &[u8]) {
        self.add_path_with_dirs(
            path,
            |p| diff_meta_path_grams4(file_kind, p),
            |d| diff_meta_path_grams4(dir_kind, d),
        );
    }

    fn add_junction_dom(&mut self, dom: u8, region: &[u8]) {
        if region.is_empty() {
            return;
        }
        self.icase_fold |= !self.icase_fold && contains_non_ascii_icase_fold(region);
        let tail_nl = *region.last().unwrap() != b'\n';
        if region.len() + 1 + usize::from(tail_nl) < 4 {
            return;
        }
        let (mut g, mut seen) = ((b'\n' as u32) << 24, 1usize);
        for &b in region.iter().chain(if tail_nl { &b"\n"[..] } else { &[][..] }) {
            g = (g >> 8) | ((LOWER_LUT[b as usize] as u32) << 24);
            seen += 1;
            if seen >= 4 {
                self.insert(tag_gram(dom, g));
            }
        }
    }

    #[inline]
    fn add_junction_region(&mut self, region: &[u8]) {
        self.add_junction_dom(DOM_JUNCTION_G4, region);
    }

    fn add_binary_ascii_dom(&mut self, dom: u8, blob: &[u8]) {
        (self.bin_ascii, self.icase_fold) = (true, true);
        if dom == DOM_JUNCTION_G4 {
            (self.short_skip, self.diff_line_skip) = (true, true);
        }
        if blob.is_empty() {
            return;
        }
        let tail_nl = *blob.last().unwrap() != b'\n';
        if blob.len() + 1 + usize::from(tail_nl) < 4 {
            return;
        }
        let (mut g, mut seen) = ((b'\n' as u32) << 24, 1usize);
        for &b in blob.iter().chain(if tail_nl { &b"\n"[..] } else { &[][..] }) {
            if is_print_ws_byte(b) {
                g = (g >> 8) | ((LOWER_LUT[b as usize] as u32) << 24);
                seen += 1;
                if seen >= 4 {
                    self.insert(tag_gram(dom, g));
                }
            } else {
                seen = 0;
            }
        }
    }

    #[inline]
    fn add_binary_ascii_g4(&mut self, blob: &[u8]) {
        self.add_binary_ascii_dom(DOM_JUNCTION_G4, blob);
    }

    fn add_copy_source_blob(&mut self, blob: &[u8]) {
        if is_binary_blob(blob) {
            self.add_binary_ascii_dom(DOM_COPY_G4, blob);
        } else {
            self.add_junction_dom(DOM_COPY_G4, blob);
        }
    }

    fn add_changed_line(&mut self, raw_line: &[u8]) {
        let line = raw_line.strip_suffix(b"\n").unwrap_or(raw_line);
        if line.len() < 2 || (self.short_skip && self.diff_line_skip) {
            return;
        }
        let mut do_diff_g4 = false;
        if !self.diff_line_skip && line.len() >= 4 {
            self.diff_line_bytes = self.diff_line_bytes.saturating_add(line.len());
            if self.diff_line_bytes > DIFF_LINE_BYTE_BUDGET {
                self.diff_line_skip = true;
            } else {
                do_diff_g4 = true;
            }
        }
        let mut do_short = false;
        if !self.short_skip {
            self.short_bytes = self.short_bytes.saturating_add(line.len());
            if self.short_bytes > SHORT_GRAM_BYTE_BUDGET {
                self.short_skip = true;
            } else {
                do_short = true;
            }
        }
        if !do_diff_g4 && !do_short {
            return;
        }
        let mut buf = std::mem::take(&mut self.line_scratch);
        ascii_lower_into(line, &mut buf);
        if do_diff_g4 {
            for w in buf.windows(4) {
                self.insert(tag_gram(
                    DOM_DIFF_LINE_G4,
                    u32::from_le_bytes([w[0], w[1], w[2], w[3]]),
                ));
            }
        }
        if do_short {
            let b0 = buf[0] as u32;
            let mut b1 = buf[1] as u32;
            self.insert(tag_gram(DOM_LINE_G2, b0 | (b1 << 8)));
            if buf.len() >= 3 {
                let mut b2 = buf[2] as u32;
                self.insert(tag_gram(DOM_LINE_G2, b1 | (b2 << 8)));
                self.insert(tag_gram(DOM_LINE_G3, b0 | (b1 << 8) | (b2 << 16)));
                for &raw_b in &buf[3..] {
                    let b3 = raw_b as u32;
                    self.insert(tag_gram(DOM_LINE_G2, b2 | (b3 << 8)));
                    self.insert(tag_gram(DOM_LINE_G3, b1 | (b2 << 8) | (b3 << 16)));
                    (b1, b2) = (b2, b3);
                }
            }
        }
        self.line_scratch = buf;
    }

    fn add_whole_blob_lines(&mut self, blob: &[u8]) {
        if self.short_skip && self.diff_line_skip {
            return;
        }
        if !self.diff_line_skip {
            self.add_del_line_bytes = self.add_del_line_bytes.saturating_add(blob.len());
            if self.add_del_line_bytes > ADD_DEL_DIFF_LINE_BUDGET {
                self.diff_line_skip = true;
            }
        }
        if blob.len() > SHORT_GRAM_BYTE_BUDGET {
            self.short_skip = true;
        }
        if self.short_skip && self.diff_line_skip {
            return;
        }
        for line in blob.split_inclusive(|&c| c == b'\n') {
            self.add_changed_line(line);
            if self.short_skip && self.diff_line_skip {
                break;
            }
        }
    }

    fn ingest_blobs(&mut self, blobs: &[&[u8]], content_bytes: &mut usize, content_sat: &mut bool) {
        *content_bytes = content_bytes.saturating_add(blobs.iter().map(|b| b.len()).sum());
        if *content_bytes > MAX_COMMIT_CONTENT_BYTES {
            *content_sat = true;
        } else if !*content_sat {
            for &b in blobs {
                if is_binary_blob(b) {
                    self.add_binary_ascii_g4(b);
                } else {
                    self.add_junction_region(b);
                    self.add_whole_blob_lines(b);
                }
            }
        }
    }

    fn add_commit_meta_text(&mut self, meta: &[u8]) {
        self.icase_fold |= !self.icase_fold && contains_non_ascii_icase_fold(meta);
        for seg in meta.split(|&c| c == 0).filter(|s| s.len() >= 3) {
            let (mut b0, mut b1) =
                (LOWER_LUT[seg[0] as usize] as u32, LOWER_LUT[seg[1] as usize] as u32);
            for &raw_b in &seg[2..] {
                let b2 = LOWER_LUT[raw_b as usize] as u32;
                self.insert(tag_gram(DOM_META_G3, b0 | (b1 << 8) | (b2 << 16)));
                (b0, b1) = (b1, b2);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct NetLine {
    net: i32,
    side_st: u32,
    en: u32,
}

#[derive(Default)]
struct LineDiff {
    tab: Vec<(u64, u32, u32)>,
    epoch: u32,
    net: Vec<NetLine>,
}

impl LineDiff {
    fn process(&mut self, a: &[u8], b: &[u8], col: &mut GramCollector) -> bool {
        let nl = bytecount_nl(a) + bytecount_nl(b) + 2;
        if nl > 262_144 || a.len() >= (1 << 31) || b.len() >= (1 << 31) {
            col.add_junction_region(a);
            col.add_junction_region(b);
            return false;
        }
        let cap = nl.saturating_mul(2).next_power_of_two().max(128);
        if self.tab.len() < cap || (self.tab.len() > cap.saturating_mul(8) && self.tab.len() > 4096)
        {
            self.tab = vec![(0, 0, 0); cap];
            self.tab.shrink_to_fit();
            self.epoch = 0;
        }
        if self.net.capacity() > nl.saturating_mul(8) && self.net.capacity() > 4096 {
            self.net = Vec::with_capacity(nl.min(4096));
        }
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            self.tab.fill((0, 0, 0));
            self.epoch = 1;
        }
        let (mask, ep) = (self.tab.len() - 1, self.epoch);
        self.net.clear();

        for (side, src) in [a, b].into_iter().enumerate() {
            let (delta, mut st) = (if side == 0 { 1 } else { -1 }, 0usize);
            for l in src.split_inclusive(|&c| c == b'\n') {
                let en = st + l.len();
                let (st32, en32) = (st as u32, en as u32);
                let h = fast_hash64(l);
                let mut i = (h as usize) & mask;
                loop {
                    let e = self.tab[i];
                    if e.1 != ep {
                        let nid = self.net.len() as u32;
                        self.tab[i] = (h, ep, nid);
                        self.net.push(NetLine {
                            net: delta,
                            side_st: (st32 << 1) | (side as u32),
                            en: en32,
                        });
                        break;
                    }
                    if e.0 == h {
                        let n = &mut self.net[e.2 as usize];
                        if &[a, b][(n.side_st & 1) as usize]
                            [(n.side_st >> 1) as usize..n.en as usize]
                            == l
                        {
                            n.net += delta;
                            break;
                        }
                    }
                    i = (i + 1) & mask;
                }
                st = en;
            }
        }
        for n in &self.net {
            if n.net != 0 {
                col.add_changed_line(
                    &[a, b][(n.side_st & 1) as usize][(n.side_st >> 1) as usize..n.en as usize],
                );
            }
        }

        // Index full trimmed junction regions into `DOM_JUNCTION_G4` (sound across all diff
        // algorithms, `xdl_cleanup_records` multi-match discards, and Myers `mxcost` cutoffs).
        col.add_junction_region(a);
        col.add_junction_region(b);
        true
    }
}

#[inline]
fn ascii_lower_into(src: &[u8], dst: &mut Vec<u8>) {
    const HI: u64 = 0x8080_8080_8080_8080;
    const ADD_A: u64 = 0x3f3f_3f3f_3f3f_3f3f;
    const ADD_Z: u64 = 0x2525_2525_2525_2525;
    dst.clear();
    dst.resize(src.len(), 0);
    let (src_chunks, src_rem) = src.as_chunks::<8>();
    let (dst_chunks, dst_rem) = dst.as_chunks_mut::<8>();
    for (sc, dc) in src_chunks.iter().zip(dst_chunks.iter_mut()) {
        let w = u64::from_ne_bytes(*sc);
        if (w & HI) == 0 {
            let upper = (w + ADD_A) & !(w + ADD_Z) & HI;
            *dc = (w | (upper >> 2)).to_ne_bytes();
        } else {
            for (d, &s) in dc.iter_mut().zip(sc) {
                *d = LOWER_LUT[s as usize];
            }
        }
    }
    for (d, &s) in dst_rem.iter_mut().zip(src_rem) {
        *d = LOWER_LUT[s as usize];
    }
}

#[inline]
fn is_binary_blob(b: &[u8]) -> bool {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let slice = &b[..b.len().min(8000)];
    let (chunks, rem) = slice.as_chunks::<8>();
    for ch in chunks {
        let v = u64::from_ne_bytes(*ch);
        if (v.wrapping_sub(LO) & !v & HI) != 0 {
            return true;
        }
    }
    rem.contains(&0)
}

#[inline]
fn bytecount_nl(s: &[u8]) -> usize {
    const NL: u64 = 0x0a0a_0a0a_0a0a_0a0a;
    const LO7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    const HI: u64 = 0x8080_8080_8080_8080;
    let (chunks, rem) = s.as_chunks::<8>();
    let mut n = 0usize;
    for ch in chunks {
        let x = u64::from_ne_bytes(*ch) ^ NL;
        n += (!(((x & LO7) + LO7) | x) & HI).count_ones() as usize;
    }
    n + rem.iter().filter(|&&c| c == b'\n').count()
}

fn contains_non_ascii_icase_fold(buf: &[u8]) -> bool {
    !buf.is_ascii()
        && (std::str::from_utf8(buf).is_err()
            || (0..buf.len().saturating_sub(1)).any(|i| match buf[i] {
                0xC3 => buf[i + 1] == 0x9F,
                0xC4 => matches!(buf[i + 1], 0xB0 | 0xB1),
                0xC5 => matches!(buf[i + 1], 0x89 | 0xBF),
                0xC7 => buf[i + 1] == 0xB0,
                0xE1 => {
                    i + 2 < buf.len()
                        && buf[i + 1] == 0xBA
                        && matches!(buf[i + 2], 0x96..=0x9A | 0x9E)
                }
                0xE2 => i + 2 < buf.len() && buf[i + 1] == 0x84 && buf[i + 2] == 0xAA,
                0xEF => {
                    i + 2 < buf.len() && buf[i + 1] == 0xAC && matches!(buf[i + 2], 0x80..=0x86)
                }
                _ => false,
            }))
}

thread_local! {
    static TLS_COLLECTOR: RefCell<GramCollector> = RefCell::new(GramCollector::default());
    static TLS_LINEDIFF: RefCell<LineDiff> = RefCell::new(LineDiff::default());
}

pub(super) fn shrink_builder_tls() {
    clear_tls_cache();
    TLS_COLLECTOR.with(|c| *c.borrow_mut() = GramCollector::default());
    TLS_LINEDIFF.with(|d| *d.borrow_mut() = LineDiff::default());
}

#[inline]
pub(super) fn is_gitattributes_path(path: &[u8]) -> bool {
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    name.eq_ignore_ascii_case(b".gitattributes")
}

#[inline]
fn is_valid_git_attr_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name[0] != b'-'
        && !name.starts_with(b"builtin_")
        && name.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

#[inline]
fn any_invalid_attr_tokens<'a>(toks: impl Iterator<Item = &'a [u8]>) -> bool {
    toks.filter(|s| !s.is_empty()).any(|attr| {
        let core = attr.strip_prefix(b"-").or_else(|| attr.strip_prefix(b"!")).unwrap_or(attr);
        !is_valid_git_attr_name(core.split(|&c| c == b'=').next().unwrap_or(b""))
    })
}

#[inline]
const fn is_git_attr_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
fn trim_git_attr_blank(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if is_git_attr_blank(b) {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if is_git_attr_blank(b) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn unquote_gitattr_pattern(after_q: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let mut out = Vec::with_capacity(after_q.len());
    let mut i = 0usize;
    loop {
        match after_q.get(i)? {
            b'\\' => match after_q.get(i + 1)? {
                b'a' => {
                    out.push(0x07);
                    i += 2;
                }
                b'b' => {
                    out.push(0x08);
                    i += 2;
                }
                b'f' => {
                    out.push(0x0c);
                    i += 2;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'v' => {
                    out.push(0x0b);
                    i += 2;
                }
                &c @ (b'\\' | b'"') => {
                    out.push(c);
                    i += 2;
                }
                &d0 @ b'0'..=b'3' => match (after_q.get(i + 2), after_q.get(i + 3)) {
                    (Some(&d1 @ b'0'..=b'7'), Some(&d2 @ b'0'..=b'7')) => {
                        let v = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                        if v == 0 {
                            return None;
                        }
                        out.push(v);
                        i += 4;
                    }
                    _ => return None,
                },
                _ => return None,
            },
            b'"' => {
                if after_q.get(i + 1).is_some_and(|&nb| !is_git_attr_blank(nb)) {
                    return None;
                }
                return Some((out, &after_q[i + 1..]));
            }
            &c => {
                out.push(c);
                i += 1;
            }
        }
    }
}

#[inline]
pub(super) fn gitattributes_has_warn_syntax(buf: &[u8], is_nested: bool) -> bool {
    buf.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(buf).split(|&b| b == b'\n').any(|raw| {
        if raw.len() >= 2047 {
            return true;
        }
        let t = trim_git_attr_blank(raw);
        if t.is_empty() || t.starts_with(b"#") {
            return false;
        }
        let (pat_cow, attrs_rest) = if let Some(after_q) = t.strip_prefix(b"\"") {
            let Some((unq, rest)) = unquote_gitattr_pattern(after_q) else {
                return true;
            };
            (std::borrow::Cow::Owned(unq), rest)
        } else {
            let ws = t.iter().position(|&b| is_git_attr_blank(b)).unwrap_or(t.len());
            (std::borrow::Cow::Borrowed(&t[..ws]), &t[ws..])
        };
        if pat_cow.is_empty() || pat_cow.starts_with(b"!") {
            return true;
        }
        if let Some(macro_name) = pat_cow.strip_prefix(b"[attr]") {
            return is_nested
                || !is_valid_git_attr_name(macro_name)
                || any_invalid_attr_tokens(attrs_rest.split(|&b| is_git_attr_blank(b)));
        }
        any_invalid_attr_tokens(attrs_rest.split(|&b| is_git_attr_blank(b)))
    })
}

const DEFAULT_ASTEXTPLAIN_EXTS: [&[u8]; 11] =
    [b"doc", b"docx", b"dot", b"docm", b"dotx", b"dotm", b"pdf", b"rtf", b"ods", b"odf", b"odt"];

#[inline]
fn is_default_astextplain_ext(ext: &[u8]) -> bool {
    DEFAULT_ASTEXTPLAIN_EXTS.iter().any(|e| ext.eq_ignore_ascii_case(e))
}

#[inline]
pub(super) fn gitattributes_mentions_astextplain_or_macro(buf: &[u8]) -> bool {
    buf.split(|&b| b == b'\n').any(|raw| {
        let t = trim_git_attr_blank(raw);
        if t.is_empty() || t.starts_with(b"#") {
            return false;
        }
        let quoted_macro = t.strip_prefix(b"\"").is_some_and(|aq| {
            unquote_gitattr_pattern(aq).is_none_or(|(unq, _)| unq.starts_with(b"[attr]"))
        });
        quoted_macro
            || t.starts_with(b"[attr]")
            || t.windows(11).any(|w| w.eq_ignore_ascii_case(b"astextplain"))
    })
}

pub(super) fn gitattributes_has_custom_astextplain_or_macro(buf: &[u8]) -> bool {
    buf.split(|&b| b == b'\n').any(|raw| {
        let t = trim_git_attr_blank(raw);
        if t.is_empty() || t.starts_with(b"#") {
            return false;
        }
        if t.starts_with(b"[attr]") || t.starts_with(b"\"") {
            return true;
        }
        if !t.windows(11).any(|w| w.eq_ignore_ascii_case(b"astextplain")) {
            return false;
        }
        let Some(ws) = t.iter().position(|&b| is_git_attr_blank(b)) else {
            return true;
        };
        let (pat, attrs) = (&t[..ws], &t[ws..]);
        if attrs.windows(6).any(|w| w == b"[attr]") {
            return true;
        }
        !pat.strip_prefix(b"*.").is_some_and(|ext| {
            !ext.iter().any(|b| matches!(b, b'.' | b'/' | b'\\' | b'*' | b'?' | b'['))
                && is_default_astextplain_ext(ext)
        })
    })
}

#[inline]
fn path_has_astextplain_ext(path: &[u8]) -> bool {
    path.iter()
        .rposition(|&b| b == b'.')
        .is_some_and(|dot| is_default_astextplain_ext(&path[dot + 1..]))
}

#[inline]
pub(super) fn path_touches_heavy_dir(path: &[u8]) -> bool {
    path.split(|&b| b == b'/').rev().skip(1).any(|seg| {
        seg.eq_ignore_ascii_case(b"node_modules")
            || seg.eq_ignore_ascii_case(b"target")
            || seg.eq_ignore_ascii_case(b".venv")
    })
}

enum ChangeBytes {
    Bytes(Arc<Vec<u8>>),
    Oversize,
    Missing,
}

fn read_change_bytes(odb: &GitOdb, mode: u32, oid: &Oid20) -> ChangeBytes {
    if is_gitlink_mode(mode) {
        let mut s = Vec::with_capacity(59);
        s.extend_from_slice(b"Subproject commit ");
        s.extend_from_slice(&format_hex_oid(oid));
        s.push(b'\n');
        return ChangeBytes::Bytes(Arc::new(s));
    }
    match odb.read_object_bounded(oid, MAX_INDEXED_BLOB_BYTES) {
        ReadObjOutcome::Data(ObjKind::Blob, buf) => ChangeBytes::Bytes(buf),
        ReadObjOutcome::Oversize => ChangeBytes::Oversize,
        ReadObjOutcome::Data(_, _) | ReadObjOutcome::Missing => ChangeBytes::Missing,
    }
}

#[inline]
fn load_blob_or_sat(
    odb: &GitOdb,
    mode: u32,
    oid: &Oid20,
    content_sat: &mut bool,
) -> Option<Option<Arc<Vec<u8>>>> {
    match read_change_bytes(odb, mode, oid) {
        ChangeBytes::Bytes(b) => Some(Some(b)),
        ChangeBytes::Oversize => {
            *content_sat = true;
            Some(None)
        }
        ChangeBytes::Missing => None,
    }
}

/// Zero-allocation O(N) 32-byte-chunked `xdl_trim_ends` + 1 junction line on each side.
fn trimmed_junction_regions<'a>(a: &'a [u8], b: &'a [u8]) -> (&'a [u8], &'a [u8]) {
    let (mut lcp, max_pref) = (0usize, a.len().min(b.len()));
    while lcp + 32 <= max_pref && a[lcp..lcp + 32] == b[lcp..lcp + 32] {
        lcp += 32;
    }
    while lcp < max_pref && a[lcp] == b[lcp] {
        lcp += 1;
    }
    let (pref_end, keep_start) = match a[..lcp].iter().rposition(|&c| c == b'\n') {
        None => (0, 0),
        Some(nl) => (nl + 1, a[..nl].iter().rposition(|&c| c == b'\n').map_or(0, |p| p + 1)),
    };

    let (rem_a, rem_b) = (&a[pref_end..], &b[pref_end..]);
    let (mut lcs, max_suf, la, lb) =
        (0usize, rem_a.len().min(rem_b.len()), rem_a.len(), rem_b.len());
    while lcs + 32 <= max_suf && rem_a[la - lcs - 32..la - lcs] == rem_b[lb - lcs - 32..lb - lcs] {
        lcs += 32;
    }
    while lcs < max_suf && rem_a[la - 1 - lcs] == rem_b[lb - 1 - lcs] {
        lcs += 1;
    }

    let line_start = |r: &[u8], tail: usize| r.len() == tail || r[r.len() - tail - 1] == b'\n';
    let q_bytes = if lcs > 0 && line_start(rem_a, lcs) && line_start(rem_b, lcs) {
        lcs
    } else if lcs > 1 {
        let suf = &rem_a[la - lcs..];
        suf.iter()
            .position(|&c| c == b'\n')
            .filter(|&nl| nl + 1 < suf.len())
            .map_or(0, |nl| suf.len() - nl - 1)
    } else {
        0
    };
    let trim_tail = if q_bytes > 0 {
        let ms = &rem_a[la - q_bytes..];
        q_bytes - ms.iter().position(|&c| c == b'\n').map_or(ms.len(), |nl| nl + 1)
    } else {
        0
    };
    let cut = |buf: &'a [u8]| -> &'a [u8] {
        let end = buf.len().saturating_sub(trim_tail);
        if buf.is_empty() || keep_start >= end { &[] } else { &buf[keep_start..end] }
    };
    (cut(a), cut(b))
}

pub(super) fn build_single_commit_resilient(
    odb: &GitOdb,
    oid: Oid20,
    allow_missing_objects: bool,
) -> Option<BuiltCommit> {
    if let Some(bc) = build_single_commit(odb, oid) {
        return Some(bc);
    }
    if !allow_missing_objects {
        return None;
    }
    let meta = odb.read_commit_meta_only(&oid)?;
    let base = if meta.p1.is_some() || meta.extra_parents { COMMIT_FLAG_MERGE } else { 0 };
    Some(BuiltCommit::from_meta(oid, &meta, base | SAT_HEAVY_FLAGS, SAT_REPO_FLAGS, Vec::new()))
}

fn build_single_commit(odb: &GitOdb, oid: Oid20) -> Option<BuiltCommit> {
    let (meta, parent_tree) = odb.read_commit_full(&oid)?;
    let is_merge = meta.p1.is_some() || meta.extra_parents;
    let mut flags: u16 = if is_merge { COMMIT_FLAG_MERGE } else { 0 };
    let sat_commit =
        |fl: u16, rf: u32| Some(BuiltCommit::from_meta(oid, &meta, fl, rf, Vec::new()));

    let mut changes: Vec<PathFileChange> = Vec::new();
    match odb.diff_trees_with_paths_checked(
        parent_tree.as_ref(),
        Some(&meta.tree),
        MAX_CHANGED_FILES_PER_COMMIT,
        &mut changes,
    ) {
        TreeDiffOutcome::MissingObject => return None,
        TreeDiffOutcome::Saturated => return sat_commit(flags | SAT_HEAVY_FLAGS, SAT_REPO_FLAGS),
        TreeDiffOutcome::Ok => {}
    }

    let (mut num_added, mut num_modified) = (0usize, 0usize);
    let (mut total_add, mut total_del, mut total_mod) = (0usize, 0usize, 0usize);
    let (mut raw_has_add, mut raw_has_del, mut raw_has_mod, mut raw_has_type) =
        (false, false, false, false);
    let mut repo_flag_bits = 0u32;
    let (mut add_keys, mut del_keys) = (Vec::new(), Vec::new());
    let inspect_gitattr = |mode: u32, blob_oid: &Oid20, path: &[u8], rbits: &mut u32| {
        if is_gitattributes_path(path) {
            if (mode & 0o170000) == 0o120000 {
                *rbits |= REPO_FLAG_WARN_GITATTR | REPO_FLAG_MAY_NEED_ASTEXTPLAIN;
                return;
            }
            *rbits |= match read_change_bytes(odb, mode, blob_oid) {
                ChangeBytes::Bytes(b) => {
                    let w = gitattributes_has_warn_syntax(
                        &b,
                        !path.eq_ignore_ascii_case(b".gitattributes"),
                    );
                    let a = gitattributes_mentions_astextplain_or_macro(&b);
                    (if w { REPO_FLAG_WARN_GITATTR } else { 0 })
                        | (if a { REPO_FLAG_MAY_NEED_ASTEXTPLAIN } else { 0 })
                }
                ChangeBytes::Oversize | ChangeBytes::Missing => {
                    REPO_FLAG_WARN_GITATTR | REPO_FLAG_MAY_NEED_ASTEXTPLAIN
                }
            };
        }
    };
    for pc in &changes {
        if path_has_astextplain_ext(&pc.path) {
            repo_flag_bits |= REPO_FLAG_MAY_NEED_ASTEXTPLAIN;
        }
        if path_touches_heavy_dir(&pc.path) {
            repo_flag_bits |= REPO_FLAG_TOUCHES_HEAVY_DIR;
        }
        match pc.change {
            FileChange::Added { mode, new_oid } => {
                (raw_has_add, total_add) = (true, total_add + 1);
                if is_gitlink_mode(mode) {
                    repo_flag_bits |= REPO_FLAG_HAS_GITLINKS;
                } else {
                    num_added += 1;
                    add_keys.push(((mode & 0o170000) as u16, new_oid));
                }
                inspect_gitattr(mode, &new_oid, &pc.path, &mut repo_flag_bits);
            }
            FileChange::Deleted { mode, old_oid } => {
                (raw_has_del, total_del) = (true, total_del + 1);
                if is_gitlink_mode(mode) {
                    repo_flag_bits |= REPO_FLAG_HAS_GITLINKS;
                } else {
                    del_keys.push(((mode & 0o170000) as u16, old_oid));
                }
            }
            FileChange::Modified { old_mode, new_mode, old_oid, new_oid } => {
                if is_gitlink_mode(old_mode) || is_gitlink_mode(new_mode) {
                    repo_flag_bits |= REPO_FLAG_HAS_GITLINKS;
                }
                if is_gitlink_mode(old_mode) != is_gitlink_mode(new_mode) {
                    (raw_has_type, raw_has_add, raw_has_del) = (true, true, true);
                    (total_del, total_add) = (total_del + 1, total_add + 1);
                } else if (old_mode & 0o170000) != (new_mode & 0o170000) {
                    (raw_has_type, total_del, total_add) = (true, total_del + 1, total_add + 1);
                } else {
                    total_mod += 1;
                    raw_has_mod |=
                        old_oid != new_oid || canon_git_mode(old_mode) != canon_git_mode(new_mode);
                }
                num_modified += usize::from(!is_gitlink_mode(new_mode));
                inspect_gitattr(new_mode, &new_oid, &pc.path, &mut repo_flag_bits);
            }
        }
    }
    if total_add >= 1 && (total_del + total_mod) >= 1 {
        add_keys.sort_unstable();
        del_keys.sort_unstable();
        let (mut ia, mut id, mut exact_pairs) = (0usize, 0usize, 0usize);
        while ia < add_keys.len() && id < del_keys.len() {
            match add_keys[ia].cmp(&del_keys[id]) {
                Ordering::Less => ia += 1,
                Ordering::Greater => id += 1,
                Ordering::Equal => (exact_pairs, ia, id) = (exact_pairs + 1, ia + 1, id + 1),
            }
        }
        let (unmatched_add, unmatched_del) = (total_add - exact_pairs, total_del - exact_pairs);
        let max_ren =
            unmatched_add.saturating_mul(total_del).max(unmatched_del.saturating_mul(total_add));
        if max_ren >= 1 {
            flags |= COMMIT_FLAG_HAS_RENAMES
                | if max_ren > 160_000 { COMMIT_FLAG_RENAME_HEAVY } else { 0 };
        }
        let cp_pairs = unmatched_add.saturating_mul(total_del.saturating_add(total_mod));
        if cp_pairs >= 1 {
            flags |= COMMIT_FLAG_HAS_COPIES
                | if cp_pairs > 160_000 { COMMIT_FLAG_COPY_HEAVY } else { 0 };
        }
    }

    let meta_text = match odb.read_commit_meta_text(&oid) {
        CommitMetaText::Ok { text, custom_encoding } => {
            flags |= if custom_encoding { COMMIT_FLAG_META_SAT } else { 0 };
            text
        }
        CommitMetaText::Saturated => return sat_commit(flags | SAT_HEAVY_FLAGS, repo_flag_bits),
        CommitMetaText::Missing => return None,
    };
    if is_merge && meta.extra_parents {
        return sat_commit(flags | COMMIT_FLAG_SATURATED, repo_flag_bits);
    }

    let has_added = !is_merge && num_added > 0;
    let mut added_sizes: Vec<usize> = Vec::new();
    if has_added && num_modified > 0 {
        for pc in &changes {
            if let FileChange::Added { mode, new_oid } = pc.change
                && !is_gitlink_mode(mode)
            {
                if (mode & 0o170000) != 0o120000
                    && let Some(sz) = odb.read_blob_size(&new_oid, MAX_INDEXED_BLOB_BYTES)
                {
                    added_sizes.push(sz);
                } else if let Some(b) = load_blob_or_sat(odb, mode, &new_oid, &mut false)? {
                    added_sizes.push(b.len());
                }
            }
        }
    }

    TLS_COLLECTOR.with(|cell| {
        let mut col = cell.borrow_mut();
        col.clear();
        col.add_commit_meta_text(&meta_text);
        if !is_merge {
            for (cond, kind) in [
                (raw_has_add, DIFF_META_KIND_ADD),
                (raw_has_del, DIFF_META_KIND_DEL),
                (raw_has_add && raw_has_del, DIFF_META_KIND_RENAME),
                (raw_has_mod, DIFF_META_KIND_MOD),
                (raw_has_type, DIFF_META_KIND_TYPE),
            ] {
                if cond {
                    col.insert_all(diff_meta_kind_grams4(kind));
                }
            }
        }
        for pc in &changes {
            col.add_changed_path(&pc.path);
            if !is_merge {
                let (add_m, del_m) = match pc.change {
                    FileChange::Added { .. } => (true, false),
                    FileChange::Deleted { .. } => (false, true),
                    FileChange::Modified { old_mode, new_mode, .. } => {
                        let g = is_gitlink_mode(old_mode) != is_gitlink_mode(new_mode);
                        (g, g)
                    }
                };
                if add_m {
                    col.add_diff_meta_path(DIFF_META_PATH_ADD, DIFF_META_DIR_ADD, &pc.path);
                }
                if del_m {
                    col.add_diff_meta_path(DIFF_META_PATH_DEL, DIFF_META_DIR_DEL, &pc.path);
                }
            }
        }
        let meta_icase = col.icase_fold;
        col.mark_structural();
        let (mut content_bytes, mut content_sat) = (0usize, false);

        if is_merge {
            if !changes.is_empty()
                && let Some(p1_oid) = meta.p1
            {
                let p1_tree = odb.read_tree_oid_fast(&p1_oid)?;
                for pc in &changes {
                    if content_sat {
                        break;
                    }
                    let (new_mode, new_oid) = match pc.change {
                        FileChange::Added { mode, new_oid } => (mode, new_oid),
                        FileChange::Modified { new_mode, new_oid, .. } => (new_mode, new_oid),
                        FileChange::Deleted { .. } => continue,
                    };
                    let comps: Vec<&[u8]> =
                        pc.path.split(|&b| b == b'/').filter(|s| !s.is_empty()).collect();
                    let same_as_p1 = odb
                        .lookup_tree_path_entry(&p1_tree, &comps, false)?
                        .is_some_and(|(p1_m, p1_b)| {
                            canon_git_mode(p1_m) == canon_git_mode(new_mode) && p1_b == new_oid
                        });
                    if !same_as_p1
                        && let Some(b) =
                            load_blob_or_sat(odb, new_mode, &new_oid, &mut content_sat)?
                    {
                        content_bytes = content_bytes.saturating_add(b.len());
                        if content_bytes > MAX_MERGE_CONTENT_BYTES {
                            content_sat = true;
                        } else if is_binary_blob(&b) {
                            col.add_binary_ascii_g4(&b);
                        } else {
                            col.add_junction_region(&b);
                        }
                    }
                }
            }
        } else {
            let mut next_density_check = 16 * 1024 * 1024usize;
            let may_copy_size =
                |len: usize| has_added && added_sizes.iter().any(|&n| 2 * n.min(len) >= n.max(len));
            for pc in &changes {
                if content_sat {
                    break;
                }
                if content_bytes >= next_density_check {
                    if col.is_overdense() {
                        content_sat = true;
                        break;
                    }
                    next_density_check = content_bytes.saturating_add(16 * 1024 * 1024);
                }
                match pc.change {
                    FileChange::Added { mode, new_oid }
                    | FileChange::Deleted { mode, old_oid: new_oid } => {
                        if let Some(b) = load_blob_or_sat(odb, mode, &new_oid, &mut content_sat)? {
                            col.ingest_blobs(&[&b], &mut content_bytes, &mut content_sat);
                        }
                    }
                    FileChange::Modified { old_mode, new_mode, old_oid, new_oid } => {
                        let same_gl = is_gitlink_mode(old_mode) == is_gitlink_mode(new_mode);
                        if old_oid == new_oid && same_gl {
                            if has_added
                                && let Some(a) =
                                    load_blob_or_sat(odb, old_mode, &old_oid, &mut content_sat)?
                                && may_copy_size(a.len())
                            {
                                content_bytes = content_bytes.saturating_add(a.len());
                                if content_bytes > MAX_COMMIT_CONTENT_BYTES {
                                    content_sat = true;
                                } else if !content_sat {
                                    flags |= COMMIT_FLAG_MOD_COPY_SRC;
                                    col.add_copy_source_blob(&a);
                                }
                            }
                            continue;
                        }
                        let Some(a) = load_blob_or_sat(odb, old_mode, &old_oid, &mut content_sat)?
                        else {
                            continue;
                        };
                        let Some(b) = load_blob_or_sat(odb, new_mode, &new_oid, &mut content_sat)?
                        else {
                            continue;
                        };
                        let copy_pair = may_copy_size(a.len());
                        if !same_gl {
                            col.ingest_blobs(&[&a, &b], &mut content_bytes, &mut content_sat);
                        } else {
                            let (ra, rb) = trimmed_junction_regions(&a, &b);
                            let r_len =
                                if copy_pair { a.len() + rb.len() } else { ra.len() + rb.len() };
                            content_bytes = content_bytes.saturating_add(r_len);
                            if content_bytes > MAX_COMMIT_CONTENT_BYTES {
                                content_sat = true;
                            } else if !content_sat {
                                if copy_pair {
                                    flags |= COMMIT_FLAG_MOD_COPY_SRC;
                                    col.add_copy_source_blob(&a);
                                }
                                if is_binary_blob(&a) || is_binary_blob(&b) {
                                    col.add_binary_ascii_g4(ra);
                                    col.add_binary_ascii_g4(rb);
                                } else {
                                    let ok = TLS_LINEDIFF
                                        .with(|ld| ld.borrow_mut().process(ra, rb, &mut col));
                                    if !ok {
                                        (col.short_skip, col.diff_line_skip) = (true, true);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let (out_flags, words) = col.finalize(flags, meta_icase, content_sat, !is_merge);
        Some(BuiltCommit::from_meta(oid, &meta, out_flags, repo_flag_bits, words))
    })
}
