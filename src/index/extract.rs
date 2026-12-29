//! Per-commit 7-domain gram extractor (`GramCollector`, `LineDiff`, `trimmed_junction_regions`,
//! and `build_single_commit_resilient`).

use std::{cell::RefCell, cmp::Ordering, sync::Arc};

use crate::{
    auth::fast_hash64,
    needle::{
        DIFF_META_DIR_ADD, DIFF_META_DIR_DEL, DIFF_META_KIND_ADD, DIFF_META_KIND_DEL,
        DIFF_META_KIND_MOD, DIFF_META_KIND_RENAME, DIFF_META_KIND_TYPE, DIFF_META_PATH_ADD,
        DIFF_META_PATH_DEL, DOM_JUNCTION_G4, DOM_LINE_G2, DOM_LINE_G3, DOM_META_G3, DOM_PATH_DIR,
        DOM_PATH_FILE, TaggedGram, diff_meta_kind_grams4, diff_meta_path_grams4, tag_gram,
    },
    odb::{
        CommitMetaText, FileChange, GitOdb, ObjKind, Oid20, PathFileChange, ReadObjOutcome,
        TreeDiffOutcome, canon_git_mode, clear_tls_cache, format_hex_oid, is_gitlink_mode,
    },
};

use super::{
    COMMIT_FLAG_CONTENT_SAT, COMMIT_FLAG_COPY_HEAVY, COMMIT_FLAG_HAS_COPIES,
    COMMIT_FLAG_HAS_RENAMES, COMMIT_FLAG_ICASE_FOLD, COMMIT_FLAG_MERGE, COMMIT_FLAG_RENAME_HEAVY,
    COMMIT_FLAG_SATURATED, COMMIT_FLAG_SHORT_SKIP, FAST_DEDUP_LIMIT, MAX_BLOOM_WORDS,
    MAX_CHANGED_FILES_PER_COMMIT, MAX_COMMIT_CONTENT_BYTES, MAX_INDEXED_BLOB_BYTES,
    MAX_MERGE_CONTENT_BYTES, REPO_FLAG_HAS_GITLINKS, REPO_FLAG_MAY_NEED_ASTEXTPLAIN,
    REPO_FLAG_WARN_GITATTR, SHORT_GRAM_BYTE_BUDGET,
    probe::{SHORT_DUAL_BIT, compile_query_gram, path_payloads4},
};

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

const DEDUP_CAP: usize = 32_768;
const DEDUP_MASK: usize = DEDUP_CAP - 1;
const LOWER_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = if i >= 65 && i <= 90 {
            (i as u8) + 32
        } else {
            i as u8
        };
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
    short_bytes: usize,
    short_skip: bool,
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
        if self.in_overflow {
            self.overflow_bloom.fill(0);
        }
        self.structural_len = None;
        self.structural_spilled = None;
        self.in_overflow = false;
        self.icase_fold = false;
        self.short_bytes = 0;
        self.short_skip = false;
    }

    #[inline]
    fn set_overflow_gram(bloom: &mut [u64], g: TaggedGram) {
        let qg = compile_query_gram(g);
        bloom[((qg.h32 * (MAX_BLOOM_WORDS as u64)) >> 32) as usize] |= qg.mask;
        let dom = (g >> 32) as u8;
        if dom == DOM_LINE_G2 || dom == DOM_LINE_G3 {
            let qg2 = compile_query_gram(g | SHORT_DUAL_BIT);
            bloom[((qg2.h32 * (MAX_BLOOM_WORDS as u64)) >> 32) as usize] |= qg2.mask;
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
            Self::set_overflow_gram(&mut self.overflow_bloom, ug);
        }
        self.unique.clear();
        self.in_overflow = true;
    }

    #[inline(always)]
    fn insert(&mut self, g: TaggedGram) {
        if self.in_overflow {
            Self::set_overflow_gram(&mut self.overflow_bloom, g);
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
        if !self.in_overflow {
            return false;
        }
        let ones: usize = self
            .overflow_bloom
            .iter()
            .map(|w| w.count_ones() as usize)
            .sum();
        ones > self.overflow_bloom.len() * 42
    }

    fn words_from_grams(grams: &[TaggedGram]) -> Vec<u64> {
        if grams.is_empty() {
            return Vec::new();
        }
        let short_extra = grams
            .iter()
            .filter(|&&g| {
                let d = (g >> 32) as u8;
                d == DOM_LINE_G2 || d == DOM_LINE_G3
            })
            .count();
        let n_words = ((grams.len() + short_extra) * 4)
            .div_ceil(64)
            .clamp(1, MAX_BLOOM_WORDS);
        let mut words = vec![0u64; n_words];
        let nw = n_words as u64;
        for &g in grams {
            let qg = compile_query_gram(g);
            words[((qg.h32 * nw) >> 32) as usize] |= qg.mask;
            let dom = (g >> 32) as u8;
            if dom == DOM_LINE_G2 || dom == DOM_LINE_G3 {
                let qg2 = compile_query_gram(g | SHORT_DUAL_BIT);
                words[((qg2.h32 * nw) >> 32) as usize] |= qg2.mask;
            }
        }
        words
    }

    fn fold_bloom_in_place(words: &mut [u64]) -> usize {
        let mut active_len = words.len();
        while active_len >= 2 {
            let half = active_len / 2;
            let ones: usize = (0..half)
                .map(|k| (words[2 * k] | words[2 * k + 1]).count_ones() as usize)
                .sum();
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
            self.structural_len = None;
            self.structural_spilled = None;
        } else if self.in_overflow {
            self.structural_spilled = Some(StructuralSnap::Bloom(self.overflow_bloom.clone()));
        } else {
            self.structural_len = Some(self.unique.len());
        }
    }

    fn finish_structural_words(&mut self) -> Option<Vec<u64>> {
        if let Some(snap) = self.structural_spilled.take() {
            Some(snap.into_words())
        } else {
            self.structural_len
                .take()
                .map(|slen| Self::words_from_grams(&self.unique[..slen]))
        }
    }

    fn finish_words(&mut self) -> Vec<u64> {
        if self.in_overflow {
            let active_len = Self::fold_bloom_in_place(&mut self.overflow_bloom);
            return self.overflow_bloom[..active_len].to_vec();
        }
        Self::words_from_grams(&self.unique)
    }

    fn add_changed_path(&mut self, path: &[u8]) {
        if path.is_empty() {
            return;
        }
        for p in path_payloads4(path) {
            self.insert(tag_gram(DOM_PATH_FILE, p));
        }
        for (i, &b) in path.iter().enumerate() {
            if b == b'/' && i > 0 {
                for p in path_payloads4(&path[..i]) {
                    self.insert(tag_gram(DOM_PATH_DIR, p));
                }
            }
        }
    }

    fn add_diff_meta_kind(&mut self, kind: u8) {
        for g in diff_meta_kind_grams4(kind) {
            self.insert(g);
        }
    }

    fn add_diff_meta_path(&mut self, file_kind: u8, dir_kind: u8, path: &[u8]) {
        if path.is_empty() {
            return;
        }
        for g in diff_meta_path_grams4(file_kind, path) {
            self.insert(g);
        }
        for (i, &b) in path.iter().enumerate() {
            if b == b'/' && i > 0 {
                for g in diff_meta_path_grams4(dir_kind, &path[..i]) {
                    self.insert(g);
                }
            }
        }
    }

    fn add_junction_region(&mut self, region: &[u8]) {
        if region.is_empty() {
            return;
        }
        self.icase_fold |= !self.icase_fold && contains_non_ascii_icase_fold(region);
        let tail_nl = *region.last().unwrap() != b'\n';
        if region.len() + 1 + usize::from(tail_nl) < 4 {
            return;
        }
        let mut g: u32 = (b'\n' as u32) << 24;
        let tail = *b"\n";
        let mut seen = 1usize;
        for part in [region, if tail_nl { &tail[..] } else { &[][..] }] {
            for &b in part {
                g = (g >> 8) | ((LOWER_LUT[b as usize] as u32) << 24);
                seen += 1;
                if seen >= 4 {
                    self.insert(tag_gram(DOM_JUNCTION_G4, g));
                }
            }
        }
    }

    fn add_changed_line(&mut self, raw_line: &[u8]) {
        let line = raw_line.strip_suffix(b"\n").unwrap_or(raw_line);
        if self.short_skip || line.len() < 2 {
            return;
        }
        self.short_bytes = self.short_bytes.saturating_add(line.len());
        if self.short_bytes > SHORT_GRAM_BYTE_BUDGET {
            self.short_skip = true;
            return;
        }
        let b0 = LOWER_LUT[line[0] as usize];
        let mut b1 = LOWER_LUT[line[1] as usize];
        self.insert(tag_gram(DOM_LINE_G2, (b0 as u32) | ((b1 as u32) << 8)));
        if line.len() == 2 {
            return;
        }
        let mut b2 = LOWER_LUT[line[2] as usize];
        self.insert(tag_gram(DOM_LINE_G2, (b1 as u32) | ((b2 as u32) << 8)));
        self.insert(tag_gram(
            DOM_LINE_G3,
            (b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16),
        ));
        for &raw_b in &line[3..] {
            let b3 = LOWER_LUT[raw_b as usize];
            self.insert(tag_gram(DOM_LINE_G2, (b2 as u32) | ((b3 as u32) << 8)));
            self.insert(tag_gram(
                DOM_LINE_G3,
                (b1 as u32) | ((b2 as u32) << 8) | ((b3 as u32) << 16),
            ));
            b1 = b2;
            b2 = b3;
        }
    }

    fn add_whole_blob_lines(&mut self, blob: &[u8]) {
        if self.short_skip {
            return;
        }
        if blob.len() > SHORT_GRAM_BYTE_BUDGET {
            self.short_skip = true;
            return;
        }
        for line in blob.split_inclusive(|&c| c == b'\n') {
            self.add_changed_line(line);
            if self.short_skip {
                break;
            }
        }
    }

    fn ingest_whole_blob(
        &mut self,
        blob: &[u8],
        content_bytes: &mut usize,
        content_sat: &mut bool,
    ) {
        *content_bytes = content_bytes.saturating_add(blob.len());
        if *content_bytes > MAX_COMMIT_CONTENT_BYTES {
            *content_sat = true;
        } else if !*content_sat {
            self.add_junction_region(blob);
            self.add_whole_blob_lines(blob);
        }
    }

    fn add_commit_meta_text(&mut self, meta: &[u8]) {
        if !self.icase_fold && contains_non_ascii_icase_fold(meta) {
            self.icase_fold = true;
        }
        for seg in meta.split(|&c| c == 0) {
            if seg.len() < 3 {
                continue;
            }
            let mut b0 = LOWER_LUT[seg[0] as usize] as u32;
            let mut b1 = LOWER_LUT[seg[1] as usize] as u32;
            for &raw_b in &seg[2..] {
                let b2 = LOWER_LUT[raw_b as usize] as u32;
                self.insert(tag_gram(DOM_META_G3, b0 | (b1 << 8) | (b2 << 16)));
                b0 = b1;
                b1 = b2;
            }
        }
    }
}

#[derive(Default)]
struct LineDiff {
    tab: Vec<(u64, u32, u32)>,
    epoch: u32,
    net: Vec<(i32, u32, u32)>,
}

impl LineDiff {
    fn emit_changed<'x>(
        &mut self,
        a: &'x [u8],
        b: &'x [u8],
        mut emit: impl FnMut(&'x [u8]),
    ) -> bool {
        let nl = a.iter().filter(|&&c| c == b'\n').count()
            + b.iter().filter(|&&c| c == b'\n').count()
            + 2;
        if nl > 262_144 {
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
            let mut st = 0usize;
            for l in src.split_inclusive(|&c| c == b'\n') {
                let en = st + l.len();
                let (Ok(st32), Ok(en32)) = (u32::try_from(st), u32::try_from(en)) else {
                    emit(l);
                    st = en;
                    continue;
                };
                if st32 >= (1u32 << 31) {
                    emit(l);
                    st = en;
                    continue;
                }
                let h = fast_hash64(l);
                let mut i = (h as usize) & mask;
                loop {
                    let e = self.tab[i];
                    if e.1 != ep {
                        self.tab[i] = (h, ep, self.net.len() as u32);
                        self.net.push((
                            if side == 0 { 1 } else { -1 },
                            (st32 << 1) | (side as u32),
                            en32,
                        ));
                        break;
                    }
                    if e.0 == h {
                        let n = &mut self.net[e.2 as usize];
                        let orig = [a, b][(n.1 & 1) as usize];
                        if &orig[(n.1 >> 1) as usize..n.2 as usize] == l {
                            n.0 += if side == 0 { 1 } else { -1 };
                            break;
                        }
                    }
                    i = (i + 1) & mask;
                }
                st = en;
            }
        }
        for n in &self.net {
            if n.0 != 0 {
                let orig = [a, b][(n.1 & 1) as usize];
                emit(&orig[(n.1 >> 1) as usize..n.2 as usize]);
            }
        }
        true
    }
}

fn contains_non_ascii_icase_fold(buf: &[u8]) -> bool {
    if buf.is_ascii() {
        return false;
    }
    if std::str::from_utf8(buf).is_err() {
        return true;
    }
    for i in 0..buf.len().saturating_sub(1) {
        match buf[i] {
            0xC3 if buf[i + 1] == 0x9F => return true,
            0xC4 if matches!(buf[i + 1], 0xB0 | 0xB1) => return true,
            0xC5 if matches!(buf[i + 1], 0x89 | 0xBF) => return true,
            0xC7 if buf[i + 1] == 0xB0 => return true,
            0xE1 if i + 2 < buf.len()
                && buf[i + 1] == 0xBA
                && matches!(buf[i + 2], 0x96..=0x9A | 0x9E) =>
            {
                return true;
            }
            0xE2 if i + 2 < buf.len() && buf[i + 1] == 0x84 && buf[i + 2] == 0xAA => return true,
            0xEF if i + 2 < buf.len()
                && buf[i + 1] == 0xAC
                && matches!(buf[i + 2], 0x80..=0x86) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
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
fn is_gitattributes_path(path: &[u8]) -> bool {
    path == b".gitattributes" || path.ends_with(b"/.gitattributes")
}

#[inline]
fn is_valid_git_attr_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name[0] != b'-'
        && !name.starts_with(b"builtin_")
        && name
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

#[inline]
pub(super) fn gitattributes_has_warn_syntax(buf: &[u8], is_nested: bool) -> bool {
    let body = buf.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(buf);
    body.split(|&b| b == b'\n').any(|raw| {
        if raw.len() >= 2040 {
            return true;
        }
        let t = raw.trim_ascii();
        if t.is_empty() || t.starts_with(b"#") {
            return false;
        }
        if t.starts_with(b"!") || t.starts_with(b"\"!") {
            return true;
        }
        if let Some(rest) = t.strip_prefix(b"[attr]") {
            if is_nested {
                return true;
            }
            let mut toks = rest
                .split(u8::is_ascii_whitespace)
                .filter(|s| !s.is_empty());
            let Some(macro_tok) = toks.next() else {
                return true;
            };
            if !is_valid_git_attr_name(macro_tok) {
                return true;
            }
            return toks.any(|attr| {
                let core = attr
                    .strip_prefix(b"-")
                    .or_else(|| attr.strip_prefix(b"!"))
                    .unwrap_or(attr);
                let name = core.split(|&c| c == b'=').next().unwrap_or(b"");
                !is_valid_git_attr_name(name)
            });
        }
        // Skip leading pattern token (handling quoted patterns `"..."`) and validate attr tokens:
        let attrs_rest = if let Some(after_q) = t.strip_prefix(b"\"") {
            let mut i = 0usize;
            let mut end_q = None;
            while i < after_q.len() {
                if after_q[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if after_q[i] == b'"' {
                    end_q = Some(i + 1);
                    break;
                }
                i += 1;
            }
            match end_q {
                Some(pos) => &after_q[pos..],
                None => return true,
            }
        } else {
            let pat_len = t
                .iter()
                .position(u8::is_ascii_whitespace)
                .unwrap_or(t.len());
            &t[pat_len..]
        };
        attrs_rest
            .split(u8::is_ascii_whitespace)
            .filter(|s| !s.is_empty())
            .any(|attr| {
                let core = attr
                    .strip_prefix(b"-")
                    .or_else(|| attr.strip_prefix(b"!"))
                    .unwrap_or(attr);
                let name = core.split(|&c| c == b'=').next().unwrap_or(b"");
                !is_valid_git_attr_name(name)
            })
    })
}

#[inline]
pub(super) fn gitattributes_mentions_astextplain_or_macro(buf: &[u8]) -> bool {
    buf.split(|&b| b == b'\n').any(|raw| {
        let t = raw.trim_ascii();
        !t.is_empty()
            && !t.starts_with(b"#")
            && (t.starts_with(b"[attr]")
                || t.windows(11)
                    .any(|w| w.eq_ignore_ascii_case(b"astextplain")))
    })
}

#[inline]
fn path_has_astextplain_ext(path: &[u8]) -> bool {
    let Some(dot) = path.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    let ext = &path[dot + 1..];
    ext.eq_ignore_ascii_case(b"doc")
        || ext.eq_ignore_ascii_case(b"docx")
        || ext.eq_ignore_ascii_case(b"dot")
        || ext.eq_ignore_ascii_case(b"pdf")
        || ext.eq_ignore_ascii_case(b"rtf")
}

enum ChangeBytes {
    Bytes(Arc<Vec<u8>>),
    Oversize,
    Missing,
}

fn read_change_bytes(odb: &GitOdb, mode: u32, oid: &Oid20) -> ChangeBytes {
    if is_gitlink_mode(mode) {
        let hex = format_hex_oid(oid);
        let mut s = Vec::with_capacity(59);
        s.extend_from_slice(b"Subproject commit ");
        s.extend_from_slice(&hex);
        s.push(b'\n');
        return ChangeBytes::Bytes(Arc::new(s));
    }
    match odb.read_object_bounded(oid, MAX_INDEXED_BLOB_BYTES) {
        ReadObjOutcome::Data(ObjKind::Blob, buf) => ChangeBytes::Bytes(buf),
        ReadObjOutcome::Oversize => ChangeBytes::Oversize,
        ReadObjOutcome::Data(_, _) | ReadObjOutcome::Missing => ChangeBytes::Missing,
    }
}

/// Zero-allocation O(N) 32-byte-chunked `xdl_trim_ends` + 1 junction line on each side.
fn trimmed_junction_regions<'a>(a: &'a [u8], b: &'a [u8]) -> (&'a [u8], &'a [u8]) {
    let mut lcp = 0usize;
    let max_pref = a.len().min(b.len());
    while lcp + 32 <= max_pref && a[lcp..lcp + 32] == b[lcp..lcp + 32] {
        lcp += 32;
    }
    while lcp < max_pref && a[lcp] == b[lcp] {
        lcp += 1;
    }
    let (pref_end, keep_start) = match a[..lcp].iter().rposition(|&c| c == b'\n') {
        None => (0usize, 0usize),
        Some(nl) => (
            nl + 1,
            a[..nl]
                .iter()
                .rposition(|&c| c == b'\n')
                .map_or(0, |p| p + 1),
        ),
    };

    let (rem_a, rem_b) = (&a[pref_end..], &b[pref_end..]);
    let mut lcs = 0usize;
    let max_suf = rem_a.len().min(rem_b.len());
    let (la, lb) = (rem_a.len(), rem_b.len());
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
        let suf = &rem_a[rem_a.len() - lcs..];
        match suf.iter().position(|&c| c == b'\n') {
            Some(nl) if nl + 1 < suf.len() => suf.len() - (nl + 1),
            _ => 0,
        }
    } else {
        0
    };

    let trim_tail = if q_bytes == 0 {
        0
    } else {
        let ms = &rem_a[rem_a.len() - q_bytes..];
        q_bytes
            - ms.iter()
                .position(|&c| c == b'\n')
                .map_or(ms.len(), |nl| nl + 1)
    };

    let cut = |buf: &'a [u8]| -> &'a [u8] {
        let end = buf.len().saturating_sub(trim_tail);
        if buf.is_empty() || keep_start >= end {
            &[]
        } else {
            &buf[keep_start..end]
        }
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
    let is_merge = meta.p1.is_some() || meta.extra_parents;
    let base_flags = if is_merge { COMMIT_FLAG_MERGE } else { 0 };
    Some(BuiltCommit {
        oid,
        flags: base_flags
            | COMMIT_FLAG_SATURATED
            | COMMIT_FLAG_RENAME_HEAVY
            | COMMIT_FLAG_HAS_RENAMES
            | COMMIT_FLAG_COPY_HEAVY
            | COMMIT_FLAG_HAS_COPIES,
        repo_flag_bits: REPO_FLAG_HAS_GITLINKS
            | REPO_FLAG_WARN_GITATTR
            | REPO_FLAG_MAY_NEED_ASTEXTPLAIN,
        p0: meta.p0,
        p1: meta.p1,
        extra_parents: meta.extra_parents,
        commit_time: meta.commit_time,
        words: Vec::new(),
    })
}

fn build_single_commit(odb: &GitOdb, oid: Oid20) -> Option<BuiltCommit> {
    let (meta, parent_tree) = odb.read_commit_full(&oid)?;
    let is_merge = meta.p1.is_some() || meta.extra_parents;
    let mut flags: u16 = if is_merge { COMMIT_FLAG_MERGE } else { 0 };

    let mut changes: Vec<PathFileChange> = Vec::new();
    match odb.diff_trees_with_paths_checked(
        parent_tree.as_ref(),
        Some(&meta.tree),
        MAX_CHANGED_FILES_PER_COMMIT,
        &mut changes,
    ) {
        TreeDiffOutcome::MissingObject => return None,
        TreeDiffOutcome::Saturated => {
            return Some(BuiltCommit {
                oid,
                flags: flags
                    | COMMIT_FLAG_SATURATED
                    | COMMIT_FLAG_RENAME_HEAVY
                    | COMMIT_FLAG_HAS_RENAMES
                    | COMMIT_FLAG_COPY_HEAVY
                    | COMMIT_FLAG_HAS_COPIES,
                repo_flag_bits: REPO_FLAG_HAS_GITLINKS
                    | REPO_FLAG_WARN_GITATTR
                    | REPO_FLAG_MAY_NEED_ASTEXTPLAIN,
                p0: meta.p0,
                p1: meta.p1,
                extra_parents: meta.extra_parents,
                commit_time: meta.commit_time,
                words: Vec::new(),
            });
        }
        TreeDiffOutcome::Ok => {}
    }

    let mut num_added = 0usize;
    let mut num_deleted = 0usize;
    let mut num_modified = 0usize;
    let mut raw_has_add = false;
    let mut raw_has_del = false;
    let mut raw_has_mod = false;
    let mut raw_has_type = false;
    let mut warn_gitattr = false;
    let mut repo_flag_bits = 0u32;
    for pc in &changes {
        if path_has_astextplain_ext(&pc.path) {
            repo_flag_bits |= REPO_FLAG_MAY_NEED_ASTEXTPLAIN;
        }
        match pc.change {
            FileChange::Added { mode, new_oid } => {
                raw_has_add = true;
                if is_gitlink_mode(mode) {
                    repo_flag_bits |= REPO_FLAG_HAS_GITLINKS;
                } else {
                    num_added += 1;
                }
                if is_gitattributes_path(&pc.path) {
                    match read_change_bytes(odb, mode, &new_oid) {
                        ChangeBytes::Bytes(b) => {
                            warn_gitattr |=
                                gitattributes_has_warn_syntax(&b, pc.path != b".gitattributes");
                            if gitattributes_mentions_astextplain_or_macro(&b) {
                                repo_flag_bits |= REPO_FLAG_MAY_NEED_ASTEXTPLAIN;
                            }
                        }
                        ChangeBytes::Oversize | ChangeBytes::Missing => {
                            repo_flag_bits |= REPO_FLAG_MAY_NEED_ASTEXTPLAIN;
                        }
                    }
                }
            }
            FileChange::Deleted { mode, .. } => {
                raw_has_del = true;
                if is_gitlink_mode(mode) {
                    repo_flag_bits |= REPO_FLAG_HAS_GITLINKS;
                } else {
                    num_deleted += 1;
                }
            }
            FileChange::Modified {
                old_mode,
                new_mode,
                old_oid,
                new_oid,
            } => {
                if is_gitlink_mode(old_mode) || is_gitlink_mode(new_mode) {
                    repo_flag_bits |= REPO_FLAG_HAS_GITLINKS;
                }
                if is_gitlink_mode(old_mode) != is_gitlink_mode(new_mode) {
                    // Git splits regular/symlink <-> gitlink (`160000`) mode transitions into
                    // `D` + `A` filepairs when rename/break detection or `--diff-filter=A/D` runs.
                    raw_has_type = true;
                    raw_has_add = true;
                    raw_has_del = true;
                } else if (old_mode & 0o170000) != (new_mode & 0o170000) {
                    raw_has_type = true;
                } else if old_oid != new_oid || canon_git_mode(old_mode) != canon_git_mode(new_mode)
                {
                    raw_has_mod = true;
                }
                if !is_gitlink_mode(new_mode) {
                    num_modified += 1;
                }
                if is_gitattributes_path(&pc.path) {
                    match read_change_bytes(odb, new_mode, &new_oid) {
                        ChangeBytes::Bytes(b) => {
                            warn_gitattr |=
                                gitattributes_has_warn_syntax(&b, pc.path != b".gitattributes");
                            if gitattributes_mentions_astextplain_or_macro(&b) {
                                repo_flag_bits |= REPO_FLAG_MAY_NEED_ASTEXTPLAIN;
                            }
                        }
                        ChangeBytes::Oversize | ChangeBytes::Missing => {
                            repo_flag_bits |= REPO_FLAG_MAY_NEED_ASTEXTPLAIN;
                        }
                    }
                }
            }
        }
    }
    if warn_gitattr {
        repo_flag_bits |= REPO_FLAG_WARN_GITATTR;
    }
    if !changes.is_empty() {
        let mut total_add = 0usize;
        let mut total_del = 0usize;
        let mut total_mod = 0usize;
        let mut add_keys = Vec::with_capacity(num_added);
        let mut del_keys = Vec::with_capacity(num_deleted);
        for pc in &changes {
            match pc.change {
                FileChange::Added { mode, new_oid } => {
                    total_add += 1;
                    if !is_gitlink_mode(mode) {
                        add_keys.push(((mode & 0o170000) as u16, new_oid));
                    }
                }
                FileChange::Deleted { mode, old_oid } => {
                    total_del += 1;
                    if !is_gitlink_mode(mode) {
                        del_keys.push(((mode & 0o170000) as u16, old_oid));
                    }
                }
                FileChange::Modified {
                    old_mode, new_mode, ..
                } => {
                    if (old_mode & 0o170000) != (new_mode & 0o170000) {
                        total_del += 1;
                        total_add += 1;
                    } else {
                        total_mod += 1;
                    }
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
                    Ordering::Equal => {
                        exact_pairs += 1;
                        ia += 1;
                        id += 1;
                    }
                }
            }
            let unmatched_add = total_add - exact_pairs;
            let unmatched_del = total_del - exact_pairs;
            let max_ren_pairs = unmatched_add
                .saturating_mul(total_del)
                .max(unmatched_del.saturating_mul(total_add));
            if max_ren_pairs >= 1 {
                flags |= COMMIT_FLAG_HAS_RENAMES;
                if max_ren_pairs > 160_000 {
                    flags |= COMMIT_FLAG_RENAME_HEAVY;
                }
            }
            let cp_pairs = unmatched_add.saturating_mul(total_del.saturating_add(total_mod));
            if cp_pairs >= 1 {
                flags |= COMMIT_FLAG_HAS_COPIES;
                if cp_pairs > 160_000 {
                    flags |= COMMIT_FLAG_COPY_HEAVY;
                }
            }
        }
    }

    let meta_text = match odb.read_commit_meta_text(&oid) {
        CommitMetaText::Ok {
            text,
            custom_encoding,
        } => {
            if custom_encoding {
                flags |= super::COMMIT_FLAG_META_SAT;
            }
            text
        }
        CommitMetaText::Saturated => {
            return Some(BuiltCommit {
                oid,
                flags: flags
                    | COMMIT_FLAG_SATURATED
                    | COMMIT_FLAG_RENAME_HEAVY
                    | COMMIT_FLAG_HAS_RENAMES
                    | COMMIT_FLAG_COPY_HEAVY
                    | COMMIT_FLAG_HAS_COPIES,
                repo_flag_bits,
                p0: meta.p0,
                p1: meta.p1,
                extra_parents: meta.extra_parents,
                commit_time: meta.commit_time,
                words: Vec::new(),
            });
        }
        CommitMetaText::Missing => return None,
    };

    if is_merge {
        if meta.extra_parents {
            return Some(BuiltCommit {
                oid,
                flags: flags | COMMIT_FLAG_SATURATED,
                repo_flag_bits,
                p0: meta.p0,
                p1: meta.p1,
                extra_parents: true,
                commit_time: meta.commit_time,
                words: Vec::new(),
            });
        }
        return TLS_COLLECTOR.with(|cell| {
            let mut col = cell.borrow_mut();
            col.clear();
            col.add_commit_meta_text(&meta_text);
            for pc in &changes {
                col.add_changed_path(&pc.path);
            }
            let meta_icase = col.icase_fold;
            col.mark_structural();
            let mut content_bytes = 0usize;
            let mut content_sat = false;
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
                        FileChange::Modified {
                            new_mode, new_oid, ..
                        } => (new_mode, new_oid),
                        FileChange::Deleted { .. } => continue,
                    };
                    let comps: Vec<&[u8]> = pc
                        .path
                        .split(|&b| b == b'/')
                        .filter(|s| !s.is_empty())
                        .collect();
                    let same_as_p1 = match odb.lookup_tree_path_entry(&p1_tree, &comps, false)? {
                        Some((p1_m, p1_b)) => {
                            canon_git_mode(p1_m) == canon_git_mode(new_mode) && p1_b == new_oid
                        }
                        None => false,
                    };
                    if !same_as_p1 {
                        match read_change_bytes(odb, new_mode, &new_oid) {
                            ChangeBytes::Bytes(b) => {
                                content_bytes = content_bytes.saturating_add(b.len());
                                if content_bytes > MAX_MERGE_CONTENT_BYTES {
                                    content_sat = true;
                                } else {
                                    col.add_junction_region(&b);
                                }
                            }
                            ChangeBytes::Oversize => content_sat = true,
                            ChangeBytes::Missing => return None,
                        }
                    }
                }
            }
            let words = if content_sat || col.is_overdense() {
                if let Some(w) = col.finish_structural_words() {
                    flags |= COMMIT_FLAG_CONTENT_SAT;
                    if meta_icase {
                        flags |= COMMIT_FLAG_ICASE_FOLD;
                    }
                    w
                } else {
                    flags |= COMMIT_FLAG_SATURATED;
                    Vec::new()
                }
            } else {
                if col.icase_fold {
                    flags |= COMMIT_FLAG_ICASE_FOLD;
                }
                col.finish_words()
            };
            Some(BuiltCommit {
                oid,
                flags,
                repo_flag_bits,
                p0: meta.p0,
                p1: meta.p1,
                extra_parents: meta.extra_parents,
                commit_time: meta.commit_time,
                words,
            })
        });
    }

    let has_added = num_added > 0;
    let has_modified = num_modified > 0;

    let mut added_sizes: Vec<usize> = Vec::new();
    if has_added && has_modified {
        for pc in &changes {
            if let FileChange::Added { mode, new_oid } = pc.change
                && !is_gitlink_mode(mode)
            {
                if (mode & 0o170000) == 0o120000 {
                    match read_change_bytes(odb, mode, &new_oid) {
                        ChangeBytes::Bytes(b) => added_sizes.push(b.len()),
                        ChangeBytes::Oversize => {}
                        ChangeBytes::Missing => return None,
                    }
                } else if let Some(sz) = odb.read_blob_size(&new_oid, MAX_INDEXED_BLOB_BYTES) {
                    added_sizes.push(sz);
                } else {
                    match read_change_bytes(odb, mode, &new_oid) {
                        ChangeBytes::Bytes(b) => added_sizes.push(b.len()),
                        ChangeBytes::Oversize => {}
                        ChangeBytes::Missing => return None,
                    }
                }
            }
        }
    }

    TLS_COLLECTOR.with(|cell| {
        let mut col = cell.borrow_mut();
        col.clear();
        col.add_commit_meta_text(&meta_text);
        if raw_has_add {
            col.add_diff_meta_kind(DIFF_META_KIND_ADD);
        }
        if raw_has_del {
            col.add_diff_meta_kind(DIFF_META_KIND_DEL);
        }
        if raw_has_add && raw_has_del {
            col.add_diff_meta_kind(DIFF_META_KIND_RENAME);
        }
        if raw_has_mod {
            col.add_diff_meta_kind(DIFF_META_KIND_MOD);
        }
        if raw_has_type {
            col.add_diff_meta_kind(DIFF_META_KIND_TYPE);
        }
        for pc in &changes {
            col.add_changed_path(&pc.path);
            match pc.change {
                FileChange::Added { .. } => {
                    col.add_diff_meta_path(DIFF_META_PATH_ADD, DIFF_META_DIR_ADD, &pc.path);
                }
                FileChange::Deleted { .. } => {
                    col.add_diff_meta_path(DIFF_META_PATH_DEL, DIFF_META_DIR_DEL, &pc.path);
                }
                FileChange::Modified {
                    old_mode, new_mode, ..
                } => {
                    if is_gitlink_mode(old_mode) != is_gitlink_mode(new_mode) {
                        col.add_diff_meta_path(DIFF_META_PATH_ADD, DIFF_META_DIR_ADD, &pc.path);
                        col.add_diff_meta_path(DIFF_META_PATH_DEL, DIFF_META_DIR_DEL, &pc.path);
                    }
                }
            }
        }
        let meta_icase = col.icase_fold;
        col.mark_structural();
        let mut content_bytes = 0usize;
        let mut next_density_check = 16 * 1024 * 1024usize;
        let mut content_sat = false;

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
                FileChange::Added { mode, new_oid } => match read_change_bytes(odb, mode, &new_oid)
                {
                    ChangeBytes::Bytes(b) => {
                        col.ingest_whole_blob(&b, &mut content_bytes, &mut content_sat);
                    }
                    ChangeBytes::Oversize => content_sat = true,
                    ChangeBytes::Missing => return None,
                },
                FileChange::Deleted { mode, old_oid } => {
                    match read_change_bytes(odb, mode, &old_oid) {
                        ChangeBytes::Bytes(b) => {
                            col.ingest_whole_blob(&b, &mut content_bytes, &mut content_sat);
                        }
                        ChangeBytes::Oversize => content_sat = true,
                        ChangeBytes::Missing => return None,
                    }
                }
                FileChange::Modified {
                    old_mode,
                    new_mode,
                    old_oid,
                    new_oid,
                } => {
                    if old_oid == new_oid && is_gitlink_mode(old_mode) == is_gitlink_mode(new_mode)
                    {
                        if has_added {
                            match read_change_bytes(odb, old_mode, &old_oid) {
                                ChangeBytes::Bytes(a) => {
                                    if added_sizes
                                        .iter()
                                        .any(|&n| 2 * n.min(a.len()) >= n.max(a.len()))
                                    {
                                        col.ingest_whole_blob(
                                            &a,
                                            &mut content_bytes,
                                            &mut content_sat,
                                        );
                                    }
                                }
                                ChangeBytes::Oversize => content_sat = true,
                                ChangeBytes::Missing => return None,
                            }
                        }
                        continue;
                    }
                    let a = match read_change_bytes(odb, old_mode, &old_oid) {
                        ChangeBytes::Bytes(x) => x,
                        ChangeBytes::Oversize => {
                            content_sat = true;
                            continue;
                        }
                        ChangeBytes::Missing => return None,
                    };
                    let b = match read_change_bytes(odb, new_mode, &new_oid) {
                        ChangeBytes::Bytes(x) => x,
                        ChangeBytes::Oversize => {
                            content_sat = true;
                            continue;
                        }
                        ChangeBytes::Missing => return None,
                    };
                    if content_sat {
                        continue;
                    }
                    if is_gitlink_mode(old_mode) != is_gitlink_mode(new_mode) {
                        content_bytes = content_bytes.saturating_add(a.len() + b.len());
                        if content_bytes > MAX_COMMIT_CONTENT_BYTES {
                            content_sat = true;
                        } else {
                            col.add_junction_region(&a);
                            col.add_junction_region(&b);
                            col.add_whole_blob_lines(&a);
                            col.add_whole_blob_lines(&b);
                        }
                    } else {
                        let (ra, rb) = trimmed_junction_regions(&a, &b);
                        let copy_pair = has_added
                            && added_sizes
                                .iter()
                                .any(|&n| 2 * n.min(a.len()) >= n.max(a.len()));
                        let region_bytes = if copy_pair {
                            a.len() + rb.len()
                        } else {
                            ra.len() + rb.len()
                        };
                        content_bytes = content_bytes.saturating_add(region_bytes);
                        if content_bytes > MAX_COMMIT_CONTENT_BYTES {
                            content_sat = true;
                        } else {
                            if copy_pair {
                                col.add_junction_region(&a);
                                col.add_whole_blob_lines(&a);
                            } else {
                                col.add_junction_region(ra);
                            }
                            col.add_junction_region(rb);
                            if !col.short_skip {
                                let ok = TLS_LINEDIFF.with(|ld| {
                                    ld.borrow_mut()
                                        .emit_changed(ra, rb, |l| col.add_changed_line(l))
                                });
                                if !ok {
                                    col.short_skip = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        if content_sat || col.is_overdense() {
            return Some(if let Some(words) = col.finish_structural_words() {
                let mut f = flags | COMMIT_FLAG_CONTENT_SAT | COMMIT_FLAG_SHORT_SKIP;
                if meta_icase {
                    f |= COMMIT_FLAG_ICASE_FOLD;
                }
                BuiltCommit {
                    oid,
                    flags: f,
                    repo_flag_bits,
                    p0: meta.p0,
                    p1: meta.p1,
                    extra_parents: meta.extra_parents,
                    commit_time: meta.commit_time,
                    words,
                }
            } else {
                BuiltCommit {
                    oid,
                    flags: flags | COMMIT_FLAG_SATURATED,
                    repo_flag_bits,
                    p0: meta.p0,
                    p1: meta.p1,
                    extra_parents: meta.extra_parents,
                    commit_time: meta.commit_time,
                    words: Vec::new(),
                }
            });
        }
        if col.icase_fold {
            flags |= COMMIT_FLAG_ICASE_FOLD;
        }
        if col.short_skip {
            flags |= COMMIT_FLAG_SHORT_SKIP;
        }
        Some(BuiltCommit {
            oid,
            flags,
            repo_flag_bits,
            p0: meta.p0,
            p1: meta.p1,
            extra_parents: meta.extra_parents,
            commit_time: meta.commit_time,
            words: col.finish_words(),
        })
    })
}
