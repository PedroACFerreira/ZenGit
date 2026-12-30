//! Sound needle-to-gram compiler (`-S` literal, `-S --pickaxe-regex`, and `-G` POSIX ERE).
//!
//! Each indexed probe carries a 4-bit domain tag in bits `32..36` (9 domains: `0..=8`) and a
//! 32-bit lowercased gram or path hash in bits `0..32`, keeping junction 4-grams (`-G` / multiline
//! `-S`), changed-line 2/3/4-grams (single-line `-S`), path/diff-meta hashes, and copy-source
//! 4-grams strictly separated.

/// Domain-tagged 36-bit Bloom item (`(domain as u64) << 32 | payload32 as u64`).
pub type TaggedGram = u64;

pub const DOM_JUNCTION_G4: u8 = 0;
pub const DOM_DIFF_LINE_G4: u8 = 1;
pub const DOM_LINE_G3: u8 = 2;
pub const DOM_LINE_G2: u8 = 3;
pub const DOM_PATH_FILE: u8 = 4;
pub const DOM_PATH_DIR: u8 = 5;
pub const DOM_META_G3: u8 = 6;
pub const DOM_DIFF_META: u8 = 7;
pub const DOM_COPY_G4: u8 = 8;

pub const DIFF_META_KIND_ADD: u8 = 1;
pub const DIFF_META_KIND_DEL: u8 = 2;
pub const DIFF_META_KIND_MOD: u8 = 3;
pub const DIFF_META_KIND_RENAME: u8 = 4;
pub const DIFF_META_KIND_TYPE: u8 = 5;

pub const DIFF_META_PATH_ADD: u8 = 0x11;
pub const DIFF_META_DIR_ADD: u8 = 0x12;
pub const DIFF_META_PATH_DEL: u8 = 0x21;
pub const DIFF_META_DIR_DEL: u8 = 0x22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaPatternMode {
    Fixed,
    Bre,
    Ere,
    Pcre,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NeedlePlan {
    /// Disjunction of `1..=8` conjunctive `TaggedGram` clauses (`len == 1` is pure `AllOf`).
    Indexed(Vec<Vec<TaggedGram>>),
    /// `< 2` bytes or unconstrained regex -> stock/single-pass `git` execution.
    Unindexed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickaxeKind {
    LiteralS,
    RegexS,
    GrepG,
}

impl PickaxeKind {
    #[inline]
    pub fn is_regex(self) -> bool {
        !matches!(self, Self::LiteralS)
    }
}

#[inline]
pub const fn tag_gram(domain: u8, payload: u32) -> TaggedGram {
    ((domain as u64) << 32) | (payload as u64)
}
#[inline]
pub const fn ascii_lower_byte(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}
#[inline]
pub const fn pack_gram4(b0: u8, b1: u8, b2: u8, b3: u8) -> u32 {
    pack_gram3(b0, b1, b2) | ((ascii_lower_byte(b3) as u32) << 24)
}
#[inline]
pub const fn pack_gram3(b0: u8, b1: u8, b2: u8) -> u32 {
    pack_gram2(b0, b1) | ((ascii_lower_byte(b2) as u32) << 16)
}
#[inline]
pub const fn pack_gram2(b0: u8, b1: u8) -> u32 {
    (ascii_lower_byte(b0) as u32) | ((ascii_lower_byte(b1) as u32) << 8)
}

#[inline]
const fn byte_freq_cost(b: u8) -> u16 {
    match ascii_lower_byte(b) {
        b' ' | b'\t' | b'\n' | b'\r' | b'_' => 32,
        b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'r' => 24,
        b'l' | b'c' | b'u' | b'd' | b'p' | b'm' => 16,
        b'.' | b'/' | b'(' | b')' | b',' | b';' | b':' | b'=' | b'-' | b'"' | b'\'' => 12,
        b'h' | b'g' | b'b' | b'f' | b'y' | b'w' | b'k' | b'v' => 6,
        b'0'..=b'9' => 3,
        b'x' | b'j' | b'q' | b'z' => 1,
        0x80..=0xff => 0,
        _ => 4,
    }
}

#[inline]
pub const fn pack_gram4_rarity_cost(p: u32) -> u16 {
    let b = p.to_le_bytes();
    let mut s =
        byte_freq_cost(b[0]) + byte_freq_cost(b[1]) + byte_freq_cost(b[2]) + byte_freq_cost(b[3]);
    if b[0] == b[1] && b[1] == b[2] {
        s += 24;
    }
    s
}

#[inline]
pub const fn gram_rarity_cost(g: TaggedGram) -> u16 {
    let p = g as u32;
    match (g >> 32) as u8 {
        DOM_LINE_G3 => {
            let b = p.to_le_bytes();
            (byte_freq_cost(b[0]) + byte_freq_cost(b[1]) + byte_freq_cost(b[2])) * 2
        }
        DOM_LINE_G2 => {
            let b = p.to_le_bytes();
            (byte_freq_cost(b[0]) + byte_freq_cost(b[1])) * 4
        }
        _ => pack_gram4_rarity_cost(p),
    }
}

#[inline]
fn dedup_sorted<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort_unstable();
    v.dedup();
    v
}

fn push_content_grams(r: &[u8], allow_short: bool, no_nl: bool, out: &mut Vec<TaggedGram>) {
    if r.len() >= 4 {
        out.extend(
            r.windows(4).map(|w| tag_gram(DOM_JUNCTION_G4, pack_gram4(w[0], w[1], w[2], w[3]))),
        );
        if allow_short && !r.contains(&b'\n') {
            let total = r.len() - 3;
            let step = total.div_ceil(8).max(1);
            let mut idx = 0usize;
            while idx < total {
                let w = &r[idx..idx + 4];
                out.push(tag_gram(DOM_DIFF_LINE_G4, pack_gram4(w[0], w[1], w[2], w[3])));
                idx += step;
            }
            let lw = &r[total - 1..total + 3];
            out.push(tag_gram(DOM_DIFF_LINE_G4, pack_gram4(lw[0], lw[1], lw[2], lw[3])));
            if step > 1 {
                let (mut best1, mut best2) = ((u16::MAX, 0u32), (u16::MAX, 0u32));
                for w in r.windows(4) {
                    let p = pack_gram4(w[0], w[1], w[2], w[3]);
                    let c = pack_gram4_rarity_cost(p);
                    if c < best1.0 {
                        if p != best1.1 {
                            best2 = best1;
                        }
                        best1 = (c, p);
                    } else if p != best1.1 && c < best2.0 {
                        best2 = (c, p);
                    }
                }
                if best1.0 < u16::MAX {
                    out.push(tag_gram(DOM_DIFF_LINE_G4, best1.1));
                }
                if best2.0 < u16::MAX {
                    out.push(tag_gram(DOM_DIFF_LINE_G4, best2.1));
                }
            }
            if r.len() <= 7 {
                out.extend(
                    r.windows(3).map(|w| tag_gram(DOM_LINE_G3, pack_gram3(w[0], w[1], w[2]))),
                );
            }
        }
    } else if allow_short && (!no_nl || !r.contains(&b'\n')) {
        if r.len() == 3 {
            out.push(tag_gram(DOM_LINE_G3, pack_gram3(r[0], r[1], r[2])));
        } else if r.len() == 2 {
            out.push(tag_gram(DOM_LINE_G2, pack_gram2(r[0], r[1])));
        }
    }
}

pub fn grams_of_slice_dom(bytes: &[u8], allow_short_line: bool) -> Vec<TaggedGram> {
    let mut out = Vec::new();
    push_content_grams(bytes, allow_short_line, false, &mut out);
    dedup_sorted(out)
}

pub fn compile_needle(raw: &[u8], kind: PickaxeKind, icase: bool, allow_line: bool) -> NeedlePlan {
    if raw.is_empty()
        || (kind.is_regex() && raw.contains(&b'\n'))
        || (icase && (!raw.is_ascii() || is_turkic_locale()))
    {
        return NeedlePlan::Unindexed;
    }
    match kind {
        PickaxeKind::LiteralS => compile_literal_s(raw, allow_line),
        PickaxeKind::RegexS => posix_content_plan(raw, true, true, false, allow_line),
        PickaxeKind::GrepG => posix_content_plan(raw, true, false, false, false),
    }
}

fn is_turkic_locale() -> bool {
    let Some(v) = ["LC_ALL", "LC_CTYPE", "LANG"]
        .into_iter()
        .find_map(|k| std::env::var_os(k).filter(|s| !s.is_empty()))
    else {
        return false;
    };
    let b = v.as_encoded_bytes();
    (b.len() >= 2 && (b[..2].eq_ignore_ascii_case(b"tr") || b[..2].eq_ignore_ascii_case(b"az")))
        || (b.len() >= 3
            && b[..3].eq_ignore_ascii_case(b"crh")
            && b.get(3).is_none_or(|c| b"_.@".contains(c)))
        || (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"turkish"))
        || b.windows(8).any(|w| w.eq_ignore_ascii_case(b"@iqtelif"))
}

fn single_clause_plan(gs: Vec<TaggedGram>) -> NeedlePlan {
    if gs.is_empty() { NeedlePlan::Unindexed } else { NeedlePlan::Indexed(vec![gs]) }
}

fn compile_literal_s(raw: &[u8], allow_line_domain: bool) -> NeedlePlan {
    let nls: Vec<usize> =
        raw.iter().enumerate().filter_map(|(i, &b)| (b == b'\n').then_some(i)).collect();
    if nls.is_empty() {
        return single_clause_plan(grams_of_slice_dom(raw, allow_line_domain));
    }
    if nls.len() == 1 {
        return single_clause_plan(grams_of_slice_dom(raw, false));
    }
    let mut branches = Vec::with_capacity(nls.len());
    for i in 0..nls.len() {
        let start = if i == 0 { 0 } else { nls[i - 1] };
        let end = if i + 1 < nls.len() { nls[i + 1] + 1 } else { raw.len() };
        let gs = grams_of_slice_dom(&raw[start..end], false);
        if gs.is_empty() {
            return NeedlePlan::Unindexed;
        }
        branches.push(gs);
    }
    NeedlePlan::Indexed(branches)
}

const MAX_BRANCHES: usize = 8;
const MAX_REGEX_GROUP_DEPTH: u16 = 64;

#[derive(Clone)]
struct Branch {
    runs: Vec<Vec<u8>>,
    exact: bool,
    ol: bool,
    or: bool,
}

impl Branch {
    fn join(a: &Self, b: &Self) -> Self {
        if a.exact {
            return b.clone();
        }
        if b.exact {
            return a.clone();
        }
        match (a.runs.is_empty(), b.runs.is_empty()) {
            (true, true) => Self { runs: Vec::new(), exact: false, ol: false, or: false },
            (true, false) => Self { runs: b.runs.clone(), exact: false, ol: false, or: b.or },
            (false, true) => Self { runs: a.runs.clone(), exact: false, ol: a.ol, or: false },
            (false, false) => {
                let mut runs = Vec::with_capacity(a.runs.len() + b.runs.len());
                if a.or && b.ol {
                    runs.extend_from_slice(&a.runs[..a.runs.len() - 1]);
                    let mut merged = a.runs.last().unwrap().clone();
                    merged.extend_from_slice(&b.runs[0]);
                    runs.push(merged);
                    runs.extend_from_slice(&b.runs[1..]);
                } else {
                    runs.extend_from_slice(&a.runs);
                    runs.extend_from_slice(&b.runs);
                }
                Self { runs, exact: false, ol: a.ol, or: b.or }
            }
        }
    }
}

#[derive(Clone)]
struct EreSummary(Vec<Branch>);

impl EreSummary {
    fn unknown() -> Self {
        Self(vec![Branch { runs: Vec::new(), exact: false, ol: false, or: false }])
    }
    fn empty_exact() -> Self {
        Self(vec![Branch { runs: Vec::new(), exact: true, ol: true, or: true }])
    }
    fn run(bytes: Vec<u8>) -> Self {
        Self(vec![Branch { runs: vec![bytes], exact: false, ol: true, or: true }])
    }
    fn single_byte(b: u8) -> Self {
        Self::run(vec![b])
    }
    fn score(&self) -> usize {
        self.0.iter().map(|br| br.runs.iter().map(Vec::len).max().unwrap_or(0)).min().unwrap_or(0)
    }
    fn broken(mut self) -> Self {
        for br in &mut self.0 {
            if !br.exact {
                br.or = false;
            }
        }
        self
    }
    fn concat(mut self, mut rhs: Self) -> Self {
        if self.0.len() * rhs.0.len() > MAX_BRANCHES {
            if self.score() >= rhs.score() {
                self.0.iter_mut().for_each(|br| (br.exact, br.or) = (false, false));
                return self;
            }
            rhs.0.iter_mut().for_each(|br| (br.exact, br.ol) = (false, false));
            return rhs;
        }
        Self(self.0.iter().flat_map(|a| rhs.0.iter().map(move |b| Branch::join(a, b))).collect())
    }
    fn alt(mut self, rhs: Self) -> Self {
        if self.0.len() + rhs.0.len() > MAX_BRANCHES {
            return Self::unknown();
        }
        self.0.extend(rhs.0);
        self
    }
}

fn parse_brace_bounds(
    src: &[u8],
    start: usize,
    pcre: bool,
    bre: bool,
    meta: bool,
) -> Option<(usize, usize)> {
    let take_while = |mut k: usize, pred: fn(&u8) -> bool| {
        while src.get(k).is_some_and(pred) {
            k += 1;
        }
        k
    };
    let ws = |k: usize| if pcre { take_while(k, |c| matches!(c, b' ' | b'\t')) } else { k };
    let d0 = ws(start);
    let d1 = take_while(d0, u8::is_ascii_digit);
    let has_min = d1 > d0;
    if meta && !has_min {
        return None;
    }
    let min_rep: usize =
        if has_min { std::str::from_utf8(&src[d0..d1]).ok()?.parse().ok()? } else { 0 };
    let mut i = ws(d1);
    let mut has_max = false;
    if src.get(i) == Some(&b',') {
        let m0 = ws(i + 1);
        let m1 = take_while(m0, u8::is_ascii_digit);
        has_max = m1 > m0;
        if has_max && !pcre {
            let max_rep: usize = std::str::from_utf8(&src[m0..m1]).ok()?.parse().ok()?;
            if has_min && max_rep < min_rep {
                return None;
            }
        }
        i = ws(m1);
    }
    if !has_min && !has_max {
        return None;
    }
    let end = if bre {
        (src.get(i..i + 2) == Some(b"\\}")).then_some(i + 2)?
    } else {
        (src.get(i) == Some(&b'}')).then_some(i + 1)?
    };
    Some((min_rep, end))
}

struct PosixRegexParser<'a> {
    src: &'a [u8],
    pos: usize,
    ere: bool,
    wild: bool,
    no_nl: bool,
    is_meta: bool,
    aborted: bool,
    depth: u16,
}

impl<'a> PosixRegexParser<'a> {
    #[inline]
    fn abort(&mut self) -> EreSummary {
        self.aborted = true;
        EreSummary::unknown()
    }

    #[inline]
    fn at_delim(&self, ch: u8, esc: &[u8; 2]) -> Option<usize> {
        if self.ere {
            (self.src.get(self.pos) == Some(&ch)).then_some(1)
        } else {
            (self.src.get(self.pos..self.pos + 2) == Some(esc.as_slice())).then_some(2)
        }
    }

    fn skip_utf8_cont(&mut self) {
        while self.pos < self.src.len() && (self.src[self.pos] & 0xc0) == 0x80 {
            self.pos += 1;
        }
    }

    fn parse_alt(&mut self, in_group: bool) -> EreSummary {
        let mut acc = self.parse_concat(in_group);
        while !self.aborted
            && let Some(adv) = self.at_delim(b'|', b"\\|")
        {
            self.pos += adv;
            acc = acc.alt(self.parse_concat(in_group));
        }
        acc
    }

    fn parse_concat(&mut self, in_group: bool) -> EreSummary {
        let mut acc = EreSummary::empty_exact();
        while !self.aborted && self.pos < self.src.len() {
            if self.at_delim(b'|', b"\\|").is_some()
                || ((in_group || !self.is_meta) && self.ere && self.src[self.pos] == b')')
                || (in_group && !self.ere && self.at_delim(b')', b"\\)").is_some())
            {
                break;
            }
            acc = acc.concat(self.parse_quantified());
        }
        acc
    }

    fn parse_quantified(&mut self) -> EreSummary {
        let mut atom = self.parse_atom();
        while !self.aborted && self.pos < self.src.len() {
            if self.src[self.pos] == b'*' {
                (self.pos, atom) = (self.pos + 1, EreSummary::unknown());
            } else if let Some(adv) = self.at_delim(b'?', b"\\?") {
                (self.pos, atom) = (self.pos + adv, EreSummary::unknown());
            } else if let Some(adv) = self.at_delim(b'+', b"\\+") {
                (self.pos, atom) = (self.pos + adv, atom.broken());
            } else if let Some(adv) = self.at_delim(b'{', b"\\{") {
                let Some((min, after)) =
                    parse_brace_bounds(self.src, self.pos + adv, false, !self.ere, self.is_meta)
                else {
                    return self.abort();
                };
                self.pos = after;
                atom = if !self.ere || min == 0 || self.is_meta {
                    EreSummary::unknown()
                } else {
                    atom.broken()
                };
            } else {
                break;
            }
        }
        atom
    }

    fn parse_subpattern(&mut self) -> EreSummary {
        self.depth += 1;
        let inner = self.parse_alt(true);
        self.depth -= 1;
        match self.at_delim(b')', b"\\)") {
            Some(adv) => (self.pos += adv, inner).1,
            None => self.abort(),
        }
    }

    fn parse_atom(&mut self) -> EreSummary {
        let Some(&b) = self.src.get(self.pos) else { return EreSummary::empty_exact() };
        if let Some(adv) = self.at_delim(b'(', b"\\(") {
            self.pos += adv;
            if self.depth >= MAX_REGEX_GROUP_DEPTH
                || (self.ere && self.is_meta && self.src.get(self.pos) == Some(&b'?'))
            {
                return self.abort();
            }
            return self.parse_subpattern();
        }
        if b == b'[' {
            return self.parse_bracket();
        }
        if b == b'\\' {
            let Some(&esc) = self.src.get(self.pos + 1) else { return self.abort() };
            if (!self.ere && b"){}|+?".contains(&esc))
                || (self.is_meta && esc.is_ascii_digit())
                || matches!(esc, b'1'..=b'9')
            {
                return self.abort();
            }
            self.pos += 2;
            if b".[]\\^$*/".contains(&esc) || (self.ere && b"+?{}()|".contains(&esc)) {
                let lit = if self.is_meta { ascii_lower_byte(esc) } else { esc };
                return EreSummary::single_byte(lit);
            }
            self.aborted |= if self.no_nl { !b"bB<>wd".contains(&esc) } else { !self.wild };
            return EreSummary::unknown();
        }
        self.pos += 1;
        match b {
            b')' | b'*' | b'+' | b'?' | b'{' if self.ere => self.abort(),
            b'*' => EreSummary::unknown(),
            b'^' | b'$' if !self.is_meta => EreSummary::empty_exact(),
            b'^' | b'$' => EreSummary::unknown(),
            b'.' => (self.aborted |= !self.wild, EreSummary::unknown()).1,
            _ if !self.is_meta && b < 0x80 => EreSummary::single_byte(b),
            _ if !self.is_meta => (self.skip_utf8_cont(), EreSummary::unknown()).1,
            0x20..=0x7e => EreSummary::single_byte(ascii_lower_byte(b)),
            0x80.. => {
                let start = self.pos - 1;
                self.skip_utf8_cont();
                EreSummary::run(self.src[start..self.pos].to_vec())
            }
            _ => EreSummary::unknown(),
        }
    }

    fn parse_bracket(&mut self) -> EreSummary {
        const SAFE_NL: &[&[u8]] = &[
            b"alnum", b"alpha", b"blank", b"digit", b"graph", b"lower", b"print", b"punct",
            b"upper", b"xdigit",
        ];
        self.pos += 1;
        let negated = self.src.get(self.pos) == Some(&b'^');
        if !self.wild || (negated && self.no_nl) {
            return self.abort();
        }
        self.pos += usize::from(negated);
        let mut small = (!self.is_meta && !negated).then(|| Vec::with_capacity(4));
        if self.src.get(self.pos) == Some(&b']') {
            if let Some(chs) = &mut small {
                chs.push(b']');
            }
            self.pos += 1;
        }
        while self.pos < self.src.len() {
            if self.src[self.pos] == b'['
                && let Some(&delim @ (b':' | b'.' | b'=')) = self.src.get(self.pos + 1)
            {
                small = None;
                let cs = self.pos + 2;
                let Some(end) = self.src[cs..].windows(2).position(|w| w == [delim, b']']) else {
                    return self.abort();
                };
                if self.no_nl && (delim != b':' || !SAFE_NL.contains(&&self.src[cs..cs + end])) {
                    return self.abort();
                }
                self.pos = cs + end + 2;
                continue;
            }
            let c = self.src[self.pos];
            if c == b']' {
                self.pos += 1;
                let Some(chs) = small.filter(|v| (1..=4).contains(&v.len())) else {
                    return EreSummary::unknown();
                };
                let uniq = dedup_sorted(chs.into_iter().map(ascii_lower_byte).collect());
                return EreSummary(
                    uniq.into_iter()
                        .map(|b| Branch { runs: vec![vec![b]], exact: false, ol: true, or: true })
                        .collect(),
                );
            }
            if self.no_nl
                && (c < 0x20
                    || c == b'\\'
                    || (self.src.get(self.pos + 1) == Some(&b'-')
                        && self.src.get(self.pos + 2).is_some_and(|&hi| hi < 0x20)))
            {
                return self.abort();
            }
            let keep =
                c != b'-' && c != b'\\' && c < 0x80 && self.src.get(self.pos + 1) != Some(&b'-');
            match small.as_mut().filter(|v| keep && v.len() < 4) {
                Some(chs) => chs.push(c),
                None => small = None,
            }
            self.pos += 1;
        }
        self.abort()
    }
}

fn summary_to_plan(s: EreSummary, mut emit: impl FnMut(&[u8], &mut Vec<TaggedGram>)) -> NeedlePlan {
    if s.0.is_empty() {
        return NeedlePlan::Unindexed;
    }
    let mut branches = Vec::with_capacity(s.0.len());
    for br in s.0 {
        let mut gs = Vec::new();
        br.runs.iter().for_each(|r| emit(r, &mut gs));
        let gs = dedup_sorted(gs);
        if gs.is_empty() {
            return NeedlePlan::Unindexed;
        }
        branches.push(gs);
    }
    NeedlePlan::Indexed(dedup_sorted(branches))
}

fn parse_posix(raw: &[u8], ere: bool, wild: bool, no_nl: bool, meta: bool) -> Option<EreSummary> {
    let mut p = PosixRegexParser {
        src: raw,
        pos: 0,
        ere,
        wild,
        no_nl,
        is_meta: meta,
        aborted: false,
        depth: 0,
    };
    let summary = p.parse_alt(false);
    (!p.aborted && p.pos == raw.len()).then_some(summary)
}

fn posix_content_plan(raw: &[u8], ere: bool, no_nl: bool, meta: bool, short: bool) -> NeedlePlan {
    parse_posix(raw, ere, true, no_nl, meta).map_or(NeedlePlan::Unindexed, |s| {
        summary_to_plan(s, |r, gs| push_content_grams(r, short, true, gs))
    })
}

fn meta_trigrams_strided(run: &[u8]) -> Vec<TaggedGram> {
    if run.len() < 3 {
        return Vec::new();
    }
    let total = run.len() - 2;
    let step = total.div_ceil(24).max(1);
    let mut out = Vec::with_capacity(total.min(26));
    let mut idx = 0usize;
    while idx < total {
        out.push(tag_gram(DOM_META_G3, pack_gram3(run[idx], run[idx + 1], run[idx + 2])));
        idx += step;
    }
    let last = total - 1;
    out.push(tag_gram(DOM_META_G3, pack_gram3(run[last], run[last + 1], run[last + 2])));
    dedup_sorted(out)
}

fn reject_raw_or_icase(raw: &[u8], ignore_case: bool) -> bool {
    raw.is_empty()
        || raw.contains(&0)
        || raw.contains(&b'\n')
        || (ignore_case && (!raw.is_ascii() || is_turkic_locale()))
}

fn fixed_plan(raw: &[u8], gs: Vec<TaggedGram>) -> (NeedlePlan, bool) {
    if raw.windows(2).any(|w| w == b"\\E") {
        (NeedlePlan::Unindexed, false)
    } else {
        (single_clause_plan(gs), false)
    }
}

fn run_pcre_plan(raw: &[u8], emit: impl FnMut(&[u8], &mut Vec<TaggedGram>)) -> (NeedlePlan, bool) {
    let (summary_opt, inline_icase) = parse_pcre_summary(raw);
    if inline_icase && (!raw.is_ascii() || is_turkic_locale()) {
        return (NeedlePlan::Unindexed, true);
    }
    (summary_opt.map_or(NeedlePlan::Unindexed, |s| summary_to_plan(s, emit)), inline_icase)
}

pub fn compile_single_meta_pattern_ext(
    raw: &[u8],
    mode: MetaPatternMode,
    ignore_case: bool,
) -> (NeedlePlan, bool) {
    if reject_raw_or_icase(raw, ignore_case) {
        return (NeedlePlan::Unindexed, false);
    }
    match mode {
        MetaPatternMode::Fixed => fixed_plan(raw, meta_trigrams_strided(raw)),
        MetaPatternMode::Bre | MetaPatternMode::Ere => {
            let ere = matches!(mode, MetaPatternMode::Ere);
            let plan = parse_posix(raw, ere, true, false, true)
                .map_or(NeedlePlan::Unindexed, |s| {
                    summary_to_plan(s, |r, gs| gs.extend(meta_trigrams_strided(r)))
                });
            (plan, false)
        }
        MetaPatternMode::Pcre => run_pcre_plan(raw, |r, gs| gs.extend(meta_trigrams_strided(r))),
    }
}

pub fn compile_pcre_pickaxe(
    raw: &[u8],
    ignore_case: bool,
    allow_line_domain: bool,
) -> (NeedlePlan, bool) {
    if reject_raw_or_icase(raw, ignore_case) {
        return (NeedlePlan::Unindexed, false);
    }
    run_pcre_plan(raw, |r, gs| push_content_grams(r, allow_line_domain, true, gs))
}

/// Compiles a `git grep` pattern (`mode`: `0|1` BRE, `2` ERE, `3` Fixed `-F`, `4` PCRE `-P`)
/// into `DOM_JUNCTION_G4` 4-grams for historical snapshot pruning (`ZGITIDX1 v23+`).
pub fn compile_snapshot_grep_pattern(
    raw: &[u8],
    mode: u8,
    ignore_case: bool,
) -> (NeedlePlan, bool) {
    if reject_raw_or_icase(raw, ignore_case) {
        return (NeedlePlan::Unindexed, false);
    }
    match mode {
        3 => fixed_plan(raw, grams_of_slice_dom(raw, false)),
        4 => compile_pcre_pickaxe(raw, ignore_case, false),
        2 => (posix_content_plan(raw, true, false, false, false), false),
        _ => (posix_content_plan(raw, false, false, true, false), false),
    }
}

struct PcreParser<'a> {
    src: &'a [u8],
    pos: usize,
    aborted: bool,
    saw_inline_icase: bool,
    depth: u16,
}

fn parse_pcre_summary(raw: &[u8]) -> (Option<EreSummary>, bool) {
    const SAFE_VERBS: [&[u8]; 4] = [b"(*UTF)", b"(*UTF8)", b"(*UCP)", b"(*LF)"];
    let mut pos = 0usize;
    while raw[pos..].starts_with(b"(*") {
        match SAFE_VERBS.iter().copied().find(|v| raw[pos..].starts_with(v)) {
            Some(v) => pos += v.len(),
            None => return (None, true),
        }
    }
    let mut p = PcreParser { src: raw, pos, aborted: false, saw_inline_icase: false, depth: 0 };
    let summary = p.parse_alt(false);
    let ok = !p.aborted && p.pos == raw.len() && !summary.0.is_empty();
    (ok.then_some(summary), p.saw_inline_icase)
}

impl<'a> PcreParser<'a> {
    #[inline]
    fn abort(&mut self) -> EreSummary {
        self.aborted = true;
        EreSummary::unknown()
    }

    fn skip_empty_qe(&mut self) {
        while self.src[self.pos..].starts_with(b"\\Q\\E")
            || self.src[self.pos..].starts_with(b"\\E")
        {
            self.pos += if self.src[self.pos + 1] == b'Q' { 4 } else { 2 };
        }
    }

    fn skip_escaped_raw(&mut self) {
        let q_end = || {
            self.src[self.pos + 2..]
                .windows(2)
                .position(|w| w == b"\\E")
                .map_or(self.src.len(), |r| r + 4)
        };
        let n = match self.src.get(self.pos + 1) {
            Some(b'Q') => q_end(),
            Some(b'c') => 3,
            _ => 2,
        };
        self.pos = self.pos.saturating_add(n).min(self.src.len());
    }

    fn skip_brace(&mut self, strict: bool) {
        match self.src[self.pos + 1..].iter().position(|&c| c == b'}') {
            Some(rel) => self.pos += rel + 2,
            None if strict => self.aborted = true,
            None => self.pos = self.src.len(),
        }
    }

    fn skip_pcre_lexical_noops(&mut self) {
        while !self.aborted {
            self.skip_empty_qe();
            if !self.src[self.pos..].starts_with(b"(?#") {
                break;
            }
            match self.src[self.pos + 3..].iter().position(|&c| c == b')') {
                Some(rel) => self.pos += rel + 4,
                None => self.aborted = true,
            }
        }
    }

    fn parse_alt(&mut self, in_group: bool) -> EreSummary {
        let mut acc = self.parse_concat(in_group);
        while !self.aborted && self.src.get(self.pos) == Some(&b'|') {
            self.pos += 1;
            acc = acc.alt(self.parse_concat(in_group));
        }
        acc
    }

    fn parse_concat(&mut self, in_group: bool) -> EreSummary {
        let mut acc = EreSummary::empty_exact();
        while !self.aborted {
            self.skip_pcre_lexical_noops();
            let Some(&b) = self.src.get(self.pos).filter(|_| !self.aborted) else { break };
            if b == b'|' || (in_group && b == b')') {
                break;
            }
            if b == b')' {
                return self.abort();
            }
            acc = acc.concat(self.parse_quantified());
        }
        acc
    }

    fn parse_quantified(&mut self) -> EreSummary {
        let mut atom = self.parse_atom();
        while !self.aborted {
            self.skip_pcre_lexical_noops();
            let Some(&q) = self.src.get(self.pos).filter(|_| !self.aborted) else { break };
            let (next_pos, min_rep) = match q {
                b'*' | b'?' => (self.pos + 1, 0),
                b'+' => (self.pos + 1, 1),
                b'{' => match parse_brace_bounds(self.src, self.pos + 1, true, false, false) {
                    Some((min, end)) => (end, min),
                    None => {
                        self.aborted |= self
                            .src
                            .get(self.pos + 1)
                            .is_some_and(|c| b" \t0123456789,".contains(c));
                        break;
                    }
                },
                _ => break,
            };
            self.pos = next_pos + usize::from(matches!(self.src.get(next_pos), Some(b'?' | b'+')));
            atom = if min_rep == 0 { EreSummary::unknown() } else { atom.broken() };
        }
        atom
    }

    fn skip_balanced_parens(&mut self) -> bool {
        let mut depth = 1usize;
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b'\\' => self.skip_escaped_raw(),
                b'[' => {
                    if !self.skip_char_class() {
                        return false;
                    }
                }
                b'(' if self.src[self.pos..].starts_with(b"(*") => return false,
                b'(' if self.src[self.pos..].starts_with(b"(?#") => {
                    let Some(rel) = self.src[self.pos + 3..].iter().position(|&c| c == b')') else {
                        return false;
                    };
                    self.pos += rel + 4;
                }
                b'(' => {
                    if let Some(r) = self.src[self.pos..].strip_prefix(b"(?") {
                        let end =
                            r.iter().position(|&c| matches!(c, b':' | b')')).unwrap_or(r.len());
                        if matches!(r.first(), Some(b'C' | b'*')) || r[..end].contains(&b'x') {
                            return false;
                        }
                    }
                    (depth, self.pos) = (depth + 1, self.pos + 1);
                }
                b')' => {
                    (depth, self.pos) = (depth - 1, self.pos + 1);
                    if depth == 0 {
                        return true;
                    }
                }
                _ => self.pos += 1,
            }
        }
        false
    }

    fn skip_char_class(&mut self) -> bool {
        if matches!(self.src.get(self.pos..self.pos + 7), Some(b"[[:<:]]" | b"[[:>:]]")) {
            self.pos += 7;
            return true;
        }
        self.pos += 1;
        self.skip_empty_qe();
        self.pos += usize::from(self.src.get(self.pos) == Some(&b'^'));
        self.skip_empty_qe();
        self.pos += usize::from(self.src.get(self.pos) == Some(&b']'));
        while self.pos < self.src.len() {
            if self.src.get(self.pos..self.pos + 2) == Some(b"[:") {
                let mut k = self.pos + 2 + usize::from(self.src.get(self.pos + 2) == Some(&b'^'));
                let ns = k;
                while self.src.get(k).is_some_and(u8::is_ascii_alphabetic) {
                    k += 1;
                }
                if k > ns && self.src.get(k..k + 2) == Some(b":]") {
                    self.pos = k + 2;
                    continue;
                }
            }
            match self.src[self.pos] {
                b'\\' => self.skip_escaped_raw(),
                b']' => return (self.pos += 1, true).1,
                _ => self.pos += 1,
            }
        }
        false
    }

    fn parse_subpattern_close(&mut self) -> EreSummary {
        self.depth += 1;
        let inner = self.parse_alt(true);
        self.depth -= 1;
        if self.src.get(self.pos) == Some(&b')') { (self.pos += 1, inner).1 } else { self.abort() }
    }

    fn parse_group(&mut self) -> EreSummary {
        const OPAQUE: &[&[u8]] = &[b"=", b"!", b"<=", b"<!", b"(", b"&", b"R", b"0", b"P>", b"*"];
        if self.depth >= MAX_REGEX_GROUP_DEPTH || self.src.get(self.pos + 1) == Some(&b'*') {
            return self.abort();
        }
        self.pos += 1;
        if self.src.get(self.pos) != Some(&b'?') {
            return self.parse_subpattern_close();
        }
        self.pos += 1;
        let rest = &self.src[self.pos..];
        if matches!(rest.first(), Some(b':' | b'>')) {
            return (self.pos += 1, self.parse_subpattern_close()).1;
        }
        if OPAQUE.iter().any(|p| rest.starts_with(p)) {
            self.aborted |= !self.skip_balanced_parens();
            return EreSummary::unknown();
        }
        let named = rest.strip_prefix(b"P<").map(|_| (2, b'>')).or_else(|| {
            matches!(rest.first(), Some(b'<' | b'\''))
                .then(|| (1, if rest[0] == b'\'' { b'\'' } else { b'>' }))
        });
        if let Some((adv, close)) = named {
            self.pos += adv;
            let Some(rel) = self.src[self.pos..].iter().position(|&c| c == close) else {
                return self.abort();
            };
            self.pos += rel + 1;
            return self.parse_subpattern_close();
        }
        let mut neg = false;
        while let Some(&fc) = self.src.get(self.pos) {
            if fc == b')' || fc == b':' {
                break;
            } else if fc == b'-' {
                (neg, self.pos) = (true, self.pos + 1);
            } else if b"imsUJunr^".contains(&fc) {
                self.saw_inline_icase |= fc == b'i' && !neg;
                self.pos += 1;
            } else {
                return self.abort();
            }
        }
        match self.src.get(self.pos) {
            Some(b')') => (self.pos += 1, EreSummary::empty_exact()).1,
            Some(b':') => (self.pos += 1, self.parse_subpattern_close()).1,
            _ => self.abort(),
        }
    }

    fn parse_atom(&mut self) -> EreSummary {
        let Some(&b) = self.src.get(self.pos) else { return EreSummary::empty_exact() };
        match b {
            b'[' => return (self.aborted |= !self.skip_char_class(), EreSummary::unknown()).1,
            b'(' => return self.parse_group(),
            b'\\' => return self.parse_escape(),
            _ => self.pos += 1,
        }
        match b {
            b'*' | b'+' | b'?' => self.abort(),
            b'^' | b'$' | b'.' | b'{' => EreSummary::unknown(),
            1..=0x7f => EreSummary::single_byte(ascii_lower_byte(b)),
            _ => EreSummary::unknown(),
        }
    }

    fn parse_escape(&mut self) -> EreSummary {
        let Some(&esc) = self.src.get(self.pos + 1) else { return self.abort() };
        self.pos += 2;
        match esc {
            b'Q' => {
                let end = self.src[self.pos..].windows(2).position(|w| w == b"\\E");
                let body = &self.src[self.pos..end.map_or(self.src.len(), |r| self.pos + r)];
                self.pos = end.map_or(self.src.len(), |r| self.pos + r + 2);
                body.iter().fold(EreSummary::empty_exact(), |acc, &ch| {
                    acc.concat(if (1..0x80).contains(&ch) {
                        EreSummary::single_byte(ascii_lower_byte(ch))
                    } else {
                        EreSummary::unknown()
                    })
                })
            }
            b'x' if self.src.get(self.pos) == Some(&b'{') => {
                self.skip_brace(false);
                EreSummary::unknown()
            }
            b'x' => {
                let mut n = 0;
                while n < 2 && self.src.get(self.pos + n).is_some_and(u8::is_ascii_hexdigit) {
                    n += 1;
                }
                let hex = std::str::from_utf8(&self.src[self.pos..self.pos + n]).unwrap_or("");
                self.pos += n;
                match (n > 0)
                    .then(|| u8::from_str_radix(hex, 16).unwrap_or(0))
                    .filter(|v| (1..0x80).contains(v))
                {
                    Some(b) => EreSummary::single_byte(ascii_lower_byte(b)),
                    None => EreSummary::unknown(),
                }
            }
            b'0' => {
                for _ in 0..2 {
                    self.pos += usize::from(
                        self.src.get(self.pos).is_some_and(|c| (b'0'..=b'7').contains(c)),
                    );
                }
                EreSummary::unknown()
            }
            b'1'..=b'9' | b'g' | b'k' => self.abort(),
            b'p' | b'P' => {
                if self.src.get(self.pos) == Some(&b'{') {
                    self.skip_brace(false);
                } else if self.pos < self.src.len() {
                    self.pos += 1;
                } else {
                    self.aborted = true;
                }
                EreSummary::unknown()
            }
            b'o' | b'N' => {
                if self.src.get(self.pos) == Some(&b'{') {
                    self.skip_brace(true);
                } else {
                    self.aborted |= esc == b'o';
                }
                EreSummary::unknown()
            }
            b'c' => (self.pos = (self.pos + 1).min(self.src.len()), EreSummary::unknown()).1,
            _ => b"n\nr\rt\tf\x0ca\x07e\x1b"
                .as_chunks::<2>()
                .0
                .iter()
                .find(|p| p[0] == esc)
                .map(|p| p[1])
                .or_else(|| {
                    (!esc.is_ascii_alphanumeric() && (1..0x80).contains(&esc))
                        .then(|| ascii_lower_byte(esc))
                })
                .map_or_else(EreSummary::unknown, EreSummary::single_byte),
        }
    }
}

pub fn conjunct_needle_plans(lhs: NeedlePlan, rhs: NeedlePlan) -> NeedlePlan {
    match (lhs, rhs) {
        (NeedlePlan::Unindexed, other) | (other, NeedlePlan::Unindexed) => other,
        (NeedlePlan::Indexed(a), NeedlePlan::Indexed(b)) if a.len() * b.len() > 16 => {
            NeedlePlan::Indexed(a)
        }
        (NeedlePlan::Indexed(a), NeedlePlan::Indexed(b)) => NeedlePlan::Indexed(dedup_sorted(
            a.iter()
                .flat_map(|ba| {
                    b.iter().map(move |bb| dedup_sorted([ba.as_slice(), bb.as_slice()].concat()))
                })
                .collect(),
        )),
    }
}

pub fn disjunct_needle_plans(lhs: NeedlePlan, rhs: NeedlePlan) -> NeedlePlan {
    match (lhs, rhs) {
        (NeedlePlan::Indexed(mut a), NeedlePlan::Indexed(b)) if a.len() + b.len() <= 16 => {
            a.extend(b);
            NeedlePlan::Indexed(dedup_sorted(a))
        }
        _ => NeedlePlan::Unindexed,
    }
}

pub fn compile_meta_group_ext(
    patterns: &[Vec<u8>],
    mode: MetaPatternMode,
    ignore_case: bool,
    all_match: bool,
) -> (NeedlePlan, bool) {
    let mut icase = false;
    let combine = if all_match { conjunct_needle_plans } else { disjunct_needle_plans };
    let acc = patterns
        .iter()
        .map(|p| {
            let (pl, ic) = compile_single_meta_pattern_ext(p, mode, ignore_case);
            icase |= ic;
            pl
        })
        .reduce(combine)
        .unwrap_or(NeedlePlan::Unindexed);
    (acc, icase)
}

#[inline]
const fn expand_diff_meta_grams4(seed: u64) -> [TaggedGram; 4] {
    let h1 = crate::auth::mix64(seed.wrapping_add(0x9e37_79b9_7f4a_7c15));
    let h2 = crate::auth::mix64(h1.wrapping_add(0x9e37_79b9_7f4a_7c15));
    [
        tag_gram(DOM_DIFF_META, h1 as u32),
        tag_gram(DOM_DIFF_META, (h1 >> 32) as u32),
        tag_gram(DOM_DIFF_META, h2 as u32),
        tag_gram(DOM_DIFF_META, (h2 >> 32) as u32),
    ]
}

#[inline]
pub const fn diff_meta_kind_grams4(kind: u8) -> [TaggedGram; 4] {
    expand_diff_meta_grams4(
        (kind as u64).wrapping_mul(0xd6e8_feb8_6659_fd93) ^ 0xa5a5_5a5a_f00d_cafe,
    )
}

#[inline]
pub fn diff_meta_path_grams4(kind: u8, path: &[u8]) -> [TaggedGram; 4] {
    let mut h = (kind as u64).wrapping_mul(0x517c_c1b7_2722_0a95) ^ 0xcbf2_9ce4_8422_2325;
    for &b in path {
        h = (h ^ (b as u64)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    expand_diff_meta_grams4(h ^ (path.len() as u64))
}

pub const DIFF_FILTER_BIT_A: u16 = 1 << 0;
pub const DIFF_FILTER_BIT_C: u16 = 1 << 1;
pub const DIFF_FILTER_BIT_D: u16 = 1 << 2;
pub const DIFF_FILTER_BIT_M: u16 = 1 << 3;
pub const DIFF_FILTER_BIT_R: u16 = 1 << 4;
pub const DIFF_FILTER_BIT_T: u16 = 1 << 5;
pub const DIFF_FILTER_BIT_U: u16 = 1 << 6;
pub const DIFF_FILTER_BIT_X: u16 = 1 << 7;
pub const DIFF_FILTER_BIT_B: u16 = 1 << 8;
pub const DIFF_FILTER_BIT_AON: u16 = 1 << 9;
pub const DIFF_FILTER_STATUS_MASK: u16 = (1 << 9) - 1;
pub const DIFF_FILTER_ALL_MASK: u16 = (1 << 10) - 1;

#[inline]
fn diff_filter_flag(b: u8) -> Option<(u16, bool)> {
    if b == b'*' {
        return Some((DIFF_FILTER_BIT_AON, true));
    }
    let idx = b"ACDMRTUXB".iter().position(|&c| c == b.to_ascii_uppercase())?;
    Some((1u16 << idx, b.is_ascii_uppercase()))
}

/// Exact Git `diff.c` (`parse_diff_filter_opt` + `diff_setup_done`) effective bitmask evaluator.
pub fn eval_git_diff_filter_mask(specs: &[Vec<u8>]) -> Result<(u16, bool), ()> {
    let (mut filter, mut filter_not, mut legacy) = (0u16, 0u16, 0u16);
    for s in specs.iter().filter(|s| !s.is_empty()) {
        if legacy == 0 && s.iter().any(u8::is_ascii_lowercase) {
            legacy = DIFF_FILTER_ALL_MASK;
        }
        for &b in s {
            let (bit, upper) = diff_filter_flag(b).ok_or(())?;
            if upper {
                (filter, legacy) = (filter | bit, legacy | bit);
            } else {
                (filter_not, legacy) = (filter_not | bit, legacy & !bit);
            }
        }
    }
    let is_neg_only = filter == 0 && filter_not != 0;
    if is_neg_only {
        filter = DIFF_FILTER_ALL_MASK;
    }
    filter &= !filter_not;
    (filter == legacy).then_some((filter, is_neg_only)).ok_or(())
}

/// Compiles an evaluated Git `--diff-filter` mask (plus optional exact normalized single/few
/// repo-relative pathspecs `(canon_joined_path, dir_only)`) into a sound `DOM_DIFF_META` `NeedlePlan`.
pub fn compile_diff_filter_plan(
    mask: u16,
    has_reverse_diff: bool,
    exact_paths: Option<&[(Vec<u8>, bool)]>,
) -> NeedlePlan {
    let acdmrt =
        DIFF_FILTER_STATUS_MASK & !(DIFF_FILTER_BIT_U | DIFF_FILTER_BIT_X | DIFF_FILTER_BIT_B);
    let status = mask & acdmrt;
    if mask == 0 || has_reverse_diff || status == 0 || status == acdmrt {
        return NeedlePlan::Unindexed;
    }
    if (mask & DIFF_FILTER_BIT_AON) == 0
        && matches!(status, DIFF_FILTER_BIT_A | DIFF_FILTER_BIT_D)
        && let Some(paths) = exact_paths.filter(|p| (1..=4).contains(&p.len()))
    {
        let (fk, dk) = if status == DIFF_FILTER_BIT_A {
            (DIFF_META_PATH_ADD, DIFF_META_DIR_ADD)
        } else {
            (DIFF_META_PATH_DEL, DIFF_META_DIR_DEL)
        };
        let branches: Vec<_> = paths
            .iter()
            .flat_map(|(j, _)| [dk, fk].map(|k| dedup_sorted(diff_meta_path_grams4(k, j).to_vec())))
            .collect();
        let branches = dedup_sorted(branches);
        if branches.len() <= 8 {
            return NeedlePlan::Indexed(branches);
        }
    }
    let kinds = [
        (DIFF_FILTER_BIT_A | DIFF_FILTER_BIT_C, DIFF_META_KIND_ADD),
        (DIFF_FILTER_BIT_D, DIFF_META_KIND_DEL),
        (DIFF_FILTER_BIT_M, DIFF_META_KIND_MOD),
        (DIFF_FILTER_BIT_R, DIFF_META_KIND_RENAME),
        (DIFF_FILTER_BIT_T, DIFF_META_KIND_TYPE),
    ];
    NeedlePlan::Indexed(dedup_sorted(
        kinds
            .into_iter()
            .filter(|(b, _)| (status & b) != 0)
            .map(|(_, k)| dedup_sorted(diff_meta_kind_grams4(k).to_vec()))
            .collect(),
    ))
}
