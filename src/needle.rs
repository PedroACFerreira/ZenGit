//! Sound needle-to-gram compiler (`-S` literal, `-S --pickaxe-regex`, and `-G` POSIX ERE).
//!
//! Each indexed probe carries a 3-bit domain tag in bits `32..35` and a 32-bit lowercased gram or
//! path hash in bits `0..32`, keeping junction 4-grams (`-G` / multiline `-S`), changed-line
//! 2/3/4-grams (single-line `-S`), and changed-path / directory-prefix hashes strictly separated.

/// Domain-tagged 35-bit Bloom item (`(domain as u64) << 32 | payload32 as u64`).
pub type TaggedGram = u64;

pub const DOM_JUNCTION_G4: u8 = 0;
pub const DOM_LINE_G3: u8 = 2;
pub const DOM_LINE_G2: u8 = 3;
pub const DOM_PATH_FILE: u8 = 4;
pub const DOM_PATH_DIR: u8 = 5;
pub const DOM_META_G3: u8 = 6;
pub const DOM_DIFF_META: u8 = 7;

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
    (ascii_lower_byte(b0) as u32)
        | ((ascii_lower_byte(b1) as u32) << 8)
        | ((ascii_lower_byte(b2) as u32) << 16)
        | ((ascii_lower_byte(b3) as u32) << 24)
}

#[inline]
pub const fn pack_gram3(b0: u8, b1: u8, b2: u8) -> u32 {
    (ascii_lower_byte(b0) as u32)
        | ((ascii_lower_byte(b1) as u32) << 8)
        | ((ascii_lower_byte(b2) as u32) << 16)
}

#[inline]
pub const fn pack_gram2(b0: u8, b1: u8) -> u32 {
    (ascii_lower_byte(b0) as u32) | ((ascii_lower_byte(b1) as u32) << 8)
}

pub fn grams_of_slice_dom(bytes: &[u8], allow_short_line: bool) -> Vec<TaggedGram> {
    let mut out: Vec<TaggedGram> = if bytes.len() >= 4 {
        let mut v: Vec<TaggedGram> = bytes
            .windows(4)
            .map(|w| tag_gram(DOM_JUNCTION_G4, pack_gram4(w[0], w[1], w[2], w[3])))
            .collect();
        if allow_short_line && (4..=7).contains(&bytes.len()) && !bytes.contains(&b'\n') {
            v.extend(
                bytes
                    .windows(3)
                    .map(|w| tag_gram(DOM_LINE_G3, pack_gram3(w[0], w[1], w[2]))),
            );
        }
        v
    } else if allow_short_line && bytes.len() == 3 {
        vec![tag_gram(
            DOM_LINE_G3,
            pack_gram3(bytes[0], bytes[1], bytes[2]),
        )]
    } else if allow_short_line && bytes.len() == 2 {
        vec![tag_gram(DOM_LINE_G2, pack_gram2(bytes[0], bytes[1]))]
    } else {
        return Vec::new();
    };
    out.sort_unstable();
    out.dedup();
    out
}

pub fn compile_needle(
    raw: &[u8],
    kind: PickaxeKind,
    ignore_case: bool,
    allow_line_domain: bool,
) -> NeedlePlan {
    if raw.is_empty() || (ignore_case && (raw.iter().any(|&b| b >= 0x80) || is_turkic_locale())) {
        return NeedlePlan::Unindexed;
    }
    match kind {
        PickaxeKind::LiteralS => compile_literal_s(raw, allow_line_domain),
        PickaxeKind::RegexS if !raw.contains(&b'\n') => {
            compile_ere(raw, true, true, allow_line_domain)
        }
        PickaxeKind::GrepG if !raw.contains(&b'\n') => compile_ere(raw, true, false, false),
        _ => NeedlePlan::Unindexed,
    }
}

fn is_turkic_locale() -> bool {
    for var in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Some(v) = std::env::var_os(var).filter(|s| !s.is_empty()) {
            let b = v.as_encoded_bytes();
            let prefix_2 = b.len() >= 2
                && (b[..2].eq_ignore_ascii_case(b"tr") || b[..2].eq_ignore_ascii_case(b"az"));
            let prefix_crh = b.len() >= 3
                && b[..3].eq_ignore_ascii_case(b"crh")
                && b.get(3).is_none_or(|c| matches!(c, b'_' | b'.' | b'@'));
            let prefix_turkish = b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"turkish");
            let has_iqtelif = b.windows(8).any(|w| w.eq_ignore_ascii_case(b"@iqtelif"));
            return prefix_2 || prefix_crh || prefix_turkish || has_iqtelif;
        }
    }
    false
}

fn compile_literal_s(raw: &[u8], allow_line_domain: bool) -> NeedlePlan {
    if !raw.contains(&b'\n') {
        let gs = grams_of_slice_dom(raw, allow_line_domain);
        return if gs.is_empty() {
            NeedlePlan::Unindexed
        } else {
            NeedlePlan::Indexed(vec![gs])
        };
    }

    let parts: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
    if parts.len() <= 2 {
        let gs = grams_of_slice_dom(raw, false);
        return if gs.is_empty() {
            NeedlePlan::Unindexed
        } else {
            NeedlePlan::Indexed(vec![gs])
        };
    }

    let mut branches = Vec::with_capacity(parts.len() - 1);
    for i in 0..(parts.len() - 1) {
        let mut pair = Vec::with_capacity(parts[i].len() + parts[i + 1].len() + 3);
        if i > 0 {
            pair.push(b'\n');
        }
        pair.extend_from_slice(parts[i]);
        pair.push(b'\n');
        pair.extend_from_slice(parts[i + 1]);
        if i + 1 < parts.len() - 1 {
            pair.push(b'\n');
        }
        let gs = grams_of_slice_dom(&pair, false);
        if gs.is_empty() {
            return NeedlePlan::Unindexed;
        }
        branches.push(gs);
    }
    NeedlePlan::Indexed(branches)
}

const MAX_BRANCHES: usize = 8;

#[derive(Clone)]
struct Branch {
    runs: Vec<Vec<u8>>,
    exact_empty: bool,
    open_left: bool,
    open_right: bool,
}

impl Branch {
    fn unknown() -> Self {
        Self {
            runs: Vec::new(),
            exact_empty: false,
            open_left: false,
            open_right: false,
        }
    }
}

#[derive(Clone)]
struct EreSummary(Vec<Branch>);

impl EreSummary {
    fn unknown() -> Self {
        Self(vec![Branch::unknown()])
    }

    fn empty_exact() -> Self {
        Self(vec![Branch {
            runs: Vec::new(),
            exact_empty: true,
            open_left: true,
            open_right: true,
        }])
    }

    fn single_byte(b: u8) -> Self {
        Self(vec![Branch {
            runs: vec![vec![b]],
            exact_empty: false,
            open_left: true,
            open_right: true,
        }])
    }

    fn score(&self) -> usize {
        self.0
            .iter()
            .map(|br| br.runs.iter().map(Vec::len).max().unwrap_or(0))
            .min()
            .unwrap_or(0)
    }

    fn break_exact(&mut self) {
        for br in &mut self.0 {
            if !br.exact_empty {
                br.open_right = false;
            }
        }
    }

    fn concat(mut self, mut rhs: Self) -> Self {
        if self.0.len() * rhs.0.len() > MAX_BRANCHES {
            return if self.score() >= rhs.score() {
                for br in &mut self.0 {
                    br.exact_empty = false;
                    br.open_right = false;
                }
                self
            } else {
                for br in &mut rhs.0 {
                    br.exact_empty = false;
                    br.open_left = false;
                }
                rhs
            };
        }
        if let ([a], [b]) = (&mut self.0[..], &mut rhs.0[..]) {
            if a.exact_empty {
                return rhs;
            }
            if b.exact_empty {
                return self;
            }
            match (a.runs.is_empty(), b.runs.is_empty()) {
                (true, true) => {
                    *a = Branch::unknown();
                }
                (true, false) => {
                    a.runs = std::mem::take(&mut b.runs);
                    a.exact_empty = false;
                    a.open_left = false;
                    a.open_right = b.open_right;
                }
                (false, true) => {
                    a.exact_empty = false;
                    a.open_right = false;
                }
                (false, false) => {
                    let mut b_iter = b.runs.drain(..);
                    if a.open_right
                        && b.open_left
                        && let Some(last_a) = a.runs.last_mut()
                        && let Some(first_b) = b_iter.next()
                    {
                        last_a.extend_from_slice(&first_b);
                    }
                    a.runs.extend(b_iter);
                    a.exact_empty = false;
                    a.open_right = b.open_right;
                }
            }
            return self;
        }
        let mut out = Vec::with_capacity(self.0.len() * rhs.0.len());
        for a in &self.0 {
            for b in &rhs.0 {
                if a.exact_empty {
                    out.push(b.clone());
                } else if b.exact_empty {
                    out.push(a.clone());
                } else {
                    match (a.runs.is_empty(), b.runs.is_empty()) {
                        (true, true) => out.push(Branch::unknown()),
                        (true, false) => out.push(Branch {
                            runs: b.runs.clone(),
                            exact_empty: false,
                            open_left: false,
                            open_right: b.open_right,
                        }),
                        (false, true) => out.push(Branch {
                            runs: a.runs.clone(),
                            exact_empty: false,
                            open_left: a.open_left,
                            open_right: false,
                        }),
                        (false, false) => {
                            let mut runs = Vec::with_capacity(a.runs.len() + b.runs.len());
                            if a.open_right && b.open_left {
                                runs.extend_from_slice(&a.runs[..a.runs.len() - 1]);
                                let mut merged = Vec::with_capacity(
                                    a.runs.last().unwrap().len() + b.runs[0].len(),
                                );
                                merged.extend_from_slice(a.runs.last().unwrap());
                                merged.extend_from_slice(&b.runs[0]);
                                runs.push(merged);
                                runs.extend_from_slice(&b.runs[1..]);
                            } else {
                                runs.extend_from_slice(&a.runs);
                                runs.extend_from_slice(&b.runs);
                            }
                            out.push(Branch {
                                runs,
                                exact_empty: false,
                                open_left: a.open_left,
                                open_right: b.open_right,
                            });
                        }
                    }
                }
            }
        }
        Self(out)
    }

    fn alt(mut self, rhs: Self) -> Self {
        if self.0.len() + rhs.0.len() > MAX_BRANCHES {
            return Self::unknown();
        }
        self.0.extend(rhs.0);
        self
    }
}

const MAX_REGEX_GROUP_DEPTH: u16 = 64;

/// Unified dialect-aware POSIX BRE (`ere = false`) / POSIX ERE (`ere = true`) parser for
/// `-S --pickaxe-regex` (`allow_wildcards = false`), `-G`, `--grep`/`--author`/`--committer`,
/// and `git grep` snapshot Bloom pruning.
struct PosixRegexParser<'a> {
    src: &'a [u8],
    pos: usize,
    ere: bool,
    allow_wildcards: bool,
    forbid_newline_wildcards: bool,
    is_meta: bool,
    aborted: bool,
    depth: u16,
}

impl<'a> PosixRegexParser<'a> {
    #[inline]
    fn at_alt(&self) -> Option<usize> {
        if self.ere {
            (self.src.get(self.pos) == Some(&b'|')).then_some(1)
        } else {
            (self.src.get(self.pos..self.pos + 2) == Some(b"\\|")).then_some(2)
        }
    }

    #[inline]
    fn at_close_group(&self) -> Option<usize> {
        if self.ere {
            (self.src.get(self.pos) == Some(&b')')).then_some(1)
        } else {
            (self.src.get(self.pos..self.pos + 2) == Some(b"\\)")).then_some(2)
        }
    }

    fn parse_brace_quant(&self) -> Option<(usize, usize)> {
        let mut i = self.pos + if self.ere { 1 } else { 2 };
        let s_min = i;
        while i < self.src.len() && self.src[i].is_ascii_digit() {
            i += 1;
        }
        let has_min = i > s_min;
        if self.is_meta && !has_min {
            return None;
        }
        let min_rep: usize = if has_min {
            std::str::from_utf8(&self.src[s_min..i])
                .ok()?
                .parse()
                .ok()?
        } else {
            0
        };
        let mut has_max = false;
        if self.src.get(i) == Some(&b',') {
            i += 1;
            let s_max = i;
            while i < self.src.len() && self.src[i].is_ascii_digit() {
                i += 1;
            }
            has_max = i > s_max;
            if has_max {
                let max_rep: usize = std::str::from_utf8(&self.src[s_max..i])
                    .ok()?
                    .parse()
                    .ok()?;
                if has_min && max_rep < min_rep {
                    return None;
                }
            }
        } else if !has_min {
            return None;
        }
        if !has_min && !has_max {
            return None;
        }
        if self.ere {
            (self.src.get(i) == Some(&b'}')).then_some((min_rep, i + 1))
        } else {
            (self.src.get(i..i + 2) == Some(b"\\}")).then_some((min_rep, i + 2))
        }
    }

    fn parse_alt(&mut self, in_group: bool) -> EreSummary {
        let mut acc = self.parse_concat(in_group);
        while !self.aborted
            && let Some(adv) = self.at_alt()
        {
            self.pos += adv;
            let rhs = self.parse_concat(in_group);
            acc = acc.alt(rhs);
        }
        acc
    }

    fn parse_concat(&mut self, in_group: bool) -> EreSummary {
        let mut acc = EreSummary::empty_exact();
        while !self.aborted && self.pos < self.src.len() {
            if self.at_alt().is_some()
                || ((in_group || !self.is_meta) && self.ere && self.src[self.pos] == b')')
                || (in_group && !self.ere && self.at_close_group().is_some())
            {
                break;
            }
            let atom = self.parse_quantified();
            acc = acc.concat(atom);
        }
        acc
    }

    fn parse_quantified(&mut self) -> EreSummary {
        let mut atom = self.parse_atom();
        while !self.aborted && self.pos < self.src.len() {
            match self.src.get(self.pos..) {
                Some([b'*', ..]) => {
                    self.pos += 1;
                    atom = EreSummary::unknown();
                }
                Some([b'?', ..]) if self.ere => {
                    self.pos += 1;
                    atom = EreSummary::unknown();
                }
                Some([b'\\', b'?', ..]) if !self.ere => {
                    self.pos += 2;
                    atom = EreSummary::unknown();
                }
                Some([b'+', ..]) if self.ere => {
                    self.pos += 1;
                    atom.break_exact();
                }
                Some([b'\\', b'+', ..]) if !self.ere => {
                    self.pos += 2;
                    atom.break_exact();
                }
                Some([b'{', ..]) if self.ere => match self.parse_brace_quant() {
                    Some((min_rep, after)) => {
                        self.pos = after;
                        if min_rep == 0 || self.is_meta {
                            atom = EreSummary::unknown();
                        } else {
                            atom.break_exact();
                        }
                    }
                    None => {
                        self.aborted = true;
                        return EreSummary::unknown();
                    }
                },
                Some([b'\\', b'{', ..]) if !self.ere => match self.parse_brace_quant() {
                    Some((_, after)) => {
                        self.pos = after;
                        atom = EreSummary::unknown();
                    }
                    None => {
                        self.aborted = true;
                        return EreSummary::unknown();
                    }
                },
                _ => break,
            }
        }
        atom
    }

    fn parse_atom(&mut self) -> EreSummary {
        let Some(&b) = self.src.get(self.pos) else {
            return EreSummary::empty_exact();
        };
        match b {
            b'(' if self.ere => {
                if self.depth >= MAX_REGEX_GROUP_DEPTH {
                    self.aborted = true;
                    return EreSummary::unknown();
                }
                self.pos += 1;
                if self.is_meta && self.src.get(self.pos) == Some(&b'?') {
                    self.aborted = true;
                    return EreSummary::unknown();
                }
                self.depth += 1;
                let inner = self.parse_alt(true);
                self.depth -= 1;
                if let Some(adv) = self.at_close_group() {
                    self.pos += adv;
                    inner
                } else {
                    self.aborted = true;
                    EreSummary::unknown()
                }
            }
            b')' if self.ere => {
                self.aborted = true;
                EreSummary::unknown()
            }
            b'^' | b'$' => {
                self.pos += 1;
                if self.is_meta {
                    EreSummary::unknown()
                } else {
                    EreSummary::empty_exact()
                }
            }
            b'.' => {
                self.pos += 1;
                self.aborted |= !self.allow_wildcards;
                EreSummary::unknown()
            }
            b'[' => self.parse_bracket(),
            b'*' | b'+' | b'?' | b'{' if self.ere => {
                self.aborted = true;
                EreSummary::unknown()
            }
            b'*' if !self.ere => {
                self.pos += 1;
                EreSummary::unknown()
            }
            b'\\' => {
                if !self.ere && self.src.get(self.pos..self.pos + 2) == Some(b"\\(") {
                    if self.depth >= MAX_REGEX_GROUP_DEPTH {
                        self.aborted = true;
                        return EreSummary::unknown();
                    }
                    self.pos += 2;
                    self.depth += 1;
                    let inner = self.parse_alt(true);
                    self.depth -= 1;
                    if let Some(adv) = self.at_close_group() {
                        self.pos += adv;
                        return inner;
                    }
                    self.aborted = true;
                    return EreSummary::unknown();
                }
                let Some(&esc) = self.src.get(self.pos + 1) else {
                    self.aborted = true;
                    return EreSummary::unknown();
                };
                if !self.ere && matches!(esc, b')' | b'{' | b'}' | b'|' | b'+' | b'?') {
                    self.aborted = true;
                    return EreSummary::unknown();
                }
                if (self.is_meta && esc.is_ascii_digit()) || matches!(esc, b'1'..=b'9') {
                    self.aborted = true;
                    return EreSummary::unknown();
                }
                let is_lit_esc = if self.ere {
                    matches!(
                        esc,
                        b'.' | b'['
                            | b']'
                            | b'\\'
                            | b'^'
                            | b'$'
                            | b'*'
                            | b'+'
                            | b'?'
                            | b'{'
                            | b'}'
                            | b'('
                            | b')'
                            | b'|'
                            | b'/'
                    )
                } else {
                    matches!(esc, b'.' | b'[' | b']' | b'\\' | b'^' | b'$' | b'*' | b'/')
                };
                self.pos += 2;
                if is_lit_esc {
                    if self.is_meta {
                        EreSummary::single_byte(ascii_lower_byte(esc))
                    } else {
                        EreSummary::single_byte(esc)
                    }
                } else if self.forbid_newline_wildcards {
                    if !matches!(esc, b'b' | b'B' | b'<' | b'>' | b'w' | b'd') {
                        self.aborted = true;
                    }
                    EreSummary::unknown()
                } else {
                    self.aborted |= !self.allow_wildcards;
                    EreSummary::unknown()
                }
            }
            _ if !self.is_meta => {
                self.pos += 1;
                if b >= 0x80 {
                    while self.pos < self.src.len() && (self.src[self.pos] & 0xC0) == 0x80 {
                        self.pos += 1;
                    }
                    EreSummary::unknown()
                } else {
                    EreSummary::single_byte(b)
                }
            }
            c if (0x20..=0x7e).contains(&c) => {
                self.pos += 1;
                EreSummary::single_byte(ascii_lower_byte(c))
            }
            c if c >= 0x80 => {
                let start = self.pos;
                self.pos += 1;
                while self.pos < self.src.len() && (self.src[self.pos] & 0xc0) == 0x80 {
                    self.pos += 1;
                }
                EreSummary(vec![Branch {
                    runs: vec![self.src[start..self.pos].to_vec()],
                    exact_empty: false,
                    open_left: true,
                    open_right: true,
                }])
            }
            _ => {
                self.pos += 1;
                EreSummary::unknown()
            }
        }
    }

    fn parse_bracket(&mut self) -> EreSummary {
        self.pos += 1;
        if !self.allow_wildcards {
            self.aborted = true;
            return EreSummary::unknown();
        }
        let negated = self.src.get(self.pos) == Some(&b'^');
        if negated {
            if self.forbid_newline_wildcards {
                self.aborted = true;
                return EreSummary::unknown();
            }
            self.pos += 1;
        }
        let mut small: Option<Vec<u8>> = (!self.is_meta && !negated).then(|| Vec::with_capacity(4));
        if self.src.get(self.pos) == Some(&b']') {
            if let Some(ref mut chs) = small {
                chs.push(b']');
            }
            self.pos += 1;
        }
        while self.pos < self.src.len() {
            if self.src[self.pos] == b'['
                && self
                    .src
                    .get(self.pos + 1)
                    .is_some_and(|c| matches!(c, b':' | b'.' | b'='))
            {
                small = None;
                let delim = self.src[self.pos + 1];
                let cls_start = self.pos + 2;
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.src.len() {
                    if self.src[self.pos] == delim && self.src[self.pos + 1] == b']' {
                        let cls_name = &self.src[cls_start..self.pos];
                        if self.forbid_newline_wildcards
                            && (delim != b':'
                                || !matches!(
                                    cls_name,
                                    b"alnum"
                                        | b"alpha"
                                        | b"blank"
                                        | b"digit"
                                        | b"graph"
                                        | b"lower"
                                        | b"print"
                                        | b"punct"
                                        | b"upper"
                                        | b"xdigit"
                                ))
                        {
                            self.aborted = true;
                            return EreSummary::unknown();
                        }
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    self.aborted = true;
                    return EreSummary::unknown();
                }
                continue;
            }
            let c = self.src[self.pos];
            if c == b']' {
                self.pos += 1;
                if let Some(mut chs) = small.filter(|v| !v.is_empty() && v.len() <= 4) {
                    for x in &mut chs {
                        *x = ascii_lower_byte(*x);
                    }
                    chs.sort_unstable();
                    chs.dedup();
                    return EreSummary(
                        chs.into_iter()
                            .map(|b| Branch {
                                runs: vec![vec![b]],
                                exact_empty: false,
                                open_left: true,
                                open_right: true,
                            })
                            .collect(),
                    );
                }
                return EreSummary::unknown();
            }
            if self.forbid_newline_wildcards
                && (c < 0x20
                    || c == b'\\'
                    || (self.src.get(self.pos + 1) == Some(&b'-')
                        && self.src.get(self.pos + 2).is_some_and(|&hi| hi < 0x20)))
            {
                self.aborted = true;
                return EreSummary::unknown();
            }
            if c == b'-' || c == b'\\' || c >= 0x80 || self.src.get(self.pos + 1) == Some(&b'-') {
                small = None;
            } else if let Some(ref mut chs) = small {
                if chs.len() < 4 {
                    chs.push(c);
                } else {
                    small = None;
                }
            }
            self.pos += 1;
        }
        self.aborted = true;
        EreSummary::unknown()
    }
}

fn summary_to_plan(
    summary: EreSummary,
    mut emit_run: impl FnMut(&[u8], &mut Vec<TaggedGram>),
) -> NeedlePlan {
    if summary.0.is_empty() {
        return NeedlePlan::Unindexed;
    }
    let mut branches = Vec::with_capacity(summary.0.len());
    for br in summary.0 {
        let mut gs = Vec::new();
        for r in &br.runs {
            emit_run(r, &mut gs);
        }
        gs.sort_unstable();
        gs.dedup();
        if gs.is_empty() {
            return NeedlePlan::Unindexed;
        }
        branches.push(gs);
    }
    branches.sort_unstable();
    branches.dedup();
    NeedlePlan::Indexed(branches)
}

fn summary_to_content_plan(summary: EreSummary, allow_line_domain: bool) -> NeedlePlan {
    summary_to_plan(summary, |r, gs| {
        if r.len() >= 4 {
            gs.extend(
                r.windows(4)
                    .map(|w| tag_gram(DOM_JUNCTION_G4, pack_gram4(w[0], w[1], w[2], w[3]))),
            );
            if allow_line_domain && (4..=7).contains(&r.len()) && !r.contains(&b'\n') {
                gs.extend(
                    r.windows(3)
                        .map(|w| tag_gram(DOM_LINE_G3, pack_gram3(w[0], w[1], w[2]))),
                );
            }
        } else if allow_line_domain && r.len() == 3 && !r.contains(&b'\n') {
            gs.push(tag_gram(DOM_LINE_G3, pack_gram3(r[0], r[1], r[2])));
        } else if allow_line_domain && r.len() == 2 && !r.contains(&b'\n') {
            gs.push(tag_gram(DOM_LINE_G2, pack_gram2(r[0], r[1])));
        }
    })
}

fn compile_ere(
    raw: &[u8],
    allow_wildcards: bool,
    forbid_newline_wildcards: bool,
    allow_line_domain: bool,
) -> NeedlePlan {
    let mut p = PosixRegexParser {
        src: raw,
        pos: 0,
        ere: true,
        allow_wildcards,
        forbid_newline_wildcards,
        is_meta: false,
        aborted: false,
        depth: 0,
    };
    let summary = p.parse_alt(false);
    if p.aborted || p.pos != raw.len() {
        return NeedlePlan::Unindexed;
    }
    summary_to_content_plan(summary, allow_line_domain)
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
        out.push(tag_gram(
            DOM_META_G3,
            pack_gram3(run[idx], run[idx + 1], run[idx + 2]),
        ));
        idx += step;
    }
    let last = total - 1;
    out.push(tag_gram(
        DOM_META_G3,
        pack_gram3(run[last], run[last + 1], run[last + 2]),
    ));
    out.sort_unstable();
    out.dedup();
    out
}

pub fn compile_single_meta_pattern_ext(
    raw: &[u8],
    mode: MetaPatternMode,
    ignore_case: bool,
) -> (NeedlePlan, bool) {
    if raw.is_empty()
        || raw.contains(&0)
        || raw.contains(&b'\n')
        || (ignore_case && (!raw.is_ascii() || is_turkic_locale()))
    {
        return (NeedlePlan::Unindexed, false);
    }
    match mode {
        MetaPatternMode::Fixed => {
            if raw.windows(2).any(|w| w == b"\\E") {
                return (NeedlePlan::Unindexed, false);
            }
            let gs = meta_trigrams_strided(raw);
            if gs.is_empty() {
                (NeedlePlan::Unindexed, false)
            } else {
                (NeedlePlan::Indexed(vec![gs]), false)
            }
        }
        MetaPatternMode::Bre | MetaPatternMode::Ere => {
            let mut p = PosixRegexParser {
                src: raw,
                pos: 0,
                ere: matches!(mode, MetaPatternMode::Ere),
                allow_wildcards: true,
                forbid_newline_wildcards: false,
                is_meta: true,
                aborted: false,
                depth: 0,
            };
            let summary = p.parse_alt(false);
            if p.aborted || p.pos != raw.len() {
                return (NeedlePlan::Unindexed, false);
            }
            (
                summary_to_plan(summary, |r, gs| gs.extend(meta_trigrams_strided(r))),
                false,
            )
        }
        MetaPatternMode::Pcre => {
            let (summary_opt, inline_icase) = parse_pcre_summary(raw);
            if inline_icase && (!raw.is_ascii() || is_turkic_locale()) {
                return (NeedlePlan::Unindexed, true);
            }
            let Some(summary) = summary_opt else {
                return (NeedlePlan::Unindexed, inline_icase);
            };
            (
                summary_to_plan(summary, |r, gs| gs.extend(meta_trigrams_strided(r))),
                inline_icase,
            )
        }
    }
}

pub fn compile_pcre_pickaxe(
    raw: &[u8],
    ignore_case: bool,
    allow_line_domain: bool,
) -> (NeedlePlan, bool) {
    if raw.is_empty()
        || raw.contains(&0)
        || raw.contains(&b'\n')
        || (ignore_case && (!raw.is_ascii() || is_turkic_locale()))
    {
        return (NeedlePlan::Unindexed, false);
    }
    let (summary_opt, inline_icase) = parse_pcre_summary(raw);
    if inline_icase && (!raw.is_ascii() || is_turkic_locale()) {
        return (NeedlePlan::Unindexed, true);
    }
    let Some(summary) = summary_opt else {
        return (NeedlePlan::Unindexed, inline_icase);
    };
    (
        summary_to_content_plan(summary, allow_line_domain),
        inline_icase,
    )
}

/// Compiles a `git grep` pattern (`mode`: `0|1` BRE, `2` ERE, `3` Fixed `-F`, `4` PCRE `-P`)
/// into `DOM_JUNCTION_G4` 4-grams for historical snapshot pruning (`ZGITIDX1 v23+`).
pub fn compile_snapshot_grep_pattern(
    raw: &[u8],
    mode: u8,
    ignore_case: bool,
) -> (NeedlePlan, bool) {
    if raw.is_empty()
        || raw.contains(&0)
        || raw.contains(&b'\n')
        || (ignore_case && (!raw.is_ascii() || is_turkic_locale()))
    {
        return (NeedlePlan::Unindexed, false);
    }
    match mode {
        3 => {
            if raw.windows(2).any(|w| w == b"\\E") {
                return (NeedlePlan::Unindexed, false);
            }
            let gs = grams_of_slice_dom(raw, false);
            if gs.is_empty() {
                (NeedlePlan::Unindexed, false)
            } else {
                (NeedlePlan::Indexed(vec![gs]), false)
            }
        }
        4 => compile_pcre_pickaxe(raw, ignore_case, false),
        2 => (compile_ere(raw, true, false, false), false),
        _ => {
            let mut p = PosixRegexParser {
                src: raw,
                pos: 0,
                ere: false,
                allow_wildcards: true,
                forbid_newline_wildcards: false,
                is_meta: true,
                aborted: false,
                depth: 0,
            };
            let summary = p.parse_alt(false);
            if p.aborted || p.pos != raw.len() {
                return (NeedlePlan::Unindexed, false);
            }
            (summary_to_content_plan(summary, false), false)
        }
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
    let mut pos = 0usize;
    while raw[pos..].starts_with(b"(*") {
        let rest = &raw[pos..];
        const SAFE_VERBS: [&[u8]; 4] = [b"(*UTF)", b"(*UTF8)", b"(*UCP)", b"(*LF)"];
        match SAFE_VERBS.iter().copied().find(|v| rest.starts_with(v)) {
            Some(v) => pos += v.len(),
            None => return (None, true),
        }
    }
    let mut p = PcreParser {
        src: raw,
        pos,
        aborted: false,
        saw_inline_icase: false,
        depth: 0,
    };
    let summary = p.parse_alt(false);
    if p.aborted || p.pos != raw.len() || summary.0.is_empty() {
        (None, p.saw_inline_icase)
    } else {
        (Some(summary), p.saw_inline_icase)
    }
}

impl<'a> PcreParser<'a> {
    /// Transparently consumes PCRE2 lexical no-ops (`(?#...)`, empty `\Q\E`, and stray `\E`)
    /// so any following quantifier attaches to the preceding repeatable item just as PCRE2 does.
    fn skip_pcre_lexical_noops(&mut self) {
        while !self.aborted && self.pos < self.src.len() {
            let rest = &self.src[self.pos..];
            if rest.starts_with(b"(?#") {
                self.pos += 3;
                if let Some(rel) = self.src[self.pos..].iter().position(|&c| c == b')') {
                    self.pos += rel + 1;
                } else {
                    self.aborted = true;
                    break;
                }
            } else if rest.starts_with(b"\\Q\\E") {
                self.pos += 4;
            } else if rest.starts_with(b"\\E") {
                self.pos += 2;
            } else {
                break;
            }
        }
    }

    fn parse_alt(&mut self, in_group: bool) -> EreSummary {
        let mut acc = self.parse_concat(in_group);
        while !self.aborted && self.src.get(self.pos) == Some(&b'|') {
            self.pos += 1;
            let rhs = self.parse_concat(in_group);
            acc = acc.alt(rhs);
        }
        acc
    }

    fn parse_concat(&mut self, in_group: bool) -> EreSummary {
        let mut acc = EreSummary::empty_exact();
        while !self.aborted {
            self.skip_pcre_lexical_noops();
            if self.aborted || self.pos >= self.src.len() {
                break;
            }
            let b = self.src[self.pos];
            if b == b'|' || (in_group && b == b')') {
                break;
            }
            if !in_group && b == b')' {
                self.aborted = true;
                return EreSummary::unknown();
            }
            let atom = self.parse_quantified();
            acc = acc.concat(atom);
        }
        acc
    }

    fn parse_quantified(&mut self) -> EreSummary {
        let mut atom = self.parse_atom();
        while !self.aborted {
            self.skip_pcre_lexical_noops();
            if self.aborted || self.pos >= self.src.len() {
                break;
            }
            match self.src[self.pos] {
                b'*' | b'?' => {
                    self.pos += 1;
                    if matches!(self.src.get(self.pos), Some(b'?' | b'+')) {
                        self.pos += 1;
                    }
                    atom = EreSummary::unknown();
                }
                b'+' => {
                    self.pos += 1;
                    if matches!(self.src.get(self.pos), Some(b'?' | b'+')) {
                        self.pos += 1;
                    }
                    for br in &mut atom.0 {
                        br.open_right = false;
                    }
                }
                b'{' => {
                    if let Some((end_pos, min_rep)) = self.try_parse_brace_quant() {
                        self.pos = end_pos;
                        if matches!(self.src.get(self.pos), Some(b'?' | b'+')) {
                            self.pos += 1;
                        }
                        if min_rep == 0 {
                            atom = EreSummary::unknown();
                        } else {
                            for br in &mut atom.0 {
                                br.open_right = false;
                            }
                        }
                    } else {
                        if self
                            .src
                            .get(self.pos + 1)
                            .is_some_and(|c| matches!(c, b' ' | b'\t' | b'0'..=b'9' | b','))
                        {
                            self.aborted = true;
                        }
                        break;
                    }
                }
                _ => break,
            }
        }
        atom
    }

    fn try_parse_brace_quant(&self) -> Option<(usize, usize)> {
        let skip_ws = |mut idx: usize| -> usize {
            while self.src.get(idx).is_some_and(|c| matches!(c, b' ' | b'\t')) {
                idx += 1;
            }
            idx
        };
        let mut i = skip_ws(self.pos + 1);
        let d_start = i;
        while self.src.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        let has_min = i > d_start;
        let min_rep = if has_min {
            std::str::from_utf8(&self.src[d_start..i])
                .ok()?
                .parse::<usize>()
                .ok()?
        } else {
            0
        };
        i = skip_ws(i);
        let mut has_max = false;
        if self.src.get(i) == Some(&b',') {
            i = skip_ws(i + 1);
            let m_start = i;
            while self.src.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            has_max = i > m_start;
            i = skip_ws(i);
        } else if !has_min {
            return None;
        }
        ((has_min || has_max) && self.src.get(i) == Some(&b'}')).then_some((i + 1, min_rep))
    }

    fn skip_balanced_parens(&mut self) -> bool {
        let mut depth = 1usize;
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b'\\' => {
                    if self.src.get(self.pos + 1) == Some(&b'Q') {
                        self.pos += 2;
                        while self.pos < self.src.len() {
                            if self.src.get(self.pos..self.pos + 2) == Some(b"\\E") {
                                self.pos += 2;
                                break;
                            }
                            self.pos += 1;
                        }
                    } else if self.src.get(self.pos + 1) == Some(&b'c') {
                        self.pos = (self.pos + 3).min(self.src.len());
                    } else {
                        self.pos = (self.pos + 2).min(self.src.len());
                    }
                }
                b'[' => {
                    if !self.skip_char_class() {
                        return false;
                    }
                }
                b'(' => {
                    if self.src.get(self.pos..self.pos + 2) == Some(b"(*") {
                        return false;
                    }
                    if self.src.get(self.pos..self.pos + 3) == Some(b"(?#") {
                        self.pos += 3;
                        while self.pos < self.src.len() && self.src[self.pos] != b')' {
                            self.pos += 1;
                        }
                        if self.pos < self.src.len() {
                            self.pos += 1;
                        } else {
                            return false;
                        }
                        continue;
                    }
                    if self.src.get(self.pos..self.pos + 2) == Some(b"(?") {
                        let rest = &self.src[self.pos + 2..];
                        if rest.starts_with(b"C") || rest.starts_with(b"*") {
                            return false;
                        }
                        let hdr_end = rest
                            .iter()
                            .position(|&c| c == b':' || c == b')')
                            .unwrap_or(rest.len());
                        if rest[..hdr_end].contains(&b'x') {
                            return false;
                        }
                    }
                    depth += 1;
                    self.pos += 1;
                }
                b')' => {
                    depth -= 1;
                    self.pos += 1;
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
        if matches!(
            self.src.get(self.pos..self.pos + 7),
            Some(b"[[:<:]]" | b"[[:>:]]")
        ) {
            self.pos += 7;
            return true;
        }
        self.pos += 1;
        loop {
            if self.src.get(self.pos..self.pos + 4) == Some(b"\\Q\\E") {
                self.pos += 4;
            } else if self.src.get(self.pos..self.pos + 2) == Some(b"\\E") {
                self.pos += 2;
            } else {
                break;
            }
        }
        if self.src.get(self.pos) == Some(&b'^') {
            self.pos += 1;
        }
        loop {
            if self.src.get(self.pos..self.pos + 4) == Some(b"\\Q\\E") {
                self.pos += 4;
            } else if self.src.get(self.pos..self.pos + 2) == Some(b"\\E") {
                self.pos += 2;
            } else {
                break;
            }
        }
        if self.src.get(self.pos) == Some(&b']') {
            self.pos += 1;
        }
        while self.pos < self.src.len() {
            if self.src.get(self.pos..self.pos + 2) == Some(b"[:") {
                let mut k = self.pos + 2;
                if self.src.get(k) == Some(&b'^') {
                    k += 1;
                }
                let name_start = k;
                while self.src.get(k).is_some_and(u8::is_ascii_alphabetic) {
                    k += 1;
                }
                if k > name_start && self.src.get(k..k + 2) == Some(b":]") {
                    self.pos = k + 2;
                    continue;
                }
            }
            if self.src.get(self.pos..self.pos + 2) == Some(b"\\Q") {
                self.pos += 2;
                while self.pos < self.src.len() {
                    if self.src.get(self.pos..self.pos + 2) == Some(b"\\E") {
                        self.pos += 2;
                        break;
                    }
                    self.pos += 1;
                }
                continue;
            }
            if self.src.get(self.pos..self.pos + 2) == Some(b"\\c") {
                self.pos = (self.pos + 3).min(self.src.len());
                continue;
            }
            if self.src[self.pos] == b'\\' {
                self.pos = (self.pos + 2).min(self.src.len());
                continue;
            }
            if self.src[self.pos] == b']' {
                self.pos += 1;
                return true;
            }
            self.pos += 1;
        }
        false
    }

    fn parse_atom(&mut self) -> EreSummary {
        let Some(&b) = self.src.get(self.pos) else {
            return EreSummary::empty_exact();
        };
        match b {
            b'*' | b'+' | b'?' => {
                // Unescaped quantifier at atom start (e.g. `(?#hi)?abc`): invalid PCRE2 syntax.
                self.aborted = true;
                EreSummary::unknown()
            }
            b'^' | b'$' => {
                self.pos += 1;
                EreSummary::unknown()
            }
            b'.' | b'{' => {
                self.pos += 1;
                EreSummary::unknown()
            }
            b'[' => {
                if !self.skip_char_class() {
                    self.aborted = true;
                }
                EreSummary::unknown()
            }
            b'(' => {
                if self.depth >= MAX_REGEX_GROUP_DEPTH {
                    self.aborted = true;
                    return EreSummary::unknown();
                }
                self.pos += 1;
                if self.src.get(self.pos) == Some(&b'*') {
                    self.aborted = true;
                    return EreSummary::unknown();
                }
                if self.src.get(self.pos) != Some(&b'?') {
                    self.depth += 1;
                    let inner = self.parse_alt(true);
                    self.depth -= 1;
                    if self.src.get(self.pos) == Some(&b')') {
                        self.pos += 1;
                        return inner;
                    }
                    self.aborted = true;
                    return EreSummary::unknown();
                }
                self.pos += 1; // after `(?`
                let rest = &self.src[self.pos..];
                if rest.starts_with(b":") || rest.starts_with(b">") {
                    self.pos += 1;
                    self.depth += 1;
                    let inner = self.parse_alt(true);
                    self.depth -= 1;
                    if self.src.get(self.pos) == Some(&b')') {
                        self.pos += 1;
                        return inner;
                    }
                    self.aborted = true;
                    return EreSummary::unknown();
                }
                if rest.starts_with(b"=")
                    || rest.starts_with(b"!")
                    || rest.starts_with(b"<=")
                    || rest.starts_with(b"<!")
                    || rest.starts_with(b"(")
                    || rest.starts_with(b"&")
                    || rest.starts_with(b"R")
                    || rest.starts_with(b"0")
                    || rest.starts_with(b"P>")
                    || rest.starts_with(b"*")
                {
                    if !self.skip_balanced_parens() {
                        self.aborted = true;
                    }
                    return EreSummary::unknown();
                }
                if rest.starts_with(b"<") || rest.starts_with(b"'") || rest.starts_with(b"P<") {
                    let close_ch = if rest.starts_with(b"'") { b'\'' } else { b'>' };
                    self.pos += if rest.starts_with(b"P<") { 2 } else { 1 };
                    while self.pos < self.src.len() && self.src[self.pos] != close_ch {
                        self.pos += 1;
                    }
                    if self.src.get(self.pos) != Some(&close_ch) {
                        self.aborted = true;
                        return EreSummary::unknown();
                    }
                    self.pos += 1;
                    self.depth += 1;
                    let inner = self.parse_alt(true);
                    self.depth -= 1;
                    if self.src.get(self.pos) == Some(&b')') {
                        self.pos += 1;
                        return inner;
                    }
                    self.aborted = true;
                    return EreSummary::unknown();
                }
                // Inline mode flags: `(?imsUJu-...)` or `(?ims:...)`
                let mut neg = false;
                while let Some(&fc) = self.src.get(self.pos) {
                    if fc == b')' || fc == b':' {
                        break;
                    }
                    if fc == b'-' {
                        neg = true;
                        self.pos += 1;
                        continue;
                    }
                    if fc == b'x' && !neg {
                        self.aborted = true;
                        return EreSummary::unknown();
                    }
                    if fc == b'i' && !neg {
                        self.saw_inline_icase = true;
                    }
                    if matches!(
                        fc,
                        b'i' | b'm' | b's' | b'U' | b'J' | b'u' | b'n' | b'r' | b'^'
                    ) {
                        self.pos += 1;
                    } else {
                        self.aborted = true;
                        return EreSummary::unknown();
                    }
                }
                match self.src.get(self.pos) {
                    Some(b')') => {
                        self.pos += 1;
                        EreSummary::empty_exact()
                    }
                    Some(b':') => {
                        self.pos += 1;
                        self.depth += 1;
                        let inner = self.parse_alt(true);
                        self.depth -= 1;
                        if self.src.get(self.pos) == Some(&b')') {
                            self.pos += 1;
                            inner
                        } else {
                            self.aborted = true;
                            EreSummary::unknown()
                        }
                    }
                    _ => {
                        self.aborted = true;
                        EreSummary::unknown()
                    }
                }
            }
            b'\\' => {
                let Some(&esc) = self.src.get(self.pos + 1) else {
                    self.aborted = true;
                    return EreSummary::unknown();
                };
                if esc == b'Q' {
                    self.pos += 2;
                    let mut acc = EreSummary::empty_exact();
                    while self.pos < self.src.len() {
                        if self.src.get(self.pos..self.pos + 2) == Some(b"\\E") {
                            self.pos += 2;
                            break;
                        }
                        let ch = self.src[self.pos];
                        self.pos += 1;
                        let seg = if ch > 0 && ch < 0x80 {
                            EreSummary::single_byte(ascii_lower_byte(ch))
                        } else {
                            EreSummary::unknown()
                        };
                        acc = acc.concat(seg);
                    }
                    return acc;
                }
                let lit_opt = match esc {
                    b'n' => Some(b'\n'),
                    b'r' => Some(b'\r'),
                    b't' => Some(b'\t'),
                    b'f' => Some(0x0c),
                    b'a' => Some(0x07),
                    b'e' => Some(0x1b),
                    b'x' => {
                        if self.src.get(self.pos + 2) == Some(&b'{') {
                            self.pos += 3;
                            while self.pos < self.src.len() && self.src[self.pos] != b'}' {
                                self.pos += 1;
                            }
                            self.pos = (self.pos + 1).min(self.src.len());
                            return EreSummary::unknown();
                        }
                        let mut hex_len = 0usize;
                        if self
                            .src
                            .get(self.pos + 2)
                            .is_some_and(u8::is_ascii_hexdigit)
                        {
                            hex_len += 1;
                            if self
                                .src
                                .get(self.pos + 3)
                                .is_some_and(u8::is_ascii_hexdigit)
                            {
                                hex_len += 1;
                            }
                        }
                        if hex_len > 0 {
                            let s = std::str::from_utf8(
                                &self.src[self.pos + 2..self.pos + 2 + hex_len],
                            )
                            .unwrap_or("0");
                            let v = u8::from_str_radix(s, 16).unwrap_or(0);
                            self.pos += 2 + hex_len;
                            return if (1..0x80).contains(&v) {
                                EreSummary::single_byte(ascii_lower_byte(v))
                            } else {
                                EreSummary::unknown()
                            };
                        }
                        // Bare `\x` with no hex digits in PCRE2 matches NUL (`\0`).
                        self.pos += 2;
                        return EreSummary::unknown();
                    }
                    b'0' => {
                        // `\0` or octal `\0[0-7]{1,2}` in PCRE2 (`\040` == `' '`): consume trailing
                        // octal digits so they are never emitted as false literal characters.
                        self.pos += 2;
                        for _ in 0..2 {
                            if self
                                .src
                                .get(self.pos)
                                .is_some_and(|c| (b'0'..=b'7').contains(c))
                            {
                                self.pos += 1;
                            } else {
                                break;
                            }
                        }
                        return EreSummary::unknown();
                    }
                    b'1'..=b'9' | b'g' | b'k' => {
                        // Backreference or multi-digit octal escape (`\101` vs `\1` + `'01'`):
                        // punt cleanly so capture-count-dependent PCRE2 disambiguation is delegated.
                        self.aborted = true;
                        return EreSummary::unknown();
                    }
                    b'p' | b'P' => {
                        self.pos += 2;
                        if self.src.get(self.pos) == Some(&b'{') {
                            self.pos += 1;
                            while self.pos < self.src.len() && self.src[self.pos] != b'}' {
                                self.pos += 1;
                            }
                            self.pos = (self.pos + 1).min(self.src.len());
                        } else if self.pos < self.src.len() {
                            // Unbraced single-letter Unicode category (`\pL`, `\PN`).
                            self.pos += 1;
                        } else {
                            self.aborted = true;
                        }
                        return EreSummary::unknown();
                    }
                    b'o' => {
                        self.pos += 2;
                        if self.src.get(self.pos) == Some(&b'{') {
                            self.pos += 1;
                            if let Some(rel) = self.src[self.pos..].iter().position(|&c| c == b'}')
                            {
                                self.pos += rel + 1;
                            } else {
                                self.aborted = true;
                            }
                        } else {
                            self.aborted = true;
                        }
                        return EreSummary::unknown();
                    }
                    b'N' => {
                        self.pos += 2;
                        if self.src.get(self.pos) == Some(&b'{') {
                            self.pos += 1;
                            if let Some(rel) = self.src[self.pos..].iter().position(|&c| c == b'}')
                            {
                                self.pos += rel + 1;
                            } else {
                                self.aborted = true;
                            }
                        }
                        return EreSummary::unknown();
                    }
                    b'c' => {
                        self.pos = (self.pos + 3).min(self.src.len());
                        return EreSummary::unknown();
                    }
                    c if c.is_ascii_alphanumeric() => None,
                    c if c > 0 && c < 0x80 => Some(ascii_lower_byte(c)),
                    _ => None,
                };
                self.pos += 2;
                match lit_opt {
                    Some(lb) => EreSummary::single_byte(lb),
                    None => EreSummary::unknown(),
                }
            }
            c if c > 0 && c < 0x80 => {
                self.pos += 1;
                EreSummary::single_byte(ascii_lower_byte(c))
            }
            _ => {
                self.pos += 1;
                EreSummary::unknown()
            }
        }
    }
}

pub fn conjunct_needle_plans(lhs: NeedlePlan, rhs: NeedlePlan) -> NeedlePlan {
    match (lhs, rhs) {
        (NeedlePlan::Unindexed, other) | (other, NeedlePlan::Unindexed) => other,
        (NeedlePlan::Indexed(a), NeedlePlan::Indexed(b)) => {
            if a.len() * b.len() > 16 {
                return NeedlePlan::Indexed(a);
            }
            let mut out = Vec::with_capacity(a.len() * b.len());
            for ba in &a {
                for bb in &b {
                    let mut merged = Vec::with_capacity(ba.len() + bb.len());
                    merged.extend_from_slice(ba);
                    merged.extend_from_slice(bb);
                    merged.sort_unstable();
                    merged.dedup();
                    out.push(merged);
                }
            }
            out.sort_unstable();
            out.dedup();
            NeedlePlan::Indexed(out)
        }
    }
}

pub fn disjunct_needle_plans(lhs: NeedlePlan, rhs: NeedlePlan) -> NeedlePlan {
    match (lhs, rhs) {
        (NeedlePlan::Unindexed, _) | (_, NeedlePlan::Unindexed) => NeedlePlan::Unindexed,
        (NeedlePlan::Indexed(mut a), NeedlePlan::Indexed(b)) => {
            if a.len() + b.len() > 16 {
                return NeedlePlan::Unindexed;
            }
            a.extend(b);
            a.sort_unstable();
            a.dedup();
            NeedlePlan::Indexed(a)
        }
    }
}

pub fn compile_meta_group_ext(
    patterns: &[Vec<u8>],
    mode: MetaPatternMode,
    ignore_case: bool,
    all_match: bool,
) -> (NeedlePlan, bool) {
    if patterns.is_empty() {
        return (NeedlePlan::Unindexed, false);
    }
    let mut saw_icase = false;
    let mut iter = patterns.iter().map(|p| {
        let (pl, ic) = compile_single_meta_pattern_ext(p, mode, ignore_case);
        saw_icase |= ic;
        pl
    });
    let Some(mut acc) = iter.next() else {
        return (NeedlePlan::Unindexed, saw_icase);
    };
    for next in iter {
        acc = if all_match {
            conjunct_needle_plans(acc, next)
        } else {
            disjunct_needle_plans(acc, next)
        };
    }
    (acc, saw_icase)
}

#[inline]
const fn splitmix64_const(x: u64) -> u64 {
    crate::auth::mix64(x.wrapping_add(0x9e37_79b9_7f4a_7c15))
}

#[inline]
pub const fn diff_meta_kind_grams4(kind: u8) -> [TaggedGram; 4] {
    let seed = (kind as u64).wrapping_mul(0xd6e8_feb8_6659_fd93) ^ 0xa5a5_5a5a_f00d_cafe;
    let h1 = splitmix64_const(seed);
    let h2 = splitmix64_const(h1);
    [
        tag_gram(DOM_DIFF_META, h1 as u32),
        tag_gram(DOM_DIFF_META, (h1 >> 32) as u32),
        tag_gram(DOM_DIFF_META, h2 as u32),
        tag_gram(DOM_DIFF_META, (h2 >> 32) as u32),
    ]
}

#[inline]
pub fn diff_meta_path_grams4(kind: u8, path: &[u8]) -> [TaggedGram; 4] {
    let mut h = (kind as u64).wrapping_mul(0x517c_c1b7_2722_0a95) ^ 0xcbf2_9ce4_8422_2325;
    for &b in path {
        h = (h ^ (b as u64)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    let h1 = splitmix64_const(h ^ (path.len() as u64));
    let h2 = splitmix64_const(h1);
    [
        tag_gram(DOM_DIFF_META, h1 as u32),
        tag_gram(DOM_DIFF_META, (h1 >> 32) as u32),
        tag_gram(DOM_DIFF_META, h2 as u32),
        tag_gram(DOM_DIFF_META, (h2 >> 32) as u32),
    ]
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

/// Exact Git `diff.c` (`parse_diff_filter_opt` + `diff_setup_done`) effective bitmask evaluator.
/// Empty `--diff-filter=` is a no-op (leaving prior flags intact). Returns `Ok((mask, is_neg_only))`
/// where `is_neg_only` flags lowercase-only filters (`filter_pos == 0 && filter_not != 0`, which
/// Git `2.36..=2.50` ignored on `git log` unless another diff option enabled `revs->diff`), or
/// `Err(())` on any unknown filter class or multi-flag mixed-case combination where Git `< 2.36`
/// and Git `>= 2.36` differ (routing cleanly to guarded stock-`git` passthrough).
pub fn eval_git_diff_filter_mask(specs: &[Vec<u8>]) -> Result<(u16, bool), ()> {
    let mut filter: u16 = 0;
    let mut filter_not: u16 = 0;
    let mut legacy_filter: u16 = 0;
    for s in specs {
        if s.is_empty() {
            continue;
        }
        let mut spec_has_lower = false;
        for &b in s {
            let (bit, is_upper) = match b {
                b'A' => (DIFF_FILTER_BIT_A, true),
                b'a' => (DIFF_FILTER_BIT_A, false),
                b'C' => (DIFF_FILTER_BIT_C, true),
                b'c' => (DIFF_FILTER_BIT_C, false),
                b'D' => (DIFF_FILTER_BIT_D, true),
                b'd' => (DIFF_FILTER_BIT_D, false),
                b'M' => (DIFF_FILTER_BIT_M, true),
                b'm' => (DIFF_FILTER_BIT_M, false),
                b'R' => (DIFF_FILTER_BIT_R, true),
                b'r' => (DIFF_FILTER_BIT_R, false),
                b'T' => (DIFF_FILTER_BIT_T, true),
                b't' => (DIFF_FILTER_BIT_T, false),
                b'U' => (DIFF_FILTER_BIT_U, true),
                b'u' => (DIFF_FILTER_BIT_U, false),
                b'X' => (DIFF_FILTER_BIT_X, true),
                b'x' => (DIFF_FILTER_BIT_X, false),
                b'B' => (DIFF_FILTER_BIT_B, true),
                b'b' => (DIFF_FILTER_BIT_B, false),
                b'*' => (DIFF_FILTER_BIT_AON, true),
                _ => return Err(()),
            };
            if is_upper {
                filter |= bit;
            } else {
                filter_not |= bit;
                spec_has_lower = true;
            }
        }
        if spec_has_lower && legacy_filter == 0 {
            legacy_filter = DIFF_FILTER_ALL_MASK;
        }
        for &b in s {
            let (bit, is_upper) = match b {
                b'A' | b'a' => (DIFF_FILTER_BIT_A, b.is_ascii_uppercase()),
                b'C' | b'c' => (DIFF_FILTER_BIT_C, b.is_ascii_uppercase()),
                b'D' | b'd' => (DIFF_FILTER_BIT_D, b.is_ascii_uppercase()),
                b'M' | b'm' => (DIFF_FILTER_BIT_M, b.is_ascii_uppercase()),
                b'R' | b'r' => (DIFF_FILTER_BIT_R, b.is_ascii_uppercase()),
                b'T' | b't' => (DIFF_FILTER_BIT_T, b.is_ascii_uppercase()),
                b'U' | b'u' => (DIFF_FILTER_BIT_U, b.is_ascii_uppercase()),
                b'X' | b'x' => (DIFF_FILTER_BIT_X, b.is_ascii_uppercase()),
                b'B' | b'b' => (DIFF_FILTER_BIT_B, b.is_ascii_uppercase()),
                b'*' => (DIFF_FILTER_BIT_AON, true),
                _ => unreachable!(),
            };
            if is_upper {
                legacy_filter |= bit;
            } else {
                legacy_filter &= !bit;
            }
        }
    }
    let is_neg_only = filter == 0 && filter_not != 0;
    if is_neg_only {
        filter = DIFF_FILTER_ALL_MASK;
    }
    filter &= !filter_not;
    if filter != legacy_filter {
        return Err(());
    }
    Ok((filter, is_neg_only))
}

/// Compiles an evaluated Git `--diff-filter` mask (plus optional exact normalized single/few
/// repo-relative pathspecs `(canon_joined_path, dir_only)`) into a sound `DOM_DIFF_META` `NeedlePlan`.
pub fn compile_diff_filter_plan(
    mask: u16,
    has_reverse_diff: bool,
    exact_paths: Option<&[(Vec<u8>, bool)]>,
) -> NeedlePlan {
    // Commit-to-commit tree diffs never produce `U` (Unmerged) or `X` (Unknown), and `-B`
    // (`--break-rewrites`, the only source of `B`) sets `force_index_off = true`.
    let status = mask
        & (DIFF_FILTER_STATUS_MASK & !(DIFF_FILTER_BIT_U | DIFF_FILTER_BIT_X | DIFF_FILTER_BIT_B));
    let has_aon = (mask & DIFF_FILTER_BIT_AON) != 0;
    let acdmrt = DIFF_FILTER_BIT_A
        | DIFF_FILTER_BIT_C
        | DIFF_FILTER_BIT_D
        | DIFF_FILTER_BIT_M
        | DIFF_FILTER_BIT_R
        | DIFF_FILTER_BIT_T;
    if mask == 0 || has_reverse_diff || status == 0 || (status & acdmrt) == acdmrt {
        return NeedlePlan::Unindexed;
    }

    if !has_aon
        && (status == DIFF_FILTER_BIT_A || status == DIFF_FILTER_BIT_D)
        && let Some(paths) = exact_paths
        && !paths.is_empty()
        && paths.len() <= 4
    {
        let (f_kind, d_kind) = if status == DIFF_FILTER_BIT_A {
            (DIFF_META_PATH_ADD, DIFF_META_DIR_ADD)
        } else {
            (DIFF_META_PATH_DEL, DIFF_META_DIR_DEL)
        };
        let mut branches = Vec::with_capacity(paths.len() * 2);
        for (joined, _dir_only) in paths {
            let mut dg = diff_meta_path_grams4(d_kind, joined).to_vec();
            dg.sort_unstable();
            dg.dedup();
            branches.push(dg);
            // Always include leaf `f_kind` grams even when `dir_only` is true (`submod/`):
            // Git matches trailing-slash pathspecs against `0o160000` submodule gitlinks, which
            // are leaf tree entries indexed under `DIFF_META_PATH_ADD`/`DIFF_META_PATH_DEL`.
            let mut fg = diff_meta_path_grams4(f_kind, joined).to_vec();
            fg.sort_unstable();
            fg.dedup();
            branches.push(fg);
        }
        branches.sort_unstable();
        branches.dedup();
        if branches.len() <= 8 {
            return NeedlePlan::Indexed(branches);
        }
    }

    let mut branches: Vec<Vec<TaggedGram>> = Vec::new();
    let mut push_kind = |k: u8| {
        let mut gs = diff_meta_kind_grams4(k).to_vec();
        gs.sort_unstable();
        gs.dedup();
        branches.push(gs);
    };
    if (status & (DIFF_FILTER_BIT_A | DIFF_FILTER_BIT_C)) != 0 {
        push_kind(DIFF_META_KIND_ADD);
    }
    if (status & DIFF_FILTER_BIT_D) != 0 {
        push_kind(DIFF_META_KIND_DEL);
    }
    if (status & DIFF_FILTER_BIT_M) != 0 {
        push_kind(DIFF_META_KIND_MOD);
    }
    if (status & DIFF_FILTER_BIT_R) != 0 {
        push_kind(DIFF_META_KIND_RENAME);
    }
    if (status & DIFF_FILTER_BIT_T) != 0 {
        push_kind(DIFF_META_KIND_TYPE);
    }
    branches.sort_unstable();
    branches.dedup();
    NeedlePlan::Indexed(branches)
}
